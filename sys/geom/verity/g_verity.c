/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * Copyright (c) 2026 The Sinty Project
 */

/*
 * Merkle-tree authenticated read-only block provider.
 *
 * A verity geom stacks two consumers, one over the data image and one over
 * the hash tree, and exports a single read-only provider.  A read is answered
 * only if every 4096-byte block it covers hashes to the digest recorded in the
 * leaf level of a tree that was itself verified, at attach, against a root
 * hash supplied out of band.
 *
 * Three properties are structural rather than conventional, and the code is
 * arranged to keep them that way:
 *
 * 1. The provider does not exist unless the tree verified.  Every failure
 *    mode other than a corrupted data block is caught during attach, before
 *    g_new_providerf() is ever reached, so a rejected image leaves no device
 *    node to misuse.  "Fail closed" here means there is nothing to open.
 *
 * 2. Unverified bytes never reach the caller's buffer.  Data is read into a
 *    bounce buffer, verified there, and copied out only after every block in
 *    the request has matched.  Reading straight into bio_data would leave
 *    unverified bytes visible in the consumer's buffer and would rely on the
 *    consumer honouring bio_error, which is not good enough for a security
 *    boundary.  The copy is the price of the guarantee.
 *
 * 3. Geometry is derived from the data provider's mediasize, never from the
 *    on-disk superblock.  The superblock is not covered by the root hash, so
 *    trusting its data_blocks field would let an attacker influence how much
 *    data the provider exports.
 */

#include <sys/param.h>
#include <sys/bio.h>
#include <sys/endian.h>
#include <sys/kernel.h>
#include <sys/kthread.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/module.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/sched.h>
#include <sys/sysctl.h>
#include <sys/systm.h>

#include <machine/atomic.h>

#include <crypto/sha2/sha256.h>

#include <geom/geom.h>
#include <geom/geom_dbg.h>
#include <geom/verity/g_verity.h>

#include <six/six_root_anchor.h>

FEATURE(geom_verity, "GEOM Merkle-tree authenticated read-only provider");

static MALLOC_DEFINE(M_VERITY, "verity_data", "GEOM_VERITY Data");

SYSCTL_DECL(_kern_geom);
static SYSCTL_NODE(_kern_geom, OID_AUTO, verity,
    CTLFLAG_RW | CTLFLAG_MPSAFE, 0, "GEOM_VERITY stuff");

static u_int g_verity_debug = 0;
SYSCTL_UINT(_kern_geom_verity, OID_AUTO, debug, CTLFLAG_RWTUN,
    &g_verity_debug, 0, "Debug level");

static uint64_t g_verity_integrity_failures = 0;
SYSCTL_U64(_kern_geom_verity, OID_AUTO, integrity_failures, CTLFLAG_RD,
    &g_verity_integrity_failures, 0,
    "Blocks that failed to match their recorded digest");

static int g_verity_destroy_geom(struct gctl_req *, struct g_class *,
    struct g_geom *);
static void g_verity_config(struct gctl_req *, struct g_class *, const char *);

/*
 * Compute H(salt || block).  Hash type 1 prepends the salt; this was confirmed
 * against a real signed image, where the salt-appended and unsalted variants
 * both produce a different root hash, so the choice is not incidental.
 */
static void
g_verity_digest(struct g_verity_softc *sc, const uint8_t *block, uint8_t *out)
{
	SHA256_CTX ctx;

	SHA256_Init(&ctx);
	if (sc->sc_salt_len != 0)
		SHA256_Update(&ctx, sc->sc_salt, sc->sc_salt_len);
	SHA256_Update(&ctx, block, G_VERITY_BLOCK_SIZE);
	SHA256_Final(out, &ctx);
}

/*
 * Derive the level sizes from the number of DATA blocks, then lay the levels
 * out top first starting at hash block 1, which is how the tree is written.
 * The top of the tree therefore sits at the lowest offset and the leaves last.
 *
 * data_blocks comes from the data provider's mediasize.  The superblock's own
 * data_blocks field is deliberately not consulted: shrinking it produces a
 * tree that still passes the root check but exports a truncated provider.
 */
static int
g_verity_geometry(struct g_verity_softc *sc, off_t data_blocks)
{
	off_t n, start;
	u_int i;

	if (data_blocks <= 0)
		return (EINVAL);

	sc->sc_data_blocks = data_blocks;
	sc->sc_levels = 0;
	for (n = data_blocks; n > 1; ) {
		n = howmany(n, G_VERITY_PER_BLOCK);
		if (sc->sc_levels >= G_VERITY_MAX_LEVELS)
			return (EFBIG);
		sc->sc_level_blocks[sc->sc_levels++] = n;
	}
	if (sc->sc_levels == 0)
		return (EINVAL);

	/* Top level first, at hash block 1, immediately after the superblock. */
	start = 1;
	for (i = sc->sc_levels; i-- > 0; ) {
		sc->sc_level_start[i] = start;
		start += sc->sc_level_blocks[i];
	}
	return (0);
}

/*
 * g_read_data() asserts length <= maxphys, so a multi-megabyte tree has to be
 * fetched in pieces.  Attach runs in a sleepable context, which is the only
 * reason this is legal at all: there is no asynchronous equivalent usable from
 * a completion handler, and that constraint is what drives the whole design
 * towards verifying the tree up front instead of walking it per read.
 */
static int
g_verity_read_chunked(struct g_consumer *cp, off_t offset, off_t length,
    uint8_t *dst)
{
	void *buf;
	off_t chunk;
	int error;

	while (length > 0) {
		chunk = MIN(length, (off_t)maxphys);
		buf = g_read_data(cp, offset, chunk, &error);
		if (buf == NULL)
			return (error != 0 ? error : EIO);
		memcpy(dst, buf, chunk);
		g_free(buf);
		dst += chunk;
		offset += chunk;
		length -= chunk;
	}
	return (0);
}

/*
 * Read the superblock only for the salt.  Everything that decides how much
 * data is exported is derived elsewhere.  A forged salt makes the root check
 * fail, so it is a denial of service and not a bypass; the salt is accepted
 * from the caller when supplied, which removes even that.
 */
static int
g_verity_read_salt(struct g_verity_softc *sc, struct g_consumer *cp)
{
	struct g_verity_sb *sb;
	void *buf;
	int error;

	buf = g_read_data(cp, 0, G_VERITY_BLOCK_SIZE, &error);
	if (buf == NULL)
		return (error != 0 ? error : EIO);
	sb = (struct g_verity_sb *)buf;

	if (memcmp(sb->vsb_magic, G_VERITY_SB_MAGIC, 8) != 0) {
		G_VERITY_DEBUG(0, "hash provider has no verity superblock");
		g_free(buf);
		return (EINVAL);
	}
	if (le32toh(sb->vsb_hash_type) != G_VERITY_HASH_TYPE_PREPEND) {
		G_VERITY_DEBUG(0, "unsupported hash type %u",
		    le32toh(sb->vsb_hash_type));
		g_free(buf);
		return (EOPNOTSUPP);
	}
	if (strncmp(sb->vsb_algorithm, "sha256",
	    sizeof(sb->vsb_algorithm)) != 0) {
		G_VERITY_DEBUG(0, "unsupported digest algorithm");
		g_free(buf);
		return (EOPNOTSUPP);
	}
	if (le32toh(sb->vsb_data_block_size) != G_VERITY_BLOCK_SIZE ||
	    le32toh(sb->vsb_hash_block_size) != G_VERITY_BLOCK_SIZE) {
		G_VERITY_DEBUG(0, "unsupported block size");
		g_free(buf);
		return (EOPNOTSUPP);
	}
	sc->sc_salt_len = le16toh(sb->vsb_salt_size);
	if (sc->sc_salt_len > G_VERITY_MAX_SALT) {
		G_VERITY_DEBUG(0, "salt too long: %u", sc->sc_salt_len);
		g_free(buf);
		return (EINVAL);
	}
	memcpy(sc->sc_salt, sb->vsb_salt, sc->sc_salt_len);
	g_free(buf);
	return (0);
}

/*
 * Load the tree and verify it top down against sc_root.  On success the leaf
 * level is retained and everything above it is discarded: once the leaves are
 * proven, the interior nodes have no further use, and the read path is a pure
 * function of (block bytes, pinned leaf digest).
 */
static int
g_verity_load_tree(struct g_verity_softc *sc)
{
	uint8_t digest[G_VERITY_DIGEST_LEN];
	uint8_t *upper, *child, *parent, *top;
	off_t upper_blocks, need;
	size_t upper_len;
	u_int i;
	off_t b;
	int error;

	sc->sc_leaves_len = (size_t)sc->sc_level_blocks[0] *
	    G_VERITY_BLOCK_SIZE;
	upper_blocks = 0;
	for (i = 1; i < sc->sc_levels; i++)
		upper_blocks += sc->sc_level_blocks[i];
	upper_len = (size_t)upper_blocks * G_VERITY_BLOCK_SIZE;

	if (sc->sc_leaves_len + upper_len > G_VERITY_MAX_TREE_BYTES) {
		G_VERITY_DEBUG(0, "hash tree too large to pin: %zu bytes",
		    sc->sc_leaves_len + upper_len);
		return (EFBIG);
	}

	/*
	 * The hash provider must be large enough for the superblock plus every
	 * level.  A truncated tree is rejected here rather than by a short read
	 * later, so the failure names its own cause.
	 */
	need = sc->sc_hash_base + (1 + sc->sc_level_blocks[0] + upper_blocks) *
	    G_VERITY_BLOCK_SIZE;
	if (sc->sc_hash->provider->mediasize < need) {
		G_VERITY_DEBUG(0, "hash provider too small: %jd < %jd",
		    (intmax_t)sc->sc_hash->provider->mediasize,
		    (intmax_t)need);
		return (EINVAL);
	}

	sc->sc_leaves = malloc(sc->sc_leaves_len, M_VERITY, M_WAITOK);
	upper = NULL;
	if (upper_len != 0)
		upper = malloc(upper_len, M_VERITY, M_WAITOK);

	error = g_verity_read_chunked(sc->sc_hash,
	    sc->sc_hash_base + sc->sc_level_start[0] * G_VERITY_BLOCK_SIZE,
	    sc->sc_leaves_len, sc->sc_leaves);
	if (error != 0)
		goto fail;

	/*
	 * Levels 1..n-1 are contiguous and laid out top first, so a single
	 * read starting at the top level covers all of them.
	 */
	if (upper_blocks > 0) {
		error = g_verity_read_chunked(sc->sc_hash,
		    sc->sc_hash_base + sc->sc_level_start[sc->sc_levels - 1] *
		    G_VERITY_BLOCK_SIZE, upper_len, upper);
		if (error != 0)
			goto fail;
	}

#define	UPPER_AT(lvl)	(upper + ((size_t)(sc->sc_level_start[lvl] -	\
	    sc->sc_level_start[sc->sc_levels - 1]) * G_VERITY_BLOCK_SIZE))

	/* The top level is a single block whose digest is the root hash. */
	top = sc->sc_levels == 1 ? sc->sc_leaves :
	    UPPER_AT(sc->sc_levels - 1);
	g_verity_digest(sc, top, digest);
	if (memcmp(digest, sc->sc_root, G_VERITY_DIGEST_LEN) != 0) {
		G_VERITY_DEBUG(0, "root hash mismatch, refusing to attach");
		error = EINTEGRITY;
		goto fail;
	}

	/*
	 * Walk down.  Each level is checked against the level above it, which
	 * has already been proven, so the chain reaches the leaves with no
	 * unverified link.
	 */
	for (i = sc->sc_levels - 1; i > 0; i--) {
		child = (i - 1 == 0) ? sc->sc_leaves : UPPER_AT(i - 1);
		parent = UPPER_AT(i);
		for (b = 0; b < sc->sc_level_blocks[i - 1]; b++) {
			g_verity_digest(sc,
			    child + (size_t)b * G_VERITY_BLOCK_SIZE, digest);
			if (memcmp(digest,
			    parent + (size_t)b * G_VERITY_DIGEST_LEN,
			    G_VERITY_DIGEST_LEN) != 0) {
				G_VERITY_DEBUG(0,
				    "hash tree mismatch at level %u block %jd",
				    i - 1, (intmax_t)b);
				error = EINTEGRITY;
				goto fail;
			}
		}
	}
#undef UPPER_AT

	free(upper, M_VERITY);
	return (0);

fail:
	free(upper, M_VERITY);
	free(sc->sc_leaves, M_VERITY);
	sc->sc_leaves = NULL;
	return (error);
}

/*
 * Verify one request and answer it.  Runs on the worker thread because SHA-256
 * over up to a megabyte is far too much work for g_up, which executes
 * completions inside THREAD_NO_SLEEPING().
 */
static void
g_verity_verify(struct g_verity_softc *sc, struct bio *cbp)
{
	uint8_t digest[G_VERITY_DIGEST_LEN];
	struct bio *pbp;
	uint8_t *bounce;
	off_t index, nblocks, b;

	pbp = cbp->bio_parent;
	bounce = (uint8_t *)cbp->bio_data;

	if (cbp->bio_error != 0) {
		pbp->bio_completed = 0;
		free(bounce, M_VERITY);
		g_destroy_bio(cbp);
		g_io_deliver(pbp, cbp->bio_error);
		return;
	}

	index = pbp->bio_offset / G_VERITY_BLOCK_SIZE;
	nblocks = pbp->bio_length / G_VERITY_BLOCK_SIZE;

	for (b = 0; b < nblocks; b++) {
		g_verity_digest(sc, bounce + (size_t)b * G_VERITY_BLOCK_SIZE,
		    digest);
		if (memcmp(digest, sc->sc_leaves +
		    (size_t)(index + b) * G_VERITY_DIGEST_LEN,
		    G_VERITY_DIGEST_LEN) != 0) {
			/*
			 * This memcmp is the whole boundary.  The bounce
			 * buffer is discarded without ever being copied out,
			 * so the caller receives an error instead of bytes.
			 */
			sc->sc_failures++;
			atomic_add_64(&g_verity_integrity_failures, 1);
			G_VERITY_DEBUG(0,
			    "integrity failure at block %jd (offset %jd)",
			    (intmax_t)(index + b),
			    (intmax_t)((index + b) * G_VERITY_BLOCK_SIZE));
			pbp->bio_completed = 0;
			free(bounce, M_VERITY);
			g_destroy_bio(cbp);
			g_io_deliver(pbp, EINTEGRITY);
			return;
		}
	}

	memcpy(pbp->bio_data, bounce, pbp->bio_length);
	pbp->bio_completed = pbp->bio_length;
	sc->sc_reads++;
	free(bounce, M_VERITY);
	g_destroy_bio(cbp);
	g_io_deliver(pbp, 0);
}

static void
g_verity_worker(void *arg)
{
	struct g_verity_softc *sc = arg;
	struct bio *bp;

	thread_lock(curthread);
	sched_prio(curthread, PRIBIO);
	thread_unlock(curthread);

	for (;;) {
		mtx_lock(&sc->sc_queue_mtx);
		if ((sc->sc_flags & G_VERITY_SHUTDOWN) != 0) {
			sc->sc_flags |= G_VERITY_EXITING;
			wakeup(sc->sc_worker);
			mtx_unlock(&sc->sc_queue_mtx);
			kproc_exit(0);
		}
		bp = bioq_takefirst(&sc->sc_queue);
		if (bp == NULL) {
			msleep(sc, &sc->sc_queue_mtx, PRIBIO, "gverity", 0);
			mtx_unlock(&sc->sc_queue_mtx);
			continue;
		}
		mtx_unlock(&sc->sc_queue_mtx);
		g_verity_verify(sc, bp);
	}
}

/*
 * Completion handler.  Runs on g_up under THREAD_NO_SLEEPING(), so it does
 * exactly one thing: hand the request to the worker.
 */
static void
g_verity_read_done(struct bio *cbp)
{
	struct g_verity_softc *sc;

	sc = cbp->bio_parent->bio_to->geom->softc;
	mtx_lock(&sc->sc_queue_mtx);
	bioq_insert_tail(&sc->sc_queue, cbp);
	wakeup(sc);
	mtx_unlock(&sc->sc_queue_mtx);
}

static void
g_verity_start(struct bio *bp)
{
	struct g_verity_softc *sc;
	struct bio *cbp;
	uint8_t *bounce;

	sc = bp->bio_to->geom->softc;
	if (sc == NULL) {
		g_io_deliver(bp, ENXIO);
		return;
	}

	switch (bp->bio_cmd) {
	case BIO_READ:
		break;
	case BIO_GETATTR:
		/*
		 * Forwarded so that a filesystem stacked on top can still
		 * query the underlying device.  Nothing here returns data
		 * that the verity guarantee covers.
		 */
		cbp = g_clone_bio(bp);
		if (cbp == NULL) {
			g_io_deliver(bp, ENOMEM);
			return;
		}
		cbp->bio_done = g_std_done;
		g_io_request(cbp, sc->sc_data);
		return;
	default:
		g_io_deliver(bp, EOPNOTSUPP);
		return;
	}

	if ((bp->bio_offset % G_VERITY_BLOCK_SIZE) != 0 ||
	    (bp->bio_length % G_VERITY_BLOCK_SIZE) != 0) {
		g_io_deliver(bp, EINVAL);
		return;
	}

	/*
	 * g_down cannot sleep, so an allocation failure is reported rather
	 * than waited on.  g_io_deliver() treats ENOMEM specially and
	 * resubmits through start(), which is safe because no state is
	 * carried in bio_driver1/2 or bio_pflags.
	 */
	bounce = malloc(bp->bio_length, M_VERITY, M_NOWAIT);
	if (bounce == NULL) {
		g_io_deliver(bp, ENOMEM);
		return;
	}
	cbp = g_clone_bio(bp);
	if (cbp == NULL) {
		free(bounce, M_VERITY);
		g_io_deliver(bp, ENOMEM);
		return;
	}
	cbp->bio_data = (caddr_t)bounce;
	cbp->bio_done = g_verity_read_done;
	g_io_request(cbp, sc->sc_data);
}

static int
g_verity_access(struct g_provider *pp, int dr, int dw, int de)
{
	struct g_verity_softc *sc;
	int error;

	sc = pp->geom->softc;
	if (sc == NULL)
		return (ENXIO);

	/*
	 * There is no write path to audit because there is no write path.
	 */
	if (dw > 0)
		return (EROFS);

	error = g_access(sc->sc_data, dr, 0, de);
	if (error != 0)
		return (error);
	/*
	 * In single-payload mode sc_hash and sc_data are the same consumer, so
	 * the access above already covers the hash region; counting it twice
	 * would corrupt the reference counts.
	 */
	if (sc->sc_single)
		return (0);
	error = g_access(sc->sc_hash, dr, 0, de);
	if (error != 0)
		g_access(sc->sc_data, -dr, 0, -de);
	return (error);
}

static void
g_verity_softc_free(struct g_verity_softc *sc)
{

	if (sc->sc_worker != NULL) {
		mtx_lock(&sc->sc_queue_mtx);
		sc->sc_flags |= G_VERITY_SHUTDOWN;
		wakeup(sc);
		while ((sc->sc_flags & G_VERITY_EXITING) == 0) {
			msleep(sc->sc_worker, &sc->sc_queue_mtx, PRIBIO,
			    "gvfree", hz / 10);
			wakeup(sc);
		}
		mtx_unlock(&sc->sc_queue_mtx);
		sc->sc_worker = NULL;
	}
	mtx_destroy(&sc->sc_queue_mtx);
	free(sc->sc_leaves, M_VERITY);
	free(sc, M_VERITY);
}

static int
g_verity_destroy(struct g_verity_softc *sc, boolean_t force)
{
	struct g_geom *gp;
	struct g_provider *pp;
	bool opened;

	g_topology_assert();
	if (sc == NULL)
		return (ENXIO);

	gp = sc->sc_geom;
	pp = sc->sc_provider;
	opened = pp != NULL && (pp->acr != 0 || pp->acw != 0 || pp->ace != 0);
	if (opened) {
		if (!force)
			return (EBUSY);
		G_VERITY_DEBUG(0, "device %s is still open, destroying anyway",
		    pp->name);
	}

	gp->softc = NULL;
	if (opened)
		g_wither_geom(gp, ENXIO);
	else
		g_wither_geom_close(gp, ENXIO);
	g_verity_softc_free(sc);
	return (0);
}

static void
g_verity_orphan(struct g_consumer *cp)
{

	g_topology_assert();
	g_verity_destroy(cp->geom->softc, TRUE);
}

static int
g_verity_nibble(char c)
{

	if (c >= '0' && c <= '9')
		return (c - '0');
	if (c >= 'a' && c <= 'f')
		return (c - 'a' + 10);
	if (c >= 'A' && c <= 'F')
		return (c - 'A' + 10);
	return (-1);
}

static int
g_verity_parse_hash(const char *hex, uint8_t *out, size_t outlen)
{
	size_t i;
	int hi, lo;

	if (strlen(hex) != outlen * 2)
		return (EINVAL);
	for (i = 0; i < outlen; i++) {
		hi = g_verity_nibble(hex[i * 2]);
		lo = g_verity_nibble(hex[i * 2 + 1]);
		if (hi < 0 || lo < 0)
			return (EINVAL);
		out[i] = (uint8_t)((hi << 4) | lo);
	}
	return (0);
}

static void
g_verity_ctl_attach(struct gctl_req *req, struct g_class *mp)
{
	struct g_verity_softc *sc;
	struct g_provider *datap, *hashp, *newpp;
	struct g_geom *gp;
	const char *dataname, *hashname, *roothash, *name;
	int *nargs, error;

	g_topology_assert();

	nargs = gctl_get_paraml(req, "nargs", sizeof(*nargs));
	if (nargs == NULL) {
		gctl_error(req, "No '%s' argument", "nargs");
		return;
	}
	if (*nargs != 2) {
		gctl_error(req, "Expected a data provider and a hash provider");
		return;
	}
	dataname = gctl_get_asciiparam(req, "arg0");
	hashname = gctl_get_asciiparam(req, "arg1");
	roothash = gctl_get_asciiparam(req, "roothash");
	name = gctl_get_asciiparam(req, "name");
	if (dataname == NULL || hashname == NULL) {
		gctl_error(req, "Missing provider name");
		return;
	}
	if (roothash == NULL) {
		/*
		 * There is deliberately no mode that attaches without a root
		 * hash.  The absence of the code is the guarantee.
		 */
		gctl_error(req, "No '%s' argument", "roothash");
		return;
	}
	if (name == NULL)
		name = "root";

	datap = g_provider_by_name(dataname);
	hashp = g_provider_by_name(hashname);
	if (datap == NULL) {
		gctl_error(req, "Provider %s is invalid", dataname);
		return;
	}
	if (hashp == NULL) {
		gctl_error(req, "Provider %s is invalid", hashname);
		return;
	}
	if (datap->mediasize % G_VERITY_BLOCK_SIZE != 0) {
		gctl_error(req, "Data provider is not a whole number of %d "
		    "byte blocks", G_VERITY_BLOCK_SIZE);
		return;
	}

	sc = malloc(sizeof(*sc), M_VERITY, M_WAITOK | M_ZERO);
	error = g_verity_parse_hash(roothash, sc->sc_root,
	    G_VERITY_DIGEST_LEN);
	if (error != 0) {
		gctl_error(req, "Malformed root hash");
		free(sc, M_VERITY);
		return;
	}

	gp = g_new_geomf(mp, "verity/%s", name);
	gp->softc = sc;
	gp->start = g_verity_start;
	gp->orphan = g_verity_orphan;
	gp->access = g_verity_access;
	sc->sc_geom = gp;

	sc->sc_data = g_new_consumer(gp);
	sc->sc_hash = g_new_consumer(gp);
	if (g_attach(sc->sc_data, datap) != 0 ||
	    g_attach(sc->sc_hash, hashp) != 0) {
		gctl_error(req, "Cannot attach to a provider");
		goto fail;
	}

	/*
	 * Exclusive access is what makes the no-raw-fallback rule enforceable
	 * by the framework rather than by policy: while this holds, nothing
	 * else in the system can open the backing image, not mount, not dd,
	 * not another GEOM class.
	 */
	if (g_access(sc->sc_data, 1, 0, 1) != 0) {
		gctl_error(req, "Cannot get exclusive access to %s", dataname);
		goto fail;
	}
	if (g_access(sc->sc_hash, 1, 0, 1) != 0) {
		gctl_error(req, "Cannot get exclusive access to %s", hashname);
		g_access(sc->sc_data, -1, 0, -1);
		goto fail;
	}

	g_topology_unlock();
	error = g_verity_geometry(sc,
	    datap->mediasize / G_VERITY_BLOCK_SIZE);
	if (error == 0)
		error = g_verity_read_salt(sc, sc->sc_hash);
	if (error == 0)
		error = g_verity_load_tree(sc);
	g_topology_lock();

	if (error != 0) {
		gctl_error(req, "Hash tree did not verify (error %d)", error);
		g_access(sc->sc_data, -1, 0, -1);
		g_access(sc->sc_hash, -1, 0, -1);
		goto fail;
	}

	mtx_init(&sc->sc_queue_mtx, "gverity:queue", NULL, MTX_DEF);
	bioq_init(&sc->sc_queue);
	error = kproc_create(g_verity_worker, sc, &sc->sc_worker, 0, 0,
	    "g_verity %s", name);
	if (error != 0) {
		gctl_error(req, "Cannot create worker thread");
		mtx_destroy(&sc->sc_queue_mtx);
		g_access(sc->sc_data, -1, 0, -1);
		g_access(sc->sc_hash, -1, 0, -1);
		goto fail;
	}

	/*
	 * Only now, with the whole tree proven against the supplied root hash,
	 * does a device node come into existence.
	 */
	newpp = g_new_providerf(gp, "verity/%s", name);
	newpp->flags |= G_PF_DIRECT_SEND | G_PF_DIRECT_RECEIVE;
	newpp->flags &= ~G_PF_ACCEPT_UNMAPPED;
	newpp->sectorsize = G_VERITY_BLOCK_SIZE;
	newpp->mediasize = sc->sc_data_blocks * G_VERITY_BLOCK_SIZE;
	sc->sc_provider = newpp;
	g_error_provider(newpp, 0);

	G_VERITY_DEBUG(0, "device verity/%s created, %jd blocks verified",
	    name, (intmax_t)sc->sc_data_blocks);
	return;

fail:
	gp->softc = NULL;
	g_wither_geom(gp, ENXIO);
	free(sc->sc_leaves, M_VERITY);
	free(sc, M_VERITY);
}

static void
g_verity_ctl_detach(struct gctl_req *req, struct g_class *mp)
{
	struct g_geom *gp;
	const char *name;
	int *nargs, *force, error;

	g_topology_assert();

	nargs = gctl_get_paraml(req, "nargs", sizeof(*nargs));
	if (nargs == NULL || *nargs != 1) {
		gctl_error(req, "Expected exactly one device");
		return;
	}
	force = gctl_get_paraml(req, "force", sizeof(*force));
	name = gctl_get_asciiparam(req, "arg0");
	if (name == NULL) {
		gctl_error(req, "No 'arg0' argument");
		return;
	}
	LIST_FOREACH(gp, &mp->geom, geom) {
		if (strcmp(gp->name, name) == 0)
			break;
	}
	if (gp == NULL) {
		gctl_error(req, "Device %s is invalid", name);
		return;
	}
	error = g_verity_destroy(gp->softc,
	    force != NULL && *force != 0);
	if (error != 0)
		gctl_error(req, "Cannot destroy device %s (error %d)",
		    gp->name, error);
}

/*
 * Single-payload mode.  A payload is [ data ][ Merkle tree ][ anchor footer ]
 * in one provider, and the trust anchor is a const compiled into the kernel
 * rather than a value passed in from userland.  This is the mode the root pivot
 * uses: the footer names the shape at a fixed place, the compiled anchor is the
 * only thing trusted, and the two must agree field-for-field.
 */

/*
 * Validate the on-disk footer against the compiled-in anchor.  Every field must
 * match: a valid root hash laid over a rewritten geometry is exactly the
 * forgery that carrying the shape is meant to defeat.  On success the trusted
 * values are taken from the anchor, never from the footer.
 */
static int
g_verity_single_setup(struct g_verity_softc *sc,
    const struct six_anchor_footer *foot)
{
	const struct six_root_anchor *a = &six_root_anchor;
	uint32_t version, dbs, hbs, salt_len;
	uint64_t data_blocks;
	u_int i;

	for (i = 0; i < SIX_ANCHOR_MAGIC_LEN; i++)
		if (foot->saf_magic[i] != ((const uint8_t *)SIX_ANCHOR_MAGIC)[i])
			return (EINVAL);	/* not a SIX payload */

	version = le32toh(foot->saf_version);
	dbs = le32toh(foot->saf_data_block_size);
	hbs = le32toh(foot->saf_hash_block_size);
	salt_len = le32toh(foot->saf_salt_len);
	data_blocks = le64toh(foot->saf_data_blocks);

	if (version != a->sra_version ||
	    dbs != a->sra_data_block_size ||
	    hbs != a->sra_hash_block_size ||
	    salt_len != a->sra_salt_len ||
	    data_blocks != a->sra_data_blocks ||
	    memcmp(foot->saf_salt, a->sra_salt, SIX_ANCHOR_SALT_LEN) != 0 ||
	    memcmp(foot->saf_root_hash, a->sra_root_hash,
	    SIX_ANCHOR_DIGEST_LEN) != 0) {
		G_VERITY_DEBUG(0, "footer does not match the compiled anchor");
		return (EINTEGRITY);
	}

	if (dbs != G_VERITY_BLOCK_SIZE || hbs != G_VERITY_BLOCK_SIZE)
		return (EOPNOTSUPP);
	if (salt_len > G_VERITY_MAX_SALT)
		return (EINVAL);

	/* Trusted values come from the anchor, not from the untrusted footer. */
	sc->sc_salt_len = a->sra_salt_len;
	memcpy(sc->sc_salt, a->sra_salt, a->sra_salt_len);
	memcpy(sc->sc_root, a->sra_root_hash, G_VERITY_DIGEST_LEN);
	sc->sc_data_blocks = a->sra_data_blocks;
	return (0);
}

static void
g_verity_single_teardown(struct g_geom *gp, struct g_consumer *cp,
    struct g_verity_softc *sc)
{

	g_topology_assert();
	if (sc != NULL) {
		free(sc->sc_leaves, M_VERITY);
		free(sc, M_VERITY);
	}
	if (cp != NULL) {
		if (cp->acr != 0 || cp->ace != 0)
			g_access(cp, -cp->acr, -cp->acw, -cp->ace);
		if (cp->provider != NULL)
			g_detach(cp);
		g_destroy_consumer(cp);
	}
	gp->softc = NULL;
	g_destroy_geom(gp);
}

/*
 * Taste path.  A provider is offered; if a root anchor is compiled in and the
 * provider's last-sector footer matches it, the whole tree is verified and a
 * <name>.six provider is created.  Nothing here trusts the loader, a tunable,
 * or the footer's own claims.
 */
static struct g_geom *
g_verity_taste(struct g_class *mp, struct g_provider *pp, int flags)
{
	struct g_verity_softc *sc;
	struct g_geom *gp;
	struct g_consumer *cp;
	struct g_provider *newpp;
	const struct six_anchor_footer *foot;
	void *buf;
	off_t hash_blocks, need;
	u_int i;
	int error;

	g_trace(G_T_TOPOLOGY, "%s(%s,%s)", __func__, mp->name, pp->name);
	g_topology_assert();

	/*
	 * With no anchor burned into the kernel there is nothing to trust and
	 * nothing to be tricked into trusting, so taste does nothing at all.
	 * This is what keeps a development kernel (all-zero anchor) from ever
	 * attaching, and it also leaves the two-provider gctl gate untouched.
	 */
	if (!six_root_anchor_configured())
		return (NULL);

	/* Never taste our own providers, nor anything open for writing. */
	if (strcmp(pp->geom->class->name, G_VERITY_CLASS_NAME) == 0)
		return (NULL);
	if (pp->acw > 0)
		return (NULL);
	if (pp->sectorsize == 0 ||
	    pp->sectorsize < sizeof(struct six_anchor_footer) ||
	    pp->mediasize < (off_t)pp->sectorsize)
		return (NULL);

	gp = g_new_geomf(mp, "%s.six", pp->name);
	gp->start = g_verity_start;
	gp->orphan = g_verity_orphan;
	gp->access = g_verity_access;
	cp = g_new_consumer(gp);
	if (g_attach(cp, pp) != 0) {
		g_destroy_consumer(cp);
		g_destroy_geom(gp);
		return (NULL);
	}
	/*
	 * Exclusive read.  While this is held nothing else in the system can
	 * open the backing image, so there is no raw path around the check.
	 */
	if (g_access(cp, 1, 0, 1) != 0) {
		g_detach(cp);
		g_destroy_consumer(cp);
		g_destroy_geom(gp);
		return (NULL);
	}

	g_topology_unlock();
	buf = g_read_data(cp, pp->mediasize - pp->sectorsize, pp->sectorsize,
	    &error);
	g_topology_lock();
	if (buf == NULL) {
		g_verity_single_teardown(gp, cp, NULL);
		return (NULL);
	}

	sc = malloc(sizeof(*sc), M_VERITY, M_WAITOK | M_ZERO);
	foot = (const struct six_anchor_footer *)buf;
	error = g_verity_single_setup(sc, foot);
	g_free(buf);
	if (error != 0) {
		g_verity_single_teardown(gp, cp, sc);
		return (NULL);
	}

	gp->softc = sc;
	sc->sc_geom = gp;
	sc->sc_data = cp;
	sc->sc_hash = cp;		/* one physical provider for both */
	sc->sc_single = true;

	g_topology_unlock();
	error = g_verity_geometry(sc, sc->sc_data_blocks);
	if (error == 0) {
		/* The hash region begins immediately after the data region. */
		sc->sc_hash_base = sc->sc_data_blocks *
		    (off_t)G_VERITY_BLOCK_SIZE;
		hash_blocks = 1;	/* the verity superblock at hash block 0 */
		for (i = 0; i < sc->sc_levels; i++)
			hash_blocks += sc->sc_level_blocks[i];
		need = sc->sc_hash_base +
		    hash_blocks * (off_t)G_VERITY_BLOCK_SIZE +
		    (off_t)pp->sectorsize;
		/*
		 * The payload size is pinned by the anchor geometry.  A short
		 * or padded image is refused here rather than misread later.
		 */
		if (pp->mediasize != need)
			error = EINVAL;
	}
	if (error == 0)
		error = g_verity_load_tree(sc);
	g_topology_lock();
	if (error != 0) {
		G_VERITY_DEBUG(0, "single-payload %s did not verify (error %d)",
		    pp->name, error);
		g_verity_single_teardown(gp, cp, sc);
		return (NULL);
	}

	mtx_init(&sc->sc_queue_mtx, "gverity:queue", NULL, MTX_DEF);
	bioq_init(&sc->sc_queue);
	error = kproc_create(g_verity_worker, sc, &sc->sc_worker, 0, 0,
	    "g_verity %s.six", pp->name);
	if (error != 0) {
		mtx_destroy(&sc->sc_queue_mtx);
		g_verity_single_teardown(gp, cp, sc);
		return (NULL);
	}

	/*
	 * Only now, with the whole tree proven against the compiled anchor,
	 * does a device node exist.
	 */
	newpp = g_new_providerf(gp, "%s.six", pp->name);
	newpp->flags |= G_PF_DIRECT_SEND | G_PF_DIRECT_RECEIVE;
	newpp->flags &= ~G_PF_ACCEPT_UNMAPPED;
	newpp->sectorsize = G_VERITY_BLOCK_SIZE;
	newpp->mediasize = sc->sc_data_blocks * (off_t)G_VERITY_BLOCK_SIZE;
	sc->sc_provider = newpp;
	g_error_provider(newpp, 0);

	G_VERITY_DEBUG(0, "device %s.six created, %jd blocks verified against "
	    "the anchor", pp->name, (intmax_t)sc->sc_data_blocks);
	return (gp);
}

/*
 * Root-mount admission predicate for vfs_mountroot.c (K2).  A provider counts
 * as an anchor-verified root only if this class created it in single-payload
 * mode, so its whole tree was proven against the compiled-in anchor.  The
 * two-provider gctl mode does NOT qualify: its root hash comes from userland,
 * not from the signed kernel, so trusting it as the pivot target would defeat
 * the point.
 */
bool
g_verity_is_anchored_root(const char *devname)
{
	static const char devpfx[] = "/dev/";
	struct g_provider *pp;
	struct g_verity_softc *sc;
	bool ok;

	if (devname == NULL || devname[0] == '\0')
		return (false);
	if (strncmp(devname, devpfx, sizeof(devpfx) - 1) == 0)
		devname += sizeof(devpfx) - 1;

	g_topology_lock();
	pp = g_provider_by_name(devname);
	ok = false;
	if (pp != NULL && pp->geom != NULL && pp->geom->class != NULL &&
	    strcmp(pp->geom->class->name, G_VERITY_CLASS_NAME) == 0) {
		sc = pp->geom->softc;
		if (sc != NULL && sc->sc_single)
			ok = true;
	}
	g_topology_unlock();
	return (ok);
}

static void
g_verity_config(struct gctl_req *req, struct g_class *mp, const char *verb)
{
	uint32_t *version;

	g_topology_assert();

	version = gctl_get_paraml(req, "version", sizeof(*version));
	if (version == NULL) {
		gctl_error(req, "No '%s' argument", "version");
		return;
	}
	if (*version != G_VERITY_VERSION) {
		gctl_error(req, "Userland and kernel parts are out of sync");
		return;
	}

	if (strcmp(verb, "attach") == 0)
		g_verity_ctl_attach(req, mp);
	else if (strcmp(verb, "detach") == 0)
		g_verity_ctl_detach(req, mp);
	else
		gctl_error(req, "Unknown verb");
}

static int
g_verity_destroy_geom(struct gctl_req *req __unused,
    struct g_class *mp __unused, struct g_geom *gp)
{

	return (g_verity_destroy(gp->softc, TRUE));
}

static struct g_class g_verity_class = {
	.name = G_VERITY_CLASS_NAME,
	.version = G_VERSION,
	.taste = g_verity_taste,
	.ctlreq = g_verity_config,
	.destroy_geom = g_verity_destroy_geom,
};

DECLARE_GEOM_CLASS(g_verity_class, g_verity);
MODULE_VERSION(geom_verity, 0);
