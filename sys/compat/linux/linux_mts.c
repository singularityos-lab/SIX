/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * The Memory Tiering Standard device for Linux processes.  mtsd declares tiers
 * and admits cgroup domains through the same /dev/mts it uses on Linux.  A tier
 * is a preallocated file that becomes a swap device, and a kernel thread moves
 * the cold anonymous pages of admitted domains there.  A page counts as cold
 * when it was not referenced across two passes of that thread.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/bio.h>
#include <sys/buf.h>
#include <sys/conf.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/imgact.h>
#include <sys/kernel.h>
#include <sys/kthread.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/namei.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/resourcevar.h>
#include <sys/rwlock.h>
#include <sys/sx.h>
#include <sys/sysctl.h>
#include <sys/sysent.h>
#include <sys/stat.h>
#include <sys/syscallsubr.h>
#include <sys/sysproto.h>
#include <sys/ucred.h>
#include <sys/unistd.h>
#include <sys/vnode.h>

#include <vm/vm.h>
#include <vm/vm_param.h>
#include <vm/pmap.h>
#include <vm/vm_extern.h>
#include <vm/vm_map.h>
#include <vm/vm_object.h>
#include <vm/vm_page.h>
#include <vm/vm_pageout.h>
#include <vm/vm_pager.h>
#include <vm/vm_radix.h>
#include <vm/swap_pager.h>

#include <geom/geom.h>

#include <fs/f2fs/f2fs_ioctl.h>

#include <machine/../linux/linux.h>
#include <machine/../linux/linux_proto.h>
#include <compat/linux/linux_emul.h>
#include <compat/linux/linux_ioctl.h>

#define	MTS_VERSION		2
#define	MTS_UUID_BYTES		16
#define	MTS_MAX_DOMAIN_TIERS	8
#define	MTS_TIER_F_FD_SCOPED	0x02
#define	MTS_SLO_ADMITTED	1
#define	MTS_SLO_AT_RISK		2
#define	MTS_PAGE_RESIDENT	0
#define	MTS_PAGE_EXTERNAL	3
#define	MTS_ATTR_STATE_SHIFT	4
#define	MTS_ATTR_TIER_SHIFT	32
#define	MTS_ATTR_TARGET_SHIFT	40
#define	MTS_TIER_SLOT_NONE	255ULL
#define	MTS_QUERY_MAX		(1 << 20)
#define	MTS_FILL_CHUNK		(1024 * 1024)
#define	MTS_PASS_TICKS		(5 * hz)
#define	MTS_PROC_BATCH		256

struct mts_tier_desc {
	uint16_t	version;
	uint16_t	kind;
	uint32_t	flags;
	uint8_t		uuid[MTS_UUID_BYTES];
	uint64_t	capacity_bytes;
	uint64_t	allocation_granule_bytes;
	uint64_t	read_latency_p50_ns;
	uint64_t	read_latency_p99_ns;
	uint64_t	write_latency_p50_ns;
	uint64_t	write_latency_p99_ns;
	uint64_t	read_bandwidth_bytes_s;
	uint64_t	write_bandwidth_bytes_s;
	uint64_t	write_cost_nj_per_kib;
	uint64_t	endurance_cost_ppb_per_kib;
	uint32_t	volatility_class;
	uint32_t	failure_domain;
	uint32_t	max_batch_pages;
	uint32_t	max_inflight_batches;
	uint32_t	confidentiality_caps;
	uint16_t	compression_size_classes;
	uint16_t	compression_leakage_bits_q8;
	uint64_t	completion_release_quantum_ns;
	uint64_t	reserved[8];
};

struct mts_register_tier {
	uint16_t	version;
	uint16_t	size;
	uint32_t	reserved0;
	struct mts_tier_desc tier;
	int32_t		provider_fd;
	int32_t		mtsfd;
	uint64_t	reserved[6];
};

struct mts_query_attr {
	uint16_t	version;
	uint16_t	size;
	uint32_t	flags;
	uint64_t	start;
	uint64_t	length;
	uint64_t	attrs_ptr;
	uint64_t	recover_ns_ptr;
	uint32_t	attr_stride;
	uint32_t	entries;
	uint64_t	reserved[4];
};

struct mts_tier_reservation {
	int32_t		tier_fd;
	uint32_t	reserved0;
	uint64_t	capacity_bytes;
	uint64_t	read_bandwidth_bytes_s;
	uint64_t	write_bandwidth_bytes_s;
	uint32_t	queue_slots;
	uint32_t	reserved1;
};

struct mts_admit_domain {
	uint16_t	version;
	uint16_t	size;
	uint32_t	flags;
	int32_t		cgroup_fd;
	int32_t		domain_fd;
	uint64_t	fault_service_p99_ns;
	uint64_t	reuse_horizon_us;
	uint64_t	reservations_ptr;
	uint32_t	reservation_count;
	uint32_t	status;
	uint64_t	stable_cgroup_id;
	uint64_t	reserved[6];
};

CTASSERT(sizeof(struct mts_register_tier) == 0x108);
CTASSERT(sizeof(struct mts_admit_domain) == 0x68);

struct mts_tier {
	LIST_ENTRY(mts_tier) link;
	uint8_t		uuid[MTS_UUID_BYTES];
	struct vnode	*vp;
	struct ucred	*cred;
	uint32_t	*blocks;
	struct g_consumer *cp;
	uint32_t	flags;
	uint32_t	batch_pages;
	uint64_t	capacity;
	uint64_t	read_bw;
	uint64_t	write_bw;
	uint64_t	queue_slots;
	uint64_t	used_capacity;
	uint64_t	used_read_bw;
	uint64_t	used_write_bw;
	uint64_t	used_queue_slots;
	u_int		refs;
	bool		online;
	bool		draining;
	bool		stop;
	bool		worker_done;
	struct mtx	queue_mtx;
	TAILQ_HEAD(, buf) queue;
};

struct mts_domain {
	LIST_ENTRY(mts_domain) link;
	struct lcg	*cg;
	u_int		ntiers;
	struct mts_tier	*tiers[MTS_MAX_DOMAIN_TIERS];
	struct mts_tier_reservation res[MTS_MAX_DOMAIN_TIERS];
	uint32_t	status;
};

static MALLOC_DEFINE(M_LINUX_MTS, "linux_mts", "Memory Tiering Standard");

static struct sx mts_lock;
static LIST_HEAD(, mts_tier) mts_tiers = LIST_HEAD_INITIALIZER(mts_tiers);
static LIST_HEAD(, mts_domain) mts_domains = LIST_HEAD_INITIALIZER(mts_domains);
static struct cdev *mts_dev;
static u_long mts_demoted, mts_released, mts_passes;

static SYSCTL_NODE(_vm, OID_AUTO, mts, CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
    "Memory Tiering Standard");
SYSCTL_ULONG(_vm_mts, OID_AUTO, demoted, CTLFLAG_RD, &mts_demoted, 0,
    "Anonymous pages written to a tier");
SYSCTL_ULONG(_vm_mts, OID_AUTO, released, CTLFLAG_RD, &mts_released, 0,
    "Resident pages released once their tier copy existed");
SYSCTL_ULONG(_vm_mts, OID_AUTO, passes, CTLFLAG_RD, &mts_passes, 0,
    "Completed demotion passes");

static fo_close_t mts_tier_close;
static fo_stat_t mts_stat;
static fo_close_t mts_domain_close;

static const struct fileops mts_tier_ops = {
	.fo_read = invfo_rdwr,
	.fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = invfo_ioctl,
	.fo_poll = invfo_poll,
	.fo_kqfilter = invfo_kqfilter,
	.fo_stat = mts_stat,
	.fo_close = mts_tier_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_flags = DFLAG_PASSABLE,
};

static const struct fileops mts_domain_ops = {
	.fo_read = invfo_rdwr,
	.fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = invfo_ioctl,
	.fo_poll = invfo_poll,
	.fo_kqfilter = invfo_kqfilter,
	.fo_stat = mts_stat,
	.fo_close = mts_domain_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_flags = DFLAG_PASSABLE,
};

static int
mts_stat(struct file *fp __unused, struct stat *sb,
    struct ucred *cred __unused)
{

	bzero(sb, sizeof(*sb));
	sb->st_mode = S_IFREG | S_IRUSR | S_IWUSR;
	return (0);
}

/*
 * Swap I/O reaches the file through the tier's own thread, because the file
 * system may sleep and the pager may call in from a context that must not.
 */
static void
mts_tier_strategy(struct buf *bp, struct swdevt *sp)
{
	struct mts_tier *tier;

	tier = sp->sw_id;
	bp->b_blkno = ctodb(bp->b_blkno - sp->sw_first);
	if (bp->b_iocmd == BIO_WRITE && bp->b_bufobj != NULL) {
		bufobj_wdrop(bp->b_bufobj);
		bp->b_bufobj = NULL;
	}
	mtx_lock(&tier->queue_mtx);
	TAILQ_INSERT_TAIL(&tier->queue, bp, b_cluster.cluster_entry);
	wakeup(tier);
	mtx_unlock(&tier->queue_mtx);
}

static void
mts_tier_swap_close(struct thread *td __unused, struct swdevt *sp __unused)
{
}

/* A mapped tier owns its blocks, so its I/O never enters the file system. */
static int
mts_tier_direct(struct mts_tier *tier, struct buf *bp)
{
	struct bio *bio;
	uint64_t first, off;
	uint32_t count, left;
	char *data;
	int error;

	off = dbtob(bp->b_blkno) >> PAGE_SHIFT;
	left = bp->b_bcount >> PAGE_SHIFT;
	data = bp->b_data;
	error = 0;
	while (left > 0 && error == 0) {
		first = tier->blocks[off];
		for (count = 1; count < left &&
		    tier->blocks[off + count] == first + count; count++)
			;
		while ((bio = g_new_bio()) == NULL)
			pause("mtsbio", 1);
		bio->bio_cmd = bp->b_iocmd;
		bio->bio_done = NULL;
		bio->bio_offset = first << PAGE_SHIFT;
		bio->bio_length = (off_t)count << PAGE_SHIFT;
		bio->bio_data = data;
		g_io_request(bio, tier->cp);
		error = biowait(bio, "mtsdio");
		g_destroy_bio(bio);
		off += count;
		left -= count;
		data += (size_t)count << PAGE_SHIFT;
	}
	return (error);
}

/* Without a map the tier stays on the file system path. */
static void
mts_tier_map(struct mts_tier *tier, uint64_t size, struct thread *td)
{
	struct f2fs_tier_map map;
	int error;

	vn_lock(tier->vp, LK_EXCLUSIVE | LK_RETRY);
	error = VOP_FSYNC(tier->vp, MNT_WAIT, td);
	VOP_UNLOCK(tier->vp);
	if (error != 0)
		return;
	map.nblocks = size >> PAGE_SHIFT;
	map.blocks = malloc(map.nblocks * sizeof(*map.blocks), M_LINUX_MTS,
	    M_WAITOK);
	map.consumer = NULL;
	error = VOP_IOCTL(tier->vp, F2FSIO_TIER_MAP, &map, 0, tier->cred,
	    td);
	if (error != 0) {
		free(map.blocks, M_LINUX_MTS);
		return;
	}
	tier->blocks = map.blocks;
	tier->cp = map.consumer;
}

static void
mts_tier_unmap(struct mts_tier *tier)
{
	struct f2fs_tier_map map;

	if (tier->blocks == NULL)
		return;
	map.blocks = tier->blocks;
	map.nblocks = tier->capacity >> PAGE_SHIFT;
	map.consumer = NULL;
	(void)VOP_IOCTL(tier->vp, F2FSIO_TIER_UNMAP, &map, 0, tier->cred,
	    curthread);
	free(tier->blocks, M_LINUX_MTS);
	tier->blocks = NULL;
}

static void
mts_tier_worker(void *arg)
{
	struct mts_tier *tier;
	struct buf *bp;
	ssize_t resid;
	int error;

	tier = arg;
	curthread->td_pflags |= TDP_NORUNNINGBUF;
	for (;;) {
		mtx_lock(&tier->queue_mtx);
		while ((bp = TAILQ_FIRST(&tier->queue)) == NULL) {
			if (tier->stop) {
				tier->worker_done = true;
				wakeup(&tier->worker_done);
				mtx_unlock(&tier->queue_mtx);
				kthread_exit();
			}
			msleep(tier, &tier->queue_mtx, PVM, "mtsio", 0);
		}
		TAILQ_REMOVE(&tier->queue, bp, b_cluster.cluster_entry);
		mtx_unlock(&tier->queue_mtx);
		resid = 0;
		if (tier->blocks != NULL)
			error = mts_tier_direct(tier, bp);
		else
			error = vn_rdwr(bp->b_iocmd == BIO_READ ? UIO_READ :
			    UIO_WRITE, tier->vp, bp->b_data, bp->b_bcount,
			    dbtob(bp->b_blkno), UIO_SYSSPACE, IO_NOMACCHECK,
			    tier->cred, NOCRED, &resid, curthread);
		if (error == 0 && resid != 0)
			error = EIO;
		bp->b_resid = error != 0 ? bp->b_bcount : 0;
		if (error != 0) {
			printf("mts: tier %s failed, off %jd len %ld resid %zd: "
			    "error %d\n", bp->b_iocmd == BIO_READ ? "read" :
			    "write", (intmax_t)dbtob(bp->b_blkno), bp->b_bcount,
			    resid, error);
			bp->b_ioflags |= BIO_ERROR;
			bp->b_error = error;
		}
		bufdone(bp);
	}
}

/* The file must own its blocks: swap I/O cannot wait for free space. */
static int
mts_tier_fill(struct vnode *vp, uint64_t size, struct ucred *cred,
    struct thread *td)
{
	struct vattr va;
	uint64_t off;
	ssize_t resid;
	char *zero;
	int error;

	vn_lock(vp, LK_SHARED | LK_RETRY);
	error = VOP_GETATTR(vp, &va, cred);
	VOP_UNLOCK(vp);
	if (error != 0)
		return (error);
	if (va.va_size >= size && va.va_bytes >= size)
		return (0);
	zero = malloc(MTS_FILL_CHUNK, M_LINUX_MTS, M_WAITOK | M_ZERO);
	for (off = 0; off < size && error == 0; off += MTS_FILL_CHUNK) {
		error = vn_rdwr(UIO_WRITE, vp, zero,
		    MIN(MTS_FILL_CHUNK, size - off), off, UIO_SYSSPACE,
		    IO_NOMACCHECK, cred, NOCRED, &resid, td);
		if (error == 0 && resid != 0)
			error = ENOSPC;
		maybe_yield();
	}
	free(zero, M_LINUX_MTS);
	return (error);
}

static void
mts_tier_free(struct mts_tier *tier)
{

	mtx_lock(&tier->queue_mtx);
	tier->stop = true;
	wakeup(tier);
	while (!tier->worker_done)
		msleep(&tier->worker_done, &tier->queue_mtx, PVM, "mtsstop", 0);
	mtx_unlock(&tier->queue_mtx);
	mtx_destroy(&tier->queue_mtx);
	mts_tier_unmap(tier);
	vrele(tier->vp);
	crfree(tier->cred);
	free(tier, M_LINUX_MTS);
}

/* Lock held.  Takes the tier out of use and marks its domains at risk. */
static void
mts_tier_detach_locked(struct mts_tier *tier)
{
	struct mts_domain *domain;
	u_int i;

	tier->draining = true;
	LIST_FOREACH(domain, &mts_domains, link)
		for (i = 0; i < domain->ntiers; i++)
			if (domain->tiers[i] == tier)
				domain->status = MTS_SLO_AT_RISK;
}

static void
mts_tier_rele_locked(struct mts_tier *tier)
{
	int error;

	sx_assert(&mts_lock, SA_XLOCKED);
	KASSERT(tier->refs > 0, ("mts tier refs"));
	if (--tier->refs != 0)
		return;
	LIST_REMOVE(tier, link);
	sx_xunlock(&mts_lock);
	error = tier->online ? swapoff_provider(tier, curthread->td_ucred) : 0;
	if (error != 0)
		printf("mts: tier kept for its swapped pages: error %d\n",
		    error);
	else
		mts_tier_free(tier);
	sx_xlock(&mts_lock);
}

static int
mts_tier_close(struct file *fp, struct thread *td __unused)
{
	struct mts_tier *tier;

	tier = fp->f_data;
	fp->f_ops = &badfileops;
	sx_xlock(&mts_lock);
	if ((tier->flags & MTS_TIER_F_FD_SCOPED) != 0)
		mts_tier_detach_locked(tier);
	mts_tier_rele_locked(tier);
	sx_xunlock(&mts_lock);
	return (0);
}

static int
mts_domain_close(struct file *fp, struct thread *td __unused)
{
	struct mts_domain *domain;
	struct mts_tier *tier;
	u_int i;

	domain = fp->f_data;
	fp->f_ops = &badfileops;
	sx_xlock(&mts_lock);
	LIST_REMOVE(domain, link);
	for (i = 0; i < domain->ntiers; i++) {
		tier = domain->tiers[i];
		tier->used_capacity -= domain->res[i].capacity_bytes;
		tier->used_read_bw -= domain->res[i].read_bandwidth_bytes_s;
		tier->used_write_bw -= domain->res[i].write_bandwidth_bytes_s;
		tier->used_queue_slots -= domain->res[i].queue_slots;
		mts_tier_rele_locked(tier);
	}
	sx_xunlock(&mts_lock);
	linux_cgroup_fd_drop(domain->cg);
	free(domain, M_LINUX_MTS);
	return (0);
}

static bool
mts_reserved_clear(const uint64_t *words, u_int count)
{
	u_int i;

	for (i = 0; i < count; i++)
		if (words[i] != 0)
			return (false);
	return (true);
}

static int
mts_ioc_register(struct thread *td, void *uaddr)
{
	struct mts_register_tier req;
	struct mts_tier *tier, *other;
	struct file *fp, *provider;
	struct vnode *vp;
	struct vattr va;
	uint64_t size;
	int error, fd;

	error = priv_check(td, PRIV_SWAPON);
	if (error != 0)
		return (error);
	error = copyin(uaddr, &req, sizeof(req));
	if (error != 0)
		return (error);
	if (req.version != MTS_VERSION || req.size != sizeof(req) ||
	    req.tier.version != MTS_VERSION || req.reserved0 != 0 ||
	    !mts_reserved_clear(req.reserved, nitems(req.reserved)) ||
	    !mts_reserved_clear(req.tier.reserved,
	    nitems(req.tier.reserved)) || req.tier.capacity_bytes < PAGE_SIZE)
		return (EINVAL);
	error = fget(td, req.provider_fd, &cap_no_rights, &provider);
	if (error != 0)
		return (error);
	vp = provider->f_vnode;
	if (provider->f_type != DTYPE_VNODE || vp == NULL ||
	    vp->v_type != VREG || (provider->f_flag & FWRITE) == 0) {
		fdrop(provider, td);
		return (EINVAL);
	}
	vref(vp);
	fdrop(provider, td);
	vn_lock(vp, LK_SHARED | LK_RETRY);
	error = VOP_GETATTR(vp, &va, td->td_ucred);
	VOP_UNLOCK(vp);
	if (error != 0) {
		vrele(vp);
		return (error);
	}
	size = rounddown2(MIN(req.tier.capacity_bytes, va.va_size), PAGE_SIZE);
	if (size < PAGE_SIZE) {
		vrele(vp);
		return (EINVAL);
	}
	error = mts_tier_fill(vp, size, td->td_ucred, td);
	if (error != 0) {
		vrele(vp);
		return (error);
	}
	tier = malloc(sizeof(*tier), M_LINUX_MTS, M_WAITOK | M_ZERO);
	memcpy(tier->uuid, req.tier.uuid, MTS_UUID_BYTES);
	tier->vp = vp;
	tier->cred = crhold(td->td_ucred);
	tier->flags = req.tier.flags;
	tier->capacity = size;
	tier->read_bw = req.tier.read_bandwidth_bytes_s;
	tier->write_bw = req.tier.write_bandwidth_bytes_s;
	tier->queue_slots = (uint64_t)MAX(req.tier.max_inflight_batches, 1);
	tier->batch_pages = MAX(req.tier.max_batch_pages, 1);
	tier->refs = 1;
	mts_tier_map(tier, size, td);
	mtx_init(&tier->queue_mtx, "mts tier", NULL, MTX_DEF);
	TAILQ_INIT(&tier->queue);
	error = kthread_add(mts_tier_worker, tier, NULL, NULL, 0, 0, "mtstier");
	if (error != 0) {
		mtx_destroy(&tier->queue_mtx);
		crfree(tier->cred);
		vrele(vp);
		free(tier, M_LINUX_MTS);
		return (error);
	}
	sx_xlock(&mts_lock);
	LIST_FOREACH(other, &mts_tiers, link) {
		if (memcmp(other->uuid, tier->uuid, MTS_UUID_BYTES) == 0) {
			sx_xunlock(&mts_lock);
			mts_tier_free(tier);
			return (EEXIST);
		}
	}
	LIST_INSERT_HEAD(&mts_tiers, tier, link);
	sx_xunlock(&mts_lock);
	error = swapon_provider(tier, vp, btodb(size), mts_tier_strategy,
	    mts_tier_swap_close);
	if (error == 0) {
		tier->online = true;
		error = falloc(td, &fp, &fd, O_CLOEXEC);
	}
	if (error == 0) {
		finit(fp, FREAD | FWRITE, DTYPE_NONE, tier, &mts_tier_ops);
		fdrop(fp, td);
		req.mtsfd = fd;
		error = copyout(&req, uaddr, sizeof(req));
		if (error != 0)
			(void)kern_close(td, fd);
		return (error);
	}
	sx_xlock(&mts_lock);
	mts_tier_rele_locked(tier);
	sx_xunlock(&mts_lock);
	return (error);
}

static int
mts_ioc_unregister(struct thread *td, void *uaddr)
{
	uint8_t uuid[MTS_UUID_BYTES];
	struct mts_tier *tier;
	int error;

	error = priv_check(td, PRIV_SWAPOFF);
	if (error != 0)
		return (error);
	error = copyin(uaddr, uuid, sizeof(uuid));
	if (error != 0)
		return (error);
	sx_xlock(&mts_lock);
	LIST_FOREACH(tier, &mts_tiers, link)
		if (memcmp(tier->uuid, uuid, sizeof(uuid)) == 0)
			break;
	if (tier != NULL)
		mts_tier_detach_locked(tier);
	sx_xunlock(&mts_lock);
	return (tier != NULL ? 0 : ENOENT);
}

static int
mts_ioc_admit(struct thread *td, void *uaddr)
{
	struct mts_tier_reservation res[MTS_MAX_DOMAIN_TIERS];
	struct file *tfp[MTS_MAX_DOMAIN_TIERS];
	struct mts_admit_domain req;
	struct mts_domain *domain;
	struct mts_tier *tier;
	struct file *fp;
	struct lcg *cg;
	u_int i, count;
	int error, fd;

	error = priv_check(td, PRIV_SWAPON);
	if (error != 0)
		return (error);
	error = copyin(uaddr, &req, sizeof(req));
	if (error != 0)
		return (error);
	count = req.reservation_count;
	if (req.version != MTS_VERSION || req.size != sizeof(req) ||
	    req.flags != 0 || count == 0 || count > MTS_MAX_DOMAIN_TIERS ||
	    !mts_reserved_clear(req.reserved, nitems(req.reserved)))
		return (EINVAL);
	error = copyin((void *)(uintptr_t)req.reservations_ptr, res,
	    count * sizeof(res[0]));
	if (error != 0)
		return (error);
	error = linux_cgroup_fd_hold(td, req.cgroup_fd, &cg);
	if (error != 0)
		return (error);
	domain = malloc(sizeof(*domain), M_LINUX_MTS, M_WAITOK | M_ZERO);
	domain->cg = cg;
	domain->ntiers = 0;
	for (i = 0; i < count; i++) {
		error = fget(td, res[i].tier_fd, &cap_no_rights, &tfp[i]);
		if (error == 0 && tfp[i]->f_ops != &mts_tier_ops) {
			fdrop(tfp[i], td);
			error = EBADF;
		}
		if (error != 0) {
			while (i-- > 0)
				fdrop(tfp[i], td);
			goto out;
		}
	}
	sx_xlock(&mts_lock);
	for (i = 0; i < count && error == 0; i++) {
		tier = tfp[i]->f_data;
		/* The standard's 20 percent headroom on every resource. */
		if (tier->draining ||
		    tier->used_capacity + res[i].capacity_bytes +
		    res[i].capacity_bytes / 5 > tier->capacity ||
		    tier->used_read_bw + res[i].read_bandwidth_bytes_s +
		    res[i].read_bandwidth_bytes_s / 5 > tier->read_bw ||
		    tier->used_write_bw + res[i].write_bandwidth_bytes_s +
		    res[i].write_bandwidth_bytes_s / 5 > tier->write_bw ||
		    tier->used_queue_slots + res[i].queue_slots +
		    res[i].queue_slots / 5 > tier->queue_slots)
			error = ENOSPC;
	}
	if (error == 0) {
		for (i = 0; i < count; i++) {
			tier = tfp[i]->f_data;
			tier->used_capacity += res[i].capacity_bytes;
			tier->used_read_bw += res[i].read_bandwidth_bytes_s;
			tier->used_write_bw += res[i].write_bandwidth_bytes_s;
			tier->used_queue_slots += res[i].queue_slots;
			tier->refs++;
			domain->tiers[i] = tier;
			domain->res[i] = res[i];
		}
		domain->ntiers = count;
		domain->status = MTS_SLO_ADMITTED;
		LIST_INSERT_HEAD(&mts_domains, domain, link);
	}
	sx_xunlock(&mts_lock);
	for (i = 0; i < count; i++)
		fdrop(tfp[i], td);
	if (error != 0)
		goto out;
	error = falloc(td, &fp, &fd, O_CLOEXEC);
	if (error == 0) {
		finit(fp, FREAD | FWRITE, DTYPE_NONE, domain, &mts_domain_ops);
		fdrop(fp, td);
		req.domain_fd = fd;
		req.status = MTS_SLO_ADMITTED;
		req.stable_cgroup_id = linux_cgroup_id(cg);
		error = copyout(&req, uaddr, sizeof(req));
		if (error != 0)
			(void)kern_close(td, fd);
		return (error);
	}
	sx_xlock(&mts_lock);
	LIST_REMOVE(domain, link);
	for (i = 0; i < count; i++) {
		tier = domain->tiers[i];
		tier->used_capacity -= res[i].capacity_bytes;
		tier->used_read_bw -= res[i].read_bandwidth_bytes_s;
		tier->used_write_bw -= res[i].write_bandwidth_bytes_s;
		tier->used_queue_slots -= res[i].queue_slots;
		mts_tier_rele_locked(tier);
	}
	sx_xunlock(&mts_lock);
out:
	linux_cgroup_fd_drop(cg);
	free(domain, M_LINUX_MTS);
	return (error);
}

static int
mts_ioc_query(struct thread *td, void *uaddr)
{
	struct mts_query_attr req;
	vm_map_t map;
	vm_map_entry_t entry;
	vm_object_t object;
	vm_offset_t addr;
	vm_pindex_t pindex;
	uint64_t attr;
	uint32_t i, stride, entries;
	bool external;
	int error;

	error = copyin(uaddr, &req, sizeof(req));
	if (error != 0)
		return (error);
	if (req.version != MTS_VERSION || req.size != sizeof(req) ||
	    req.flags != 0 || (req.start & PAGE_MASK) != 0 ||
	    !mts_reserved_clear(req.reserved, nitems(req.reserved)))
		return (EINVAL);
	stride = req.attr_stride != 0 ? req.attr_stride : sizeof(uint64_t);
	if (stride < sizeof(uint64_t))
		return (EINVAL);
	entries = MIN(MIN(req.entries, atop(round_page(req.length))),
	    MTS_QUERY_MAX);
	map = &td->td_proc->p_vmspace->vm_map;
	for (i = 0; i < entries; i++) {
		addr = req.start + ptoa(i);
		attr = (uint64_t)MTS_VERSION |
		    (MTS_TIER_SLOT_NONE << MTS_ATTR_TARGET_SHIFT);
		external = false;
		vm_map_lock_read(map);
		if (pmap_extract(map->pmap, addr) == 0 &&
		    vm_map_lookup_entry(map, addr, &entry) &&
		    (entry->eflags & MAP_ENTRY_IS_SUB_MAP) == 0 &&
		    (object = entry->object.vm_object) != NULL) {
			pindex = OFF_TO_IDX(addr - entry->start + entry->offset);
			VM_OBJECT_RLOCK(object);
			external = (object->flags & OBJ_SWAP) != 0 &&
			    vm_pager_has_page(object, pindex, NULL, NULL);
			VM_OBJECT_RUNLOCK(object);
		}
		vm_map_unlock_read(map);
		attr |= (uint64_t)(external ? MTS_PAGE_EXTERNAL :
		    MTS_PAGE_RESIDENT) << MTS_ATTR_STATE_SHIFT;
		attr |= (uint64_t)(external ? 1 : 0) << MTS_ATTR_TIER_SHIFT;
		error = copyout(&attr, (char *)(uintptr_t)req.attrs_ptr +
		    (uint64_t)i * stride, sizeof(attr));
		if (error != 0)
			return (error);
	}
	req.entries = entries;
	return (copyout(&req, uaddr, sizeof(req)));
}

static int
linux_ioctl_mts(struct thread *td, struct linux_ioctl_args *args)
{
	struct file *fp;
	void *uaddr;
	bool ours;
	int error;

	error = fget(td, args->fd, &cap_no_rights, &fp);
	if (error != 0)
		return (error);
	ours = fp->f_type == DTYPE_VNODE && fp->f_vnode != NULL &&
	    fp->f_vnode->v_type == VCHR && fp->f_vnode->v_rdev == mts_dev;
	fdrop(fp, td);
	if (!ours)
		return (ENOIOCTL);
	uaddr = (void *)args->arg;
	switch (args->cmd & 0xff) {
	case 0x01:
		return (mts_ioc_register(td, uaddr));
	case 0x02:
		return (mts_ioc_unregister(td, uaddr));
	case 0x03:
		return (mts_ioc_query(td, uaddr));
	case 0x04:
		return (mts_ioc_admit(td, uaddr));
	default:
		return (ENOTTY);
	}
}

static struct linux_ioctl_handler mts_handler = {
	linux_ioctl_mts, 0xBC00, 0xBCFF
};

/* Lock held shared.  Whether a Linux process belongs to an admitted domain. */
static bool
mts_proc_admitted(struct proc *p, u_int *batch)
{
	struct mts_domain *domain;
	u_int i;

	LIST_FOREACH(domain, &mts_domains, link) {
		if (domain->status != MTS_SLO_ADMITTED ||
		    !linux_cgroup_proc_under(p, domain->cg))
			continue;
		for (i = 0; i < domain->ntiers; i++) {
			if (domain->tiers[i]->online &&
			    !domain->tiers[i]->draining) {
				*batch = domain->tiers[i]->batch_pages *
				    domain->tiers[i]->queue_slots;
				return (true);
			}
		}
	}
	return (false);
}

/* Object locked.  Ages one page and moves it on when it stayed cold. */
static void
mts_page_step(vm_page_t m, u_int *budget)
{
	vm_page_t mc[1];
	bool eio;

	if (vm_page_wired(m) || !vm_page_all_valid(m) || vm_page_busied(m) ||
	    (m->oflags & VPO_UNMANAGED) != 0)
		return;
	if (pmap_ts_referenced(m) != 0 ||
	    (vm_page_astate_load(m).flags & PGA_REFERENCED) != 0) {
		vm_page_aflag_clear(m, PGA_REFERENCED);
		return;
	}
	if (vm_page_active(m)) {
		vm_page_deactivate(m);
		return;
	}
	if (!vm_page_inactive(m) && !vm_page_in_laundry(m))
		return;
	if (!vm_page_tryxbusy(m))
		return;
	vm_page_test_dirty(m);
	if (m->dirty == 0) {
		pmap_remove_all(m);
		vm_page_test_dirty(m);
		if (m->dirty == 0) {
			vm_page_free(m);
			atomic_add_long(&mts_released, 1);
			return;
		}
		vm_page_xunbusy(m);
		return;
	}
	if (swap_pager_almost_full) {
		vm_page_xunbusy(m);
		return;
	}
	pmap_remove_write(m);
	vm_page_test_dirty(m);
	mc[0] = m;
	if (vm_pageout_flush(mc, 1, VM_PAGER_PUT_NOREUSE, &eio) > 0)
		atomic_add_long(&mts_demoted, 1);
	(*budget)--;
}

static void
mts_scan_object(vm_object_t object, u_int *budget)
{
	vm_pindex_t pindex;
	vm_page_t m;

	VM_OBJECT_WLOCK(object);
	if ((object->flags & (OBJ_DEAD | OBJ_ANON | OBJ_SWAP)) !=
	    (OBJ_ANON | OBJ_SWAP)) {
		VM_OBJECT_WUNLOCK(object);
		return;
	}
	pindex = 0;
	while (*budget > 0 && (m = vm_radix_lookup_ge(&object->rtree, pindex)) != NULL) {
		pindex = m->pindex + 1;
		mts_page_step(m, budget);
		if ((object->flags & OBJ_DEAD) != 0)
			break;
	}
	VM_OBJECT_WUNLOCK(object);
}

static void
mts_scan_proc(pid_t pid, u_int *budget)
{
	vm_object_t objects[64];
	vm_map_entry_t entry;
	struct vmspace *vm;
	struct proc *p;
	vm_map_t map;
	u_int i, count;

	p = pfind(pid);
	if (p == NULL)
		return;
	if ((p->p_flag & (P_SYSTEM | P_WEXIT)) != 0) {
		PROC_UNLOCK(p);
		return;
	}
	_PHOLD(p);
	PROC_UNLOCK(p);
	vm = vmspace_acquire_ref(p);
	PRELE(p);
	if (vm == NULL)
		return;
	map = &vm->vm_map;
	count = 0;
	vm_map_lock_read(map);
	VM_MAP_ENTRY_FOREACH(entry, map) {
		if (count == nitems(objects))
			break;
		if ((entry->eflags & MAP_ENTRY_IS_SUB_MAP) != 0 ||
		    entry->object.vm_object == NULL ||
		    entry->wired_count != 0)
			continue;
		vm_object_reference(entry->object.vm_object);
		objects[count++] = entry->object.vm_object;
	}
	vm_map_unlock_read(map);
	for (i = 0; i < count; i++) {
		if (*budget > 0)
			mts_scan_object(objects[i], budget);
		vm_object_deallocate(objects[i]);
	}
	vmspace_free(vm);
}

static void
mts_demote_thread(void *arg __unused)
{
	pid_t *pids;
	struct proc *p;
	u_int budget, batch, count, first, i;

	first = 0;
	pids = malloc(MTS_PROC_BATCH * sizeof(*pids), M_LINUX_MTS, M_WAITOK);
	for (;;) {
		tsleep(&mts_tiers, PVM, "mtsdem", MTS_PASS_TICKS);
		count = 0;
		batch = 1;
		sx_slock(&mts_lock);
		if (!LIST_EMPTY(&mts_domains)) {
			sx_slock(&allproc_lock);
			FOREACH_PROC_IN_SYSTEM(p) {
				if (count == MTS_PROC_BATCH)
					break;
				if (p->p_state == PRS_NORMAL &&
				    SV_PROC_ABI(p) == SV_ABI_LINUX &&
				    mts_proc_admitted(p, &batch))
					pids[count++] = p->p_pid;
			}
			sx_sunlock(&allproc_lock);
		}
		sx_sunlock(&mts_lock);
		if (count == 0)
			continue;
		budget = batch;
		for (i = 0; i < count && budget > 0; i++)
			mts_scan_proc(pids[(first + i) % count], &budget);
		first += i;
		atomic_add_long(&mts_passes, 1);
	}
}

static struct cdevsw mts_cdevsw = {
	.d_version = D_VERSION,
	.d_name = "mts",
};

static void
mts_init(void *arg __unused)
{
	int error;

	sx_init(&mts_lock, "linux_mts");
	mts_dev = make_dev_credf(MAKEDEV_ETERNAL_KLD, &mts_cdevsw, 0, NULL,
	    UID_ROOT, GID_WHEEL, 0600, "mts");
	linux_ioctl_register_handler(&mts_handler);
	error = kproc_create(mts_demote_thread, NULL, NULL, 0, 0, "mts");
	if (error != 0)
		printf("mts: demotion thread: error %d\n", error);
}
SYSINIT(linux_mts, SI_SUB_DRIVERS, SI_ORDER_ANY, mts_init, NULL);
