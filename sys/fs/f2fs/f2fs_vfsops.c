/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * F2FS mount, the data partition of an installed Sinty.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/bio.h>
#include <sys/buf.h>
#include <sys/conf.h>
#include <sys/fcntl.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/rwlock.h>
#include <sys/malloc.h>
#include <sys/module.h>
#include <sys/mount.h>
#include <sys/namei.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/smp.h>
#include <sys/stat.h>
#include <sys/sx.h>
#include <sys/taskqueue.h>
#include <sys/vnode.h>

#include <vm/vm.h>
#include <vm/vm_param.h>

#include <geom/geom.h>
#include <geom/geom_vfs.h>

#include <fs/f2fs/f2fs.h>

MALLOC_DEFINE(M_F2FS, "f2fs", "F2FS mount, node and metadata buffers");

#define	F2FS_IOSIZE	4096
#define	F2FS_CACHE_NONE	UINT64_MAX
#define	F2FS_CACHE_HASHVAL(off)	(((off) >> 12) & (F2FS_CACHE_HASH - 1))

static vfs_mount_t	f2fs_vfs_mount;
static vfs_unmount_t	f2fs_vfs_unmount;
static vfs_root_t	f2fs_vfs_root;
static vfs_statfs_t	f2fs_vfs_statfs;
static vfs_sync_t	f2fs_vfs_sync;

static const char *f2fs_opts[] = { "from", "ro", "rw", "noatime", "export",
    NULL };

static struct f2fs_cblk *
f2fs_cache_find(struct f2fs_mount *fm, uint64_t off)
{
	struct f2fs_cblk *e;

	LIST_FOREACH(e, &fm->fm_chash[F2FS_CACHE_HASHVAL(off)], cb_hash)
		if (e->cb_off == off)
			return (e);
	return (NULL);
}

static struct f2fs_cblk *
f2fs_cache_victim(struct f2fs_mount *fm, uint64_t off)
{
	struct f2fs_cblk *e;

	mtx_assert(&fm->fm_cmtx, MA_OWNED);
	for (;;) {
		TAILQ_FOREACH(e, &fm->fm_clru, cb_lru)
			if (e->cb_busy == 0)
				break;
		if (e != NULL)
			break;
		msleep(&fm->fm_cwrites, &fm->fm_cmtx, PRIBIO, "f2fsca", 0);
	}
	if (e->cb_off != F2FS_CACHE_NONE)
		LIST_REMOVE(e, cb_hash);
	e->cb_off = off;
	LIST_INSERT_HEAD(&fm->fm_chash[F2FS_CACHE_HASHVAL(off)], e, cb_hash);
	return (e);
}

static void
f2fs_cache_drop(struct f2fs_mount *fm, struct f2fs_cblk *e)
{

	LIST_REMOVE(e, cb_hash);
	e->cb_off = F2FS_CACHE_NONE;
	TAILQ_REMOVE(&fm->fm_clru, e, cb_lru);
	TAILQ_INSERT_HEAD(&fm->fm_clru, e, cb_lru);
}

struct bio *
f2fs_bio_get(struct f2fs_mount *fm)
{
	struct bio *bp;

	while ((bp = g_new_bio()) == NULL)
		pause("f2fsbi", 1);
	bp->bio_caller1 = fm;
	return (bp);
}

/* Data blocks skip the cache, except those the cleaner just moved through it. */
int
f2fs_cache_copy(struct f2fs_mount *fm, uint64_t off, void *dst)
{
	struct f2fs_cblk *e;
	struct f2fs_plug *pl;
	int i;

	mtx_lock(&fm->fm_cmtx);
	while ((e = f2fs_cache_find(fm, off)) != NULL && e->cb_busy != 0)
		msleep(e, &fm->fm_cmtx, PRIBIO, "f2fscb", 0);
	if (e != NULL) {
		memcpy(dst, e->cb_data, F2FS_IOSIZE);
		mtx_unlock(&fm->fm_cmtx);
		return (1);
	}
	for (i = 0; i < F2FS_PLUGS; i++) {
		pl = &fm->fm_plugs[i];
		if (pl->pl_count != 0 && off >= pl->pl_start &&
		    off - pl->pl_start < (uint64_t)pl->pl_count * F2FS_IOSIZE) {
			memcpy(dst, pl->pl_data + (off - pl->pl_start),
			    F2FS_IOSIZE);
			mtx_unlock(&fm->fm_cmtx);
			return (1);
		}
	}
	mtx_unlock(&fm->fm_cmtx);
	return (0);
}

/* How many of these blocks can only be found on the disk.  Holds fm_cmtx. */
uint32_t
f2fs_cache_clear_run(struct f2fs_mount *fm, uint64_t off, uint32_t n)
{
	struct f2fs_plug *pl;
	uint64_t o;
	uint32_t k;
	int i;

	mtx_assert(&fm->fm_cmtx, MA_OWNED);
	for (k = 0; k < n; k++) {
		o = off + (uint64_t)k * F2FS_IOSIZE;
		if (f2fs_cache_find(fm, o) != NULL)
			return (k);
		for (i = 0; i < F2FS_PLUGS; i++) {
			pl = &fm->fm_plugs[i];
			if (pl->pl_count != 0 && o >= pl->pl_start && o -
			    pl->pl_start < (uint64_t)pl->pl_count * F2FS_IOSIZE)
				return (k);
		}
	}
	return (n);
}

static void
f2fs_plug_done(struct bio *bio)
{
	struct f2fs_plug *pl = bio->bio_caller2;
	struct f2fs_mount *fm = pl->pl_fm;

	mtx_lock(&fm->fm_cmtx);
	if (bio->bio_error != 0 && fm->fm_cerror == 0)
		fm->fm_cerror = bio->bio_error;
	pl->pl_count = 0;
	pl->pl_busy = 0;
	wakeup(&fm->fm_plugs);
	if (--fm->fm_dio == 0)
		wakeup(&fm->fm_cwrites);
	mtx_unlock(&fm->fm_cmtx);
	g_destroy_bio(bio);
}

/* The caller holds fm_lock, which serialises every use of the open plug. */
static void
f2fs_plug_submit(struct f2fs_mount *fm)
{
	struct f2fs_plug *pl = fm->fm_plug;
	struct bio *bio;

	if (pl == NULL)
		return;
	bio = f2fs_bio_get(fm);
	mtx_lock(&fm->fm_cmtx);
	fm->fm_plug = NULL;
	pl->pl_busy = 1;
	fm->fm_dio++;
	mtx_unlock(&fm->fm_cmtx);
	bio->bio_cmd = BIO_WRITE;
	bio->bio_offset = pl->pl_start;
	bio->bio_length = (off_t)pl->pl_count * F2FS_IOSIZE;
	bio->bio_data = pl->pl_data;
	bio->bio_done = f2fs_plug_done;
	bio->bio_caller2 = pl;
	g_io_request(bio, fm->fm_cp);
}

void
f2fs_plug_add(struct f2fs_mount *fm, uint32_t blk, const void *src)
{
	struct f2fs_plug *pl = fm->fm_plug;
	uint64_t off = (uint64_t)blk << 12;
	int i;

	if (pl != NULL && (pl->pl_count >= F2FS_PLUG_BLOCKS ||
	    pl->pl_start + (uint64_t)pl->pl_count * F2FS_IOSIZE != off)) {
		f2fs_plug_submit(fm);
		pl = NULL;
	}
	mtx_lock(&fm->fm_cmtx);
	f2fs_cache_forget(fm, off);
	while (pl == NULL) {
		for (i = 0; i < F2FS_PLUGS; i++) {
			if (!fm->fm_plugs[i].pl_busy) {
				pl = &fm->fm_plugs[i];
				pl->pl_start = off;
				pl->pl_count = 0;
				fm->fm_plug = pl;
				break;
			}
		}
		if (pl == NULL)
			msleep(&fm->fm_plugs, &fm->fm_cmtx, PRIBIO, "f2fspl", 0);
	}
	memcpy(pl->pl_data + (uint64_t)pl->pl_count * F2FS_IOSIZE, src,
	    F2FS_IOSIZE);
	pl->pl_count++;
	mtx_unlock(&fm->fm_cmtx);
}

void
f2fs_cache_forget(struct f2fs_mount *fm, uint64_t off)
{
	struct f2fs_cblk *e;

	mtx_assert(&fm->fm_cmtx, MA_OWNED);
	while ((e = f2fs_cache_find(fm, off)) != NULL && e->cb_busy != 0)
		msleep(e, &fm->fm_cmtx, PRIBIO, "f2fscb", 0);
	if (e != NULL)
		f2fs_cache_drop(fm, e);
}

static void
f2fs_read_done(struct bio *bp)
{
	struct f2fs_mount *fm = bp->bio_caller1;
	struct f2fs_cblk *e = bp->bio_caller2;

	mtx_lock(&fm->fm_cmtx);
	e->cb_error = bp->bio_error;
	e->cb_busy = 0;
	wakeup(e);
	wakeup(&fm->fm_cwrites);
	mtx_unlock(&fm->fm_cmtx);
	g_destroy_bio(bp);
}

static void
f2fs_write_done(struct bio *bp)
{
	struct f2fs_mount *fm = bp->bio_caller1;
	struct f2fs_cblk *e = bp->bio_caller2;

	mtx_lock(&fm->fm_cmtx);
	if (bp->bio_error != 0) {
		if (fm->fm_cerror == 0)
			fm->fm_cerror = bp->bio_error;
		f2fs_cache_drop(fm, e);
	}
	e->cb_busy = 0;
	fm->fm_cwrites--;
	wakeup(e);
	wakeup(&fm->fm_cwrites);
	mtx_unlock(&fm->fm_cmtx);
	g_destroy_bio(bp);
}

static int
f2fs_devread(void *ctx, uint64_t off, uint32_t len, void *dst)
{
	struct f2fs_mount *fm = ctx;
	struct f2fs_cblk *e;
	struct bio *bp;
	uint8_t *d = dst;
	uint64_t blk;
	uint32_t in, n;
	int error;

	bp = NULL;
	while (len > 0) {
		in = off & (F2FS_IOSIZE - 1);
		n = MIN(len, F2FS_IOSIZE - in);
		blk = off - in;
		mtx_lock(&fm->fm_cmtx);
		while ((e = f2fs_cache_find(fm, blk)) != NULL &&
		    e->cb_busy != 0)
			msleep(e, &fm->fm_cmtx, PRIBIO, "f2fscb", 0);
		if (e == NULL) {
			if (bp == NULL) {
				mtx_unlock(&fm->fm_cmtx);
				bp = f2fs_bio_get(fm);
				continue;
			}
			e = f2fs_cache_victim(fm, blk);
			e->cb_busy = 1;
			e->cb_error = 0;
			mtx_unlock(&fm->fm_cmtx);
			bp->bio_cmd = BIO_READ;
			bp->bio_offset = blk;
			bp->bio_length = F2FS_IOSIZE;
			bp->bio_data = e->cb_data;
			bp->bio_done = f2fs_read_done;
			bp->bio_caller2 = e;
			g_io_request(bp, fm->fm_cp);
			bp = NULL;
			mtx_lock(&fm->fm_cmtx);
			while (e->cb_busy != 0)
				msleep(e, &fm->fm_cmtx, PRIBIO, "f2fscr", 0);
			error = e->cb_error;
			if (error != 0) {
				f2fs_cache_drop(fm, e);
				mtx_unlock(&fm->fm_cmtx);
				return (error);
			}
		}
		TAILQ_REMOVE(&fm->fm_clru, e, cb_lru);
		TAILQ_INSERT_TAIL(&fm->fm_clru, e, cb_lru);
		memcpy(d, e->cb_data + in, n);
		mtx_unlock(&fm->fm_cmtx);
		d += n;
		off += n;
		len -= n;
	}
	if (bp != NULL)
		g_destroy_bio(bp);
	return (0);
}

static int
f2fs_devwrite(void *ctx, uint64_t off, uint32_t len, const void *src)
{
	struct f2fs_mount *fm = ctx;
	struct f2fs_cblk *e;
	struct bio *bp;

	KASSERT(len == F2FS_IOSIZE && (off & (F2FS_IOSIZE - 1)) == 0,
	    ("f2fs: unaligned metadata write"));
	bp = f2fs_bio_get(fm);
	mtx_lock(&fm->fm_cmtx);
	while (fm->fm_cwrites >= F2FS_CACHE_WRITES)
		msleep(&fm->fm_cwrites, &fm->fm_cmtx, PRIBIO, "f2fscw", 0);
	while ((e = f2fs_cache_find(fm, off)) != NULL && e->cb_busy != 0)
		msleep(e, &fm->fm_cmtx, PRIBIO, "f2fscb", 0);
	if (e == NULL)
		e = f2fs_cache_victim(fm, off);
	e->cb_busy = 1;
	fm->fm_cwrites++;
	TAILQ_REMOVE(&fm->fm_clru, e, cb_lru);
	TAILQ_INSERT_TAIL(&fm->fm_clru, e, cb_lru);
	mtx_unlock(&fm->fm_cmtx);
	memcpy(e->cb_data, src, len);
	bp->bio_cmd = BIO_WRITE;
	bp->bio_offset = off;
	bp->bio_length = len;
	bp->bio_data = e->cb_data;
	bp->bio_done = f2fs_write_done;
	bp->bio_caller2 = e;
	g_io_request(bp, fm->fm_cp);
	return (0);
}

static int
f2fs_devdrain(void *ctx)
{
	struct f2fs_mount *fm = ctx;

	f2fs_plug_submit(fm);
	mtx_lock(&fm->fm_cmtx);
	while (fm->fm_dio != 0)
		msleep(&fm->fm_cwrites, &fm->fm_cmtx, PRIBIO, "f2fsdd", 0);
	mtx_unlock(&fm->fm_cmtx);
	return (0);
}

static void
f2fs_ext_inval(void *ctx, struct f2fs_inode *ip)
{
	struct f2fs_mount *fm = ctx;

	mtx_lock(&fm->fm_cmtx);
	memset(ip->ext, 0, sizeof(ip->ext));
	mtx_unlock(&fm->fm_cmtx);
}

static int
f2fs_devflush(void *ctx)
{
	struct f2fs_mount *fm = ctx;
	int error;

	f2fs_plug_submit(fm);
	mtx_lock(&fm->fm_cmtx);
	while (fm->fm_cwrites != 0 || fm->fm_dio != 0)
		msleep(&fm->fm_cwrites, &fm->fm_cmtx, PRIBIO, "f2fscf", 0);
	error = fm->fm_cerror;
	fm->fm_cerror = 0;
	mtx_unlock(&fm->fm_cmtx);
	if (error != 0)
		return (error);
	return (g_io_flush(fm->fm_cp));
}

static void
f2fs_cache_init(struct f2fs_mount *fm)
{
	struct f2fs_cblk *e;
	int i;

	mtx_init(&fm->fm_cmtx, "f2fs cache", NULL, MTX_DEF);
	TAILQ_INIT(&fm->fm_clru);
	for (i = 0; i < F2FS_CACHE_HASH; i++)
		LIST_INIT(&fm->fm_chash[i]);
	fm->fm_ccount = MAX(F2FS_CACHE_BLOCKS, MIN(F2FS_CACHE_MAX,
	    physmem / 64));
	fm->fm_cblks = malloc(fm->fm_ccount * sizeof(*fm->fm_cblks), M_F2FS,
	    M_WAITOK | M_ZERO);
	fm->fm_cdata = malloc((size_t)fm->fm_ccount * F2FS_IOSIZE, M_F2FS,
	    M_WAITOK);
	for (i = 0; i < fm->fm_ccount; i++) {
		e = &fm->fm_cblks[i];
		e->cb_off = F2FS_CACHE_NONE;
		e->cb_data = fm->fm_cdata + i * F2FS_IOSIZE;
		TAILQ_INSERT_TAIL(&fm->fm_clru, e, cb_lru);
	}
	fm->fm_dios = malloc(F2FS_DIO * sizeof(*fm->fm_dios), M_F2FS,
	    M_WAITOK | M_ZERO);
	fm->fm_dtmp = malloc(F2FS_DIO * F2FS_IOSIZE, M_F2FS, M_WAITOK);
	SLIST_INIT(&fm->fm_dfree);
	for (i = 0; i < F2FS_DIO; i++) {
		fm->fm_dios[i].di_tmp = fm->fm_dtmp + i * F2FS_IOSIZE;
		SLIST_INSERT_HEAD(&fm->fm_dfree, &fm->fm_dios[i], di_link);
	}
	fm->fm_pdata = malloc(F2FS_PLUGS * F2FS_PLUG_BLOCKS * F2FS_IOSIZE, M_F2FS,
	    M_WAITOK);
	for (i = 0; i < F2FS_PLUGS; i++) {
		fm->fm_plugs[i].pl_fm = fm;
		fm->fm_plugs[i].pl_data = fm->fm_pdata +
		    i * F2FS_PLUG_BLOCKS * F2FS_IOSIZE;
	}
	fm->fm_rdata = malloc(F2FS_RB * F2FS_RA_MAX * F2FS_IOSIZE, M_F2FS,
	    M_WAITOK);
	for (i = 0; i < F2FS_RB; i++) {
		fm->fm_rbs[i].rb_fm = fm;
		fm->fm_rbs[i].rb_data = fm->fm_rdata +
		    i * F2FS_RA_MAX * F2FS_IOSIZE;
	}
	fm->fm_tq = taskqueue_create("f2fs", M_WAITOK,
	    taskqueue_thread_enqueue, &fm->fm_tq);
	taskqueue_start_threads(&fm->fm_tq, mp_ncpus, PRIBIO, "f2fs crypt");
}

static void
f2fs_cache_fini(struct f2fs_mount *fm)
{

	mtx_lock(&fm->fm_cmtx);
	while (fm->fm_cwrites != 0 || fm->fm_dio != 0)
		msleep(&fm->fm_cwrites, &fm->fm_cmtx, PRIBIO, "f2fscf", 0);
	mtx_unlock(&fm->fm_cmtx);
	taskqueue_free(fm->fm_tq);
	free(fm->fm_rdata, M_F2FS);
	free(fm->fm_pdata, M_F2FS);
	free(fm->fm_dtmp, M_F2FS);
	free(fm->fm_dios, M_F2FS);
	free(fm->fm_cdata, M_F2FS);
	free(fm->fm_cblks, M_F2FS);
	mtx_destroy(&fm->fm_cmtx);
}

static struct f2fs_inode *
f2fs_ip_find(void *ctx, uint32_t ino)
{
	struct f2fs_mount *fm = ctx;
	struct f2fs_node *fn;

	LIST_FOREACH(fn, &fm->fm_ino[ino % F2FS_INO_HASH], fn_link)
		if (fn->fn_ip.ino == ino)
			return (&fn->fn_ip);
	return (NULL);
}

static int
f2fs_mountfs(struct vnode *devvp, struct mount *mp, int rw)
{
	struct f2fs_mount *fm;
	struct g_consumer *cp;
	struct cdev *dev;
	int error, i;

	dev = devvp->v_rdev;
	dev_ref(dev);
	g_topology_lock();
	error = g_vfs_open(devvp, &cp, "f2fs", rw);
	g_topology_unlock();
	VOP_UNLOCK(devvp);
	if (error != 0) {
		dev_rel(dev);
		return (error);
	}
	if (cp->provider->sectorsize > F2FS_IOSIZE) {
		error = EINVAL;
		goto fail;
	}
	fm = malloc(sizeof(*fm), M_F2FS, M_WAITOK | M_ZERO);
	fm->fm_mp = mp;
	fm->fm_devvp = devvp;
	fm->fm_cp = cp;
	fm->fm_dev = dev;
	fm->fm_rw = rw;
	sx_init(&fm->fm_lock, "f2fs");
	f2fs_cache_init(fm);
	LIST_INIT(&fm->fm_keys);
	for (i = 0; i < F2FS_INO_HASH; i++)
		LIST_INIT(&fm->fm_ino[i]);
	error = f2fs_mount(&fm->fm_sb, f2fs_devread, fm);
	if (error == 0) {
		fm->fm_sb.ip_find = f2fs_ip_find;
		fm->fm_sb.ext_inval = f2fs_ext_inval;
		fm->fm_sb.drain = f2fs_devdrain;
	}
	if (error == 0 && rw) {
		error = f2fs_wr_mount(&fm->fm_sb, f2fs_devwrite, f2fs_devflush);
		if (error != 0)
			f2fs_unmount(&fm->fm_sb);
	}
	if (error != 0) {
		f2fs_cache_fini(fm);
		sx_destroy(&fm->fm_lock);
		free(fm, M_F2FS);
		goto fail;
	}
	mp->mnt_data = fm;
	mp->mnt_stat.f_fsid.val[0] = dev2udev(dev);
	mp->mnt_stat.f_fsid.val[1] = mp->mnt_vfc->vfc_typenum;
	mp->mnt_stat.f_iosize = F2FS_IOSIZE;
	MNT_ILOCK(mp);
	mp->mnt_flag |= MNT_LOCAL;
	if (!rw)
		mp->mnt_flag |= MNT_RDONLY;
	mp->mnt_kern_flag |= MNTK_LOOKUP_SHARED | MNTK_EXTENDED_SHARED;
	MNT_IUNLOCK(mp);
	return (0);
fail:
	g_topology_lock();
	g_vfs_close(cp);
	g_topology_unlock();
	dev_rel(dev);
	return (error);
}

static int
f2fs_vfs_mount(struct mount *mp)
{
	struct nameidata nd;
	struct vnode *devvp;
	struct thread *td;
	accmode_t acc;
	char *from;
	int error, rw;

	if (vfs_filteropt(mp->mnt_optnew, f2fs_opts))
		return (EINVAL);
	td = curthread;
	if (mp->mnt_flag & MNT_UPDATE) {
		struct f2fs_mount *fm = VFSTOF2FS(mp);

		if (vfs_flagopt(mp->mnt_optnew, "ro", NULL, 0) || fm->fm_rw)
			return (0);
		g_topology_lock();
		error = g_access(fm->fm_cp, 0, 1, 0);
		g_topology_unlock();
		if (error != 0)
			return (error);
		sx_xlock(&fm->fm_lock);
		error = f2fs_wr_mount(&fm->fm_sb, f2fs_devwrite, f2fs_devflush);
		if (error == 0)
			fm->fm_rw = 1;
		sx_xunlock(&fm->fm_lock);
		if (error != 0) {
			g_topology_lock();
			g_access(fm->fm_cp, 0, -1, 0);
			g_topology_unlock();
			return (error);
		}
		MNT_ILOCK(mp);
		mp->mnt_flag &= ~MNT_RDONLY;
		MNT_IUNLOCK(mp);
		return (0);
	}
	rw = !(mp->mnt_flag & MNT_RDONLY) &&
	    !vfs_flagopt(mp->mnt_optnew, "ro", NULL, 0);
	from = vfs_getopts(mp->mnt_optnew, "from", &error);
	if (error != 0)
		return (error);
	NDINIT(&nd, LOOKUP, FOLLOW | LOCKLEAF, UIO_SYSSPACE, from);
	if ((error = namei(&nd)) != 0)
		return (error);
	NDFREE_PNBUF(&nd);
	devvp = nd.ni_vp;
	if (!vn_isdisk_error(devvp, &error)) {
		vput(devvp);
		return (error);
	}
	acc = VREAD | (rw ? VWRITE : 0);
	error = VOP_ACCESS(devvp, acc, td->td_ucred, td);
	if (error != 0)
		error = priv_check(td, PRIV_VFS_MOUNT_PERM);
	if (error != 0) {
		vput(devvp);
		return (error);
	}
	if ((error = f2fs_mountfs(devvp, mp, rw)) != 0) {
		vrele(devvp);
		return (error);
	}
	vfs_mountedfrom(mp, from);
	return (0);
}

static int
f2fs_vfs_unmount(struct mount *mp, int mntflags)
{
	struct f2fs_mount *fm = VFSTOF2FS(mp);
	struct f2fs_mkey *k;
	int error, flags;

	flags = (mntflags & MNT_FORCE) ? FORCECLOSE : 0;
	if ((error = vflush(mp, 0, flags, curthread)) != 0)
		return (error);
	sx_xlock(&fm->fm_lock);
	error = 0;
	if (fm->fm_rw) {
		error = f2fs_checkpoint(&fm->fm_sb);
		if (error == 0)
			error = f2fs_devflush(fm);
	}
	sx_xunlock(&fm->fm_lock);
	if (error != 0 && !(mntflags & MNT_FORCE))
		return (error);
	f2fs_unmount(&fm->fm_sb);
	while ((k = LIST_FIRST(&fm->fm_keys)) != NULL) {
		LIST_REMOVE(k, mk_link);
		zfree(k, M_F2FS);
	}
	f2fs_cache_fini(fm);
	g_topology_lock();
	g_vfs_close(fm->fm_cp);
	g_topology_unlock();
	vrele(fm->fm_devvp);
	dev_rel(fm->fm_dev);
	sx_destroy(&fm->fm_lock);
	free(fm, M_F2FS);
	mp->mnt_data = NULL;
	return (0);
}

static int
f2fs_vfs_root(struct mount *mp, int flags, struct vnode **vpp)
{

	return (f2fs_vget(mp, VFSTOF2FS(mp)->fm_sb.root_ino, flags, vpp));
}

static int
f2fs_vfs_statfs(struct mount *mp, struct statfs *sbp)
{
	struct f2fs_mount *fm = VFSTOF2FS(mp);
	struct f2fs_sb *sb = &fm->fm_sb;
	uint64_t used;

	sx_xlock(&fm->fm_lock);
	used = sb->valid_blocks;
	sbp->f_bsize = F2FS_BLKSIZE;
	sbp->f_iosize = F2FS_BLKSIZE;
	sbp->f_blocks = sb->user_blocks;
	sbp->f_bfree = sb->user_blocks > used ? sb->user_blocks - used : 0;
	sbp->f_bavail = sbp->f_bfree;
	sbp->f_files = sb->max_nid ? sb->max_nid : sb->valid_inodes;
	sbp->f_ffree = sb->max_nid > sb->valid_nodes ?
	    sb->max_nid - sb->valid_nodes : 0;
	sx_xunlock(&fm->fm_lock);
	return (0);
}

static int
f2fs_vfs_sync(struct mount *mp, int waitfor)
{
	struct f2fs_mount *fm = VFSTOF2FS(mp);
	int error;

	if (!fm->fm_rw)
		return (0);
	error = vfs_stdsync(mp, waitfor == MNT_LAZY ? MNT_LAZY : MNT_NOWAIT);
	if (error != 0)
		return (error);
	sx_xlock(&fm->fm_lock);
	error = f2fs_checkpoint(&fm->fm_sb);
	if (error == 0 && waitfor == MNT_WAIT)
		error = f2fs_devflush(fm);
	sx_xunlock(&fm->fm_lock);
	return (error);
}

int
f2fs_node_attach(struct mount *mp, struct f2fs_node *fn, int flags,
    struct vnode **vpp)
{
	struct f2fs_mount *fm = VFSTOF2FS(mp);
	struct f2fs_inode *ip = &fn->fn_ip;
	struct vnode *vp;
	int error;

	error = getnewvnode("f2fs", mp, &f2fs_vnodeops, &vp);
	if (error != 0)
		return (error);
	vp->v_data = fn;
	fn->fn_vp = vp;
	vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
	if ((error = insmntque(vp, mp)) != 0) {
		sx_xlock(&fm->fm_lock);
		if (fn->fn_listed)
			LIST_REMOVE(fn, fn_link);
		sx_xunlock(&fm->fm_lock);
		free(fn, M_F2FS);
		return (error);
	}
	switch (ip->mode & S_IFMT) {
	case S_IFDIR:
		vp->v_type = VDIR;
		break;
	case S_IFREG:
		vp->v_type = VREG;
		break;
	case S_IFLNK:
		vp->v_type = VLNK;
		break;
	case S_IFIFO:
		vp->v_type = VFIFO;
		vp->v_op = &f2fs_fifoops;
		break;
	case S_IFCHR:
		vp->v_type = VCHR;
		break;
	case S_IFBLK:
		vp->v_type = VBLK;
		break;
	case S_IFSOCK:
		vp->v_type = VSOCK;
		break;
	default:
		vp->v_type = VBAD;
		break;
	}
	if (ip->ino == fm->fm_sb.root_ino)
		vp->v_vflag |= VV_ROOT;
	vn_set_state(vp, VSTATE_CONSTRUCTED);
	error = vfs_hash_insert(vp, ip->ino, flags, curthread, vpp, NULL, NULL);
	if (error != 0 || *vpp != NULL)
		return (error);
	if (vp->v_type == VREG) {
		vnode_create_vobject(vp, ip->size, curthread);
		vn_irflag_set_cond(vp, VIRF_PGREAD);
	}
	*vpp = vp;
	return (0);
}

int
f2fs_vget(struct mount *mp, ino_t ino, int flags, struct vnode **vpp)
{
	struct f2fs_mount *fm = VFSTOF2FS(mp);
	struct f2fs_node *fn;
	struct vnode *vp;
	int error;

	error = vfs_hash_get(mp, ino, flags, curthread, vpp, NULL, NULL);
	if (error != 0 || *vpp != NULL)
		return (error);
	fn = malloc(sizeof(*fn), M_F2FS, M_WAITOK | M_ZERO);
	sx_xlock(&fm->fm_lock);
	error = f2fs_inode_read(&fm->fm_sb, ino, &fn->fn_ip);
	sx_xunlock(&fm->fm_lock);
	if (error != 0) {
		free(fn, M_F2FS);
		return (error);
	}
	error = f2fs_node_attach(mp, fn, flags, vpp);
	if (error != 0 || *vpp == NULL || (*vpp)->v_data != fn)
		return (error);
	vp = *vpp;
	sx_xlock(&fm->fm_lock);
	error = f2fs_inode_read(&fm->fm_sb, ino, &fn->fn_ip);
	if (error == 0) {
		LIST_INSERT_HEAD(&fm->fm_ino[ino % F2FS_INO_HASH], fn, fn_link);
		fn->fn_listed = 1;
	}
	sx_xunlock(&fm->fm_lock);
	if (error != 0) {
		vgone(vp);
		vput(vp);
		*vpp = NULL;
	}
	return (error);
}

static struct vfsops f2fs_vfsops = {
	.vfs_mount =	f2fs_vfs_mount,
	.vfs_unmount =	f2fs_vfs_unmount,
	.vfs_root =	f2fs_vfs_root,
	.vfs_statfs =	f2fs_vfs_statfs,
	.vfs_sync =	f2fs_vfs_sync,
	.vfs_vget =	f2fs_vget,
};
VFS_SET(f2fs_vfsops, f2fs, 0);
MODULE_VERSION(f2fs, 1);
MODULE_DEPEND(f2fs, crypto, 1, 1, 1);
