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
#include <sys/rwlock.h>
#include <sys/malloc.h>
#include <sys/module.h>
#include <sys/mount.h>
#include <sys/namei.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/stat.h>
#include <sys/sx.h>
#include <sys/vnode.h>

#include <geom/geom.h>
#include <geom/geom_vfs.h>

#include <fs/f2fs/f2fs.h>

MALLOC_DEFINE(M_F2FS, "f2fs", "F2FS mount, node and metadata buffers");

#define	F2FS_IOSIZE	4096

static vfs_mount_t	f2fs_vfs_mount;
static vfs_unmount_t	f2fs_vfs_unmount;
static vfs_root_t	f2fs_vfs_root;
static vfs_statfs_t	f2fs_vfs_statfs;
static vfs_sync_t	f2fs_vfs_sync;

static const char *f2fs_opts[] = { "from", "ro", "rw", "noatime", "export",
    NULL };

static int
f2fs_devread(void *ctx, uint64_t off, uint32_t len, void *dst)
{
	struct f2fs_mount *fm = ctx;
	struct buf *bp;
	uint8_t *d = dst;
	uint32_t in, n;
	int error;

	while (len > 0) {
		in = off & (F2FS_IOSIZE - 1);
		n = MIN(len, F2FS_IOSIZE - in);
		error = bread(fm->fm_devvp, btodb(off - in), F2FS_IOSIZE,
		    NOCRED, &bp);
		if (error != 0)
			return (error);
		memcpy(d, (char *)bp->b_data + in, n);
		brelse(bp);
		d += n;
		off += n;
		len -= n;
	}
	return (0);
}

static int
f2fs_devwrite(void *ctx, uint64_t off, uint32_t len, const void *src)
{
	struct f2fs_mount *fm = ctx;
	struct buf *bp;

	KASSERT(len == F2FS_IOSIZE && (off & (F2FS_IOSIZE - 1)) == 0,
	    ("f2fs: unaligned metadata write"));
	bp = getblk(fm->fm_devvp, btodb(off), F2FS_IOSIZE, 0, 0, 0);
	memcpy(bp->b_data, src, len);
	bawrite(bp);
	return (0);
}

static int
f2fs_devflush(void *ctx)
{
	struct f2fs_mount *fm = ctx;
	struct bufobj *bo = &fm->fm_devvp->v_bufobj;
	int error;

	BO_LOCK(bo);
	error = bufobj_wwait(bo, 0, 0);
	BO_UNLOCK(bo);
	if (error != 0)
		return (error);
	return (g_io_flush(fm->fm_cp));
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
	LIST_INIT(&fm->fm_keys);
	for (i = 0; i < F2FS_INO_HASH; i++)
		LIST_INIT(&fm->fm_ino[i]);
	error = f2fs_mount(&fm->fm_sb, f2fs_devread, fm);
	if (error == 0 && rw) {
		error = f2fs_wr_mount(&fm->fm_sb, f2fs_devwrite, f2fs_devflush);
		if (error != 0)
			f2fs_unmount(&fm->fm_sb);
	}
	if (error != 0) {
		sx_destroy(&fm->fm_lock);
		free(fm, M_F2FS);
		goto fail;
	}
	fm->fm_sb.ip_find = f2fs_ip_find;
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
	if (vp->v_type == VREG)
		vnode_create_vobject(vp, ip->size, curthread);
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
