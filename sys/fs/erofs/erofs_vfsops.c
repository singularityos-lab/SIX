/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * Read-only EROFS mount, for the Sinty root and SXI images.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/bio.h>
#include <sys/buf.h>
#include <sys/conf.h>
#include <sys/fcntl.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/module.h>
#include <sys/mount.h>
#include <sys/namei.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/smr.h>
#include <sys/stat.h>
#include <sys/sx.h>
#include <sys/vnode.h>

#include <geom/geom.h>
#include <geom/geom_vfs.h>

#include <vm/uma.h>

#include <fs/erofs/erofs.h>

MALLOC_DEFINE(M_EROFS, "erofs", "EROFS mount and decompression buffers");

#define	EROFS_IOSIZE	4096

VFS_SMR_DECLARE;

static uma_zone_t erofs_node_zone;

static vfs_init_t	erofs_vfs_init;
static vfs_uninit_t	erofs_vfs_uninit;
static vfs_mount_t	erofs_vfs_mount;
static vfs_unmount_t	erofs_vfs_unmount;
static vfs_root_t	erofs_vfs_root;
static vfs_statfs_t	erofs_vfs_statfs;

static int
erofs_devread(void *ctx, uint64_t off, uint32_t len, void *dst)
{
	struct erofs_mount *em = ctx;
	struct buf *bp;
	uint8_t *d = dst;
	uint32_t in, n;
	int error;

	while (len > 0) {
		in = off & (EROFS_IOSIZE - 1);
		n = MIN(len, EROFS_IOSIZE - in);
		error = bread(em->em_devvp, btodb(off - in), EROFS_IOSIZE,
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

static void
erofs_fplookup_set(struct mount *mp)
{

	mtx_assert(MNT_MTX(mp), MA_OWNED);
	if ((mp->mnt_flag & MNT_UNION) == 0)
		mp->mnt_kern_flag |= MNTK_FPLOOKUP;
	else
		mp->mnt_kern_flag &= ~MNTK_FPLOOKUP;
}

static int
erofs_mountfs(struct vnode *devvp, struct mount *mp)
{
	struct erofs_mount *em;
	struct g_consumer *cp;
	struct cdev *dev;
	int error;

	dev = devvp->v_rdev;
	dev_ref(dev);
	g_topology_lock();
	error = g_vfs_open(devvp, &cp, "erofs", 0);
	g_topology_unlock();
	VOP_UNLOCK(devvp);
	if (error != 0) {
		dev_rel(dev);
		return (error);
	}
	if (cp->provider->sectorsize > EROFS_IOSIZE) {
		error = EINVAL;
		goto fail;
	}
	em = malloc(sizeof(*em), M_EROFS, M_WAITOK | M_ZERO);
	em->em_mp = mp;
	em->em_devvp = devvp;
	em->em_cp = cp;
	em->em_dev = dev;
	sx_init(&em->em_lock, "erofs");
	error = erofs_mount(&em->em_sb, erofs_devread, em);
	if (error != 0) {
		sx_destroy(&em->em_lock);
		free(em, M_EROFS);
		goto fail;
	}
	mp->mnt_data = em;
	mp->mnt_stat.f_fsid.val[0] = dev2udev(dev);
	mp->mnt_stat.f_fsid.val[1] = mp->mnt_vfc->vfc_typenum;
	MNT_ILOCK(mp);
	mp->mnt_flag |= MNT_LOCAL | MNT_RDONLY;
	mp->mnt_kern_flag |= MNTK_LOOKUP_SHARED | MNTK_EXTENDED_SHARED;
	erofs_fplookup_set(mp);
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
erofs_vfs_mount(struct mount *mp)
{
	struct nameidata nd;
	struct vnode *devvp;
	struct thread *td;
	char *from;
	int error;

	td = curthread;
	if (mp->mnt_flag & MNT_UPDATE) {
		if (!vfs_flagopt(mp->mnt_optnew, "ro", NULL, 0))
			return (EROFS);
		MNT_ILOCK(mp);
		erofs_fplookup_set(mp);
		MNT_IUNLOCK(mp);
		return (0);
	}
	MNT_ILOCK(mp);
	mp->mnt_flag |= MNT_RDONLY;
	MNT_IUNLOCK(mp);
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
	error = VOP_ACCESS(devvp, VREAD, td->td_ucred, td);
	if (error != 0)
		error = priv_check(td, PRIV_VFS_MOUNT_PERM);
	if (error != 0) {
		vput(devvp);
		return (error);
	}
	if ((error = erofs_mountfs(devvp, mp)) != 0) {
		vrele(devvp);
		return (error);
	}
	vfs_mountedfrom(mp, from);
	return (0);
}

static int
erofs_vfs_unmount(struct mount *mp, int mntflags)
{
	struct erofs_mount *em = VFSTOEROFS(mp);
	int error, flags;

	flags = (mntflags & MNT_FORCE) ? FORCECLOSE : 0;
	if ((error = vflush(mp, 0, flags, curthread)) != 0)
		return (error);
	erofs_unmount(&em->em_sb);
	g_topology_lock();
	g_vfs_close(em->em_cp);
	g_topology_unlock();
	vrele(em->em_devvp);
	dev_rel(em->em_dev);
	sx_destroy(&em->em_lock);
	free(em, M_EROFS);
	mp->mnt_data = NULL;
	return (0);
}

static int
erofs_vfs_root(struct mount *mp, int flags, struct vnode **vpp)
{

	return (erofs_vget(mp, VFSTOEROFS(mp)->em_sb.root_nid, flags, vpp));
}

static int
erofs_vfs_statfs(struct mount *mp, struct statfs *sbp)
{
	struct erofs_mount *em = VFSTOEROFS(mp);

	sbp->f_bsize = em->em_sb.blksz;
	sbp->f_iosize = em->em_sb.blksz;
	sbp->f_blocks = em->em_sb.blocks;
	sbp->f_bfree = 0;
	sbp->f_bavail = 0;
	sbp->f_files = em->em_sb.inos;
	sbp->f_ffree = 0;
	return (0);
}

void
erofs_node_free(struct erofs_node *en)
{

	uma_zfree_smr(erofs_node_zone, en);
}

static int
erofs_vfs_init(struct vfsconf *vfc)
{

	erofs_node_zone = uma_zcreate("EROFS node", sizeof(struct erofs_node),
	    NULL, NULL, NULL, NULL, UMA_ALIGN_PTR, 0);
	VFS_SMR_ZONE_SET(erofs_node_zone);
	return (0);
}

static int
erofs_vfs_uninit(struct vfsconf *vfc)
{

	uma_zdestroy(erofs_node_zone);
	return (0);
}

int
erofs_vget(struct mount *mp, ino_t ino, int flags, struct vnode **vpp)
{
	struct erofs_mount *em = VFSTOEROFS(mp);
	struct erofs_node *en;
	struct vnode *vp;
	int error;

	error = vfs_hash_get(mp, (u_int)ino, flags, curthread, vpp, NULL, NULL);
	if (error != 0 || *vpp != NULL)
		return (error);
	en = uma_zalloc_smr(erofs_node_zone, M_WAITOK | M_ZERO);
	sx_xlock(&em->em_lock);
	error = erofs_inode_read(&em->em_sb, ino, &en->en_ip);
	sx_xunlock(&em->em_lock);
	if (error != 0) {
		erofs_node_free(en);
		return (error);
	}
	error = getnewvnode("erofs", mp, &erofs_vnodeops, &vp);
	if (error != 0) {
		erofs_node_free(en);
		return (error);
	}
	vp->v_data = en;
	en->en_vp = vp;
	vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
	if ((error = insmntque(vp, mp)) != 0) {
		erofs_node_free(en);
		return (error);
	}
	switch (en->en_ip.mode & S_IFMT) {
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
		vp->v_op = &erofs_fifoops;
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
	if (ino == em->em_sb.root_nid)
		vp->v_vflag |= VV_ROOT;
	vn_set_state(vp, VSTATE_CONSTRUCTED);
	error = vfs_hash_insert(vp, (u_int)ino, flags, curthread, vpp, NULL,
	    NULL);
	if (error != 0 || *vpp != NULL)
		return (error);
	*vpp = vp;
	return (0);
}

static struct vfsops erofs_vfsops = {
	.vfs_init =	erofs_vfs_init,
	.vfs_uninit =	erofs_vfs_uninit,
	.vfs_mount =	erofs_vfs_mount,
	.vfs_unmount =	erofs_vfs_unmount,
	.vfs_root =	erofs_vfs_root,
	.vfs_statfs =	erofs_vfs_statfs,
	.vfs_vget =	erofs_vget,
};
VFS_SET(erofs_vfsops, erofs, VFCF_READONLY);
MODULE_VERSION(erofs, 1);
