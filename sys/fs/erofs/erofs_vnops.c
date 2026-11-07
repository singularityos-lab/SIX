/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * EROFS vnode operations.  Nothing is block mapped: compressed files have no
 * block to map, so the pager falls back to VOP_READ.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/dirent.h>
#include <sys/fcntl.h>
#include <sys/kernel.h>
#include <sys/limits.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mount.h>
#include <sys/namei.h>
#include <sys/proc.h>
#include <sys/smr.h>
#include <sys/stat.h>
#include <sys/sx.h>
#include <sys/uio.h>
#include <sys/unistd.h>
#include <sys/vnode.h>

#include <vm/vm.h>
#include <vm/vm_object.h>
#include <vm/vnode_pager.h>

#include <fs/erofs/erofs.h>

VFS_SMR_DECLARE;

#define	EROFS_XFER	(64 * 1024)
#define	EROFS_DIR_END	ENOENT

static vop_access_t	erofs_access;
static vop_bmap_t	erofs_bmap;
static vop_fplookup_vexec_t erofs_fplookup_vexec;
static vop_cachedlookup_t erofs_lookup;
static vop_getattr_t	erofs_getattr;
static vop_open_t	erofs_open;
static vop_pathconf_t	erofs_pathconf;
static vop_read_t	erofs_read;
static vop_readdir_t	erofs_readdir;
static vop_readlink_t	erofs_readlink;
static vop_reclaim_t	erofs_reclaim;

static int
erofs_dotdot_get(struct mount *mp, void *arg, int lkflags, struct vnode **vpp)
{

	return (erofs_vget(mp, *(uint64_t *)arg, lkflags, vpp));
}

static int
erofs_lookup(struct vop_cachedlookup_args *ap)
{
	struct vnode *dvp = ap->a_dvp, **vpp = ap->a_vpp;
	struct componentname *cnp = ap->a_cnp;
	struct erofs_mount *em = VFSTOEROFS(dvp->v_mount);
	struct erofs_dirent *de;
	uint64_t pos = 0, nid = 0;
	int error, found = 0, last = cnp->cn_flags & ISLASTCN;

	*vpp = NULL;
	if (last && (cnp->cn_nameiop == DELETE || cnp->cn_nameiop == RENAME))
		return (EROFS);
	de = malloc(sizeof(*de), M_EROFS, M_WAITOK);
	sx_xlock(&em->em_lock);
	while ((error = erofs_dir_next(&em->em_sb, &VTOEN(dvp)->en_ip, &pos,
	    de)) == 0) {
		if (de->namelen == cnp->cn_namelen &&
		    memcmp(de->name, cnp->cn_nameptr, de->namelen) == 0) {
			nid = de->nid;
			found = 1;
			break;
		}
	}
	sx_xunlock(&em->em_lock);
	free(de, M_EROFS);
	if (!found) {
		if (error != EROFS_DIR_END)
			return (error);
		if (last && cnp->cn_nameiop == CREATE)
			return (EROFS);
		if (cnp->cn_flags & MAKEENTRY)
			cache_enter(dvp, NULL, cnp);
		return (ENOENT);
	}
	if (cnp->cn_flags & ISDOTDOT) {
		error = vn_vget_ino_gen(dvp, erofs_dotdot_get, &nid,
		    cnp->cn_lkflags, vpp);
		if (error != 0)
			return (error);
	} else if (nid == VTOEN(dvp)->en_ip.nid) {
		VREF(dvp);
		*vpp = dvp;
	} else {
		error = erofs_vget(dvp->v_mount, nid, cnp->cn_lkflags, vpp);
		if (error != 0)
			return (error);
	}
	if (cnp->cn_flags & MAKEENTRY)
		cache_enter(dvp, *vpp, cnp);
	return (0);
}

static int
erofs_open(struct vop_open_args *ap)
{
	struct vnode *vp = ap->a_vp;

	if (vp->v_type == VCHR || vp->v_type == VBLK)
		return (ENXIO);
	vnode_create_vobject(vp, VTOEN(vp)->en_ip.size, ap->a_td);
	return (0);
}

static int
erofs_access(struct vop_access_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct erofs_inode *ip = &VTOEN(vp)->en_ip;

	if (ap->a_accmode & VWRITE) {
		if (vp->v_type == VDIR || vp->v_type == VLNK ||
		    vp->v_type == VREG)
			return (EROFS);
	}
	return (vaccess(vp->v_type, ip->mode & ALLPERMS, ip->uid, ip->gid,
	    ap->a_accmode, ap->a_cred));
}

static int
erofs_fplookup_vexec(struct vop_fplookup_vexec_args *ap)
{
	struct erofs_node *en;
	mode_t all_x, mode;

	en = VTOEN_SMR(ap->a_vp);
	if (__predict_false(en == NULL))
		return (EAGAIN);
	all_x = S_IXUSR | S_IXGRP | S_IXOTH;
	mode = en->en_ip.mode & ALLPERMS;
	if (__predict_true((mode & all_x) == all_x))
		return (0);
	return (vaccess_vexec_smr(mode, en->en_ip.uid, en->en_ip.gid,
	    ap->a_cred));
}

static int
erofs_getattr(struct vop_getattr_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct vattr *vap = ap->a_vap;
	struct erofs_inode *ip = &VTOEN(vp)->en_ip;

	vap->va_type = vp->v_type;
	vap->va_mode = ip->mode & ALLPERMS;
	vap->va_nlink = ip->nlink;
	vap->va_uid = ip->uid;
	vap->va_gid = ip->gid;
	vap->va_fsid = vp->v_mount->mnt_stat.f_fsid.val[0];
	vap->va_fileid = ip->nid;
	vap->va_size = ip->size;
	vap->va_blocksize = VFSTOEROFS(vp->v_mount)->em_sb.blksz;
	vap->va_mtime.tv_sec = ip->mtime;
	vap->va_mtime.tv_nsec = ip->mtime_nsec;
	vap->va_atime = vap->va_mtime;
	vap->va_ctime = vap->va_mtime;
	vap->va_birthtime = vap->va_mtime;
	vap->va_gen = 0;
	vap->va_flags = 0;
	vap->va_rdev = (vp->v_type == VCHR || vp->v_type == VBLK) ?
	    ip->rdev : NODEV;
	vap->va_bytes = roundup2(ip->size, vap->va_blocksize);
	vap->va_filerev = 0;
	return (0);
}

static int
erofs_read(struct vop_read_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct uio *uio = ap->a_uio;
	struct erofs_inode *ip = &VTOEN(vp)->en_ip;
	struct erofs_mount *em = VFSTOEROFS(vp->v_mount);
	uint32_t n;
	uint8_t *buf;
	int error = 0;

	if (vp->v_type == VDIR)
		return (EISDIR);
	if (vp->v_type != VREG)
		return (EOPNOTSUPP);
	if (uio->uio_offset < 0)
		return (EINVAL);
	buf = malloc(EROFS_XFER, M_EROFS, M_WAITOK);
	while (error == 0 && uio->uio_resid > 0 &&
	    (uint64_t)uio->uio_offset < ip->size) {
		n = MIN(MIN(uio->uio_resid, EROFS_XFER),
		    ip->size - uio->uio_offset);
		sx_xlock(&em->em_lock);
		error = erofs_file_read(&em->em_sb, ip, uio->uio_offset, n,
		    buf);
		sx_xunlock(&em->em_lock);
		if (error == 0)
			error = uiomove(buf, n, uio);
	}
	free(buf, M_EROFS);
	return (error);
}

static int
erofs_readlink(struct vop_readlink_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct erofs_inode *ip = &VTOEN(vp)->en_ip;
	struct erofs_mount *em = VFSTOEROFS(vp->v_mount);
	uint8_t *buf;
	int error;

	if (ip->size > MAXPATHLEN)
		return (EIO);
	buf = malloc(MAXPATHLEN, M_EROFS, M_WAITOK);
	sx_xlock(&em->em_lock);
	error = erofs_file_read(&em->em_sb, ip, 0, ip->size, buf);
	sx_xunlock(&em->em_lock);
	if (error == 0)
		error = uiomove(buf, ip->size, ap->a_uio);
	free(buf, M_EROFS);
	return (error);
}

static int
erofs_readdir(struct vop_readdir_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct uio *uio = ap->a_uio;
	struct erofs_mount *em = VFSTOEROFS(vp->v_mount);
	struct erofs_dirent *de;
	struct dirent d;
	uint64_t pos, next;
	int error = 0;

	if (vp->v_type != VDIR)
		return (ENOTDIR);
	if (uio->uio_offset < 0)
		return (EINVAL);
	if (ap->a_ncookies != NULL) {
		*ap->a_ncookies = 0;
		*ap->a_cookies = NULL;
	}
	de = malloc(sizeof(*de), M_EROFS, M_WAITOK);
	pos = uio->uio_offset;
	for (;;) {
		next = pos;
		sx_xlock(&em->em_lock);
		error = erofs_dir_next(&em->em_sb, &VTOEN(vp)->en_ip, &next,
		    de);
		sx_xunlock(&em->em_lock);
		if (error == EROFS_DIR_END) {
			error = 0;
			if (ap->a_eofflag != NULL)
				*ap->a_eofflag = 1;
			break;
		}
		if (error != 0)
			break;
		memset(&d, 0, sizeof(d));
		d.d_fileno = de->nid;
		d.d_off = next;
		d.d_namlen = de->namelen;
		switch (de->type) {
		case 1:
			d.d_type = DT_REG;
			break;
		case 2:
			d.d_type = DT_DIR;
			break;
		case 3:
			d.d_type = DT_CHR;
			break;
		case 4:
			d.d_type = DT_BLK;
			break;
		case 5:
			d.d_type = DT_FIFO;
			break;
		case 6:
			d.d_type = DT_SOCK;
			break;
		case 7:
			d.d_type = DT_LNK;
			break;
		default:
			d.d_type = DT_UNKNOWN;
			break;
		}
		memcpy(d.d_name, de->name, de->namelen);
		d.d_reclen = GENERIC_DIRSIZ(&d);
		dirent_terminate(&d);
		if (d.d_reclen > uio->uio_resid)
			break;
		if ((error = uiomove(&d, d.d_reclen, uio)) != 0)
			break;
		pos = next;
	}
	free(de, M_EROFS);
	uio->uio_offset = pos;
	return (error);
}

/*
 * There is no block map to give out.  The run lengths are cleared anyway: the
 * VM reads them after a failed bmap to size its read-ahead.
 */
static int
erofs_bmap(struct vop_bmap_args *ap)
{

	if (ap->a_runp != NULL)
		*ap->a_runp = 0;
	if (ap->a_runb != NULL)
		*ap->a_runb = 0;
	return (EOPNOTSUPP);
}

static int
erofs_pathconf(struct vop_pathconf_args *ap)
{

	switch (ap->a_name) {
	case _PC_LINK_MAX:
		*ap->a_retval = INT_MAX;
		return (0);
	case _PC_NAME_MAX:
		*ap->a_retval = NAME_MAX;
		return (0);
	case _PC_PIPE_BUF:
		if (ap->a_vp->v_type == VDIR || ap->a_vp->v_type == VFIFO) {
			*ap->a_retval = PIPE_BUF;
			return (0);
		}
		return (EINVAL);
	case _PC_NO_TRUNC:
		*ap->a_retval = 1;
		return (0);
	default:
		return (vop_stdpathconf(ap));
	}
}

static int
erofs_reclaim(struct vop_reclaim_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct erofs_node *en = VTOEN(vp);

	vfs_hash_remove(vp);
	atomic_store_ptr(&vp->v_data, NULL);
	erofs_node_free(en);
	return (0);
}

struct vop_vector erofs_vnodeops = {
	.vop_default =		&default_vnodeops,
	.vop_access =		erofs_access,
	.vop_bmap =		erofs_bmap,
	.vop_cachedlookup =	erofs_lookup,
	.vop_fplookup_vexec =	erofs_fplookup_vexec,
	.vop_fplookup_symlink =	VOP_EAGAIN,
	.vop_getattr =		erofs_getattr,
	.vop_lookup =		vfs_cache_lookup,
	.vop_open =		erofs_open,
	.vop_pathconf =		erofs_pathconf,
	.vop_read =		erofs_read,
	.vop_readdir =		erofs_readdir,
	.vop_readlink =		erofs_readlink,
	.vop_reclaim =		erofs_reclaim,
};
VFS_VOP_VECTOR_REGISTER(erofs_vnodeops);

struct vop_vector erofs_fifoops = {
	.vop_default =		&fifo_specops,
	.vop_access =		erofs_access,
	.vop_fplookup_vexec =	VOP_EAGAIN,
	.vop_fplookup_symlink =	VOP_EAGAIN,
	.vop_getattr =		erofs_getattr,
	.vop_pathconf =		erofs_pathconf,
	.vop_read =		VOP_PANIC,
	.vop_reclaim =		erofs_reclaim,
	.vop_write =		VOP_PANIC,
};
VFS_VOP_VECTOR_REGISTER(erofs_fifoops);
