/*-
 * SPDX-License-Identifier: BSD-3-Clause
 *
 * Copyright (c) 1992, 1993
 *	The Regents of the University of California.  All rights reserved.
 *
 * This code is derived from software donated to Berkeley by
 * Jan-Simon Pendry.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 * 3. Neither the name of the University nor the names of its contributors
 *    may be used to endorse or promote products derived from this software
 *    without specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE REGENTS AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE REGENTS OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * /dev/fd Filesystem
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/conf.h>
#include <sys/dirent.h>
#include <sys/fcntl.h>
#include <sys/filedesc.h>
#include <sys/hash.h>
#include <sys/kernel.h>	/* boottime */
#include <sys/limits.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/malloc.h>
#include <sys/file.h>	/* Must come after sys/malloc.h */
#include <sys/mount.h>
#include <sys/namei.h>
#include <sys/proc.h>
#include <sys/refcount.h>
#include <sys/sbuf.h>
#include <sys/stat.h>
#include <sys/syscallsubr.h>
#include <sys/unistd.h>
#include <sys/vnode.h>

#include <fs/fdescfs/fdesc.h>

#define	NFDCACHE 4
#define FD_NHASH(ix) \
	(&fdhashtbl[(ix) & fdhash])
static LIST_HEAD(fdhashhead, fdescnode) *fdhashtbl;
static u_long fdhash;

struct mtx fdesc_hashmtx;

static vop_getattr_t	fdesc_getattr;
static vop_lookup_t	fdesc_lookup;
static vop_open_t	fdesc_open;
static vop_pathconf_t	fdesc_pathconf;
static vop_read_t	fdesc_read;
static vop_readdir_t	fdesc_readdir;
static vop_readlink_t	fdesc_readlink;
static vop_reclaim_t	fdesc_reclaim;
static vop_setattr_t	fdesc_setattr;

static struct vop_vector fdesc_vnodeops = {
	.vop_default =		&default_vnodeops,

	.vop_access =		VOP_NULL,
	.vop_getattr =		fdesc_getattr,
	.vop_lookup =		fdesc_lookup,
	.vop_open =		fdesc_open,
	.vop_pathconf =		fdesc_pathconf,
	.vop_read =		fdesc_read,
	.vop_readdir =		fdesc_readdir,
	.vop_readlink =		fdesc_readlink,
	.vop_reclaim =		fdesc_reclaim,
	.vop_setattr =		fdesc_setattr,
};
VFS_VOP_VECTOR_REGISTER(fdesc_vnodeops);

static void fdesc_remove_entry(struct fdescnode *);

/*
 * Initialise cache headers
 */
int
fdesc_init(struct vfsconf *vfsp)
{

	mtx_init(&fdesc_hashmtx, "fdescfs_hash", NULL, MTX_DEF);
	fdhashtbl = hashinit(NFDCACHE, M_CACHE, &fdhash);
	return (0);
}

/*
 * Uninit ready for unload.
 */
int
fdesc_uninit(struct vfsconf *vfsp)
{

	hashdestroy(fdhashtbl, M_CACHE, fdhash);
	mtx_destroy(&fdesc_hashmtx);
	return (0);
}

/*
 * Remove an entry from the hash if it exists.
 */
static void
fdesc_remove_entry(struct fdescnode *fd)
{
	struct fdhashhead *fc;
	struct fdescnode *fd2;

	fc = FD_NHASH(fd->fd_ix);
	mtx_lock(&fdesc_hashmtx);
	LIST_FOREACH(fd2, fc, fd_hash) {
		if (fd == fd2) {
			LIST_REMOVE(fd, fd_hash);
			break;
		}
	}
	mtx_unlock(&fdesc_hashmtx);
}

int
fdesc_allocvp(fdntype ftype, unsigned fd_fd, int ix, pid_t pid,
    struct mount *mp, struct vnode **vpp)
{
	struct fdescmount *fmp;
	struct fdhashhead *fc;
	struct fdescnode *fd, *fd2;
	struct vnode *vp, *vp2;
	enum vgetstate vgs;
	int error;

	fc = FD_NHASH(ix);
loop:
	mtx_lock(&fdesc_hashmtx);
	/*
	 * If a forced unmount is progressing, we need to drop it. The flags are
	 * protected by the hashmtx.
	 */
	fmp = mp->mnt_data;
	if (fmp == NULL || fmp->flags & FMNT_UNMOUNTF) {
		mtx_unlock(&fdesc_hashmtx);
		return (-1);
	}

	LIST_FOREACH(fd, fc, fd_hash) {
		if (fd->fd_ix == ix && fd->fd_pid == pid &&
		    fd->fd_type == ftype && fd->fd_vnode->v_mount == mp) {
			/* Get reference to vnode in case it's being free'd */
			vp = fd->fd_vnode;
			vgs = vget_prep(vp);
			mtx_unlock(&fdesc_hashmtx);
			if (vget_finish(vp, LK_EXCLUSIVE, vgs) != 0)
				goto loop;
			*vpp = vp;
			return (0);
		}
	}
	mtx_unlock(&fdesc_hashmtx);

	fd = malloc(sizeof(struct fdescnode), M_TEMP, M_WAITOK);

	error = getnewvnode("fdescfs", mp, &fdesc_vnodeops, &vp);
	if (error) {
		free(fd, M_TEMP);
		return (error);
	}
	vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
	vp->v_data = fd;
	fd->fd_vnode = vp;
	fd->fd_type = ftype;
	fd->fd_fd = fd_fd;
	fd->fd_ix = ix;
	fd->fd_pid = pid;
	if (ftype == Fpid)
		vp->v_type = VDIR;
	if (ftype == Finfo)
		vp->v_type = VREG;
	if (ftype == Fdesc) {
		if ((fmp->flags & FMNT_RDLNKF) != 0)
			vp->v_type = VLNK;
		else if ((fmp->flags & FMNT_LINRDLNKF) != 0)
			vp->v_vflag |= VV_READLINK;
	}
	error = insmntque1(vp, mp);
	if (error != 0) {
		vgone(vp);
		vput(vp);
		*vpp = NULLVP;
		return (error);
	}

	/* Make sure that someone didn't beat us when inserting the vnode. */
	mtx_lock(&fdesc_hashmtx);
	/*
	 * If a forced unmount is progressing, we need to drop it. The flags are
	 * protected by the hashmtx.
	 */
	fmp = mp->mnt_data;
	if (fmp == NULL || fmp->flags & FMNT_UNMOUNTF) {
		mtx_unlock(&fdesc_hashmtx);
		vgone(vp);
		vput(vp);
		*vpp = NULLVP;
		return (-1);
	}

	LIST_FOREACH(fd2, fc, fd_hash) {
		if (fd2->fd_ix == ix && fd2->fd_pid == pid &&
		    fd2->fd_type == ftype && fd2->fd_vnode->v_mount == mp) {
			/* Get reference to vnode in case it's being free'd */
			vp2 = fd2->fd_vnode;
			vgs = vget_prep(vp2);
			mtx_unlock(&fdesc_hashmtx);
			error = vget_finish(vp2, LK_EXCLUSIVE, vgs);
			/* Someone beat us, dec use count and wait for reclaim */
			vgone(vp);
			vput(vp);
			/* If we didn't get it, return no vnode. */
			if (error)
				vp2 = NULLVP;
			*vpp = vp2;
			return (error);
		}
	}

	/* If we came here, we can insert it safely. */
	LIST_INSERT_HEAD(fc, fd, fd_hash);
	mtx_unlock(&fdesc_hashmtx);
	vn_set_state(vp, VSTATE_CONSTRUCTED);
	*vpp = vp;
	return (0);
}

struct fdesc_get_ino_args {
	fdntype ftype;
	unsigned fd_fd;
	int ix;
	pid_t pid;
	struct file *fp;
	struct thread *td;
	bool fdropped;
};

static int
fdesc_get_ino_alloc(struct mount *mp, void *arg, int lkflags,
    struct vnode **rvp)
{
	struct fdesc_get_ino_args *a;
	struct fdescmount *fdm;
	struct vnode *vp;
	int error;

	a = arg;
	fdm = VFSTOFDESC(mp);
	if ((fdm->flags & FMNT_NODUP) != 0 && a->fp != NULL &&
	    a->fp->f_type == DTYPE_VNODE) {
		vp = a->fp->f_vnode;
		vget(vp, lkflags | LK_RETRY);
		*rvp = vp;
		error = 0;
	} else {
		error = fdesc_allocvp(a->ftype, a->fd_fd, a->ix, a->pid, mp,
		    rvp);
	}
	if (a->fp != NULL)
		fdrop(a->fp, a->td);
	a->fdropped = true;
	return (error);
}

/*
 * A mount with FMNT_SIXPID shows the descriptors of other processes the way
 * Linux shows them in /proc/<pid>/fd: <pid>/<fd> under the root.  What a name
 * refers to is looked up again on every use, and the caller must be allowed to
 * debug the process.
 */
static int
fdesc_pid_file(struct thread *td, pid_t pid, int fd, struct file **fpp)
{
	struct proc *p;
	int error;

	error = pget(pid, PGET_HOLD | PGET_CANDEBUG | PGET_NOTWEXIT, &p);
	if (error != 0)
		return (ENOENT);
	error = fpp != NULL ? fget_remote(td, p, fd, fpp) : 0;
	PRELE(p);
	return (error != 0 ? ENOENT : 0);
}

static int
fdesc_pid_lookup(struct vop_lookup_args *ap)
{
	struct vnode *dvp = ap->a_dvp;
	struct componentname *cnp = ap->a_cnp;
	struct thread *td = curthread;
	struct fdesc_get_ino_args arg;
	struct file *fp;
	struct vnode *fvp;
	char *pname = cnp->cn_nameptr;
	int nlen = cnp->cn_namelen;
	u_int n, n1;
	bool follow;
	int error;

	*ap->a_vpp = NULL;
	if ((cnp->cn_flags & ISDOTDOT) != 0) {
		if (VTOFDESC(dvp)->fd_type != Fpid)
			return (ENOENT);
		VOP_UNLOCK(dvp);
		error = VFS_ROOT(dvp->v_mount, LK_EXCLUSIVE, &fvp);
		vn_lock(dvp, LK_RETRY | LK_EXCLUSIVE);
		if (error == 0 && VN_IS_DOOMED(dvp)) {
			vput(fvp);
			error = ENOENT;
		}
		if (error == 0)
			*ap->a_vpp = fvp;
		return (error);
	}
	n = 0;
	if (*pname == '0' && nlen != 1)
		return (ENOENT);
	while (nlen--) {
		if (*pname < '0' || *pname > '9')
			return (ENOENT);
		n1 = 10 * n + *pname++ - '0';
		if (n1 < n || n1 > INT_MAX)
			return (ENOENT);
		n = n1;
	}
	bzero(&arg, sizeof(arg));
	arg.td = td;
	if (VTOFDESC(dvp)->fd_type == Froot) {
		error = fdesc_pid_file(td, n, 0, NULL);
		if (error != 0)
			return (error);
		arg.ftype = Fpid;
		arg.fd_fd = -1;
		arg.ix = n;
		arg.pid = n;
	} else if (VTOFDESC(dvp)->fd_type == Fpid) {
		arg.pid = VTOFDESC(dvp)->fd_pid;
		error = fdesc_pid_file(td, arg.pid, n, &fp);
		if (error != 0)
			return (error);
		if ((VFSTOFDESC(dvp->v_mount)->flags & FMNT_FDINFO) != 0) {
			fdrop(fp, td);
			arg.ftype = Finfo;
			arg.fd_fd = n;
			arg.ix = FD_DESC + n;
			goto alloc;
		}
		follow = (cnp->cn_flags & ISLASTCN) != 0 &&
		    (cnp->cn_flags & FOLLOW) != 0;
		if (fp->f_type == DTYPE_VNODE && fp->f_vnode != NULL &&
		    fp->f_vnode->v_mount != dvp->v_mount &&
		    (((cnp->cn_flags & ISLASTCN) == 0 &&
		    fp->f_vnode->v_type == VDIR) || (follow &&
		    cnp->cn_nameiop == LOOKUP))) {
			fvp = fp->f_vnode;
			vref(fvp);
			VOP_UNLOCK(dvp);
			fdrop(fp, td);
			vn_lock(fvp, cnp->cn_lkflags | LK_RETRY);
			vn_lock(dvp, LK_RETRY | LK_EXCLUSIVE);
			if (VN_IS_DOOMED(fvp) || VN_IS_DOOMED(dvp)) {
				vput(fvp);
				return (ENOENT);
			}
			*ap->a_vpp = fvp;
			return (0);
		}
		arg.ftype = follow ? Ffollow : Fdesc;
		arg.fd_fd = n;
		arg.ix = FD_DESC + n;
		arg.fp = fp;
	} else
		return (ENOTDIR);
alloc:
	error = vn_vget_ino_gen(dvp, fdesc_get_ino_alloc, &arg, LK_EXCLUSIVE,
	    &fvp);
	if (arg.fp != NULL && !arg.fdropped) {
		VOP_UNLOCK(dvp);
		fdrop(arg.fp, td);
		vn_lock(dvp, LK_RETRY | LK_EXCLUSIVE);
		if (error == 0 && VN_IS_DOOMED(dvp))
			error = ENOENT;
	}
	if (error != 0)
		return (error);
	*ap->a_vpp = fvp;
	return (0);
}

/*
 * vp is the current namei directory
 * ndp is the name to locate in that directory...
 */
static int
fdesc_lookup(struct vop_lookup_args *ap)
{
	struct vnode **vpp = ap->a_vpp;
	struct vnode *dvp = ap->a_dvp;
	struct componentname *cnp = ap->a_cnp;
	char *pname = cnp->cn_nameptr;
	struct thread *td = curthread;
	struct file *fp;
	struct fdesc_get_ino_args arg;
	int nlen = cnp->cn_namelen;
	u_int fd, fd1;
	int error;
	struct vnode *fvp;

	if ((cnp->cn_flags & ISLASTCN) &&
	    (cnp->cn_nameiop == DELETE || cnp->cn_nameiop == RENAME)) {
		error = EROFS;
		goto bad;
	}

	if (cnp->cn_namelen == 1 && *pname == '.') {
		*vpp = dvp;
		VREF(dvp);
		return (0);
	}

	if ((VFSTOFDESC(dvp->v_mount)->flags & FMNT_SIXPID) != 0)
		return (fdesc_pid_lookup(ap));

	if (VTOFDESC(dvp)->fd_type != Froot) {
		error = ENOTDIR;
		goto bad;
	}

	fd = 0;
	/* the only time a leading 0 is acceptable is if it's "0" */
	if (*pname == '0' && nlen != 1) {
		error = ENOENT;
		goto bad;
	}
	while (nlen--) {
		if (*pname < '0' || *pname > '9') {
			error = ENOENT;
			goto bad;
		}
		fd1 = 10 * fd + *pname++ - '0';
		if (fd1 < fd) {
			error = ENOENT;
			goto bad;
		}
		fd = fd1;
	}

	/*
	 * No rights to check since 'fp' isn't actually used.
	 */
	if ((error = fget(td, fd, &cap_no_rights, &fp)) != 0)
		goto bad;

	/*
	 * Linux treats these entries as magic links.  A path continuing through
	 * one walks the open directory, and following one to a file or directory
	 * opens that vnode afresh rather than sharing the descriptor's offset.
	 * The vnode's own access checks then apply.
	 */
	if ((VFSTOFDESC(dvp->v_mount)->flags & FMNT_LINRDLNKF) != 0 &&
	    fp->f_type == DTYPE_VNODE && fp->f_vnode != NULL &&
	    fp->f_vnode->v_mount != dvp->v_mount &&
	    (((cnp->cn_flags & ISLASTCN) == 0 && fp->f_vnode->v_type == VDIR) ||
	    ((cnp->cn_flags & ISLASTCN) != 0 && (cnp->cn_flags & FOLLOW) != 0 &&
	    cnp->cn_nameiop == LOOKUP && (fp->f_vnode->v_type == VDIR ||
	    fp->f_vnode->v_type == VREG)))) {
		fvp = fp->f_vnode;
		vref(fvp);
		VOP_UNLOCK(dvp);
		fdrop(fp, td);
		vn_lock(fvp, cnp->cn_lkflags | LK_RETRY);
		vn_lock(dvp, LK_RETRY | LK_EXCLUSIVE);
		if (VN_IS_DOOMED(fvp) || VN_IS_DOOMED(dvp)) {
			vput(fvp);
			error = ENOENT;
			goto bad;
		}
		*vpp = fvp;
		return (0);
	}

	/*
	 * Make sure we do not deadlock looking up the dvp itself.
	 *
	 * Unlock our root node (dvp) when doing this, since we might
	 * deadlock since the vnode might be locked by another thread
	 * and the root vnode lock will be obtained afterwards (in case
	 * we're looking up the fd of the root vnode), which will be the
	 * opposite lock order.
	 */
	arg.ftype = Fdesc;
	arg.fd_fd = fd;
	arg.ix = FD_DESC + fd;
	arg.pid = 0;
	arg.fp = fp;
	arg.td = td;
	arg.fdropped = false;
	error = vn_vget_ino_gen(dvp, fdesc_get_ino_alloc, &arg,
	    LK_EXCLUSIVE, &fvp);

	if (!arg.fdropped) {
		/*
		 * In case we're holding the last reference to the file, the dvp
		 * will be re-acquired.
		 */
		VOP_UNLOCK(dvp);
		fdrop(fp, td);

		vn_lock(dvp, LK_RETRY | LK_EXCLUSIVE);
		fvp = dvp;
		if (error == 0 && VN_IS_DOOMED(dvp))
			error = ENOENT;
	}

	if (error)
		goto bad;
	*vpp = fvp;
	return (0);

bad:
	*vpp = NULL;
	return (error);
}

static int
fdesc_open(struct vop_open_args *ap)
{
	struct vnode *vp = ap->a_vp;

	if (VTOFDESC(vp)->fd_type == Froot || VTOFDESC(vp)->fd_type == Fpid)
		return (0);
	if (VTOFDESC(vp)->fd_type == Finfo)
		return ((ap->a_mode & FWRITE) != 0 ? EACCES : 0);
	if (VTOFDESC(vp)->fd_pid != 0)
		return (ENXIO);

	/*
	 * XXX Kludge: set td->td_proc->p_dupfd to contain the value of the file
	 * descriptor being sought for duplication. The error return ensures
	 * that the vnode for this device will be released by vn_open. Open
	 * will detect this special error and take the actions in dupfdopen.
	 * Other callers of vn_open or VOP_OPEN will simply report the
	 * error.
	 */
	ap->a_td->td_dupfd = VTOFDESC(vp)->fd_fd;	/* XXX */
	return (ENODEV);
}

static int
fdesc_pathconf(struct vop_pathconf_args *ap)
{
	struct vnode *vp = ap->a_vp;
	int error;

	switch (ap->a_name) {
	case _PC_NAME_MAX:
		*ap->a_retval = NAME_MAX;
		return (0);
	case _PC_LINK_MAX:
		if (VTOFDESC(vp)->fd_type == Froot ||
		    VTOFDESC(vp)->fd_type == Fpid)
			*ap->a_retval = 2;
		else
			*ap->a_retval = 1;
		return (0);
	default:
		if (VTOFDESC(vp)->fd_type == Froot || VTOFDESC(vp)->fd_pid != 0)
			return (vop_stdpathconf(ap));
		vref(vp);
		VOP_UNLOCK(vp);
		error = kern_fpathconf(curthread, VTOFDESC(vp)->fd_fd,
		    ap->a_name, ap->a_retval);
		vn_lock(vp, LK_SHARED | LK_RETRY);
		vunref(vp);
		return (error);
	}
}

/*
 * What stat(2) reports through a /proc/<pid>/fd link: the open file, with the
 * inode the link's text and /proc/net name.
 */
static int
fdesc_pid_getattr(struct vnode *vp, struct vattr *vap)
{
	struct thread *td = curthread;
	struct file *fp;
	struct stat sb;
	pid_t pid;
	int error, fd, lockflags;

	pid = VTOFDESC(vp)->fd_pid;
	fd = VTOFDESC(vp)->fd_fd;
	lockflags = VOP_ISLOCKED(vp);
	VOP_UNLOCK(vp);
	error = fdesc_pid_file(td, pid, fd, &fp);
	if (error == 0) {
		error = fo_stat(fp, &sb, td->td_ucred);
		if (error == 0 && (fp->f_type == DTYPE_SOCKET ||
		    fp->f_type == DTYPE_PIPE))
			sb.st_ino = hash32_buf(&fp->f_data, sizeof(fp->f_data),
			    HASHINIT);
		fdrop(fp, td);
	}
	vn_lock(vp, lockflags | LK_RETRY);
	if (error != 0)
		return (error);
	if (VN_IS_DOOMED(vp))
		return (ENOENT);
	vap->va_type = (sb.st_mode & S_IFMT) != 0 ? IFTOVT(sb.st_mode) : VNON;
	vap->va_mode = sb.st_mode & ALLPERMS;
	vap->va_fileid = sb.st_ino;
	vap->va_uid = sb.st_uid;
	vap->va_gid = sb.st_gid;
	vap->va_nlink = 1;
	vap->va_size = 0;
	vap->va_rdev = NODEV;
	return (0);
}

/*
 * The Linux open flags of a descriptor, as /proc/<pid>/fdinfo prints them.
 */
static int
fdesc_linux_flags(struct file *fp)
{
	int flags;

	switch (fp->f_flag & (FREAD | FWRITE)) {
	case FWRITE:
		flags = 01;
		break;
	case FREAD | FWRITE:
		flags = 02;
		break;
	default:
		flags = 0;
		break;
	}
	if ((fp->f_flag & FAPPEND) != 0)
		flags |= 02000;
	if ((fp->f_flag & FNONBLOCK) != 0)
		flags |= 04000;
	if ((fp->f_flag & O_DIRECT) != 0)
		flags |= 040000;
	if (fp->f_type == DTYPE_VNODE && fp->f_vnode != NULL &&
	    fp->f_vnode->v_type == VDIR)
		flags |= 0200000;
	return (flags);
}

/*
 * A FMNT_FDINFO mount answers /proc/<pid>/fdinfo/<fd>: the position, open
 * flags and inode of the descriptor, then whatever the Linux ABI adds for the
 * descriptor types it owns.
 */
static int
fdesc_read(struct vop_read_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct thread *td = curthread;
	file_fdinfo_t *hook;
	struct file *fp;
	struct sbuf *sb;
	struct stat st;
	uint64_t ino;
	int error, lockflags;

	if (VTOFDESC(vp)->fd_type != Finfo)
		return (EOPNOTSUPP);
	lockflags = VOP_ISLOCKED(vp);
	VOP_UNLOCK(vp);
	sb = NULL;
	error = fdesc_pid_file(td, VTOFDESC(vp)->fd_pid, VTOFDESC(vp)->fd_fd,
	    &fp);
	if (error == 0) {
		ino = 0;
		if (fp->f_type == DTYPE_SOCKET || fp->f_type == DTYPE_PIPE)
			ino = hash32_buf(&fp->f_data, sizeof(fp->f_data),
			    HASHINIT);
		else if (fo_stat(fp, &st, td->td_ucred) == 0)
			ino = st.st_ino;
		sb = sbuf_new_auto();
		sbuf_printf(sb, "pos:\t%jd\nflags:\t0%o\nmnt_id:\t%d\n"
		    "ino:\t%ju\n", (intmax_t)foffset_get(fp),
		    fdesc_linux_flags(fp), 0, (uintmax_t)ino);
		hook = file_fdinfo_hook;
		if (hook != NULL)
			hook(fp, sb);
		fdrop(fp, td);
		error = sbuf_finish(sb);
	}
	vn_lock(vp, lockflags | LK_RETRY);
	if (error == 0 && VN_IS_DOOMED(vp))
		error = ENOENT;
	if (error == 0)
		error = uiomove_frombuf(sbuf_data(sb), sbuf_len(sb),
		    ap->a_uio);
	if (sb != NULL)
		sbuf_delete(sb);
	return (error);
}

static int
fdesc_getattr(struct vop_getattr_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct vattr *vap = ap->a_vap;
	struct timeval boottime;

	getboottime(&boottime);
	vap->va_mode = S_IRUSR|S_IXUSR|S_IRGRP|S_IXGRP|S_IROTH|S_IXOTH;
	vap->va_fileid = VTOFDESC(vp)->fd_ix;
	vap->va_uid = 0;
	vap->va_gid = 0;
	vap->va_blocksize = DEV_BSIZE;
	vap->va_atime.tv_sec = boottime.tv_sec;
	vap->va_atime.tv_nsec = 0;
	vap->va_mtime = vap->va_atime;
	vap->va_ctime = vap->va_mtime;
	vap->va_gen = 0;
	vap->va_flags = 0;
	vap->va_bytes = 0;
	vap->va_filerev = 0;

	switch (VTOFDESC(vp)->fd_type) {
	case Ffollow:
		return (fdesc_pid_getattr(vp, vap));

	case Fpid:
	case Froot:
		vap->va_type = VDIR;
		vap->va_nlink = 2;
		vap->va_size = DEV_BSIZE;
		vap->va_rdev = NODEV;
		break;

	case Finfo:
		vap->va_type = VREG;
		vap->va_mode = S_IRUSR | S_IRGRP | S_IROTH;
		vap->va_nlink = 1;
		vap->va_size = 0;
		vap->va_rdev = NODEV;
		break;

	case Fdesc:
		vap->va_type = (VFSTOFDESC(vp->v_mount)->flags &
		    (FMNT_RDLNKF | FMNT_LINRDLNKF)) == 0 ? VCHR : VLNK;
		vap->va_nlink = 1;
		vap->va_size = 0;
		vap->va_rdev = makedev(0, vap->va_fileid);
		break;

	default:
		panic("fdesc_getattr");
		break;
	}

	return (0);
}

static int
fdesc_setattr(struct vop_setattr_args *ap)
{
	struct vattr *vap = ap->a_vap;
	struct vnode *vp;
	struct mount *mp;
	struct file *fp;
	struct thread *td = curthread;
	cap_rights_t rights;
	unsigned fd;
	int error;

	/*
	 * Can't mess with the root vnode
	 */
	if (VTOFDESC(ap->a_vp)->fd_type == Froot ||
	    VTOFDESC(ap->a_vp)->fd_pid != 0)
		return (EACCES);

	fd = VTOFDESC(ap->a_vp)->fd_fd;

	/*
	 * Allow setattr where there is an underlying vnode.
	 * For O_PATH descriptors, disallow truncate.
	 */
	if (vap->va_size != VNOVAL) {
		error = getvnode(td, fd,
		    cap_rights_init_one(&rights, CAP_EXTATTR_SET), &fp);
	} else {
		error = getvnode_path(td, fd,
		    cap_rights_init_one(&rights, CAP_EXTATTR_SET), NULL, &fp);
	}
	if (error) {
		/*
		 * getvnode() returns EINVAL if the file descriptor is not
		 * backed by a vnode.  Silently drop all changes except
		 * chflags(2) in this case.
		 */
		if (error == EINVAL) {
			if (vap->va_flags != VNOVAL)
				error = EOPNOTSUPP;
			else
				error = 0;
		}
		return (error);
	}
	vp = fp->f_vnode;
	if ((error = vn_start_write(vp, &mp, V_WAIT | V_PCATCH)) == 0) {
		vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
		error = VOP_SETATTR(vp, ap->a_vap, ap->a_cred);
		VOP_UNLOCK(vp);
		vn_finished_write(mp);
	}
	fdrop(fp, td);
	return (error);
}

#define UIO_MX _GENERIC_DIRLEN(10) /* number of symbols in INT_MAX printout */

static int
fdesc_readdir(struct vop_readdir_args *ap)
{
	struct fdescmount *fmp;
	struct uio *uio = ap->a_uio;
	struct filedesc *fdp;
	struct dirent d;
	struct dirent *dp = &d;
	struct filedesc *held;
	struct proc *p;
	bool pidroot;
	int error, i, off, fcnt, nfiles;

	if (VTOFDESC(ap->a_vp)->fd_type != Froot &&
	    VTOFDESC(ap->a_vp)->fd_type != Fpid)
		panic("fdesc_readdir: not dir");

	fmp = VFSTOFDESC(ap->a_vp->v_mount);
	if (ap->a_ncookies != NULL)
		*ap->a_ncookies = 0;
	if (ap->a_eofflag != NULL)
		*ap->a_eofflag = 0;

	off = (int)uio->uio_offset;
	if (off != uio->uio_offset || off < 0 || (u_int)off % UIO_MX != 0 ||
	    uio->uio_resid < UIO_MX)
		return (EINVAL);
	i = (u_int)off / UIO_MX;
	fdp = uio->uio_td->td_proc->p_fd;
	held = NULL;
	pidroot = (fmp->flags & FMNT_SIXPID) != 0 &&
	    VTOFDESC(ap->a_vp)->fd_type == Froot;
	if (VTOFDESC(ap->a_vp)->fd_type == Fpid) {
		error = pget(VTOFDESC(ap->a_vp)->fd_pid,
		    PGET_HOLD | PGET_CANDEBUG | PGET_NOTWEXIT, &p);
		if (error != 0)
			return (ENOENT);
		PROC_LOCK(p);
		held = fdhold(p);
		PROC_UNLOCK(p);
		PRELE(p);
		if (held == NULL)
			return (ENOENT);
		fdp = held;
	}
	error = 0;

	fcnt = i - 2;		/* The first two nodes are `.' and `..' */

	FILEDESC_SLOCK(fdp);
	while (uio->uio_resid >= UIO_MX) {
		nfiles = pidroot || refcount_load(&fdp->fd_refcnt) == 0 ? 0 :
		    fdp->fd_nfiles;
		if (i >= nfiles + 2) {
			if (ap->a_eofflag != NULL)
				*ap->a_eofflag = 1;
			break;
		}
		bzero((caddr_t)dp, UIO_MX);
		switch (i) {
		case 0:	/* `.' */
		case 1: /* `..' */
			dp->d_fileno = i + FD_ROOT;
			dp->d_namlen = i + 1;
			dp->d_reclen = UIO_MX;
			bcopy("..", dp->d_name, dp->d_namlen);
			dp->d_type = DT_DIR;
			dirent_terminate(dp);
			break;
		default:
			if (fdp->fd_ofiles[fcnt].fde_file == NULL)
				break;
			dp->d_namlen = sprintf(dp->d_name, "%d", fcnt);
			dp->d_reclen = UIO_MX;
			if ((fmp->flags & FMNT_FDINFO) != 0)
				dp->d_type = DT_REG;
			else
				dp->d_type = (fmp->flags & (FMNT_RDLNKF |
				    FMNT_LINRDLNKF)) == 0 ? DT_CHR : DT_LNK;
			dp->d_fileno = i + FD_DESC;
			dirent_terminate(dp);
			break;
		}
		/* NOTE: d_off is the offset of the *next* entry. */
		dp->d_off = UIO_MX * (i + 1);
		if (dp->d_namlen != 0) {
			/*
			 * And ship to userland
			 */
			FILEDESC_SUNLOCK(fdp);
			error = uiomove(dp, UIO_MX, uio);
			if (error)
				goto done;
			FILEDESC_SLOCK(fdp);
		}
		i++;
		fcnt++;
	}
	FILEDESC_SUNLOCK(fdp);

done:
	if (held != NULL)
		fddrop(held);
	uio->uio_offset = i * UIO_MX;
	return (error);
}

static int
fdesc_reclaim(struct vop_reclaim_args *ap)
{
	struct vnode *vp;
	struct fdescnode *fd;

 	vp = ap->a_vp;
 	fd = VTOFDESC(vp);
	fdesc_remove_entry(fd);
	free(vp->v_data, M_TEMP);
	vp->v_data = NULL;
	return (0);
}

static int
fdesc_readlink(struct vop_readlink_args *va)
{
	struct vnode *vp, *vn;
	struct thread *td;
	struct uio *uio;
	struct file *fp;
	char *freepath, *fullpath;
	char typedname[32];
	size_t pathlen;
	int lockflags, fd_fd;
	int error;
	pid_t pid;

	freepath = NULL;
	vn = va->a_vp;
	if (VTOFDESC(vn)->fd_type != Fdesc && VTOFDESC(vn)->fd_type != Ffollow)
		panic("fdesc_readlink: not fdescfs link");
	pid = VTOFDESC(vn)->fd_pid;
	fd_fd = ((struct fdescnode *)vn->v_data)->fd_fd;
	lockflags = VOP_ISLOCKED(vn);
	VOP_UNLOCK(vn);

	td = curthread;
	if (pid != 0)
		error = fdesc_pid_file(td, pid, fd_fd, &fp);
	else
		error = fget_cap(td, fd_fd, &cap_no_rights, NULL, &fp, NULL);
	if (error != 0)
		goto out;

	switch (fp->f_type) {
	case DTYPE_VNODE:
		vp = fp->f_vnode;
		error = vn_fullpath(vp, &fullpath, &freepath);
		if (error == 0) {
			struct pwd *pwd;
			char *alt, *altfree;
			size_t altlen;

			pwd = pwd_hold(td);
			altfree = NULL;
			if (pwd->pwd_adir != pwd->pwd_rdir &&
			    vn_fullpath_global(pwd->pwd_adir, &alt,
			    &altfree) == 0) {
				altlen = strlen(alt);
				if (altlen > 1 &&
				    strncmp(fullpath, alt, altlen) == 0 &&
				    fullpath[altlen] == '/')
					fullpath += altlen;
			}
			pwd_drop(pwd);
			free(altfree, M_TEMP);
		}
		break;
	case DTYPE_PIPE:
	case DTYPE_SOCKET:
		snprintf(typedname, sizeof(typedname), "%s:[%u]",
		    fp->f_type == DTYPE_PIPE ? "pipe" : "socket",
		    hash32_buf(&fp->f_data, sizeof(fp->f_data), HASHINIT));
		fullpath = typedname;
		break;
	default:
		fullpath = "anon_inode:[unknown]";
		break;
	}
	if (error == 0) {
		uio = va->a_uio;
		pathlen = strlen(fullpath);
		error = uiomove(fullpath, pathlen, uio);
	}
	if (freepath != NULL)
		free(freepath, M_TEMP);
	fdrop(fp, td);

out:
	vn_lock(vn, lockflags | LK_RETRY);
	return (error);
}
