/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 The SIX Authors
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * Linux namespaces on a kernel with one global mount table and one pid space.
 *
 * A mount namespace is a chroot plus the set of mounts made inside it: every
 * mount goes under a path only the namespace can reach, and the namespace
 * unmounts them when its last member is gone.  A user namespace keeps the
 * id maps and translates ids at the system call boundary; no credential
 * changes, so a process keeps exactly the rights of its real uid.  The pid,
 * network, UTS, IPC, cgroup and time flags are accepted without isolation.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/fcntl.h>
#include <sys/filedesc.h>
#include <sys/kernel.h>
#include <sys/limits.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/namei.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/refcount.h>
#include <sys/sbuf.h>
#include <sys/stat.h>
#include <sys/sx.h>
#include <sys/syscallsubr.h>
#include <sys/sysent.h>
#include <sys/taskqueue.h>
#include <sys/ucred.h>
#include <sys/vnode.h>

#ifdef COMPAT_LINUX32
#include <machine/../linux32/linux.h>
#include <machine/../linux32/linux32_proto.h>
#else
#include <machine/../linux/linux.h>
#include <machine/../linux/linux_proto.h>
#include <machine/../linux/linux_syscall.h>
#endif
#include <compat/linux/linux_emul.h>
#include <compat/linux/linux_file.h>
#include <compat/linux/linux_fork.h>
#include <compat/linux/linux_mib.h>

#define	LINUX_NS_MAX_EXTENTS	5
#define	LINUX_NS_OVERFLOW_ID	65534
#define	LINUX_MNT_DETACH_FLAG	0x00000002
#define	LINUX_MNT_EXPIRE_FLAG	0x00000004
#define	LINUX_UMOUNT_NOFOLLOW	0x00000008
#define	LINUX_NS_FLAGS							\
	(LINUX_CLONE_NEWNS | LINUX_CLONE_NEWCGROUP | LINUX_CLONE_NEWUTS | \
	LINUX_CLONE_NEWIPC | LINUX_CLONE_NEWUSER | LINUX_CLONE_NEWPID |	\
	LINUX_CLONE_NEWNET | LINUX_CLONE_NEWTIME)

MALLOC_DEFINE(M_LINUX_NS, "linux_ns", "Linux namespace emulation");

struct linux_ns_extent {
	uint32_t	inner;
	uint32_t	outer;
	uint32_t	count;
};

struct linux_ns_mount {
	fsid_t			lnm_fsid;
	SLIST_ENTRY(linux_ns_mount) lnm_link;
};

struct linux_ns {
	u_int		ln_refs;
	struct mtx	ln_lock;
	bool		ln_user;
	u_int		ln_nuid;
	u_int		ln_ngid;
	struct linux_ns_extent ln_uid[LINUX_NS_MAX_EXTENTS];
	struct linux_ns_extent ln_gid[LINUX_NS_MAX_EXTENTS];
	SLIST_HEAD(, linux_ns_mount) ln_mounts;
	struct task	ln_task;
	char		ln_oldroot[MNAMELEN];
};

static void
linux_ns_reap(void *arg, int pending __unused)
{
	struct linux_ns *ns;
	struct linux_ns_mount *m;
	struct mount *mp;

	ns = arg;
	while ((m = SLIST_FIRST(&ns->ln_mounts)) != NULL) {
		SLIST_REMOVE_HEAD(&ns->ln_mounts, lnm_link);
		mp = vfs_getvfs(&m->lnm_fsid);
		if (mp != NULL)
			(void)dounmount(mp, MNT_FORCE, curthread);
		free(m, M_LINUX_NS);
	}
	mtx_destroy(&ns->ln_lock);
	free(ns, M_LINUX_NS);
}

static void
linux_ns_drop(struct linux_ns *ns)
{

	if (ns != NULL && refcount_release(&ns->ln_refs))
		taskqueue_enqueue(taskqueue_thread, &ns->ln_task);
}

static struct linux_ns *
linux_ns_alloc(struct linux_ns *parent, int flags)
{
	struct linux_ns *ns;

	ns = malloc(sizeof(*ns), M_LINUX_NS, M_WAITOK | M_ZERO);
	refcount_init(&ns->ln_refs, 1);
	mtx_init(&ns->ln_lock, "linux ns", NULL, MTX_DEF);
	SLIST_INIT(&ns->ln_mounts);
	TASK_INIT(&ns->ln_task, 0, linux_ns_reap, ns);
	if (parent != NULL) {
		ns->ln_user = parent->ln_user;
		ns->ln_nuid = parent->ln_nuid;
		ns->ln_ngid = parent->ln_ngid;
		memcpy(ns->ln_uid, parent->ln_uid, sizeof(ns->ln_uid));
		memcpy(ns->ln_gid, parent->ln_gid, sizeof(ns->ln_gid));
	}
	if ((flags & LINUX_CLONE_NEWUSER) != 0) {
		ns->ln_user = true;
		ns->ln_nuid = 0;
		ns->ln_ngid = 0;
	}
	return (ns);
}

static struct linux_ns *
linux_ns_of(struct proc *p)
{
	struct linux_pemuldata *pem;

	pem = pem_find(p);
	return (pem != NULL ? pem->pem_ns : NULL);
}

void
linux_ns_inherit(struct linux_pemuldata *parent, struct linux_pemuldata *child)
{

	if (parent != NULL && parent->pem_ns != NULL) {
		refcount_acquire(&parent->pem_ns->ln_refs);
		child->pem_ns = parent->pem_ns;
	}
}

void
linux_ns_release(struct linux_pemuldata *pem)
{

	linux_ns_drop(pem->pem_ns);
	pem->pem_ns = NULL;
}

int
linux_ns_unshare_proc(struct proc *p, int flags)
{
	struct linux_pemuldata *pem;
	struct linux_ns *ns;

	if ((flags & LINUX_NS_FLAGS) == 0)
		return (0);
	pem = pem_find(p);
	if (pem == NULL)
		return (EINVAL);
	ns = linux_ns_alloc(pem->pem_ns, flags);
	LINUX_PEM_XLOCK(pem);
	linux_ns_drop(pem->pem_ns);
	pem->pem_ns = ns;
	LINUX_PEM_XUNLOCK(pem);
	return (0);
}

int
linux_unshare(struct thread *td, struct linux_unshare_args *args __unused)
{

	return (linux_ns_unshare_proc(td->td_proc, (int)td->td_sa.args[0]));
}

int
linux_setns(struct thread *td __unused, struct linux_setns_args *args __unused)
{

	return (EINVAL);
}

static uint32_t
linux_ns_to_inner(const struct linux_ns_extent *e, u_int n, uint32_t outer)
{
	u_int i;

	for (i = 0; i < n; i++)
		if (outer >= e[i].outer && outer - e[i].outer < e[i].count)
			return (e[i].inner + (outer - e[i].outer));
	return (LINUX_NS_OVERFLOW_ID);
}

static bool
linux_ns_to_outer(const struct linux_ns_extent *e, u_int n, uint32_t inner,
    uint32_t *outer)
{
	u_int i;

	for (i = 0; i < n; i++)
		if (inner >= e[i].inner && inner - e[i].inner < e[i].count) {
			*outer = e[i].outer + (inner - e[i].inner);
			return (true);
		}
	return (false);
}

uint32_t
linux_ns_uid(uint32_t outer)
{
	struct linux_ns *ns;

	ns = linux_ns_of(curproc);
	if (ns == NULL || !ns->ln_user)
		return (outer);
	return (linux_ns_to_inner(ns->ln_uid, ns->ln_nuid, outer));
}

uint32_t
linux_ns_gid(uint32_t outer)
{
	struct linux_ns *ns;

	ns = linux_ns_of(curproc);
	if (ns == NULL || !ns->ln_user)
		return (outer);
	return (linux_ns_to_inner(ns->ln_gid, ns->ln_ngid, outer));
}

uint32_t
linux_ns_id(struct proc *p)
{
	struct linux_ns *ns;

	ns = linux_ns_of(p);
	if (ns == NULL)
		return (4026531835u);
	return (4026531835u + (uint32_t)(((uintptr_t)ns >> 4) & 0xfffffff));
}

void
linux_ns_map_show(struct proc *p, struct sbuf *sb, bool gid)
{
	const struct linux_ns_extent *e;
	struct linux_ns *ns;
	u_int i, n;

	ns = linux_ns_of(p);
	if (ns == NULL || !ns->ln_user) {
		sbuf_printf(sb, "%10u %10u %10u\n", 0, 0, UINT_MAX);
		return;
	}
	e = gid ? ns->ln_gid : ns->ln_uid;
	n = gid ? ns->ln_ngid : ns->ln_nuid;
	for (i = 0; i < n; i++)
		sbuf_printf(sb, "%10u %10u %10u\n", e[i].inner, e[i].outer,
		    e[i].count);
}

int
linux_ns_map_write(struct thread *td, struct proc *p, char *text, bool gid)
{
	struct linux_ns_extent e[LINUX_NS_MAX_EXTENTS];
	struct linux_ns *ns;
	char *cursor, *end;
	uint32_t own;
	u_int n;

	ns = linux_ns_of(p);
	if (ns == NULL || !ns->ln_user)
		return (EPERM);
	own = gid ? td->td_ucred->cr_rgid : td->td_ucred->cr_ruid;
	cursor = text;
	for (n = 0; *cursor != '\0'; n++) {
		if (n == LINUX_NS_MAX_EXTENTS)
			return (EINVAL);
		e[n].inner = strtoul(cursor, &end, 10);
		if (end == cursor)
			return (EINVAL);
		cursor = end;
		e[n].outer = strtoul(cursor, &end, 10);
		if (end == cursor)
			return (EINVAL);
		cursor = end;
		e[n].count = strtoul(cursor, &end, 10);
		if (end == cursor || e[n].count == 0)
			return (EINVAL);
		cursor = end;
		while (*cursor == '\n' || *cursor == ' ')
			cursor++;
		if (td->td_ucred->cr_uid != 0 &&
		    (e[n].outer != own || e[n].count != 1))
			return (EPERM);
	}
	if (n == 0)
		return (EINVAL);
	mtx_lock(&ns->ln_lock);
	if (gid) {
		memcpy(ns->ln_gid, e, sizeof(e[0]) * n);
		ns->ln_ngid = n;
	} else {
		memcpy(ns->ln_uid, e, sizeof(e[0]) * n);
		ns->ln_nuid = n;
	}
	mtx_unlock(&ns->ln_lock);
	return (0);
}

static struct ucred *
linux_ns_cred_enter(struct thread *td)
{
	struct ucred *cred, *saved;

	saved = td->td_ucred;
	cred = crget();
	crcopy(cred, saved);
	cred->cr_uid = cred->cr_ruid = cred->cr_svuid = 0;
	cred->cr_gid = cred->cr_rgid = cred->cr_svgid = 0;
	td->td_ucred = cred;
	return (saved);
}

static void
linux_ns_cred_exit(struct thread *td, struct ucred *saved)
{
	struct ucred *cred;

	cred = td->td_ucred;
	td->td_ucred = saved;
	crfree(cred);
}

static bool
linux_ns_owns(struct linux_ns *ns, struct mount *mp)
{
	struct linux_ns_mount *m;
	bool found;

	found = false;
	mtx_lock(&ns->ln_lock);
	SLIST_FOREACH(m, &ns->ln_mounts, lnm_link)
		if (fsidcmp(&m->lnm_fsid, &mp->mnt_stat.f_fsid) == 0) {
			found = true;
			break;
		}
	mtx_unlock(&ns->ln_lock);
	return (found);
}

static int
linux_ns_target_check(struct thread *td, struct linux_ns *ns, const char *path)
{
	struct nameidata nd;
	int error;

	NDINIT(&nd, LOOKUP, FOLLOW | LOCKLEAF, UIO_SYSSPACE, path);
	error = namei(&nd);
	if (error != 0)
		return (error);
	NDFREE_PNBUF(&nd);
	error = 0;
	if (!linux_ns_owns(ns, nd.ni_vp->v_mount))
		error = VOP_ACCESS(nd.ni_vp, VWRITE, td->td_ucred, td);
	vput(nd.ni_vp);
	return (error);
}

static void
linux_ns_record(struct thread *td __unused, struct linux_ns *ns,
    const char *path)
{
	struct linux_ns_mount *m;
	struct nameidata nd;

	NDINIT(&nd, LOOKUP, FOLLOW, UIO_SYSSPACE, path);
	if (namei(&nd) != 0)
		return;
	NDFREE_PNBUF(&nd);
	m = malloc(sizeof(*m), M_LINUX_NS, M_WAITOK);
	m->lnm_fsid = nd.ni_vp->v_mount->mnt_stat.f_fsid;
	vrele(nd.ni_vp);
	mtx_lock(&ns->ln_lock);
	SLIST_INSERT_HEAD(&ns->ln_mounts, m, lnm_link);
	mtx_unlock(&ns->ln_lock);
}

static int
linux_ns_mount_one(struct thread *td, struct linux_ns *ns, const char *fstype,
    const char *from, const char *to, struct mntarg *ma, uint64_t fsflags)
{
	struct ucred *saved;
	int error;

	ma = mount_arg(ma, "fstype", fstype, -1);
	ma = mount_arg(ma, "fspath", to, -1);
	ma = mount_arg(ma, "from", from, -1);
	saved = linux_ns_cred_enter(td);
	error = kernel_mount(ma, fsflags | MNT_NOSUID);
	linux_ns_cred_exit(td, saved);
	if (error == 0)
		linux_ns_record(td, ns, to);
	return (error);
}

static int
linux_ns_vnode(const char *path, struct vnode **vpp)
{
	struct nameidata nd;
	int error;

	NDINIT(&nd, LOOKUP, FOLLOW, UIO_SYSSPACE, path);
	error = namei(&nd);
	if (error != 0)
		return (error);
	NDFREE_PNBUF(&nd);
	*vpp = nd.ni_vp;
	return (0);
}

struct linux_ns_child {
	TAILQ_ENTRY(linux_ns_child) lnc_link;
	char	lnc_path[MNAMELEN];
	bool	lnc_fdesc;
};
TAILQ_HEAD(linux_ns_children, linux_ns_child);

static void
linux_ns_collect(struct linux_ns_children *list, const char *prefix,
    const char *skip)
{
	struct linux_ns_child *c;
	struct mount *mp;
	size_t plen, slen;
	const char *on;
	u_int count, i;

	plen = strlen(prefix);
	if (plen == 1)
		plen = 0;
	slen = skip != NULL ? strlen(skip) : 0;
	mtx_lock(&mountlist_mtx);
	count = 0;
	TAILQ_FOREACH(mp, &mountlist, mnt_list)
		count++;
	mtx_unlock(&mountlist_mtx);
	for (i = 0; i < count + 8; i++) {
		c = malloc(sizeof(*c), M_LINUX_NS, M_WAITOK | M_ZERO);
		TAILQ_INSERT_TAIL(list, c, lnc_link);
	}
	c = TAILQ_FIRST(list);
	mtx_lock(&mountlist_mtx);
	TAILQ_FOREACH(mp, &mountlist, mnt_list) {
		on = mp->mnt_stat.f_mntonname;
		if (strncmp(on, prefix, plen) != 0 || on[plen] != '/' ||
		    on[plen + 1] == '\0')
			continue;
		if (skip != NULL && strncmp(on, skip, slen) == 0 &&
		    (on[slen] == '\0' || on[slen] == '/'))
			continue;
		if (c == NULL)
			break;
		strlcpy(c->lnc_path, on, sizeof(c->lnc_path));
		c->lnc_fdesc = strcmp(mp->mnt_stat.f_fstypename, "fdescfs") == 0;
		c = TAILQ_NEXT(c, lnc_link);
	}
	mtx_unlock(&mountlist_mtx);
}

static void
linux_ns_children_free(struct linux_ns_children *list)
{
	struct linux_ns_child *c;

	while ((c = TAILQ_FIRST(list)) != NULL) {
		TAILQ_REMOVE(list, c, lnc_link);
		free(c, M_LINUX_NS);
	}
}

static int
linux_ns_bind(struct thread *td, struct linux_ns *ns, const char *from,
    const char *to, bool recursive, uint64_t fsflags)
{
	struct linux_ns_children list;
	struct linux_ns_child *c;
	struct vnode *fromvp, *tovp, *altvp;
	struct pwd *pwd;
	char *global, *fbuf, *alt, *abuf, *toglobal, *tobuf, *cfrom, *cto;
	size_t glen, alen;
	int error;

	error = linux_ns_vnode(from, &fromvp);
	if (error != 0)
		return (error);
	error = linux_ns_vnode(to, &tovp);
	if (error != 0) {
		vrele(fromvp);
		return (error);
	}
	if (fromvp == tovp) {
		vrele(fromvp);
		vrele(tovp);
		return (0);
	}
	global = alt = toglobal = NULL;
	fbuf = abuf = tobuf = NULL;
	if (recursive) {
		error = vn_fullpath_global(fromvp, &global, &fbuf);
		if (error == 0)
			error = vn_fullpath_global(tovp, &toglobal, &tobuf);
		if (error == 0) {
			pwd = pwd_hold(td);
			altvp = pwd->pwd_adir;
			error = vn_fullpath_global(altvp, &alt, &abuf);
			pwd_drop(pwd);
		}
	}
	vrele(fromvp);
	vrele(tovp);
	if (error != 0)
		goto out;
	error = linux_ns_mount_one(td, ns, "nullfs", from, to, NULL, fsflags);
	if (error != 0 || !recursive)
		goto out;
	TAILQ_INIT(&list);
	linux_ns_collect(&list, global, toglobal);
	glen = strlen(global);
	if (glen == 1)
		glen = 0;
	alen = strlen(alt);
	if (alen == 1)
		alen = 0;
	cfrom = malloc(MNAMELEN, M_TEMP, M_WAITOK);
	cto = malloc(MNAMELEN, M_TEMP, M_WAITOK);
	TAILQ_FOREACH(c, &list, lnc_link) {
		if (c->lnc_path[0] == '\0')
			break;
		if (strncmp(c->lnc_path, alt, alen) != 0 ||
		    c->lnc_path[alen] != '/')
			continue;
		strlcpy(cfrom, c->lnc_path + alen, MNAMELEN);
		snprintf(cto, MNAMELEN, "%s%s", to, c->lnc_path + glen);
		if (c->lnc_fdesc)
			(void)linux_ns_mount_one(td, ns, "fdescfs", "fdescfs",
			    cto, mount_arg(NULL, "linrdlnk", NULL, 0), 0);
		else
			(void)linux_ns_mount_one(td, ns, "nullfs", cfrom, cto,
			    NULL, fsflags);
	}
	free(cfrom, M_TEMP);
	free(cto, M_TEMP);
	linux_ns_children_free(&list);
out:
	free(fbuf, M_TEMP);
	free(abuf, M_TEMP);
	free(tobuf, M_TEMP);
	return (error);
}

static int
linux_ns_remount_bind(const char *path, uint64_t fsflags)
{
	struct vnode *vp;
	struct mount *mp;
	int error;

	error = linux_ns_vnode(path, &vp);
	if (error != 0)
		return (error);
	mp = vp->v_mount;
	if ((vp->v_vflag & VV_ROOT) != 0 || vp->v_type != VDIR) {
		MNT_ILOCK(mp);
		mp->mnt_flag &= ~(MNT_RDONLY | MNT_NOEXEC);
		mp->mnt_flag |= fsflags | MNT_NOSUID;
		mp->mnt_stat.f_flags = mp->mnt_flag & MNT_VISFLAGMASK;
		MNT_IUNLOCK(mp);
	}
	vrele(vp);
	return (0);
}

bool
linux_ns_active(struct thread *td)
{

	return (linux_ns_of(td->td_proc) != NULL);
}

int
linux_ns_mount(struct thread *td, const char *fstype, const char *from,
    const char *to, const char *data, uint32_t rwflag)
{
	struct linux_ns *ns;
	struct mntarg *ma;
	struct ucred *saved;
	uint64_t fsflags;
	char number[16], *copy, *cursor, *opt, *value;
	bool has_mode;
	int error;

	ns = linux_ns_of(td->td_proc);
	fsflags = 0;
	if ((rwflag & LINUX_MS_RDONLY) != 0)
		fsflags |= MNT_RDONLY;
	if ((rwflag & LINUX_MS_NOEXEC) != 0)
		fsflags |= MNT_NOEXEC;
	if ((rwflag & LINUX_MS_REMOUNT) != 0) {
		if ((rwflag & LINUX_MS_BIND) != 0 || fstype[0] == '\0')
			return (linux_ns_remount_bind(to, fsflags));
		saved = linux_ns_cred_enter(td);
		ma = mount_arg(NULL, "fstype", fstype, -1);
		ma = mount_arg(ma, "fspath", to, -1);
		error = kernel_mount(ma, fsflags | MNT_UPDATE | MNT_NOSUID);
		linux_ns_cred_exit(td, saved);
		return (error == EOPNOTSUPP ? 0 : error);
	}
	error = linux_ns_target_check(td, ns, to);
	if (error != 0)
		return (error);
	if ((rwflag & LINUX_MS_BIND) != 0)
		return (linux_ns_bind(td, ns, from, to,
		    (rwflag & LINUX_MS_REC) != 0, fsflags));
	if (strcmp(fstype, "devpts") == 0) {
		struct vnode *ptsvp;
		char *pts;

		if (linux_ns_vnode("/dev/pts", &ptsvp) == 0) {
			vrele(ptsvp);
			return (linux_ns_bind(td, ns, "/dev/pts", to, false, 0));
		}
		pts = malloc(MNAMELEN, M_TEMP, M_WAITOK);
		snprintf(pts, MNAMELEN, "%s/dev/pts", ns->ln_oldroot);
		error = linux_ns_bind(td, ns, pts, to, false, 0);
		free(pts, M_TEMP);
		return (error);
	}
	if (strcmp(fstype, "tmpfs") != 0 && strcmp(fstype, "linprocfs") != 0 &&
	    strcmp(fstype, "sysfs") != 0 && strcmp(fstype, "linsysfs") != 0 &&
	    strcmp(fstype, "mqueue") != 0 && strcmp(fstype, "mqueuefs") != 0)
		return (EPERM);
	if (strcmp(fstype, "sysfs") == 0)
		fstype = "linsysfs";
	else if (strcmp(fstype, "mqueue") == 0)
		fstype = "mqueuefs";
	ma = NULL;
	if (strcmp(fstype, "tmpfs") == 0) {
		has_mode = false;
		copy = data != NULL ? strdup(data, M_TEMP) : NULL;
		cursor = copy;
		while (cursor != NULL && (opt = strsep(&cursor, ",")) != NULL) {
			value = opt;
			(void)strsep(&value, "=");
			if (value == NULL)
				continue;
			if (strcmp(opt, "mode") == 0) {
				ma = mount_arg(ma, "mode", value, -1);
				has_mode = true;
			} else if (strcmp(opt, "size") == 0)
				ma = mount_arg(ma, "size", value, -1);
		}
		if (!has_mode)
			ma = mount_arg(ma, "mode", "01777", -1);
		snprintf(number, sizeof(number), "%u", td->td_ucred->cr_ruid);
		ma = mount_arg(ma, "uid", number, -1);
		snprintf(number, sizeof(number), "%u", td->td_ucred->cr_rgid);
		ma = mount_arg(ma, "gid", number, -1);
		free(copy, M_TEMP);
	}
	error = linux_ns_mount_one(td, ns, fstype,
	    from[0] != '\0' ? from : fstype, to, ma, fsflags);
#ifdef SIX
	if (error == 0 && strcmp(fstype, "linprocfs") == 0) {
		char *fdpath;

		fdpath = malloc(MNAMELEN, M_TEMP, M_WAITOK);
		snprintf(fdpath, MNAMELEN, "%s/.sixfd", to);
		ma = mount_arg(NULL, "linrdlnk", NULL, 0);
		(void)linux_ns_mount_one(td, ns, "fdescfs", "fdescfs", fdpath,
		    ma, 0);
		free(fdpath, M_TEMP);
	}
#endif
	return (error);
}

int
linux_ns_umount(struct thread *td, const char *path, int flags __unused)
{
	struct vnode *vp;
	struct pwd *pwd;
	struct ucred *saved;
	char *copy;
	bool isroot;
	int error;

	copy = malloc(MNAMELEN, M_TEMP, M_WAITOK);
	error = copyinstr(path, copy, MNAMELEN, NULL);
	if (error != 0) {
		free(copy, M_TEMP);
		return (error);
	}
	error = linux_ns_vnode(copy, &vp);
	free(copy, M_TEMP);
	if (error != 0)
		return (error);
	pwd = pwd_hold(td);
	isroot = vp == pwd->pwd_rdir || vp == pwd->pwd_adir;
	pwd_drop(pwd);
	vrele(vp);
	if (isroot)
		return (0);
	saved = linux_ns_cred_enter(td);
	error = kern_unmount(td, path, 0);
	linux_ns_cred_exit(td, saved);
	return (error == EFAULT ? error : 0);
}

int
linux_pivot_root(struct thread *td, struct linux_pivot_root_args *args __unused)
{
	struct linux_ns *ns;
	struct vnode *newvp, *oldvp;
	struct nameidata nd;
	char *new_root, *put_old;
	int error;

	ns = linux_ns_of(td->td_proc);
	if (ns == NULL)
		return (EPERM);
	new_root = malloc(MNAMELEN, M_TEMP, M_WAITOK);
	put_old = malloc(MNAMELEN, M_TEMP, M_WAITOK);
	error = copyinstr((const char *)td->td_sa.args[0], new_root, MNAMELEN,
	    NULL);
	if (error == 0)
		error = copyinstr((const char *)td->td_sa.args[1], put_old,
		    MNAMELEN, NULL);
	if (error != 0)
		goto out;
	error = linux_ns_vnode(new_root, &newvp);
	if (error != 0)
		goto out;
	error = linux_ns_vnode(put_old, &oldvp);
	if (error != 0) {
		vrele(newvp);
		goto out;
	}
	if (newvp != oldvp)
		error = linux_ns_bind(td, ns, "/", put_old, true, 0);
	vrele(oldvp);
	if (error == 0)
		error = newvp->v_type == VDIR ? 0 : ENOTDIR;
	if (error == 0) {
		NDINIT(&nd, LOOKUP, FOLLOW, UIO_SYSSPACE, new_root);
		vrele(newvp);
		error = namei(&nd);
		if (error == 0) {
			NDFREE_PNBUF(&nd);
			newvp = nd.ni_vp;
			error = pwd_chroot_ns(td, newvp);
			if (error == 0) {
				const char *rel;
				size_t len;

				rel = put_old;
				len = strlen(new_root);
				if (put_old[0] == '/' &&
				    strncmp(put_old, new_root, len) == 0)
					rel = put_old + len;
				while (rel[0] == '/' || (rel[0] == '.' &&
				    rel[1] == '/'))
					rel += rel[0] == '/' ? 1 : 2;
				snprintf(ns->ln_oldroot,
				    sizeof(ns->ln_oldroot), "/%s", rel);
				vref(newvp);
				pwd_chdir(td, newvp);
			}
			vrele(newvp);
		}
	} else
		vrele(newvp);
out:
	free(new_root, M_TEMP);
	free(put_old, M_TEMP);
	return (error);
}

#if defined(__amd64__) && !defined(COMPAT_LINUX32)
void
linux_ns_syscall_enter(struct thread *td)
{
	struct linux_ns *ns;
	struct syscall_args *sa;
	uint32_t outer;
	u_int i, first, count;
	bool gid;

	ns = linux_ns_of(td->td_proc);
	if (ns == NULL || !ns->ln_user)
		return;
	sa = &td->td_sa;
	first = 0;
	count = 0;
	gid = false;
	switch (sa->code) {
	case LINUX_SYS_setuid:
		count = 1;
		break;
	case LINUX_SYS_setgid:
		count = 1;
		gid = true;
		break;
	case LINUX_SYS_setreuid:
		count = 2;
		break;
	case LINUX_SYS_setregid:
		count = 2;
		gid = true;
		break;
	case LINUX_SYS_setresuid:
		count = 3;
		break;
	case LINUX_SYS_setresgid:
		count = 3;
		gid = true;
		break;
	case LINUX_SYS_linux_chown:
	case LINUX_SYS_linux_lchown:
	case LINUX_SYS_fchown:
		first = 1;
		break;
	case LINUX_SYS_linux_fchownat:
		first = 2;
		break;
	default:
		return;
	}
	if (first != 0) {
		if (sa->args[first] != (uint32_t)-1 &&
		    linux_ns_to_outer(ns->ln_uid, ns->ln_nuid,
		    (uint32_t)sa->args[first], &outer))
			sa->args[first] = outer;
		else
			sa->args[first] = (uint32_t)-1;
		if (sa->args[first + 1] != (uint32_t)-1 &&
		    linux_ns_to_outer(ns->ln_gid, ns->ln_ngid,
		    (uint32_t)sa->args[first + 1], &outer))
			sa->args[first + 1] = outer;
		else
			sa->args[first + 1] = (uint32_t)-1;
		return;
	}
	for (i = 0; i < count; i++) {
		if ((uint32_t)sa->args[i] == (uint32_t)-1)
			continue;
		if (linux_ns_to_outer(gid ? ns->ln_gid : ns->ln_uid,
		    gid ? ns->ln_ngid : ns->ln_nuid, (uint32_t)sa->args[i],
		    &outer))
			sa->args[i] = outer;
		else
			sa->args[i] = gid ? td->td_ucred->cr_rgid :
			    td->td_ucred->cr_ruid;
	}
}

int
linux_ns_syscall_exit(struct thread *td, int error)
{
	struct linux_ns *ns;
	struct syscall_args *sa;
	struct ucred *cred;
	uint32_t caps[6], ids[3];
	bool isgid;

	ns = linux_ns_of(td->td_proc);
	if (ns == NULL || !ns->ln_user)
		return (error);
	sa = &td->td_sa;
	cred = td->td_ucred;
	switch (sa->code) {
	case LINUX_SYS_linux_getuid:
	case LINUX_SYS_geteuid:
		if (error == 0)
			td->td_retval[0] = linux_ns_to_inner(ns->ln_uid,
			    ns->ln_nuid, td->td_retval[0]);
		break;
	case LINUX_SYS_linux_getgid:
	case LINUX_SYS_getegid:
		if (error == 0)
			td->td_retval[0] = linux_ns_to_inner(ns->ln_gid,
			    ns->ln_ngid, td->td_retval[0]);
		break;
	case LINUX_SYS_getresuid:
	case LINUX_SYS_getresgid:
		if (error != 0)
			break;
		isgid = sa->code == LINUX_SYS_getresgid;
		ids[0] = isgid ? cred->cr_rgid : cred->cr_ruid;
		ids[1] = isgid ? cred->cr_gid : cred->cr_uid;
		ids[2] = isgid ? cred->cr_svgid : cred->cr_svuid;
		for (u_int i = 0; i < 3; i++) {
			ids[i] = linux_ns_to_inner(isgid ? ns->ln_gid :
			    ns->ln_uid, isgid ? ns->ln_ngid : ns->ln_nuid,
			    ids[i]);
			(void)copyout(&ids[i], (void *)sa->args[i],
			    sizeof(ids[i]));
		}
		break;
	case LINUX_SYS_linux_capget:
		if (error == 0 && sa->args[1] != 0 &&
		    linux_ns_to_inner(ns->ln_uid, ns->ln_nuid,
		    cred->cr_uid) == 0) {
			memset(caps, 0xff, sizeof(caps));
			caps[2] = caps[5] = 0;
			(void)copyout(caps, (void *)sa->args[1], sizeof(caps));
		}
		break;
	case LINUX_SYS_setuid:
	case LINUX_SYS_setgid:
	case LINUX_SYS_setreuid:
	case LINUX_SYS_setregid:
	case LINUX_SYS_setresuid:
	case LINUX_SYS_setresgid:
	case LINUX_SYS_linux_setgroups:
	case LINUX_SYS_linux_capset:
	case LINUX_SYS_linux_sethostname:
	case LINUX_SYS_linux_setdomainname:
	case LINUX_SYS_linux_chown:
	case LINUX_SYS_linux_lchown:
	case LINUX_SYS_fchown:
	case LINUX_SYS_linux_fchownat:
		if (error == EPERM)
			error = 0;
		break;
	}
	return (error);
}
#endif
