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
#include <sys/capsicum.h>
#include <sys/fcntl.h>
#include <sys/file.h>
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
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/stat.h>
#include <sys/sx.h>
#include <sys/syscallsubr.h>
#include <sys/sysent.h>
#include <sys/taskqueue.h>
#include <sys/ucred.h>
#include <sys/vnode.h>

#include <net/if.h>
#include <net/if_var.h>
#include <net/vnet.h>

#include <netinet/in.h>
#include <netinet/in_var.h>

#ifdef COMPAT_LINUX32
#include <machine/../linux32/linux.h>
#include <machine/../linux32/linux32_proto.h>
#include <machine/../linux32/linux32_syscall.h>
#else
#include <machine/../linux/linux.h>
#include <machine/../linux/linux_proto.h>
#include <machine/../linux/linux_syscall.h>
#endif
#include <compat/linux/linux_emul.h>
#include <compat/linux/linux_file.h>
#include <compat/linux/linux_fork.h>
#include <compat/linux/linux_mib.h>
#include <compat/linux/linux_misc.h>
#include <compat/linux/linux_util.h>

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
	struct mount		*lnm_mp;
	int			lnm_gen;
	SLIST_ENTRY(linux_ns_mount) lnm_link;
};

struct linux_ns_vbind {
	char			lnv_path[MNAMELEN];
	SLIST_ENTRY(linux_ns_vbind) lnv_link;
};

struct linux_ns {
	u_int		ln_refs;
	struct linux_ns	*ln_parent;
	struct linux_ns	*ln_pidroot;
	struct mtx	ln_lock;
	bool		ln_user;
	u_int		ln_nuid;
	u_int		ln_ngid;
	struct linux_ns_extent ln_uid[LINUX_NS_MAX_EXTENTS];
	struct linux_ns_extent ln_gid[LINUX_NS_MAX_EXTENTS];
	SLIST_HEAD(, linux_ns_mount) ln_mounts;
	SLIST_HEAD(, linux_ns_vbind) ln_vbinds;
	struct task	ln_task;
	char		ln_oldroot[MNAMELEN];
	char		ln_view[MNAMELEN];
	bool		ln_uts;
	char		ln_host[LINUX_MAX_UTSNAME];
};

#define	LINUX_NS_VIEW	"/.linux-ns-view."

static u_int linux_ns_views;

#define	LINUX_LANDLOCK_ABI		3
#define	LINUX_LANDLOCK_VERSION_FLAG	1
#define	LINUX_LANDLOCK_RULE_PATH	1
#define	LL_EXECUTE	(1ULL << 0)
#define	LL_WRITE_FILE	(1ULL << 1)
#define	LL_READ_FILE	(1ULL << 2)
#define	LL_READ_DIR	(1ULL << 3)
#define	LL_REMOVE_DIR	(1ULL << 4)
#define	LL_REMOVE_FILE	(1ULL << 5)
#define	LL_MAKE_CHAR	(1ULL << 6)
#define	LL_MAKE_DIR	(1ULL << 7)
#define	LL_MAKE_REG	(1ULL << 8)
#define	LL_MAKE_SOCK	(1ULL << 9)
#define	LL_MAKE_FIFO	(1ULL << 10)
#define	LL_MAKE_BLOCK	(1ULL << 11)
#define	LL_MAKE_SYM	(1ULL << 12)
#define	LL_REFER	(1ULL << 13)
#define	LL_TRUNCATE	(1ULL << 14)
#define	LL_ALL		((1ULL << 15) - 1)
#define	LINUX_O_PATH_FLAG	0x200000

struct linux_landlock_rule {
	uint64_t	llr_access;
	char		*llr_path;
	SLIST_ENTRY(linux_landlock_rule) llr_link;
};

struct linux_landlock_ruleset {
	uint64_t	lls_handled;
	struct mtx	lls_lock;
	SLIST_HEAD(, linux_landlock_rule) lls_rules;
};

struct linux_landlock {
	u_int		ll_refs;
	struct linux_landlock *ll_parent;
	uint64_t	ll_handled;
	SLIST_HEAD(, linux_landlock_rule) ll_rules;
};

static void
linux_landlock_drop(struct linux_landlock *ll)
{
	struct linux_landlock *parent;
	struct linux_landlock_rule *rule;

	while (ll != NULL && refcount_release(&ll->ll_refs)) {
		parent = ll->ll_parent;
		while ((rule = SLIST_FIRST(&ll->ll_rules)) != NULL) {
			SLIST_REMOVE_HEAD(&ll->ll_rules, llr_link);
			free(rule->llr_path, M_LINUX_NS);
			free(rule, M_LINUX_NS);
		}
		free(ll, M_LINUX_NS);
		ll = parent;
	}
}

static void linux_ns_drop(struct linux_ns *ns);

static void
linux_ns_reap(void *arg, int pending __unused)
{
	struct linux_ns *ns, *parent;
	struct linux_ns_mount *m;
	struct linux_ns_vbind *v;
	struct mount *mp;

	ns = arg;
	while ((v = SLIST_FIRST(&ns->ln_vbinds)) != NULL) {
		SLIST_REMOVE_HEAD(&ns->ln_vbinds, lnv_link);
		free(v, M_LINUX_NS);
	}
	while ((m = SLIST_FIRST(&ns->ln_mounts)) != NULL) {
		SLIST_REMOVE_HEAD(&ns->ln_mounts, lnm_link);
		mtx_lock(&mountlist_mtx);
		TAILQ_FOREACH(mp, &mountlist, mnt_list)
			if (mp == m->lnm_mp && mp->mnt_gen == m->lnm_gen) {
				vfs_ref(mp);
				break;
			}
		mtx_unlock(&mountlist_mtx);
		if (mp != NULL)
			(void)dounmount(mp, MNT_FORCE, curthread);
		free(m, M_LINUX_NS);
	}
	if (ns->ln_view[0] != '\0')
		(void)kern_frmdirat(curthread, AT_FDCWD, ns->ln_view, FD_NONE,
		    UIO_SYSSPACE, 0);
	parent = ns->ln_parent;
	mtx_destroy(&ns->ln_lock);
	free(ns, M_LINUX_NS);
	linux_ns_drop(parent);
}

static void
linux_ns_drop(struct linux_ns *ns)
{

	if (ns != NULL && refcount_release(&ns->ln_refs))
		taskqueue_enqueue(taskqueue_thread, &ns->ln_task);
}

static struct linux_ns *linux_ns_of(struct proc *);

static void
linux_ns_vbind_copy(struct linux_ns *ns, struct linux_ns *parent)
{
	struct linux_ns_vbind *v, *n;
	u_int count, i;

	mtx_lock(&parent->ln_lock);
	count = 0;
	SLIST_FOREACH(v, &parent->ln_vbinds, lnv_link)
		count++;
	mtx_unlock(&parent->ln_lock);
	for (i = 0; i < count; i++) {
		n = malloc(sizeof(*n), M_LINUX_NS, M_WAITOK | M_ZERO);
		SLIST_INSERT_HEAD(&ns->ln_vbinds, n, lnv_link);
	}
	mtx_lock(&parent->ln_lock);
	n = SLIST_FIRST(&ns->ln_vbinds);
	SLIST_FOREACH(v, &parent->ln_vbinds, lnv_link) {
		if (n == NULL)
			break;
		strlcpy(n->lnv_path, v->lnv_path, sizeof(n->lnv_path));
		n = SLIST_NEXT(n, lnv_link);
	}
	mtx_unlock(&parent->ln_lock);
}

static void
linux_ns_vbind_add(struct linux_ns *ns, const char *global)
{
	struct linux_ns_vbind *v, *n;

	n = malloc(sizeof(*n), M_LINUX_NS, M_WAITOK | M_ZERO);
	strlcpy(n->lnv_path, global, sizeof(n->lnv_path));
	mtx_lock(&ns->ln_lock);
	SLIST_FOREACH(v, &ns->ln_vbinds, lnv_link)
		if (strcmp(v->lnv_path, global) == 0)
			break;
	if (v == NULL) {
		SLIST_INSERT_HEAD(&ns->ln_vbinds, n, lnv_link);
		n = NULL;
	}
	mtx_unlock(&ns->ln_lock);
	free(n, M_LINUX_NS);
}

static bool
linux_ns_vbind_remove(struct linux_ns *ns, const char *global)
{
	struct linux_ns_vbind *v;

	mtx_lock(&ns->ln_lock);
	SLIST_FOREACH(v, &ns->ln_vbinds, lnv_link)
		if (strcmp(v->lnv_path, global) == 0)
			break;
	if (v != NULL)
		SLIST_REMOVE(&ns->ln_vbinds, v, linux_ns_vbind, lnv_link);
	mtx_unlock(&ns->ln_lock);
	free(v, M_LINUX_NS);
	return (v != NULL);
}

void
linux_ns_mountinfo(struct thread *td, struct sbuf *sb, u_int id,
    const char *dlep, size_t lep_len, bool chrooted)
{
	struct linux_ns *ns;
	struct linux_ns_vbind *v;
	const char *path;

	ns = linux_ns_of(td->td_proc);
	if (ns == NULL)
		return;
	mtx_lock(&ns->ln_lock);
	SLIST_FOREACH(v, &ns->ln_vbinds, lnv_link) {
		path = v->lnv_path;
		if (strcmp(path, dlep) == 0)
			path = "/";
		else if (strncmp(path, dlep, lep_len) == 0 &&
		    path[lep_len] == '/')
			path += lep_len;
		else if (chrooted)
			continue;
		sbuf_printf(sb, "%u 0 0:0 / %s rw,nosuid - nullfs %s rw\n",
		    id++, path, path);
	}
	mtx_unlock(&ns->ln_lock);
}

static struct linux_ns *
linux_ns_alloc(struct linux_ns *parent, int flags)
{
	struct linux_ns *ns;

	ns = malloc(sizeof(*ns), M_LINUX_NS, M_WAITOK | M_ZERO);
	refcount_init(&ns->ln_refs, 1);
	mtx_init(&ns->ln_lock, "linux ns", NULL, MTX_DEF);
	SLIST_INIT(&ns->ln_mounts);
	SLIST_INIT(&ns->ln_vbinds);
	TASK_INIT(&ns->ln_task, 0, linux_ns_reap, ns);
	if (parent != NULL) {
		refcount_acquire(&parent->ln_refs);
		ns->ln_parent = parent;
		ns->ln_pidroot = parent->ln_pidroot;
		ns->ln_user = parent->ln_user;
		ns->ln_nuid = parent->ln_nuid;
		ns->ln_ngid = parent->ln_ngid;
		memcpy(ns->ln_uid, parent->ln_uid, sizeof(ns->ln_uid));
		memcpy(ns->ln_gid, parent->ln_gid, sizeof(ns->ln_gid));
		ns->ln_uts = parent->ln_uts;
		mtx_lock(&parent->ln_lock);
		memcpy(ns->ln_host, parent->ln_host, sizeof(ns->ln_host));
		mtx_unlock(&parent->ln_lock);
		linux_ns_vbind_copy(ns, parent);
	}
	if ((flags & LINUX_CLONE_NEWUTS) != 0)
		ns->ln_uts = true;
	if ((flags & LINUX_CLONE_NEWPID) != 0)
		ns->ln_pidroot = ns;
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

int
linux_ns_sethostname(struct thread *td, const char *uname, int len)
{
	struct linux_ns *ns;
	char host[LINUX_MAX_UTSNAME];
	int error;

	ns = linux_ns_of(td->td_proc);
	if (ns == NULL || !ns->ln_uts)
		return (ENOSYS);
	if (len < 0 || len >= LINUX_MAX_UTSNAME)
		return (EINVAL);
	memset(host, 0, sizeof(host));
	error = copyin(uname, host, len);
	if (error != 0)
		return (error);
	mtx_lock(&ns->ln_lock);
	memcpy(ns->ln_host, host, sizeof(ns->ln_host));
	mtx_unlock(&ns->ln_lock);
	return (0);
}

void
linux_ns_hostname(struct thread *td, char *buf, size_t len)
{
	struct linux_ns *ns;

	ns = linux_ns_of(td->td_proc);
	if (ns == NULL || !ns->ln_uts)
		return;
	mtx_lock(&ns->ln_lock);
	if (ns->ln_host[0] != '\0')
		strlcpy(buf, ns->ln_host, len);
	mtx_unlock(&ns->ln_lock);
}

void
linux_ns_inherit(struct linux_pemuldata *parent, struct linux_pemuldata *child)
{

	if (parent != NULL && parent->pem_ns != NULL) {
		refcount_acquire(&parent->pem_ns->ln_refs);
		child->pem_ns = parent->pem_ns;
		child->pem_pidroot = parent->pem_pidroot;
	}
	if (parent != NULL && parent->pem_landlock != NULL) {
		refcount_acquire(&parent->pem_landlock->ll_refs);
		child->pem_landlock = parent->pem_landlock;
	}
}

void
linux_ns_release(struct linux_pemuldata *pem)
{

	linux_ns_drop(pem->pem_ns);
	pem->pem_ns = NULL;
	linux_landlock_drop(pem->pem_landlock);
	pem->pem_landlock = NULL;
}

/*
 * Consumes the caller's reference.  A thread picks the credential up when it
 * next returns to user mode.
 */
static void
linux_ns_set_netns(struct proc *p, struct vnet_ns *net)
{
	struct ucred *newcred, *oldcred;
	struct vnet_ns *old;

	newcred = crget();
	PROC_LOCK(p);
	oldcred = crcopysafe(p, newcred);
	old = newcred->cr_netns;
	newcred->cr_netns = net;
	proc_set_cred(p, newcred);
	PROC_UNLOCK(p);
	if (old != NULL)
		vnet_ns_drop(old);
	crfree(oldcred);
}

/*
 * A new Linux network namespace starts with its loopback interface up and
 * holding 127.0.0.1/8, which is what programs inside it expect to reach.
 */
static struct vnet_ns *
linux_ns_netns_alloc(void)
{
	struct in_aliasreq ifra;
	struct vnet_ns *net;

	net = vnet_ns_alloc();
	CURVNET_SET(net->vn_vnet);
	if_up(V_loif);
	memset(&ifra, 0, sizeof(ifra));
	ifra.ifra_addr.sin_len = sizeof(struct sockaddr_in);
	ifra.ifra_addr.sin_family = AF_INET;
	ifra.ifra_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	ifra.ifra_mask.sin_len = sizeof(struct sockaddr_in);
	ifra.ifra_mask.sin_family = AF_INET;
	ifra.ifra_mask.sin_addr.s_addr = htonl(0xff000000);
	(void)in_control(NULL, SIOCAIFADDR, (caddr_t)&ifra, V_loif, &thread0);
	CURVNET_RESTORE();
	return (net);
}

int
linux_ns_unshare_proc(struct proc *p, int flags)
{
	struct linux_pemuldata *pem;
	struct linux_ns *ns, *old;

	if ((flags & LINUX_NS_FLAGS) == 0)
		return (0);
	if ((flags & LINUX_CLONE_NEWNET) != 0)
		linux_ns_set_netns(p, linux_ns_netns_alloc());
	pem = pem_find(p);
	if (pem == NULL)
		return (EINVAL);
	ns = linux_ns_alloc(pem->pem_ns, flags);
	LINUX_PEM_XLOCK(pem);
	old = pem->pem_ns;
	PROC_LOCK(p);
	pem->pem_ns = ns;
	pem->pem_pidroot = ns->ln_pidroot;
	PROC_UNLOCK(p);
	LINUX_PEM_XUNLOCK(pem);
	linux_ns_drop(old);
	return (0);
}

/*
 * A process in a PID namespace sees its own namespace and those below it.
 * The target's process lock keeps its namespace chain alive during the walk;
 * the viewer's root is only compared.
 */
static bool
linux_ns_visible(struct proc *viewer, struct proc *target)
{
	struct linux_pemuldata *vp, *tp;
	struct linux_ns *ns;
	void *root;

	if (SV_PROC_ABI(viewer) != SV_ABI_LINUX)
		return (true);
	vp = viewer->p_emuldata;
	if (vp == NULL || (root = vp->pem_pidroot) == NULL)
		return (true);
	PROC_LOCK_ASSERT(target, MA_OWNED);
	if (SV_PROC_ABI(target) != SV_ABI_LINUX)
		return (false);
	tp = target->p_emuldata;
	if (tp == NULL)
		return (true);
	for (ns = tp->pem_ns != NULL ? tp->pem_ns->ln_pidroot : NULL;
	    ns != NULL; ns = ns->ln_parent != NULL ?
	    ns->ln_parent->ln_pidroot : NULL) {
		if (ns == root)
			return (true);
	}
	return (false);
}

void
linux_ns_visibility_init(void)
{

	proc_ns_visible_hook = linux_ns_visible;
}

void
linux_ns_visibility_fini(void)
{

	proc_ns_visible_hook = NULL;
}

int
linux_unshare(struct thread *td, struct linux_unshare_args *args __unused)
{

	return (linux_ns_unshare_proc(td->td_proc, (int)td->td_sa.args[0]));
}

struct linux_nsfile {
	int		lnf_kind;
	struct linux_ns	*lnf_ns;
	struct vnet_ns	*lnf_net;
};

static int
linux_nsfile_close(struct file *fp, struct thread *td __unused)
{
	struct linux_nsfile *nf;

	nf = fp->f_data;
	if (nf->lnf_ns != NULL)
		linux_ns_drop(nf->lnf_ns);
	if (nf->lnf_net != NULL)
		vnet_ns_drop(nf->lnf_net);
	free(nf, M_LINUX_NS);
	return (0);
}

static int
linux_nsfile_stat(struct file *fp __unused, struct stat *sb,
    struct ucred *cred __unused)
{

	bzero(sb, sizeof(*sb));
	sb->st_mode = S_IFREG | 0444;
	return (0);
}

static int
linux_nsfile_fill(struct file *fp __unused, struct kinfo_file *kif __unused,
    struct filedesc *fdp __unused)
{

	return (0);
}

static const struct fileops linux_nsfile_ops = {
	.fo_read = invfo_rdwr,
	.fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = invfo_ioctl,
	.fo_poll = invfo_poll,
	.fo_kqfilter = invfo_kqfilter,
	.fo_stat = linux_nsfile_stat,
	.fo_close = linux_nsfile_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_fill_kinfo = linux_nsfile_fill,
	.fo_flags = DFLAG_PASSABLE,
};

/*
 * Open /proc/<pid>/ns/{net,user} as a descriptor setns() accepts.  Returns
 * ENOENT for every other path so the caller's normal open proceeds.
 */
int
linux_ns_open(struct thread *td, const char *upath, int *fdp)
{
	struct linux_nsfile *nf;
	struct linux_pemuldata *pem;
	struct file *fp;
	struct proc *p;
	char path[48], *end;
	long pid;
	int error, fd, kind;

	if (copyinstr(upath, path, sizeof(path), NULL) != 0 ||
	    strncmp(path, "/proc/", 6) != 0)
		return (ENOENT);
	if (strncmp(path + 6, "self/", 5) == 0) {
		pid = td->td_proc->p_pid;
		end = path + 10;
	} else {
		pid = strtol(path + 6, &end, 10);
		if (end == path + 6 || *end != '/')
			return (ENOENT);
	}
	if (strcmp(end, "/ns/net") == 0)
		kind = LINUX_CLONE_NEWNET;
	else if (strcmp(end, "/ns/user") == 0)
		kind = LINUX_CLONE_NEWUSER;
	else
		return (ENOENT);
	error = pget(pid, PGET_CANDEBUG | PGET_NOTWEXIT, &p);
	if (error != 0)
		return (error);
	nf = malloc(sizeof(*nf), M_LINUX_NS, M_NOWAIT | M_ZERO);
	if (nf == NULL) {
		PROC_UNLOCK(p);
		return (ENOMEM);
	}
	nf->lnf_kind = kind;
	if (kind == LINUX_CLONE_NEWNET) {
		nf->lnf_net = p->p_ucred->cr_netns;
		if (nf->lnf_net != NULL)
			vnet_ns_hold(nf->lnf_net);
	} else if (SV_PROC_ABI(p) == SV_ABI_LINUX &&
	    (pem = p->p_emuldata) != NULL && pem->pem_ns != NULL) {
		refcount_acquire(&pem->pem_ns->ln_refs);
		nf->lnf_ns = pem->pem_ns;
	}
	PROC_UNLOCK(p);
	error = falloc(td, &fp, &fd, O_CLOEXEC);
	if (error != 0)
		goto fail;
	finit(fp, FREAD, DTYPE_LINUXNS, nf, &linux_nsfile_ops);
	fdrop(fp, td);
	*fdp = fd;
	return (0);
fail:
	if (nf->lnf_ns != NULL)
		linux_ns_drop(nf->lnf_ns);
	if (nf->lnf_net != NULL)
		vnet_ns_drop(nf->lnf_net);
	free(nf, M_LINUX_NS);
	return (error);
}

int
linux_setns(struct thread *td, struct linux_setns_args *args __unused)
{
	struct linux_pemuldata *pem;
	struct linux_nsfile *nf;
	struct linux_ns *old;
	struct file *fp;
	int error, type;

	type = (int)td->td_sa.args[1];
	error = fget(td, (int)td->td_sa.args[0], &cap_no_rights, &fp);
	if (error != 0)
		return (error);
	if (fp->f_ops != &linux_nsfile_ops) {
		fdrop(fp, td);
		return (EINVAL);
	}
	nf = fp->f_data;
	if (type != 0 && type != nf->lnf_kind) {
		fdrop(fp, td);
		return (EINVAL);
	}
	if (nf->lnf_kind == LINUX_CLONE_NEWNET) {
		/* No way back to the host stack from a private one. */
		if (nf->lnf_net == NULL)
			error = td->td_ucred->cr_netns == NULL ? 0 : EPERM;
		else {
			vnet_ns_hold(nf->lnf_net);
			linux_ns_set_netns(td->td_proc, nf->lnf_net);
		}
	} else if (nf->lnf_ns != NULL) {
		pem = pem_find(td->td_proc);
		LINUX_PEM_XLOCK(pem);
		old = pem->pem_ns;
		refcount_acquire(&nf->lnf_ns->ln_refs);
		PROC_LOCK(td->td_proc);
		pem->pem_ns = nf->lnf_ns;
		PROC_UNLOCK(td->td_proc);
		LINUX_PEM_XUNLOCK(pem);
		linux_ns_drop(old);
	}
	fdrop(fp, td);
	return (error);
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
linux_ns_map_show(struct proc *viewer, struct proc *p, struct sbuf *sb, bool gid)
{
	const struct linux_ns_extent *e;
	struct linux_ns *ns, *parent, *seen;
	uint32_t outer;
	u_int i, n;

	ns = linux_ns_of(p);
	if (ns == NULL || !ns->ln_user) {
		sbuf_printf(sb, "%10u %10u %10u\n", 0, 0, UINT_MAX);
		return;
	}
	e = gid ? ns->ln_gid : ns->ln_uid;
	n = gid ? ns->ln_ngid : ns->ln_nuid;
	/*
	 * As on Linux, a reader inside the namespace sees the second column
	 * relative to the parent; any other reader sees it relative to itself.
	 */
	seen = linux_ns_of(viewer);
	parent = seen == ns ? ns->ln_parent : seen;
	for (i = 0; i < n; i++) {
		outer = e[i].outer;
		if (parent != NULL && parent->ln_user)
			outer = gid ? linux_ns_to_inner(parent->ln_gid,
			    parent->ln_ngid, outer) :
			    linux_ns_to_inner(parent->ln_uid, parent->ln_nuid,
			    outer);
		sbuf_printf(sb, "%10u %10u %10u\n", e[i].inner, outer,
		    e[i].count);
	}
}

int
linux_ns_map_write(struct thread *td, struct proc *p, char *text, bool gid)
{
	struct linux_ns_extent e[LINUX_NS_MAX_EXTENTS];
	const struct linux_ns_extent *pe;
	struct linux_ns *ns, *parent;
	char *cursor, *end;
	uint32_t first, last, own;
	u_int n, pn;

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
		/*
		 * The second column names ids of the parent namespace.  Only
		 * global ids are kept, so a nested map goes through its parent.
		 */
		parent = ns->ln_parent;
		if (parent != NULL && parent->ln_user) {
			pe = gid ? parent->ln_gid : parent->ln_uid;
			pn = gid ? parent->ln_ngid : parent->ln_nuid;
			if (!linux_ns_to_outer(pe, pn, e[n].outer, &first) ||
			    !linux_ns_to_outer(pe, pn,
			    e[n].outer + e[n].count - 1, &last) ||
			    last - first != e[n].count - 1)
				return (EPERM);
			e[n].outer = first;
		}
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
	for (; ns != NULL && !found; ns = ns->ln_parent) {
		mtx_lock(&ns->ln_lock);
		SLIST_FOREACH(m, &ns->ln_mounts, lnm_link)
			if (m->lnm_mp == mp && m->lnm_gen == mp->mnt_gen) {
				found = true;
				break;
			}
		mtx_unlock(&ns->ln_lock);
	}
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
	struct mount *mp;
	struct nameidata nd;
	int gen;

	NDINIT(&nd, LOOKUP, FOLLOW, UIO_SYSSPACE, path);
	if (namei(&nd) == 0) {
		mp = nd.ni_vp->v_mount;
		NDFREE_PNBUF(&nd);
		gen = mp->mnt_gen;
		vrele(nd.ni_vp);
	} else {
		/*
		 * The filesystem below a bind may refuse this credential;
		 * the covered vnode still names the mount.
		 */
		NDINIT(&nd, LOOKUP, FOLLOW | NOCROSSMOUNT | LOCKLEAF,
		    UIO_SYSSPACE, path);
		if (namei(&nd) != 0)
			return;
		NDFREE_PNBUF(&nd);
		mp = nd.ni_vp->v_mountedhere;
		gen = mp != NULL ? mp->mnt_gen : 0;
		vput(nd.ni_vp);
		if (mp == NULL)
			return;
	}
	m = malloc(sizeof(*m), M_LINUX_NS, M_WAITOK);
	m->lnm_mp = mp;
	m->lnm_gen = gen;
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
	if (error == 0)
		linux_ns_record(td, ns, to);
	linux_ns_cred_exit(td, saved);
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
		if (strstr(on, LINUX_NS_VIEW) != NULL)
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
	char *global, *fbuf, *alt, *abuf, *toglobal, *tobuf, *cfrom, *cto, *real;
	const char *base;
	size_t glen, alen, vlen;
	int error;

	error = linux_ns_vnode(from, &fromvp);
	if (error != 0)
		return (error);
	pwd = pwd_hold(td);
	if (fromvp == pwd->pwd_rdir && pwd->pwd_adir != NULL &&
	    pwd->pwd_adir != pwd->pwd_rdir) {
		vrele(fromvp);
		fromvp = pwd->pwd_adir;
		vref(fromvp);
		from = linux_emul_path;
	}
	pwd_drop(pwd);
	error = linux_ns_vnode(to, &tovp);
	if (error != 0) {
		vrele(fromvp);
		return (error);
	}
	if (fromvp == tovp) {
		vrele(fromvp);
		if ((tovp->v_vflag & VV_ROOT) == 0 &&
		    vn_fullpath_global(tovp, &global, &fbuf) == 0) {
			linux_ns_vbind_add(ns, global);
			free(fbuf, M_TEMP);
		}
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
	base = alt;
	real = NULL;
	vlen = strlen(ns->ln_view);
	if (vlen != 0 && strncmp(global, ns->ln_view, vlen) == 0 &&
	    (global[vlen] == '\0' || global[vlen] == '/')) {
		base = linux_emul_path;
		real = malloc(MNAMELEN, M_TEMP, M_WAITOK);
		snprintf(real, MNAMELEN, "%s%s", base, global + vlen);
	}
	alen = strlen(base);
	if (alen == 1)
		alen = 0;
	TAILQ_INIT(&list);
	linux_ns_collect(&list, real != NULL ? real : global, toglobal);
	glen = strlen(real != NULL ? real : global);
	if (glen == 1)
		glen = 0;
	free(real, M_TEMP);
	cfrom = malloc(MNAMELEN, M_TEMP, M_WAITOK);
	cto = malloc(MNAMELEN, M_TEMP, M_WAITOK);
	TAILQ_FOREACH(c, &list, lnc_link) {
		if (c->lnc_path[0] == '\0')
			break;
		if (strncmp(c->lnc_path, base, alen) != 0 ||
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

/*
 * Mounts are global here and a namespace is a private root over them.  A
 * process still on the shared root that mounts over a directory it shares with
 * others, as slirp4netns and bubblewrap do with /tmp, first gets a root of its
 * own, so that nobody else sees the mount.
 */
static bool
linux_ns_shared_target(struct thread *td, struct linux_ns *ns, const char *path)
{
	struct nameidata nd;
	struct vattr va;
	bool shared;

	if (ns == NULL || ns->ln_view[0] != '\0')
		return (false);
	NDINIT(&nd, LOOKUP, FOLLOW | LOCKLEAF, UIO_SYSSPACE, path);
	if (namei(&nd) != 0)
		return (false);
	NDFREE_PNBUF(&nd);
	shared = false;
	if (!linux_ns_owns(ns, nd.ni_vp->v_mount) &&
	    VOP_GETATTR(nd.ni_vp, &va, td->td_ucred) == 0)
		shared = (va.va_mode & S_ISTXT) != 0 ||
		    va.va_uid != td->td_ucred->cr_ruid;
	vput(nd.ni_vp);
	return (shared);
}

static int
linux_ns_private_view(struct thread *td, struct linux_ns *ns)
{
	struct ucred *saved;
	struct vnode *vp;
	struct pwd *pwd;
	struct nameidata nd;
	char *path, *global, *fbuf, *cwd, *cbuf, *inner;
	int error;

	path = malloc(MNAMELEN, M_TEMP, M_WAITOK);
	snprintf(path, MNAMELEN, "/tmp" LINUX_NS_VIEW "%u",
	    atomic_fetchadd_int(&linux_ns_views, 1));
	saved = linux_ns_cred_enter(td);
	error = kern_mkdirat(td, AT_FDCWD, path, UIO_SYSSPACE, 0700);
	linux_ns_cred_exit(td, saved);
	if (error != 0)
		goto out;
	error = linux_ns_vnode(path, &vp);
	if (error != 0)
		goto out;
	error = vn_fullpath_global(vp, &global, &fbuf);
	vrele(vp);
	if (error != 0)
		goto out;
	strlcpy(ns->ln_view, global, sizeof(ns->ln_view));
	free(fbuf, M_TEMP);
	cwd = NULL;
	pwd = pwd_hold(td);
	if (vn_fullpath(pwd->pwd_cdir, &cwd, &cbuf) != 0)
		cwd = NULL;
	pwd_drop(pwd);
	error = linux_ns_bind(td, ns, "/", path, true, 0);
	if (error == 0)
		error = linux_ns_vnode(path, &vp);
	if (error == 0) {
		error = pwd_chroot_ns(td, vp);
		vrele(vp);
	}
	if (error == 0) {
		inner = cwd != NULL ? cwd : "/";
		NDINIT(&nd, LOOKUP, FOLLOW, UIO_SYSSPACE, inner);
		if (namei(&nd) == 0) {
			NDFREE_PNBUF(&nd);
			pwd_chdir(td, nd.ni_vp);
		} else if (linux_ns_vnode("/", &vp) == 0) {
			pwd_chdir(td, vp);
		}
	}
	if (cwd != NULL)
		free(cbuf, M_TEMP);
out:
	free(path, M_TEMP);
	return (error);
}

static int
linux_ns_overlay(struct thread *td, struct linux_ns *ns, const char *to,
    const char *data, uint64_t fsflags)
{
	struct mntarg *ma;
	char *copy, *cursor, *opt, *value, *lower, *upper, *layer;
	char *layers[128];
	int count, error, i;

	if (data == NULL)
		return (EINVAL);
	copy = strdup(data, M_TEMP);
	lower = upper = NULL;
	cursor = copy;
	while ((opt = strsep(&cursor, ",")) != NULL) {
		value = opt;
		(void)strsep(&value, "=");
		if (value == NULL)
			continue;
		if (strcmp(opt, "lowerdir") == 0)
			lower = value;
		else if (strcmp(opt, "upperdir") == 0)
			upper = value;
	}
	if (lower == NULL) {
		free(copy, M_TEMP);
		return (EINVAL);
	}
	count = 0;
	while ((layer = strsep(&lower, ":")) != NULL) {
		if (layer[0] == '\0')
			continue;
		if (count == nitems(layers)) {
			free(copy, M_TEMP);
			return (EINVAL);
		}
		layers[count++] = layer;
	}
	if (count == 0) {
		free(copy, M_TEMP);
		return (EINVAL);
	}
	error = linux_ns_mount_one(td, ns, "nullfs", layers[count - 1], to,
	    NULL, MNT_RDONLY);
	for (i = count - 2; error == 0 && i >= 0; i--) {
		ma = mount_arg(NULL, "copymode", "transparent", -1);
		error = linux_ns_mount_one(td, ns, "unionfs", layers[i], to, ma,
		    MNT_RDONLY);
	}
	if (error == 0 && upper != NULL) {
		ma = mount_arg(NULL, "copymode", "transparent", -1);
		error = linux_ns_mount_one(td, ns, "unionfs", upper, to, ma,
		    fsflags);
	}
	free(copy, M_TEMP);
	return (error);
}

static int
linux_ns_remount_bind(struct linux_ns *ns, const char *path, uint64_t fsflags)
{
	struct vnode *vp, *rootvp;
	struct mount *mp;
	bool isroot;
	int error;

	error = linux_ns_vnode(path, &vp);
	if (error != 0)
		return (error);
	mp = vp->v_mount;
	isroot = false;
	if (mp != NULL && linux_ns_owns(ns, mp) &&
	    VFS_ROOT(mp, LK_SHARED, &rootvp) == 0) {
		isroot = rootvp == vp;
		vput(rootvp);
	}
	if (isroot) {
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
	char uidstr[16], gidstr[16], *copy, *cursor, *end, *opt, *value;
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
			return (linux_ns_remount_bind(ns, to, fsflags));
		saved = linux_ns_cred_enter(td);
		ma = mount_arg(NULL, "fstype", fstype, -1);
		ma = mount_arg(ma, "fspath", to, -1);
		error = kernel_mount(ma, fsflags | MNT_UPDATE | MNT_NOSUID);
		linux_ns_cred_exit(td, saved);
		return (error == EOPNOTSUPP ? 0 : error);
	}
	if (linux_ns_shared_target(td, ns, to)) {
		error = linux_ns_private_view(td, ns);
		if (error != 0)
			return (error);
	}
	error = linux_ns_target_check(td, ns, to);
	if (error != 0)
		return (error);
	if ((rwflag & LINUX_MS_BIND) != 0)
		return (linux_ns_bind(td, ns, from, to,
		    (rwflag & LINUX_MS_REC) != 0, fsflags));
	if (strcmp(fstype, "overlay") == 0)
		return (linux_ns_overlay(td, ns, to, data, fsflags));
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
	copy = NULL;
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
			} else if (strcmp(opt, "size") == 0) {
				/*
				 * Linux charges only file data against size;
				 * tmpfs here charges its nodes too, so a tiny
				 * limit such as slirp4netns's size=1k would
				 * leave no room for a single directory.
				 */
				if (strtoul(value, &end, 10) < 64 &&
				    (*end == 'k' || *end == 'K'))
					value = "64k";
				ma = mount_arg(ma, "size", value, -1);
			}
		}
		if (!has_mode)
			ma = mount_arg(ma, "mode", "01777", -1);
		snprintf(uidstr, sizeof(uidstr), "%u", td->td_ucred->cr_ruid);
		ma = mount_arg(ma, "uid", uidstr, -1);
		snprintf(gidstr, sizeof(gidstr), "%u", td->td_ucred->cr_rgid);
		ma = mount_arg(ma, "gid", gidstr, -1);
	}
	error = linux_ns_mount_one(td, ns, fstype,
	    from[0] != '\0' ? from : fstype, to, ma, fsflags);
	free(copy, M_TEMP);
#ifdef SIX
	if (error == 0 && strcmp(fstype, "linprocfs") == 0) {
		char *fdpath;

		fdpath = malloc(MNAMELEN, M_TEMP, M_WAITOK);
		snprintf(fdpath, MNAMELEN, "%s/.sixfd", to);
		ma = mount_arg(NULL, "linrdlnk", NULL, 0);
		(void)linux_ns_mount_one(td, ns, "fdescfs", "fdescfs", fdpath,
		    ma, 0);
		snprintf(fdpath, MNAMELEN, "%s/.sixpid", to);
		ma = mount_arg(NULL, "linrdlnk", NULL, 0);
		ma = mount_arg(ma, "sixpid", NULL, 0);
		(void)linux_ns_mount_one(td, ns, "fdescfs", "fdescfs", fdpath,
		    ma, 0);
		snprintf(fdpath, MNAMELEN, "%s/.sixfdinfo", to);
		ma = mount_arg(NULL, "sixpid", NULL, 0);
		ma = mount_arg(ma, "fdinfo", NULL, 0);
		(void)linux_ns_mount_one(td, ns, "fdescfs", "fdescfs", fdpath,
		    ma, 0);
		free(fdpath, M_TEMP);
	}
#endif
	return (error);
}

/*
 * Unmount the mounts this namespace owns at or under a global path, newest
 * first so stacked and nested mounts come off in order.  ENOENT means the
 * namespace owns none of them.
 */
static int
linux_ns_unmount_tree(struct linux_ns *ns, const char *global)
{
	struct mount *mp, *found;
	size_t len;
	u_int count;

	len = strlen(global);
	for (count = 0; count < 1024; count++) {
		found = NULL;
		mtx_lock(&mountlist_mtx);
		TAILQ_FOREACH_REVERSE(mp, &mountlist, mntlist, mnt_list) {
			if (strncmp(mp->mnt_stat.f_mntonname, global, len) == 0 &&
			    (mp->mnt_stat.f_mntonname[len] == '\0' ||
			    mp->mnt_stat.f_mntonname[len] == '/') &&
			    linux_ns_owns(ns, mp)) {
				vfs_ref(mp);
				found = mp;
				break;
			}
		}
		mtx_unlock(&mountlist_mtx);
		if (found == NULL)
			break;
		if (dounmount(found, MNT_FORCE, curthread) != 0)
			break;
	}
	return (count == 0 ? ENOENT : 0);
}

static bool
linux_ns_path_holds(const char *global, struct vnode *root)
{
	char *rpath, *rbuf;
	size_t len;
	bool held;

	vref(root);
	if (vn_fullpath_global(root, &rpath, &rbuf) != 0) {
		vrele(root);
		return (false);
	}
	vrele(root);
	len = strlen(global);
	held = strncmp(rpath, global, len) == 0 &&
	    (rpath[len] == '\0' || rpath[len] == '/');
	free(rbuf, M_TEMP);
	return (held);
}

int
linux_ns_umount(struct thread *td, const char *path, int flags __unused)
{
	struct linux_ns *ns;
	struct vnode *vp;
	struct pwd *pwd;
	struct ucred *saved;
	char *copy, *global, *gbuf;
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
	if (isroot) {
		pwd_drop(pwd);
		vrele(vp);
		return (0);
	}
	error = vn_fullpath_global(vp, &global, &gbuf);
	vrele(vp);
	if (error != 0) {
		pwd_drop(pwd);
		return (error);
	}
	/*
	 * Linux detaches an old root from under a pivoted one.  Here the new
	 * root is still mounted below it, so the old root stays until the
	 * namespace goes away.
	 */
	isroot = linux_ns_path_holds(global, pwd->pwd_rdir);
	pwd_drop(pwd);
	ns = linux_ns_of(td->td_proc);
	if (isroot || (ns != NULL && linux_ns_vbind_remove(ns, global))) {
		free(gbuf, M_TEMP);
		return (0);
	}
	saved = linux_ns_cred_enter(td);
	error = linux_ns_unmount_tree(ns, global);
	if (error == ENOENT)
		error = kern_unmount(td, path, 0);
	linux_ns_cred_exit(td, saved);
	free(gbuf, M_TEMP);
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

static const struct fileops linux_landlock_fileops;

#if defined(__amd64__) && !defined(COMPAT_LINUX32)
static int
linux_landlock_path(struct thread *td, int dfd, const char *upath, bool follow,
    char **out, bool *exists, int *type)
{
	struct nameidata nd;
	struct vnode *vp;
	char *kpath, *cut, *full, *fbuf, *leaf;
	int error;

	kpath = malloc(MAXPATHLEN, M_TEMP, M_WAITOK);
	error = copyinstr(upath, kpath, MAXPATHLEN, NULL);
	if (error != 0)
		goto out;
	*exists = true;
	*type = VNON;
	NDINIT_AT(&nd, LOOKUP, (follow ? FOLLOW : NOFOLLOW) | WANTPARENT,
	    UIO_SYSSPACE, kpath, dfd);
	error = namei(&nd);
	if (error == 0) {
		vp = nd.ni_vp;
		*type = vp->v_type;
		/*
		 * Reopening through fdescfs duplicates a descriptor the process
		 * already holds and cannot widen its access.  VNON reports it.
		 */
		if (vp->v_type != VDIR && vp->v_mount != NULL &&
		    strcmp(vp->v_mount->mnt_stat.f_fstypename, "fdescfs") == 0)
			*type = VNON;
		if (nd.ni_dvp != NULL &&
		    (vn_irflag_read(nd.ni_dvp) & VIRF_CROSSMP) != 0 &&
		    vp->v_type != VDIR) {
			/*
			 * A file mounted over a file has no parent to name it
			 * from; the mount point is its path.
			 */
			*out = strdup(vp->v_mount->mnt_stat.f_mntonname,
			    M_TEMP);
		} else if (vp->v_type == VDIR || nd.ni_dvp == NULL ||
		    nd.ni_dvp == vp) {
			error = vn_fullpath_global(vp, &full, &fbuf);
			if (error == 0) {
				*out = strdup(full, M_TEMP);
				free(fbuf, M_TEMP);
			}
		} else {
			error = vn_fullpath_global(nd.ni_dvp, &full, &fbuf);
			if (error == 0) {
				*out = malloc(MAXPATHLEN, M_TEMP, M_WAITOK);
				snprintf(*out, MAXPATHLEN, "%s/%.*s",
				    strcmp(full, "/") == 0 ? "" : full,
				    (int)nd.ni_cnd.cn_namelen,
				    nd.ni_cnd.cn_nameptr);
				free(fbuf, M_TEMP);
			}
		}
		NDFREE_PNBUF(&nd);
		if (nd.ni_dvp != NULL)
			vrele(nd.ni_dvp);
		vrele(vp);
		goto out;
	}
	if (error != ENOENT)
		goto out;
	*exists = false;
	cut = strrchr(kpath, '/');
	if (cut == kpath)
		cut[1] = '\0';
	else if (cut != NULL)
		*cut = '\0';
	NDINIT_AT(&nd, LOOKUP, FOLLOW, UIO_SYSSPACE, cut != NULL ? kpath : ".",
	    dfd);
	error = namei(&nd);
	if (error != 0)
		goto out;
	NDFREE_PNBUF(&nd);
	error = vn_fullpath_global(nd.ni_vp, &full, &fbuf);
	vrele(nd.ni_vp);
	if (error == 0) {
		*out = malloc(MAXPATHLEN, M_TEMP, M_WAITOK);
		(void)!copyinstr(upath, kpath, MAXPATHLEN, NULL);
		leaf = strrchr(kpath, '/');
		leaf = leaf != NULL ? leaf + 1 : kpath;
		snprintf(*out, MAXPATHLEN, "%s/%s",
		    strcmp(full, "/") == 0 ? "" : full, leaf);
		free(fbuf, M_TEMP);
	}
out:
	free(kpath, M_TEMP);
	return (error);
}

static bool
linux_landlock_covers(const char *rule, const char *path)
{
	size_t len;

	if (strcmp(rule, "/") == 0)
		return (true);
	len = strlen(rule);
	return (strncmp(rule, path, len) == 0 &&
	    (path[len] == '\0' || path[len] == '/'));
}

static int
linux_landlock_allowed(struct linux_landlock *ll, const char *path,
    uint64_t access)
{
	struct linux_landlock_rule *rule;
	uint64_t granted, wanted;

	for (; ll != NULL; ll = ll->ll_parent) {
		wanted = access & ll->ll_handled;
		if (wanted == 0)
			continue;
		granted = 0;
		SLIST_FOREACH(rule, &ll->ll_rules, llr_link)
			if (linux_landlock_covers(rule->llr_path, path))
				granted |= rule->llr_access;
		if ((wanted & ~granted) != 0)
			return (EACCES);
	}
	return (0);
}

static int
linux_landlock_one(struct thread *td, struct linux_landlock *ll, int dfd,
    const char *upath, bool follow, uint64_t ifexists, uint64_t ifnew,
    bool dirread)
{
	int type;
	uint64_t access;
	char *path;
	bool exists;
	int error;

	path = NULL;
	error = linux_landlock_path(td, dfd, upath, follow, &path, &exists,
	    &type);
	if (error != 0)
		return (0);
	if (exists && type == VNON) {
		free(path, M_TEMP);
		return (0);
	}
	access = exists ? ifexists : ifnew;
	if (dirread && exists && type == VDIR)
		access = (access & ~LL_READ_FILE) | LL_READ_DIR;
	if (exists && type == VDIR)
		access &= ~LL_EXECUTE;
	error = linux_landlock_allowed(ll, path, access);
	free(path, M_TEMP);
	return (error);
}

static uint64_t
linux_landlock_open_access(u_long flags)
{
	uint64_t access;

	access = 0;
	switch (flags & LINUX_O_ACCMODE) {
	case LINUX_O_RDONLY:
		access = LL_READ_FILE;
		break;
	case LINUX_O_WRONLY:
		access = LL_WRITE_FILE;
		break;
	default:
		access = LL_READ_FILE | LL_WRITE_FILE;
		break;
	}
	return (access);
}

static int
linux_landlock_open(struct thread *td, struct linux_landlock *ll, int dfd,
    const char *upath, u_long flags)
{

	if ((flags & LINUX_O_PATH_FLAG) != 0)
		return (0);
	return (linux_landlock_one(td, ll, dfd, upath,
	    (flags & LINUX_O_NOFOLLOW) == 0, linux_landlock_open_access(flags),
	    (flags & LINUX_O_CREAT) != 0 ? LL_MAKE_REG : 0, true));
}

static uint64_t
linux_landlock_mknod_access(u_long mode)
{

	switch (mode & S_IFMT) {
	case S_IFCHR:
		return (LL_MAKE_CHAR);
	case S_IFBLK:
		return (LL_MAKE_BLOCK);
	case S_IFIFO:
		return (LL_MAKE_FIFO);
	case S_IFSOCK:
		return (LL_MAKE_SOCK);
	default:
		return (LL_MAKE_REG);
	}
}

int
linux_landlock_check(struct thread *td)
{
	struct linux_pemuldata *pem;
	struct linux_landlock *ll;
	struct syscall_args *sa;
	uint64_t *a;
	int error;

	pem = pem_find(td->td_proc);
	if (pem == NULL || pem->pem_landlock == NULL)
		return (0);
	ll = pem->pem_landlock;
	sa = &td->td_sa;
	a = (uint64_t *)sa->args;
#define	P(i)	((const char *)(uintptr_t)a[i])
#define	D(i)	((int)a[i] == -100 ? AT_FDCWD : (int)a[i])
	error = 0;
	switch (sa->code) {
	case LINUX_SYS_linux_open:
		error = linux_landlock_open(td, ll, AT_FDCWD, P(0), a[1]);
		break;
	case LINUX_SYS_linux_openat:
		error = linux_landlock_open(td, ll, D(0), P(1), a[2]);
		break;
	case LINUX_SYS_linux_openat2: {
		uint64_t howflags;

		if (copyin((void *)(uintptr_t)a[2], &howflags,
		    sizeof(howflags)) == 0)
			error = linux_landlock_open(td, ll, D(0), P(1),
			    howflags);
		break;
	}
	case LINUX_SYS_linux_creat:
		error = linux_landlock_open(td, ll, AT_FDCWD, P(0),
		    LINUX_O_WRONLY | LINUX_O_CREAT);
		break;
	case LINUX_SYS_linux_truncate:
		error = linux_landlock_one(td, ll, AT_FDCWD, P(0), true,
		    LL_WRITE_FILE, 0, false);
		break;
	case LINUX_SYS_linux_execve:
		error = linux_landlock_one(td, ll, AT_FDCWD, P(0), true,
		    LL_EXECUTE, 0, false);
		break;
	case LINUX_SYS_linux_execveat:
		error = linux_landlock_one(td, ll, D(0), P(1), true,
		    LL_EXECUTE, 0, false);
		break;
	case LINUX_SYS_linux_mkdir:
		error = linux_landlock_one(td, ll, AT_FDCWD, P(0), false, 0,
		    LL_MAKE_DIR, false);
		break;
	case LINUX_SYS_linux_mkdirat:
		error = linux_landlock_one(td, ll, D(0), P(1), false, 0,
		    LL_MAKE_DIR, false);
		break;
	case LINUX_SYS_linux_rmdir:
		error = linux_landlock_one(td, ll, AT_FDCWD, P(0), false,
		    LL_REMOVE_DIR, 0, false);
		break;
	case LINUX_SYS_linux_unlink:
		error = linux_landlock_one(td, ll, AT_FDCWD, P(0), false,
		    LL_REMOVE_FILE, 0, false);
		break;
	case LINUX_SYS_linux_unlinkat:
		error = linux_landlock_one(td, ll, D(0), P(1), false,
		    (a[2] & 0x200) != 0 ? LL_REMOVE_DIR : LL_REMOVE_FILE, 0,
		    false);
		break;
	case LINUX_SYS_linux_symlink:
		error = linux_landlock_one(td, ll, AT_FDCWD, P(1), false, 0,
		    LL_MAKE_SYM, false);
		break;
	case LINUX_SYS_linux_symlinkat:
		error = linux_landlock_one(td, ll, (int)a[1] == -100 ?
		    AT_FDCWD : (int)a[1], P(2), false, 0, LL_MAKE_SYM, false);
		break;
	case LINUX_SYS_linux_mknod:
		error = linux_landlock_one(td, ll, AT_FDCWD, P(0), false, 0,
		    linux_landlock_mknod_access(a[1]), false);
		break;
	case LINUX_SYS_linux_mknodat:
		error = linux_landlock_one(td, ll, D(0), P(1), false, 0,
		    linux_landlock_mknod_access(a[2]), false);
		break;
	case LINUX_SYS_linux_link:
		error = linux_landlock_one(td, ll, AT_FDCWD, P(1), false, 0,
		    LL_MAKE_REG, false);
		break;
	case LINUX_SYS_linux_linkat:
		error = linux_landlock_one(td, ll, (int)a[2] == -100 ?
		    AT_FDCWD : (int)a[2], P(3), false, 0, LL_MAKE_REG, false);
		break;
	case LINUX_SYS_linux_rename:
		error = linux_landlock_one(td, ll, AT_FDCWD, P(0), false,
		    LL_REMOVE_FILE, 0, false);
		if (error == 0)
			error = linux_landlock_one(td, ll, AT_FDCWD, P(1),
			    false, LL_REMOVE_FILE | LL_MAKE_REG, LL_MAKE_REG,
			    false);
		break;
	case LINUX_SYS_linux_renameat:
	case LINUX_SYS_linux_renameat2:
		error = linux_landlock_one(td, ll, D(0), P(1), false,
		    LL_REMOVE_FILE, 0, false);
		if (error == 0)
			error = linux_landlock_one(td, ll, (int)a[2] == -100 ?
			    AT_FDCWD : (int)a[2], P(3), false,
			    LL_REMOVE_FILE | LL_MAKE_REG, LL_MAKE_REG, false);
		break;
	default:
		break;
	}
#undef	P
#undef	D
	return (error);
}
#else
int
linux_landlock_check(struct thread *td __unused)
{

	return (0);
}
#endif

static int
linux_landlock_fo_close(struct file *fp, struct thread *td __unused)
{
	struct linux_landlock_ruleset *set;
	struct linux_landlock_rule *rule;

	set = fp->f_data;
	if (set != NULL) {
		while ((rule = SLIST_FIRST(&set->lls_rules)) != NULL) {
			SLIST_REMOVE_HEAD(&set->lls_rules, llr_link);
			free(rule->llr_path, M_LINUX_NS);
			free(rule, M_LINUX_NS);
		}
		mtx_destroy(&set->lls_lock);
		free(set, M_LINUX_NS);
		fp->f_data = NULL;
	}
	return (0);
}

static int
linux_landlock_fo_stat(struct file *fp __unused, struct stat *sb,
    struct ucred *cred __unused)
{

	bzero(sb, sizeof(*sb));
	return (0);
}

static const struct fileops linux_landlock_fileops = {
	.fo_read = invfo_rdwr,
	.fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = invfo_ioctl,
	.fo_poll = invfo_poll,
	.fo_kqfilter = invfo_kqfilter,
	.fo_stat = linux_landlock_fo_stat,
	.fo_close = linux_landlock_fo_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_cmp = file_kcmp_generic,
	.fo_flags = DFLAG_PASSABLE
};

int
linux_landlock_create_ruleset(struct thread *td,
    struct linux_landlock_create_ruleset_args *args __unused)
{
	struct linux_landlock_ruleset *set;
	struct file *fp;
	uint64_t handled;
	u_long size, flags;
	int error, fd;

	size = td->td_sa.args[1];
	flags = td->td_sa.args[2];
	if (flags == LINUX_LANDLOCK_VERSION_FLAG) {
		if (td->td_sa.args[0] != 0 || size != 0)
			return (EINVAL);
		td->td_retval[0] = LINUX_LANDLOCK_ABI;
		return (0);
	}
	if (flags != 0 || size < sizeof(handled))
		return (EINVAL);
	error = copyin((void *)(uintptr_t)td->td_sa.args[0], &handled,
	    sizeof(handled));
	if (error != 0)
		return (error);
	if (handled == 0 || (handled & ~LL_ALL) != 0)
		return (EINVAL);
	set = malloc(sizeof(*set), M_LINUX_NS, M_WAITOK | M_ZERO);
	set->lls_handled = handled;
	mtx_init(&set->lls_lock, "landlock", NULL, MTX_DEF);
	SLIST_INIT(&set->lls_rules);
	error = falloc(td, &fp, &fd, O_CLOEXEC);
	if (error != 0) {
		mtx_destroy(&set->lls_lock);
		free(set, M_LINUX_NS);
		return (error);
	}
	finit(fp, FREAD, DTYPE_NONE, set, &linux_landlock_fileops);
	fdrop(fp, td);
	td->td_retval[0] = fd;
	return (0);
}

int
linux_landlock_add_rule(struct thread *td,
    struct linux_landlock_add_rule_args *args __unused)
{
	struct linux_landlock_ruleset *set;
	struct linux_landlock_rule *rule;
	struct file *fp, *pfp;
	struct {
		uint64_t	access;
		int32_t		fd;
	} __packed attr;
	char *full, *fbuf;
	int error;

	if (td->td_sa.args[3] != 0 ||
	    td->td_sa.args[1] != LINUX_LANDLOCK_RULE_PATH)
		return (EINVAL);
	error = copyin((void *)(uintptr_t)td->td_sa.args[2], &attr,
	    sizeof(attr));
	if (error != 0)
		return (error);
	error = fget(td, td->td_sa.args[0], &cap_no_rights, &fp);
	if (error != 0)
		return (error);
	if (fp->f_ops != &linux_landlock_fileops) {
		error = EBADF;
		goto out;
	}
	set = fp->f_data;
	if ((attr.access & ~set->lls_handled) != 0 || attr.access == 0) {
		error = EINVAL;
		goto out;
	}
	error = fget(td, attr.fd, &cap_no_rights, &pfp);
	if (error != 0)
		goto out;
	if (pfp->f_vnode == NULL) {
		fdrop(pfp, td);
		error = EINVAL;
		goto out;
	}
	error = vn_fullpath_global(pfp->f_vnode, &full, &fbuf);
	fdrop(pfp, td);
	if (error != 0) {
		error = 0;
		goto out;
	}
	rule = malloc(sizeof(*rule), M_LINUX_NS, M_WAITOK);
	rule->llr_access = attr.access;
	rule->llr_path = strdup(full, M_LINUX_NS);
	free(fbuf, M_TEMP);
	mtx_lock(&set->lls_lock);
	SLIST_INSERT_HEAD(&set->lls_rules, rule, llr_link);
	mtx_unlock(&set->lls_lock);
out:
	fdrop(fp, td);
	return (error);
}

int
linux_landlock_restrict_self(struct thread *td,
    struct linux_landlock_restrict_self_args *args __unused)
{
	struct linux_pemuldata *pem;
	struct linux_landlock_ruleset *set;
	struct linux_landlock_rule *rule, *copy;
	struct linux_landlock *ll;
	struct file *fp;
	int error;

	if (td->td_sa.args[1] != 0)
		return (EINVAL);
	if ((td->td_proc->p_flag2 & P2_NO_NEW_PRIVS) == 0 &&
	    priv_check(td, PRIV_SEEOTHERUIDS) != 0)
		return (EPERM);
	error = fget(td, td->td_sa.args[0], &cap_no_rights, &fp);
	if (error != 0)
		return (error);
	if (fp->f_ops != &linux_landlock_fileops) {
		fdrop(fp, td);
		return (EBADF);
	}
	set = fp->f_data;
	ll = malloc(sizeof(*ll), M_LINUX_NS, M_WAITOK | M_ZERO);
	refcount_init(&ll->ll_refs, 1);
	ll->ll_handled = set->lls_handled;
	SLIST_INIT(&ll->ll_rules);
	mtx_lock(&set->lls_lock);
	SLIST_FOREACH(rule, &set->lls_rules, llr_link) {
		copy = malloc(sizeof(*copy), M_LINUX_NS, M_NOWAIT);
		if (copy == NULL)
			break;
		copy->llr_access = rule->llr_access;
		copy->llr_path = strdup_flags(rule->llr_path, M_LINUX_NS,
		    M_NOWAIT);
		if (copy->llr_path == NULL) {
			free(copy, M_LINUX_NS);
			break;
		}
		SLIST_INSERT_HEAD(&ll->ll_rules, copy, llr_link);
	}
	mtx_unlock(&set->lls_lock);
	fdrop(fp, td);
	pem = pem_find(td->td_proc);
	sx_xlock(&pem->pem_sx);
	ll->ll_parent = pem->pem_landlock;
	pem->pem_landlock = ll;
	sx_xunlock(&pem->pem_sx);
	return (0);
}

#if defined(__amd64__)
#ifdef COMPAT_LINUX32
#define	NS_SYS(name)	LINUX32_SYS_##name
#else
#define	NS_SYS(name)	LINUX_SYS_##name
#endif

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
	case NS_SYS(setuid):
		count = 1;
		break;
	case NS_SYS(setgid):
		count = 1;
		gid = true;
		break;
	case NS_SYS(setreuid):
		count = 2;
		break;
	case NS_SYS(setregid):
		count = 2;
		gid = true;
		break;
	case NS_SYS(setresuid):
		count = 3;
		break;
	case NS_SYS(setresgid):
		count = 3;
		gid = true;
		break;
	case NS_SYS(linux_chown):
	case NS_SYS(linux_lchown):
	case NS_SYS(fchown):
		first = 1;
		break;
	case NS_SYS(linux_fchownat):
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
#ifdef COMPAT_LINUX32
	case LINUX32_SYS_linux_getuid16:
	case LINUX32_SYS_linux_geteuid16:
#endif
	case NS_SYS(linux_getuid):
	case NS_SYS(geteuid):
		if (error == 0)
			td->td_retval[0] = linux_ns_to_inner(ns->ln_uid,
			    ns->ln_nuid, td->td_retval[0]);
		break;
#ifdef COMPAT_LINUX32
	case LINUX32_SYS_linux_getgid16:
	case LINUX32_SYS_linux_getegid16:
#endif
	case NS_SYS(linux_getgid):
	case NS_SYS(getegid):
		if (error == 0)
			td->td_retval[0] = linux_ns_to_inner(ns->ln_gid,
			    ns->ln_ngid, td->td_retval[0]);
		break;
	case NS_SYS(getresuid):
	case NS_SYS(getresgid):
		if (error != 0)
			break;
		isgid = sa->code == NS_SYS(getresgid);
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
	case NS_SYS(linux_capget):
		if (error == 0 && sa->args[1] != 0 &&
		    linux_ns_to_inner(ns->ln_uid, ns->ln_nuid,
		    cred->cr_uid) == 0) {
			memset(caps, 0xff, sizeof(caps));
			caps[2] = caps[5] = 0;
			(void)copyout(caps, (void *)sa->args[1], sizeof(caps));
		}
		break;
	case NS_SYS(setuid):
	case NS_SYS(setgid):
	case NS_SYS(setreuid):
	case NS_SYS(setregid):
	case NS_SYS(setresuid):
	case NS_SYS(setresgid):
	case NS_SYS(linux_setgroups):
	case NS_SYS(linux_capset):
	case NS_SYS(linux_sethostname):
	case NS_SYS(linux_setdomainname):
	case NS_SYS(linux_chown):
	case NS_SYS(linux_lchown):
	case NS_SYS(fchown):
	case NS_SYS(linux_fchownat):
		if (error == EPERM)
			error = 0;
		break;
	}
	return (error);
}
#endif
