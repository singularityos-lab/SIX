/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Mirko Brombin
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
 * The cgroup v2 filesystem of the Linux personality.  Membership, freezing,
 * killing and accounting work; resource limits are stored and read back but
 * not enforced.  Freezing is built on job control signals, so a frozen
 * process is visible to its parent as stopped.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/dirent.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/imgact.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/namei.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/resourcevar.h>
#include <sys/sbuf.h>
#include <sys/bio.h>
#include <sys/signalvar.h>
#include <sys/stat.h>
#include <sys/sx.h>
#include <sys/sysent.h>
#include <sys/uio.h>
#include <sys/vnode.h>

#include <vm/vm.h>
#include <vm/pmap.h>
#include <vm/vm_map.h>

#include <geom/geom_disk_sched.h>

#include <compat/linux/linux_emul.h>

#define	LCG_MAXWRITE	4096
#define	LCG_MAXDEPTH	32
#define	LCG_DIRIDX	(-1)
#define	LCG_CONTROLLERS	"cpuset cpu io memory pids"
#define	LCG_NOPRESSURE							\
	"some avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"		\
	"full avg10=0.00 avg60=0.00 avg300=0.00 total=0\n"

static MALLOC_DEFINE(M_LINUX_CG, "linux_cgroup", "Linux cgroup filesystem");

enum lcg_kind {
	LCGK_PROCS,
	LCGK_THREADS,
	LCGK_FREEZE,
	LCGK_KILL,
	LCGK_EVENTS,
	LCGK_CONTROLLERS,
	LCGK_SUBTREE,
	LCGK_VALUE,
	LCGK_MEMCUR,
	LCGK_CPUSTAT,
	LCGK_PIDSCUR,
};

static const struct lcg_file {
	const char	*name;
	mode_t		mode;
	enum lcg_kind	kind;
	const char	*init;
} lcg_files[] = {
	{ "cgroup.procs", 0644, LCGK_PROCS, NULL },
	{ "cgroup.threads", 0644, LCGK_THREADS, NULL },
	{ "cgroup.freeze", 0644, LCGK_FREEZE, NULL },
	{ "cgroup.kill", 0200, LCGK_KILL, NULL },
	{ "cgroup.events", 0444, LCGK_EVENTS, NULL },
	{ "cgroup.controllers", 0444, LCGK_CONTROLLERS, NULL },
	{ "cgroup.subtree_control", 0644, LCGK_SUBTREE, NULL },
	{ "cgroup.type", 0644, LCGK_VALUE, "domain\n" },
	{ "cgroup.stat", 0444, LCGK_VALUE,
	    "nr_descendants 0\nnr_dying_descendants 0\n" },
	{ "cgroup.max.depth", 0644, LCGK_VALUE, "max\n" },
	{ "cgroup.max.descendants", 0644, LCGK_VALUE, "max\n" },
	{ "cpu.stat", 0444, LCGK_CPUSTAT, NULL },
	{ "cpu.weight", 0644, LCGK_VALUE, "100\n" },
	{ "cpu.weight.nice", 0644, LCGK_VALUE, "0\n" },
	{ "cpu.max", 0644, LCGK_VALUE, "max 100000\n" },
	{ "cpu.idle", 0644, LCGK_VALUE, "0\n" },
	{ "cpu.pressure", 0644, LCGK_VALUE, LCG_NOPRESSURE },
	{ "io.weight", 0644, LCGK_VALUE, "default 100\n" },
	{ "io.bfq.weight", 0644, LCGK_VALUE, "default 100\n" },
	{ "io.max", 0644, LCGK_VALUE, "" },
	{ "io.latency", 0644, LCGK_VALUE, "" },
	{ "io.prio.class", 0644, LCGK_VALUE, "no-change\n" },
	{ "io.stat", 0444, LCGK_VALUE, "" },
	{ "io.pressure", 0644, LCGK_VALUE, LCG_NOPRESSURE },
	{ "memory.current", 0444, LCGK_MEMCUR, NULL },
	{ "memory.peak", 0644, LCGK_MEMCUR, NULL },
	{ "memory.min", 0644, LCGK_VALUE, "0\n" },
	{ "memory.low", 0644, LCGK_VALUE, "0\n" },
	{ "memory.high", 0644, LCGK_VALUE, "max\n" },
	{ "memory.max", 0644, LCGK_VALUE, "max\n" },
	{ "memory.swap.max", 0644, LCGK_VALUE, "max\n" },
	{ "memory.swap.high", 0644, LCGK_VALUE, "max\n" },
	{ "memory.swap.current", 0444, LCGK_VALUE, "0\n" },
	{ "memory.zswap.max", 0644, LCGK_VALUE, "max\n" },
	{ "memory.oom.group", 0644, LCGK_VALUE, "0\n" },
	{ "memory.reclaim", 0200, LCGK_VALUE, "" },
	{ "memory.stat", 0444, LCGK_VALUE, "anon 0\nfile 0\n" },
	{ "memory.events", 0444, LCGK_VALUE,
	    "low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n" },
	{ "memory.pressure", 0644, LCGK_VALUE, LCG_NOPRESSURE },
	{ "pids.current", 0444, LCGK_PIDSCUR, NULL },
	{ "pids.max", 0644, LCGK_VALUE, "max\n" },
};
#define	LCG_NFILES	nitems(lcg_files)

struct lcg_owner {
	uid_t	uid;
	gid_t	gid;
};

struct lcg {
	struct lcg		*parent;
	LIST_HEAD(, lcg)	children;
	LIST_ENTRY(lcg)		sibling;
	char			name[NAME_MAX + 1];
	uint64_t		id;
	u_int			refs;
	u_int			members;
	bool			dead;
	bool			frozen;
	int			ioclass;
	uid_t			uid;
	gid_t			gid;
	mode_t			mode;
	struct timespec		birth;
	char			*subtree;
	char			*values[LCG_NFILES];
	struct lcg_owner	owners[LCG_NFILES];
};

struct lcg_vn {
	struct lcg	*cg;
	int		idx;
};

static struct sx lcg_lock;
SX_SYSINIT(linux_cgroup, &lcg_lock, "lcglk");
static struct lcg *lcg_root;
static uint64_t lcg_nextid = 2;
static struct vop_vector lcg_vnodeops;

static struct lcg *
lcg_alloc(struct lcg *parent, const char *name, size_t namelen, uid_t uid,
    gid_t gid, mode_t mode)
{
	struct lcg *cg;
	u_int i;

	sx_assert(&lcg_lock, SA_XLOCKED);
	cg = malloc(sizeof(*cg), M_LINUX_CG, M_WAITOK | M_ZERO);
	LIST_INIT(&cg->children);
	memcpy(cg->name, name, namelen);
	cg->id = lcg_nextid++;
	cg->refs = 1;
	cg->uid = uid;
	cg->gid = gid;
	cg->mode = mode;
	vfs_timestamp(&cg->birth);
	for (i = 0; i < LCG_NFILES; i++) {
		cg->owners[i].uid = uid;
		cg->owners[i].gid = gid;
	}
	cg->parent = parent;
	if (parent != NULL)
		LIST_INSERT_HEAD(&parent->children, cg, sibling);
	return (cg);
}

static void
lcg_rele(struct lcg *cg)
{
	u_int i;

	sx_assert(&lcg_lock, SA_XLOCKED);
	if (--cg->refs != 0)
		return;
	for (i = 0; i < LCG_NFILES; i++)
		free(cg->values[i], M_LINUX_CG);
	free(cg->subtree, M_LINUX_CG);
	free(cg, M_LINUX_CG);
}

static struct lcg *
lcg_rootnode(void)
{

	sx_assert(&lcg_lock, SA_XLOCKED);
	if (lcg_root == NULL)
		lcg_root = lcg_alloc(NULL, "", 0, 0, 0, 0755);
	return (lcg_root);
}

static struct lcg *
lcg_of_locked(struct proc *p)
{
	struct linux_pemuldata *pem;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	if (p->p_state != PRS_NORMAL || SV_PROC_ABI(p) != SV_ABI_LINUX)
		return (NULL);
	pem = pem_find(p);
	if (pem == NULL)
		return (NULL);
	return (pem->pem_cgroup != NULL ? pem->pem_cgroup : lcg_root);
}

static bool
lcg_within(const struct lcg *cg, const struct lcg *top)
{

	for (; cg != NULL; cg = cg->parent)
		if (cg == top)
			return (true);
	return (false);
}

void
linux_cgroup_inherit(struct linux_pemuldata *parent,
    struct linux_pemuldata *child)
{
	struct lcg *cg;

	if (parent == NULL || parent->pem_cgroup == NULL)
		return;
	sx_xlock(&lcg_lock);
	cg = parent->pem_cgroup;
	cg->refs++;
	cg->members++;
	child->pem_cgroup = cg;
	sx_xunlock(&lcg_lock);
}

void
linux_cgroup_release(struct linux_pemuldata *pem)
{
	struct lcg *cg;

	if (pem->pem_cgroup == NULL)
		return;
	sx_xlock(&lcg_lock);
	cg = pem->pem_cgroup;
	pem->pem_cgroup = NULL;
	cg->members--;
	lcg_rele(cg);
	sx_xunlock(&lcg_lock);
}

static void
lcg_sbuf_path(struct sbuf *sb, const struct lcg *cg)
{

	if (cg == NULL || cg->parent == NULL)
		return;
	lcg_sbuf_path(sb, cg->parent);
	sbuf_printf(sb, "/%s", cg->name);
}

void
linux_cgroup_proc_path(struct proc *p, struct sbuf *sb)
{
	struct linux_pemuldata *pem;
	const struct lcg *cg;

	sx_slock(&lcg_lock);
	PROC_LOCK(p);
	pem = SV_PROC_ABI(p) == SV_ABI_LINUX ? pem_find(p) : NULL;
	cg = pem != NULL ? pem->pem_cgroup : NULL;
	PROC_UNLOCK(p);
	sbuf_cat(sb, "0::");
	if (cg == NULL || cg->parent == NULL)
		sbuf_putc(sb, '/');
	else
		lcg_sbuf_path(sb, cg);
	sbuf_putc(sb, '\n');
	sx_sunlock(&lcg_lock);
}

static void
lcg_foreach_signal(struct lcg *top, int sig)
{
	struct proc *p;
	struct lcg *cg;

	sx_slock(&allproc_lock);
	FOREACH_PROC_IN_SYSTEM(p) {
		PROC_LOCK(p);
		cg = lcg_of_locked(p);
		if (cg != NULL && lcg_within(cg, top))
			kern_psignal(p, sig);
		PROC_UNLOCK(p);
	}
	sx_sunlock(&allproc_lock);
}

static bool
lcg_isfrozen(const struct lcg *cg)
{

	for (; cg != NULL; cg = cg->parent)
		if (cg->frozen)
			return (true);
	return (false);
}

static void
lcg_freeze(struct lcg *cg, bool freeze)
{
	bool before, after;

	before = lcg_isfrozen(cg);
	cg->frozen = freeze;
	after = lcg_isfrozen(cg);
	if (before != after)
		lcg_foreach_signal(cg, after ? SIGSTOP : SIGCONT);
}

static int
lcg_attach(struct lcg *cg, pid_t pid, struct thread *td)
{
	struct linux_pemuldata *pem;
	struct proc *p;
	struct lcg *old;
	bool wasfrozen, frozen;
	int error;

	if (pid == 0)
		p = td->td_proc;
	else
		p = NULL;
	if (p != NULL)
		PROC_LOCK(p);
	else if ((p = pfind(pid)) == NULL)
		return (ESRCH);
	error = p_cansignal(td, p, SIGCONT);
	pem = error == 0 && SV_PROC_ABI(p) == SV_ABI_LINUX ? pem_find(p) : NULL;
	if (error != 0 || pem == NULL) {
		PROC_UNLOCK(p);
		return (error != 0 ? error : EINVAL);
	}
	old = pem->pem_cgroup;
	wasfrozen = old != NULL && lcg_isfrozen(old);
	frozen = lcg_isfrozen(cg);
	if (cg == lcg_root) {
		pem->pem_cgroup = NULL;
	} else {
		cg->refs++;
		cg->members++;
		pem->pem_cgroup = cg;
	}
	if (wasfrozen != frozen)
		kern_psignal(p, frozen ? SIGSTOP : SIGCONT);
	PROC_UNLOCK(p);
	if (old != NULL) {
		old->members--;
		lcg_rele(old);
	}
	return (0);
}

int
linux_cgroup_fd_hold(struct thread *td, int fd, struct lcg **cgp)
{
	struct file *fp;
	struct vnode *vp;
	struct lcg_vn *vn;
	int error;

	error = fget(td, fd, &cap_no_rights, &fp);
	if (error != 0)
		return (error);
	vp = fp->f_vnode;
	if (fp->f_type != DTYPE_VNODE || vp == NULL ||
	    vp->v_op != &lcg_vnodeops) {
		fdrop(fp, td);
		return (EBADF);
	}
	vn_lock(vp, LK_SHARED | LK_RETRY);
	if (VN_IS_DOOMED(vp)) {
		VOP_UNLOCK(vp);
		fdrop(fp, td);
		return (EBADF);
	}
	vn = vp->v_data;
	sx_xlock(&lcg_lock);
	if (vn->idx != LCG_DIRIDX) {
		error = ENOTDIR;
	} else if (vn->cg->dead) {
		error = ENOENT;
	} else {
		vn->cg->refs++;
		*cgp = vn->cg;
	}
	sx_xunlock(&lcg_lock);
	VOP_UNLOCK(vp);
	fdrop(fp, td);
	return (error);
}

void
linux_cgroup_fd_drop(struct lcg *cg)
{

	sx_xlock(&lcg_lock);
	lcg_rele(cg);
	sx_xunlock(&lcg_lock);
}

/* Whether the process is in cg or below it. */
bool
linux_cgroup_proc_under(struct proc *p, struct lcg *cg)
{
	struct linux_pemuldata *pem;
	const struct lcg *cur;
	bool under;

	if (cg->parent == NULL)
		return (true);
	sx_slock(&lcg_lock);
	PROC_LOCK(p);
	pem = SV_PROC_ABI(p) == SV_ABI_LINUX ? pem_find(p) : NULL;
	cur = pem != NULL ? pem->pem_cgroup : NULL;
	PROC_UNLOCK(p);
	under = false;
	for (; cur != NULL && !under; cur = cur->parent)
		under = cur == cg;
	sx_sunlock(&lcg_lock);
	return (under);
}

static int
lcg_io_class(struct bio *bp)
{
	struct proc *p;
	struct lcg *cg;
	int class;

	p = curproc;
	if ((p->p_flag & P_SYSTEM) != 0)
		return (bp->bio_cmd == BIO_READ ? G_IO_INTERACTIVE :
		    G_IO_BACKGROUND);
	class = 0;
	PROC_LOCK(p);
	for (cg = lcg_of_locked(p); cg != NULL && class == 0; cg = cg->parent)
		class = atomic_load_int(&cg->ioclass);
	PROC_UNLOCK(p);
	return (class != 0 ? class - 1 : G_IO_NORMAL);
}

static void
lcg_io_class_init(void *arg __unused)
{

	g_io_class_hook = lcg_io_class;
}
SYSINIT(lcg_io_class, SI_SUB_DRIVERS, SI_ORDER_ANY, lcg_io_class_init, NULL);

static void
lcg_class_clear(struct lcg *cg)
{
	struct lcg *child;

	cg->ioclass = 0;
	LIST_FOREACH(child, &cg->children, sibling)
		lcg_class_clear(child);
}

/* Accepts "<class> <path>" or "clear". */
int
linux_cgroup_class_store(char *line)
{
	static const char *const names[] = { "interactive", "normal",
	    "background" };
	struct lcg *cg, *child;
	char *path, *part;
	int class, error;

	line[strcspn(line, "\n")] = '\0';
	sx_xlock(&lcg_lock);
	if (strcmp(line, "clear") == 0) {
		lcg_class_clear(lcg_rootnode());
		sx_xunlock(&lcg_lock);
		return (0);
	}
	error = EINVAL;
	path = strchr(line, ' ');
	if (path == NULL)
		goto out;
	*path++ = '\0';
	for (class = 0; class < nitems(names); class++)
		if (strcmp(line, names[class]) == 0)
			break;
	if (class == nitems(names))
		goto out;
	cg = lcg_rootnode();
	while ((part = strsep(&path, "/")) != NULL) {
		if (*part == '\0')
			continue;
		LIST_FOREACH(child, &cg->children, sibling)
			if (!child->dead && strcmp(child->name, part) == 0)
				break;
		if (child == NULL) {
			error = ENOENT;
			goto out;
		}
		cg = child;
	}
	atomic_store_int(&cg->ioclass, class + 1);
	error = 0;
out:
	sx_xunlock(&lcg_lock);
	return (error);
}

uint64_t
linux_cgroup_id(struct lcg *cg)
{

	return (cg->id);
}

/* Moves a new, still stopped process.  Consumes the reference on cg. */
void
linux_cgroup_enter(struct proc *p, struct lcg *cg)
{
	struct linux_pemuldata *pem;
	struct lcg *old;

	pem = pem_find(p);
	sx_xlock(&lcg_lock);
	old = pem->pem_cgroup;
	if (cg->parent == NULL) {
		pem->pem_cgroup = NULL;
		lcg_rele(cg);
	} else {
		cg->members++;
		pem->pem_cgroup = cg;
	}
	if (old != NULL) {
		old->members--;
		lcg_rele(old);
	}
	sx_xunlock(&lcg_lock);
}

static void
lcg_list_members(struct sbuf *sb, const struct lcg *top, bool threads)
{
	struct proc *p;
	struct thread *td;
	struct linux_emuldata *em;
	const struct lcg *cg;

	sx_slock(&allproc_lock);
	FOREACH_PROC_IN_SYSTEM(p) {
		PROC_LOCK(p);
		cg = lcg_of_locked(p);
		if (cg == top) {
			if (!threads) {
				sbuf_printf(sb, "%d\n", p->p_pid);
			} else {
				FOREACH_THREAD_IN_PROC(p, td) {
					em = em_find(td);
					sbuf_printf(sb, "%d\n", em != NULL ?
					    em->em_tid : td->td_tid);
				}
			}
		}
		PROC_UNLOCK(p);
	}
	sx_sunlock(&allproc_lock);
}

static void
lcg_tally(const struct lcg *top, uint64_t *rss, uint64_t *usec, uint64_t *pids)
{
	struct proc *p;
	struct timeval ut, st;
	const struct lcg *cg;

	*rss = *usec = *pids = 0;
	sx_slock(&allproc_lock);
	FOREACH_PROC_IN_SYSTEM(p) {
		PROC_LOCK(p);
		cg = lcg_of_locked(p);
		if (cg != NULL && lcg_within(cg, top) &&
		    (p->p_flag & P_INEXEC) == 0) {
			(*pids) += p->p_numthreads;
			*rss += ptoa((uint64_t)
			    vmspace_resident_count(p->p_vmspace));
			PROC_STATLOCK(p);
			calcru(p, &ut, &st);
			PROC_STATUNLOCK(p);
			*usec += ut.tv_sec * 1000000ULL + ut.tv_usec +
			    st.tv_sec * 1000000ULL + st.tv_usec;
		}
		PROC_UNLOCK(p);
	}
	sx_sunlock(&allproc_lock);
}

static bool
lcg_populated(const struct lcg *top)
{
	const struct lcg *c;

	if (top == lcg_root)
		return (true);
	if (top->members != 0)
		return (true);
	LIST_FOREACH(c, &top->children, sibling)
		if (lcg_populated(c))
			return (true);
	return (false);
}

static void
lcg_render(struct sbuf *sb, struct lcg *cg, int idx)
{
	const struct lcg_file *f;
	uint64_t rss, usec, pids;

	f = &lcg_files[idx];
	switch (f->kind) {
	case LCGK_PROCS:
		lcg_list_members(sb, cg, false);
		break;
	case LCGK_THREADS:
		lcg_list_members(sb, cg, true);
		break;
	case LCGK_FREEZE:
		sbuf_printf(sb, "%d\n", cg->frozen ? 1 : 0);
		break;
	case LCGK_EVENTS:
		sbuf_printf(sb, "populated %d\nfrozen %d\n",
		    lcg_populated(cg) ? 1 : 0, lcg_isfrozen(cg) ? 1 : 0);
		break;
	case LCGK_CONTROLLERS:
		sbuf_cat(sb, LCG_CONTROLLERS "\n");
		break;
	case LCGK_SUBTREE:
		if (cg->subtree != NULL)
			sbuf_cat(sb, cg->subtree);
		sbuf_putc(sb, '\n');
		break;
	case LCGK_MEMCUR:
		lcg_tally(cg, &rss, &usec, &pids);
		sbuf_printf(sb, "%ju\n", (uintmax_t)rss);
		break;
	case LCGK_CPUSTAT:
		lcg_tally(cg, &rss, &usec, &pids);
		sbuf_printf(sb, "usage_usec %ju\nuser_usec %ju\n"
		    "system_usec 0\nnr_periods 0\nnr_throttled 0\n"
		    "throttled_usec 0\n", (uintmax_t)usec, (uintmax_t)usec);
		break;
	case LCGK_PIDSCUR:
		lcg_tally(cg, &rss, &usec, &pids);
		sbuf_printf(sb, "%ju\n", (uintmax_t)pids);
		break;
	case LCGK_KILL:
		break;
	case LCGK_VALUE:
		sbuf_cat(sb, cg->values[idx] != NULL ? cg->values[idx] :
		    f->init);
		break;
	}
}

static int
lcg_subtree_apply(struct lcg *cg, char *input)
{
	struct sbuf *sb;
	char *tok, *cur, *ctl;
	const char *word;
	size_t len;
	bool keep;

	sb = sbuf_new_auto();
	cur = cg->subtree != NULL ? strdup(cg->subtree, M_TEMP) : NULL;
	while ((tok = strsep(&input, " \t\n")) != NULL) {
		if (*tok == '\0')
			continue;
		if (*tok != '+' && *tok != '-') {
			free(cur, M_TEMP);
			sbuf_delete(sb);
			return (EINVAL);
		}
		sbuf_clear(sb);
		keep = false;
		word = tok + 1;
		len = strlen(word);
		for (ctl = cur; ctl != NULL && *ctl != '\0';) {
			size_t n = strcspn(ctl, " ");

			if (n == len && strncmp(ctl, word, n) == 0)
				keep = true;
			if (n != len || strncmp(ctl, word, n) != 0 ||
			    *tok == '+') {
				if (sbuf_len(sb) != 0)
					sbuf_putc(sb, ' ');
				sbuf_bcat(sb, ctl, n);
			}
			ctl += n;
			if (*ctl == ' ')
				ctl++;
		}
		if (*tok == '+' && !keep) {
			if (sbuf_len(sb) != 0)
				sbuf_putc(sb, ' ');
			sbuf_cat(sb, word);
		}
		sbuf_finish(sb);
		free(cur, M_TEMP);
		cur = strdup(sbuf_data(sb), M_TEMP);
	}
	sbuf_delete(sb);
	free(cg->subtree, M_LINUX_CG);
	cg->subtree = cur != NULL ? strdup(cur, M_LINUX_CG) : NULL;
	free(cur, M_TEMP);
	return (0);
}

static int
lcg_store(struct lcg *cg, int idx, char *buf, size_t len, struct thread *td)
{
	const struct lcg_file *f;
	char *ep, *tok, *rest;
	long val;
	int error;

	f = &lcg_files[idx];
	switch (f->kind) {
	case LCGK_PROCS:
	case LCGK_THREADS:
		rest = buf;
		error = 0;
		while (error == 0 && (tok = strsep(&rest, " \n")) != NULL) {
			if (*tok == '\0')
				continue;
			val = strtol(tok, &ep, 10);
			if (*ep != '\0' || val < 0)
				return (EINVAL);
			error = lcg_attach(cg, (pid_t)val, td);
		}
		return (error);
	case LCGK_FREEZE:
		if (buf[0] != '0' && buf[0] != '1')
			return (EINVAL);
		lcg_freeze(cg, buf[0] == '1');
		return (0);
	case LCGK_KILL:
		if (buf[0] != '1')
			return (EINVAL);
		lcg_foreach_signal(cg, SIGKILL);
		return (0);
	case LCGK_SUBTREE:
		return (lcg_subtree_apply(cg, buf));
	case LCGK_MEMCUR:
		return (0);
	case LCGK_VALUE:
		if ((f->mode & S_IWUSR) == 0)
			return (EACCES);
		if (strcmp(f->name, "memory.reclaim") == 0)
			return (0);
		free(cg->values[idx], M_LINUX_CG);
		if (len == 0 || buf[len - 1] != '\n') {
			cg->values[idx] = malloc(len + 2, M_LINUX_CG, M_WAITOK);
			memcpy(cg->values[idx], buf, len);
			cg->values[idx][len] = '\n';
			cg->values[idx][len + 1] = '\0';
		} else {
			cg->values[idx] = strdup(buf, M_LINUX_CG);
		}
		return (0);
	default:
		return (EACCES);
	}
}

static int
lcg_vcmp(struct vnode *vp, void *arg)
{
	const struct lcg_vn *want = arg, *have = vp->v_data;

	return (have->cg != want->cg || have->idx != want->idx);
}

static int
lcg_getvp(struct mount *mp, struct lcg *cg, int idx, int flags,
    struct vnode **vpp)
{
	struct lcg_vn key, *vn;
	struct vnode *vp, *nvp;
	u_int hash;
	int error;

	key.cg = cg;
	key.idx = idx;
	hash = (u_int)(cg->id << 8) | (u_int)(idx + 1);
	error = vfs_hash_get(mp, hash, flags, curthread, vpp, lcg_vcmp, &key);
	if (error != 0 || *vpp != NULL)
		return (error);
	vn = malloc(sizeof(*vn), M_LINUX_CG, M_WAITOK);
	error = getnewvnode("cgroup2", mp, &lcg_vnodeops, &vp);
	if (error != 0) {
		free(vn, M_LINUX_CG);
		return (error);
	}
	vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
	sx_xlock(&lcg_lock);
	cg->refs++;
	sx_xunlock(&lcg_lock);
	vn->cg = cg;
	vn->idx = idx;
	vp->v_data = vn;
	vp->v_type = idx == LCG_DIRIDX ? VDIR : VREG;
	if (cg->parent == NULL && idx == LCG_DIRIDX)
		vp->v_vflag |= VV_ROOT;
	error = insmntque(vp, mp);
	if (error != 0) {
		*vpp = NULLVP;
		return (error);
	}
	vn_set_state(vp, VSTATE_CONSTRUCTED);
	error = vfs_hash_insert(vp, hash, flags, curthread, &nvp, lcg_vcmp,
	    &key);
	if (error != 0 || nvp != NULL) {
		*vpp = nvp;
		return (error);
	}
	*vpp = vp;
	return (0);
}

static int
lcg_getdotdot(struct mount *mp, void *arg, int flags, struct vnode **vpp)
{

	return (lcg_getvp(mp, arg, LCG_DIRIDX, flags, vpp));
}

static int
lcg_lookup(struct vop_lookup_args *ap)
{
	struct componentname *cnp;
	struct vnode *dvp;
	struct lcg_vn *dn;
	struct lcg *c, *found;
	u_int i;
	int error, idx;

	cnp = ap->a_cnp;
	dvp = ap->a_dvp;
	dn = dvp->v_data;
	*ap->a_vpp = NULLVP;
	if (dvp->v_type != VDIR)
		return (ENOTDIR);
	error = VOP_ACCESS(dvp, VEXEC, cnp->cn_cred, curthread);
	if (error != 0)
		return (error);
	if ((cnp->cn_flags & ISDOTDOT) != 0) {
		c = dn->cg->parent != NULL ? dn->cg->parent : dn->cg;
		if (c == dn->cg) {
			VREF(dvp);
			*ap->a_vpp = dvp;
			return (0);
		}
		return (vn_vget_ino_gen(dvp, lcg_getdotdot, c,
		    cnp->cn_lkflags, ap->a_vpp));
	}
	if (cnp->cn_namelen == 1 && cnp->cn_nameptr[0] == '.') {
		VREF(dvp);
		*ap->a_vpp = dvp;
		return (0);
	}
	found = NULL;
	idx = LCG_DIRIDX;
	sx_slock(&lcg_lock);
	if (!dn->cg->dead) {
		LIST_FOREACH(c, &dn->cg->children, sibling) {
			if (strlen(c->name) == cnp->cn_namelen &&
			    memcmp(c->name, cnp->cn_nameptr,
			    cnp->cn_namelen) == 0) {
				found = c;
				break;
			}
		}
	}
	if (found == NULL && !dn->cg->dead) {
		for (i = 0; i < LCG_NFILES; i++) {
			if (strlen(lcg_files[i].name) == cnp->cn_namelen &&
			    memcmp(lcg_files[i].name, cnp->cn_nameptr,
			    cnp->cn_namelen) == 0) {
				found = dn->cg;
				idx = i;
				break;
			}
		}
	}
	sx_sunlock(&lcg_lock);
	if (found == NULL) {
		if ((cnp->cn_flags & ISLASTCN) != 0 &&
		    cnp->cn_nameiop == CREATE) {
			error = VOP_ACCESS(dvp, VWRITE, cnp->cn_cred,
			    curthread);
			if (error != 0)
				return (error);
			return (EJUSTRETURN);
		}
		return (ENOENT);
	}
	if ((cnp->cn_flags & ISLASTCN) != 0 && cnp->cn_nameiop == DELETE) {
		error = VOP_ACCESS(dvp, VWRITE, cnp->cn_cred, curthread);
		if (error != 0)
			return (error);
	}
	return (lcg_getvp(dvp->v_mount, found, idx, cnp->cn_lkflags,
	    ap->a_vpp));
}

static void
lcg_attrs(struct vnode *vp, uid_t *uid, gid_t *gid, mode_t *mode)
{
	struct lcg_vn *vn;

	vn = vp->v_data;
	if (vn->idx == LCG_DIRIDX) {
		*uid = vn->cg->uid;
		*gid = vn->cg->gid;
		*mode = vn->cg->mode;
	} else {
		*uid = vn->cg->owners[vn->idx].uid;
		*gid = vn->cg->owners[vn->idx].gid;
		*mode = lcg_files[vn->idx].mode;
	}
}

static int
lcg_access(struct vop_access_args *ap)
{
	uid_t uid;
	gid_t gid;
	mode_t mode;

	lcg_attrs(ap->a_vp, &uid, &gid, &mode);
	return (vaccess(ap->a_vp->v_type, mode, uid, gid, ap->a_accmode,
	    ap->a_cred));
}

static int
lcg_getattr(struct vop_getattr_args *ap)
{
	struct vattr *va;
	struct vnode *vp;
	struct lcg_vn *vn;
	uid_t uid;
	gid_t gid;
	mode_t mode;

	vp = ap->a_vp;
	va = ap->a_vap;
	vn = vp->v_data;
	lcg_attrs(vp, &uid, &gid, &mode);
	va->va_type = vp->v_type;
	va->va_mode = mode;
	va->va_nlink = vp->v_type == VDIR ? 2 : 1;
	va->va_uid = uid;
	va->va_gid = gid;
	va->va_fsid = vp->v_mount->mnt_stat.f_fsid.val[0];
	va->va_fileid = (vn->cg->id << 8) | (uint64_t)(vn->idx + 1);
	va->va_size = 0;
	va->va_blocksize = PAGE_SIZE;
	va->va_atime = va->va_mtime = va->va_ctime = va->va_birthtime =
	    vn->cg->birth;
	va->va_gen = 0;
	va->va_flags = 0;
	va->va_rdev = NODEV;
	va->va_bytes = 0;
	va->va_filerev = 0;
	return (0);
}

static int
lcg_setattr(struct vop_setattr_args *ap)
{
	struct vattr *va;
	struct vnode *vp;
	struct lcg_vn *vn;
	struct ucred *cred;
	uid_t uid;
	gid_t gid;
	mode_t mode;
	int error;

	vp = ap->a_vp;
	va = ap->a_vap;
	vn = vp->v_data;
	cred = ap->a_cred;
	if (va->va_type != VNON || va->va_nlink != VNOVAL ||
	    va->va_fsid != VNOVAL || va->va_fileid != VNOVAL ||
	    va->va_blocksize != VNOVAL || va->va_rdev != VNOVAL ||
	    va->va_bytes != VNOVAL || va->va_gen != VNOVAL)
		return (EINVAL);
	lcg_attrs(vp, &uid, &gid, &mode);
	sx_xlock(&lcg_lock);
	error = 0;
	if (va->va_uid != (uid_t)VNOVAL || va->va_gid != (gid_t)VNOVAL) {
		error = priv_check_cred(cred, PRIV_VFS_CHOWN);
		if (error == 0) {
			if (vn->idx == LCG_DIRIDX) {
				if (va->va_uid != (uid_t)VNOVAL)
					vn->cg->uid = va->va_uid;
				if (va->va_gid != (gid_t)VNOVAL)
					vn->cg->gid = va->va_gid;
			} else {
				if (va->va_uid != (uid_t)VNOVAL)
					vn->cg->owners[vn->idx].uid =
					    va->va_uid;
				if (va->va_gid != (gid_t)VNOVAL)
					vn->cg->owners[vn->idx].gid =
					    va->va_gid;
			}
		}
	}
	if (error == 0 && va->va_mode != (mode_t)VNOVAL &&
	    vn->idx == LCG_DIRIDX) {
		if (cred->cr_uid != uid)
			error = priv_check_cred(cred, PRIV_VFS_ADMIN);
		if (error == 0)
			vn->cg->mode = va->va_mode & ALLPERMS;
	}
	sx_xunlock(&lcg_lock);
	return (error);
}

static int
lcg_read(struct vop_read_args *ap)
{
	struct lcg_vn *vn;
	struct sbuf *sb;
	int error;

	vn = ap->a_vp->v_data;
	if (ap->a_vp->v_type == VDIR)
		return (EISDIR);
	sb = sbuf_new_auto();
	sx_slock(&lcg_lock);
	lcg_render(sb, vn->cg, vn->idx);
	sx_sunlock(&lcg_lock);
	sbuf_finish(sb);
	error = uiomove_frombuf(sbuf_data(sb), sbuf_len(sb), ap->a_uio);
	sbuf_delete(sb);
	return (error);
}

static void
lcg_events_changed(struct mount *mp, struct lcg *cg)
{
	struct vnode *vp;
	u_int i;

	for (i = 0; i < LCG_NFILES; i++) {
		if (lcg_files[i].kind != LCGK_EVENTS)
			continue;
		if (lcg_getvp(mp, cg, i, LK_EXCLUSIVE, &vp) == 0) {
			INOTIFY(vp, IN_MODIFY);
			vput(vp);
		}
		return;
	}
}

static int
lcg_write(struct vop_write_args *ap)
{
	struct lcg_vn *vn;
	struct uio *uio;
	char *buf;
	size_t len;
	int error;

	vn = ap->a_vp->v_data;
	uio = ap->a_uio;
	if (ap->a_vp->v_type == VDIR)
		return (EISDIR);
	if (uio->uio_resid > LCG_MAXWRITE)
		return (E2BIG);
	len = uio->uio_resid;
	buf = malloc(len + 1, M_LINUX_CG, M_WAITOK);
	error = uiomove(buf, len, uio);
	if (error == 0) {
		buf[len] = '\0';
		sx_xlock(&lcg_lock);
		error = vn->cg->dead ? ENOENT :
		    lcg_store(vn->cg, vn->idx, buf, strlen(buf), curthread);
		sx_xunlock(&lcg_lock);
		if (error == 0 && lcg_files[vn->idx].kind == LCGK_FREEZE)
			lcg_events_changed(ap->a_vp->v_mount, vn->cg);
	}
	free(buf, M_LINUX_CG);
	return (error);
}

static int
lcg_readdir(struct vop_readdir_args *ap)
{
	struct lcg_vn *vn;
	struct lcg *c;
	struct uio *uio;
	struct dirent d;
	off_t pos, skip;
	u_int i, total, n;
	int error;

	vn = ap->a_vp->v_data;
	uio = ap->a_uio;
	if (ap->a_vp->v_type != VDIR)
		return (ENOTDIR);
	skip = uio->uio_offset / sizeof(struct dirent);
	if (uio->uio_offset % sizeof(struct dirent) != 0)
		return (EINVAL);
	sx_slock(&lcg_lock);
	total = 2 + LCG_NFILES;
	LIST_FOREACH(c, &vn->cg->children, sibling)
		total++;
	error = 0;
	c = LIST_FIRST(&vn->cg->children);
	for (n = 0, pos = 0; n < total && error == 0; n++, pos++) {
		if (uio->uio_resid < sizeof(struct dirent))
			break;
		if (n < 2) {
			d.d_type = DT_DIR;
			d.d_fileno = (vn->cg->id << 8) | 0;
			strlcpy(d.d_name, n == 0 ? "." : "..",
			    sizeof(d.d_name));
		} else if (n < 2 + LCG_NFILES) {
			i = n - 2;
			d.d_type = DT_REG;
			d.d_fileno = (vn->cg->id << 8) | (uint64_t)(i + 1);
			strlcpy(d.d_name, lcg_files[i].name, sizeof(d.d_name));
		} else {
			d.d_type = DT_DIR;
			d.d_fileno = c->id << 8;
			strlcpy(d.d_name, c->name, sizeof(d.d_name));
			c = LIST_NEXT(c, sibling);
		}
		if (pos < skip)
			continue;
		d.d_reclen = sizeof(d);
		d.d_namlen = strlen(d.d_name);
		d.d_off = (pos + 1) * sizeof(struct dirent);
		dirent_terminate(&d);
		error = uiomove(&d, sizeof(d), uio);
	}
	if (ap->a_eofflag != NULL)
		*ap->a_eofflag = n >= total;
	sx_sunlock(&lcg_lock);
	return (error);
}

static int
lcg_mkdir(struct vop_mkdir_args *ap)
{
	struct componentname *cnp;
	struct lcg_vn *dn;
	struct lcg *cg;
	u_int depth;
	const struct lcg *up;
	int error;

	cnp = ap->a_cnp;
	dn = ap->a_dvp->v_data;
	if (cnp->cn_namelen > NAME_MAX)
		return (ENAMETOOLONG);
	if (memchr(cnp->cn_nameptr, '\n', cnp->cn_namelen) != NULL)
		return (EINVAL);
	sx_xlock(&lcg_lock);
	depth = 0;
	for (up = dn->cg; up != NULL; up = up->parent)
		depth++;
	if (dn->cg->dead) {
		sx_xunlock(&lcg_lock);
		return (ENOENT);
	}
	if (depth >= LCG_MAXDEPTH) {
		sx_xunlock(&lcg_lock);
		return (EAGAIN);
	}
	cg = lcg_alloc(dn->cg, cnp->cn_nameptr, cnp->cn_namelen,
	    cnp->cn_cred->cr_uid, cnp->cn_cred->cr_gid,
	    ap->a_vap->va_mode & ALLPERMS);
	sx_xunlock(&lcg_lock);
	error = lcg_getvp(ap->a_dvp->v_mount, cg, LCG_DIRIDX,
	    LK_EXCLUSIVE, ap->a_vpp);
	return (error);
}

static int
lcg_rmdir(struct vop_rmdir_args *ap)
{
	struct lcg_vn *vn;
	struct lcg *cg;
	int error;

	vn = ap->a_vp->v_data;
	cg = vn->cg;
	sx_xlock(&lcg_lock);
	if (cg->parent == NULL)
		error = EBUSY;
	else if (cg->members != 0 || !LIST_EMPTY(&cg->children))
		error = EBUSY;
	else if (cg->dead)
		error = ENOENT;
	else {
		cg->dead = true;
		LIST_REMOVE(cg, sibling);
		lcg_rele(cg);
		error = 0;
	}
	sx_xunlock(&lcg_lock);
	return (error);
}

static int
lcg_reclaim(struct vop_reclaim_args *ap)
{
	struct vnode *vp;
	struct lcg_vn *vn;

	vp = ap->a_vp;
	vn = vp->v_data;
	vfs_hash_remove(vp);
	vp->v_data = NULL;
	sx_xlock(&lcg_lock);
	lcg_rele(vn->cg);
	sx_xunlock(&lcg_lock);
	free(vn, M_LINUX_CG);
	return (0);
}

static int
lcg_inactive(struct vop_inactive_args *ap)
{
	struct lcg_vn *vn;

	vn = ap->a_vp->v_data;
	if (vn->cg->dead)
		vrecycle(ap->a_vp);
	return (0);
}

static struct vop_vector lcg_vnodeops = {
	.vop_default =		&default_vnodeops,
	.vop_access =		lcg_access,
	.vop_cachedlookup =	VOP_EOPNOTSUPP,
	.vop_getattr =		lcg_getattr,
	.vop_inactive =		lcg_inactive,
	.vop_lookup =		lcg_lookup,
	.vop_mkdir =		lcg_mkdir,
	.vop_pathconf =		vop_stdpathconf,
	.vop_read =		lcg_read,
	.vop_readdir =		lcg_readdir,
	.vop_reclaim =		lcg_reclaim,
	.vop_rmdir =		lcg_rmdir,
	.vop_setattr =		lcg_setattr,
	.vop_write =		lcg_write,
	.vop_fsync =		VOP_NULL,
};
VFS_VOP_VECTOR_REGISTER(lcg_vnodeops);

static int
lcg_mount(struct mount *mp)
{

	if ((mp->mnt_flag & (MNT_UPDATE | MNT_ROOTFS)) != 0)
		return (EOPNOTSUPP);
	sx_xlock(&lcg_lock);
	mp->mnt_data = lcg_rootnode();
	sx_xunlock(&lcg_lock);
	vfs_getnewfsid(mp);
	vfs_mountedfrom(mp, "cgroup2");
	return (0);
}

static int
lcg_unmount(struct mount *mp, int mntflags)
{
	int error;

	error = vflush(mp, 0, (mntflags & MNT_FORCE) != 0 ? FORCECLOSE : 0,
	    curthread);
	if (error == 0)
		mp->mnt_data = NULL;
	return (error);
}

static int
lcg_root_vp(struct mount *mp, int flags, struct vnode **vpp)
{

	return (lcg_getvp(mp, mp->mnt_data, LCG_DIRIDX, flags, vpp));
}

static int
lcg_statfs(struct mount *mp, struct statfs *sbp)
{

	sbp->f_bsize = PAGE_SIZE;
	sbp->f_iosize = PAGE_SIZE;
	sbp->f_blocks = sbp->f_bfree = sbp->f_bavail = 0;
	sbp->f_files = sbp->f_ffree = 0;
	return (0);
}

static struct vfsops lcg_vfsops = {
	.vfs_mount =		lcg_mount,
	.vfs_root =		lcg_root_vp,
	.vfs_statfs =		lcg_statfs,
	.vfs_unmount =		lcg_unmount,
};
VFS_SET(lcg_vfsops, cgroup2, VFCF_SYNTHETIC);
