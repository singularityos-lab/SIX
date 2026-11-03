/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * Linux process descriptors.  A pidfd names a process that already exists,
 * which procdesc cannot do, so it records the pid and the start time and
 * learns about the exit from the zombie transition: a poller woken here can
 * always collect the status without blocking.
 */

#include "opt_six.h"
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/event.h>
#include <sys/eventhandler.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/filio.h>
#include <sys/kernel.h>
#include <sys/linker.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/poll.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/resourcevar.h>
#include <sys/sbuf.h>
#include <sys/selinfo.h>
#include <sys/signalvar.h>
#include <sys/stat.h>
#include <sys/syscallsubr.h>
#include <sys/user.h>

#ifdef COMPAT_LINUX32
#include <machine/../linux32/linux.h>
#include <machine/../linux32/linux32_proto.h>
#else
#include <machine/../linux/linux.h>
#include <machine/../linux/linux_proto.h>
#endif

#include <compat/linux/linux_file.h>
#include <compat/linux/linux_misc.h>
#include <compat/linux/linux_signal.h>
#include <compat/linux/linux_util.h>

#ifdef SIX
#include <security/mac_six/mac_six.h>
#endif

#define	LINUX_PIDFD_NONBLOCK	LINUX_O_NONBLOCK

struct linux_pidfd {
	LIST_ENTRY(linux_pidfd) lp_link;	/* (l) */
	pid_t		lp_pid;
	struct timeval	lp_start;
	bool		lp_exited;		/* (l) */
	struct selinfo	lp_sel;			/* (l) */
};

static LIST_HEAD(, linux_pidfd) linux_pidfd_list =
    LIST_HEAD_INITIALIZER(linux_pidfd_list);
static struct mtx linux_pidfd_lock;
static eventhandler_tag linux_pidfd_tag;

static fo_poll_t	linux_pidfd_poll;
static fo_kqfilter_t	linux_pidfd_kqfilter;
static fo_ioctl_t	linux_pidfd_ioctl;
static fo_stat_t	linux_pidfd_stat;
static fo_close_t	linux_pidfd_close;
static fo_fill_kinfo_t	linux_pidfd_fill_kinfo;

static const struct fileops linux_pidfdops = {
	.fo_read = invfo_rdwr,
	.fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = linux_pidfd_ioctl,
	.fo_poll = linux_pidfd_poll,
	.fo_kqfilter = linux_pidfd_kqfilter,
	.fo_stat = linux_pidfd_stat,
	.fo_close = linux_pidfd_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_fill_kinfo = linux_pidfd_fill_kinfo,
	.fo_cmp = file_kcmp_generic,
	.fo_flags = DFLAG_PASSABLE
};

static void
linux_pidfd_zombie(void *arg __unused, struct proc *p)
{
	struct linux_pidfd *lp;

	mtx_lock(&linux_pidfd_lock);
	LIST_FOREACH(lp, &linux_pidfd_list, lp_link) {
		if (lp->lp_pid != p->p_pid || lp->lp_exited)
			continue;
		lp->lp_exited = true;
		selwakeup(&lp->lp_sel);
		KNOTE_LOCKED(&lp->lp_sel.si_note, 0);
	}
	mtx_unlock(&linux_pidfd_lock);
}

#ifdef SIX
/*
 * Both Linux ABIs share this layout, so a pidfd made by either one reads
 * the same way whichever registered the hook.
 */
static void
linux_pidfd_fdinfo(struct file *fp, struct sbuf *sb)
{
	struct linux_pidfd *lp;
	pid_t pid;

	if (fp->f_type != DTYPE_PIDFD)
		return;
	lp = fp->f_data;
	pid = atomic_load_bool(&lp->lp_exited) ? -1 : lp->lp_pid;
	sbuf_printf(sb, "Pid:\t%d\nNSpid:\t%d\n", pid, pid);
}
#endif

static void
linux_pidfd_init(void *arg __unused)
{

	mtx_init(&linux_pidfd_lock, "linux pidfd", NULL, MTX_DEF);
	linux_pidfd_tag = EVENTHANDLER_REGISTER(process_zombie,
	    linux_pidfd_zombie, NULL, EVENTHANDLER_PRI_ANY);
#ifdef SIX
	file_fdinfo_hook = linux_pidfd_fdinfo;
#endif
}
SYSINIT(linux_pidfd, SI_SUB_EXEC, SI_ORDER_ANY, linux_pidfd_init, NULL);

static void
linux_pidfd_uninit(void *arg __unused)
{

#ifdef SIX
	if (file_fdinfo_hook == linux_pidfd_fdinfo)
		file_fdinfo_hook = NULL;
#endif
	EVENTHANDLER_DEREGISTER(process_zombie, linux_pidfd_tag);
	mtx_destroy(&linux_pidfd_lock);
}
SYSUNINIT(linux_pidfd, SI_SUB_EXEC, SI_ORDER_ANY, linux_pidfd_uninit, NULL);

static int
linux_pidfd_poll(struct file *fp, int events, struct ucred *active_cred,
    struct thread *td)
{
	struct linux_pidfd *lp;
	int revents;

	lp = fp->f_data;
	revents = 0;
	mtx_lock(&linux_pidfd_lock);
	if (lp->lp_exited)
		revents = events & (POLLIN | POLLRDNORM);
	else if ((events & (POLLIN | POLLRDNORM)) != 0)
		selrecord(td, &lp->lp_sel);
	mtx_unlock(&linux_pidfd_lock);
	return (revents);
}

static void
filt_linux_pidfd_detach(struct knote *kn)
{
	struct linux_pidfd *lp;

	lp = kn->kn_fp->f_data;
	knlist_remove(&lp->lp_sel.si_note, kn, 0);
}

static int
filt_linux_pidfd_read(struct knote *kn, long hint)
{
	struct linux_pidfd *lp;

	lp = kn->kn_fp->f_data;
	mtx_assert(&linux_pidfd_lock, MA_OWNED);
	return (lp->lp_exited);
}

static const struct filterops linux_pidfd_rfiltops = {
	.f_isfd = 1,
	.f_detach = filt_linux_pidfd_detach,
	.f_event = filt_linux_pidfd_read,
};

static int
linux_pidfd_kqfilter(struct file *fp, struct knote *kn)
{
	struct linux_pidfd *lp;

	if (kn->kn_filter != EVFILT_READ)
		return (EINVAL);
	lp = fp->f_data;
	kn->kn_fop = &linux_pidfd_rfiltops;
	knlist_add(&lp->lp_sel.si_note, kn, 0);
	return (0);
}

static int
linux_pidfd_ioctl(struct file *fp, u_long cmd, void *data,
    struct ucred *active_cred, struct thread *td)
{

	return (cmd == FIONBIO ? 0 : ENOTTY);
}

static int
linux_pidfd_stat(struct file *fp, struct stat *st, struct ucred *active_cred)
{

	bzero(st, sizeof(*st));
	st->st_mode = S_IFREG | S_IRUSR | S_IWUSR;
	return (0);
}

static int
linux_pidfd_fill_kinfo(struct file *fp, struct kinfo_file *kif,
    struct filedesc *fdp)
{

	kif->kf_type = KF_TYPE_UNKNOWN;
	return (0);
}

static int
linux_pidfd_close(struct file *fp, struct thread *td)
{
	struct linux_pidfd *lp;

	lp = fp->f_data;
	mtx_lock(&linux_pidfd_lock);
	LIST_REMOVE(lp, lp_link);
	mtx_unlock(&linux_pidfd_lock);
	seldrain(&lp->lp_sel);
	knlist_destroy(&lp->lp_sel.si_note);
	free(lp, M_LINUX);
	return (0);
}

/*
 * Confined tasks hold no domain charge for a pidfd.  clone(2) asks before it
 * creates the child, so a refused pidfd never leaves an unreported process.
 */
int
linux_pidfd_permitted(struct thread *td)
{

#ifdef SIX
	if (mac_six_cred_is_managed(td->td_ucred))
		return (EPERM);
#endif
	return (0);
}

int
linux_pidfd_open(struct thread *td, struct linux_pidfd_open_args *args)
{
	struct linux_pidfd *lp;
	struct file *fp;
	struct proc *p;
	int error, fd, fflags;

	if ((args->flags & ~LINUX_PIDFD_NONBLOCK) != 0 || args->pid <= 0)
		return (EINVAL);
	error = linux_pidfd_permitted(td);
	if (error != 0)
		return (error);
	error = falloc_noinstall(td, &fp);
	if (error != 0)
		return (error);
	lp = malloc(sizeof(*lp), M_LINUX, M_WAITOK | M_ZERO);
	knlist_init_mtx(&lp->lp_sel.si_note, &linux_pidfd_lock);
	lp->lp_pid = args->pid;

	/* The list insert sits under the proc lock so no exit is missed. */
	p = pfind_any(args->pid);
	if (p == NULL) {
		error = ESRCH;
		goto fail;
	}
	if ((error = p_cansee(td, p)) != 0) {
		PROC_UNLOCK(p);
		goto fail;
	}
	lp->lp_start = p->p_stats->p_start;
	mtx_lock(&linux_pidfd_lock);
	lp->lp_exited = p->p_state == PRS_ZOMBIE;
	LIST_INSERT_HEAD(&linux_pidfd_list, lp, lp_link);
	mtx_unlock(&linux_pidfd_lock);
	PROC_UNLOCK(p);

	fflags = FREAD | FWRITE;
	if ((args->flags & LINUX_PIDFD_NONBLOCK) != 0)
		fflags |= FNONBLOCK;
	finit(fp, fflags, DTYPE_PIDFD, lp, &linux_pidfdops);
#ifdef KLD_MODULE
#if defined(COMPAT_LINUX32) || defined(__i386__)
	error = linker_reference_module("linux", NULL, &fp->f_ops_owner);
#elif defined(__aarch64__)
	error = linker_reference_module("linux64elf", NULL, &fp->f_ops_owner);
#else
	error = linker_reference_module("linux64", NULL, &fp->f_ops_owner);
#endif
	if (error != 0) {
		fdrop(fp, td);
		return (error);
	}
#endif
	error = finstall(td, fp, &fd, O_CLOEXEC, NULL);
	fdrop(fp, td);
	if (error == 0)
		td->td_retval[0] = fd;
	return (error);
fail:
	knlist_destroy(&lp->lp_sel.si_note);
	free(lp, M_LINUX);
	fdrop(fp, td);
	return (error);
}

static int
linux_pidfd_get(struct thread *td, int fd, struct file **fpp)
{
	struct file *fp;
	int error;

	error = fget(td, fd, &cap_no_rights, &fp);
	if (error != 0)
		return (error);
	if (fp->f_ops != &linux_pidfdops) {
		fdrop(fp, td);
		return (EBADF);
	}
	*fpp = fp;
	return (0);
}

int
linux_pidfd_getfd(struct thread *td, struct linux_pidfd_getfd_args *args)
{
	struct file *fp;
	struct proc *p;
	pid_t pid;
	int error, fd;

	if (args->flags != 0)
		return (EINVAL);
	error = linux_pidfd_to_pid(td, args->pidfd, &pid);
	if (error != 0)
		return (error);
	error = pget(pid, PGET_CANDEBUG | PGET_NOTWEXIT | PGET_HOLD, &p);
	if (error != 0)
		return (error);
	error = fget_remote(td, p, args->fd, &fp);
	PRELE(p);
	if (error != 0)
		return (error == ENOENT ? EBADF : error);
	error = finstall(td, fp, &fd, O_CLOEXEC, NULL);
	fdrop(fp, td);
	if (error == 0)
		td->td_retval[0] = fd;
	return (error);
}

int
linux_pidfd_to_pid(struct thread *td, int fd, pid_t *pid)
{
	struct linux_pidfd *lp;
	struct file *fp;
	int error;

	error = linux_pidfd_get(td, fd, &fp);
	if (error != 0)
		return (error);
	lp = fp->f_data;
	*pid = lp->lp_pid;
	fdrop(fp, td);
	return (0);
}

int
linux_pidfd_send_signal(struct thread *td,
    struct linux_pidfd_send_signal_args *args)
{
	struct linux_pidfd *lp;
	struct file *fp;
	struct proc *p;
	int error, sig;

	if (args->flags != 0 || args->info != NULL)
		return (EINVAL);
	if (args->sig != 0 && !LINUX_SIG_VALID(args->sig))
		return (EINVAL);
	sig = args->sig > 0 ? linux_to_bsd_signal(args->sig) : 0;
	error = linux_pidfd_get(td, args->pidfd, &fp);
	if (error != 0)
		return (error);
	lp = fp->f_data;
	p = pfind(lp->lp_pid);
	if (p == NULL) {
		error = ESRCH;
	} else {
		/* A reused pid must not receive what was meant for the old one. */
		if (timevalcmp(&p->p_stats->p_start, &lp->lp_start, !=))
			error = ESRCH;
		PROC_UNLOCK(p);
	}
	if (error == 0)
		error = kern_kill(td, lp->lp_pid, sig);
	fdrop(fp, td);
	return (error);
}
