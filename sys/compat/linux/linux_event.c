/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2007 Roman Divacky
 * Copyright (c) 2014 Dmitry Chagin <dchagin@FreeBSD.org>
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

#include "opt_six.h"

#include <sys/param.h>
#include <sys/callout.h>
#include <sys/capsicum.h>
#include <sys/errno.h>
#include <sys/event.h>
#include <sys/eventfd.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/filio.h>
#include <sys/limits.h>
#include <sys/linker.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/poll.h>
#include <sys/proc.h>
#include <sys/selinfo.h>
#include <sys/specialfd.h>
#include <sys/stat.h>
#include <sys/sx.h>
#include <sys/syscallsubr.h>
#include <sys/timerfd.h>
#include <sys/timespec.h>
#include <sys/uio.h>
#include <sys/user.h>

#ifdef COMPAT_LINUX32
#include <machine/../linux32/linux.h>
#include <machine/../linux32/linux32_proto.h>
#else
#include <machine/../linux/linux.h>
#include <machine/../linux/linux_proto.h>
#endif

#include <machine/atomic.h>

#ifdef SIX
#include <security/mac_six/mac_six.h>
#include <security/mac_six/six_domain.h>
#include <six/six_handle.h>
#include <six/six_wait.h>
#endif

#include <compat/linux/linux_emul.h>
#include <compat/linux/linux_event.h>
#include <compat/linux/linux_file.h>
#include <compat/linux/linux_misc.h>
#include <compat/linux/linux_signal.h>
#include <compat/linux/linux_time.h>
#include <compat/linux/linux_util.h>

struct linux_signalfd {
	volatile uint64_t	mask;
#ifdef SIX
	struct six_domain_charge *memory;
	uint64_t generation;
	uint64_t policy_epoch;
#endif
};

#ifdef SIX
struct linux_signalfd_admission {
	struct six_domain *domain;
	uint64_t generation;
	uint64_t policy_epoch;
	struct six_domain_effect effects[2];
	struct mac_six_effect_guard guards[2];
};

static int
linux_signalfd_admission_init(struct ucred *cred, struct proc *p,
    bool locked, struct linux_signalfd_admission *admission)
{
	struct mac_six_subject_token subject;
	int error;

	bzero(admission, sizeof(*admission));
	error = mac_six_cred_domain(cred, &admission->domain);
	if (error != 0)
		return (error);
	if (admission->domain != NULL) {
		error = mac_six_subject_token(cred, &subject);
		if (error != 0)
			return (error);
		admission->generation = subject.mst_domain_generation;
		admission->policy_epoch = subject.mst_policy_epoch;
	} else if (locked) {
		admission->domain = six_handle_domain_borrow_epoch_locked(p,
		    &admission->generation, &admission->policy_epoch);
	} else {
		admission->domain = six_handle_domain_borrow_epoch(p,
		    &admission->generation, &admission->policy_epoch);
	}
	if (admission->domain == NULL && mac_six_cred_is_managed(cred))
		return (EAUTH);
	return (0);
}

static int
linux_signalfd_admission_resume(struct linux_signalfd *sfd,
    struct linux_signalfd_admission *admission)
{
	struct six_domain *domains[2];
	uint64_t generations[2], epochs[2];
	u_int i;
	int error;

	domains[0] = sfd->memory != NULL ?
	    six_domain_charge_domain(sfd->memory) : NULL;
	generations[0] = sfd->generation;
	epochs[0] = sfd->policy_epoch;
	domains[1] = admission->domain;
	generations[1] = admission->generation;
	epochs[1] = admission->policy_epoch;
	for (i = 0; i < nitems(domains); i++) {
		if (domains[i] == NULL)
			continue;
		error = six_domain_effect_enter(domains[i], generations[i],
		    epochs[i], &admission->effects[i]);
		if (error == 0)
			error = mac_six_effect_guard_enter(
			    six_domain_grant_set(domains[i]), generations[i],
			    epochs[i], &admission->guards[i]);
		if (error != 0)
			return (error);
	}
	return (0);
}

static void
linux_signalfd_admission_pause(struct linux_signalfd_admission *admission)
{
	int i;

	for (i = nitems(admission->effects) - 1; i >= 0; i--) {
		mac_six_effect_guard_exit(&admission->guards[i]);
		six_domain_effect_exit(&admission->effects[i]);
	}
}

static void
linux_signalfd_admission_exit(struct linux_signalfd_admission *admission)
{

	linux_signalfd_admission_pause(admission);
	if (admission->domain != NULL)
		six_domain_drop(admission->domain);
}
#endif

_Static_assert(sizeof(l_sigset_t) == sizeof(uint64_t),
    "Linux signal descriptor mask size changed");

static fo_rdwr_t	linux_signalfd_read;
static fo_ioctl_t	linux_signalfd_ioctl;
static fo_poll_t	linux_signalfd_poll;
static fo_kqfilter_t	linux_signalfd_kqfilter;
static fo_stat_t	linux_signalfd_stat;
static fo_close_t	linux_signalfd_close;
static fo_fill_kinfo_t	linux_signalfd_fill_kinfo;
static void	filt_linux_signalfd_detach(struct knote *);
static int	filt_linux_signalfd_read(struct knote *, long);

static const struct fileops linux_signalfdops = {
	.fo_read = linux_signalfd_read,
	.fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = linux_signalfd_ioctl,
	.fo_poll = linux_signalfd_poll,
	.fo_kqfilter = linux_signalfd_kqfilter,
	.fo_stat = linux_signalfd_stat,
	.fo_close = linux_signalfd_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_fill_kinfo = linux_signalfd_fill_kinfo,
	.fo_cmp = file_kcmp_generic,
	.fo_flags = DFLAG_PASSABLE
};

static const struct filterops linux_signalfd_rfiltops = {
	.f_isfd = 1,
	.f_detach = filt_linux_signalfd_detach,
	.f_event = filt_linux_signalfd_read,
};

typedef uint64_t	epoll_udata_t;

struct epoll_event {
	uint32_t	events;
	epoll_udata_t	data;
}
#if defined(__amd64__)
__attribute__((packed))
#endif
;

#define	LINUX_MAX_EVENTS	(INT_MAX / sizeof(struct epoll_event))

static int	epoll_to_kevent(struct thread *td, int fd,
		    struct epoll_event *l_event, struct kevent *kevent,
		    int *nkevents);
static void	kevent_to_epoll(struct kevent *kevent, struct epoll_event *l_event);
static int	epoll_kev_copyout(void *arg, struct kevent *kevp, int count);
static int	epoll_kev_copyin(void *arg, struct kevent *kevp, int count);
static int	epoll_register_kevent(struct thread *td, struct file *epfp,
		    int fd, int filter, unsigned int flags);
static int	epoll_fd_registered(struct thread *td, struct file *epfp,
		    int fd);
static int	epoll_delete_all_events(struct thread *td, struct file *epfp,
		    int fd);

struct epoll_copyin_args {
	struct kevent	*changelist;
};

struct epoll_copyout_args {
	struct epoll_event	*leventlist;
	struct proc		*p;
	uint32_t		count;
	int			error;
};

static int
epoll_create_common(struct thread *td, int flags)
{

	return (kern_kqueue(td, flags, false, NULL));
}

#ifdef LINUX_LEGACY_SYSCALLS
int
linux_epoll_create(struct thread *td, struct linux_epoll_create_args *args)
{

	/*
	 * args->size is unused. Linux just tests it
	 * and then forgets it as well.
	 */
	if (args->size <= 0)
		return (EINVAL);

	return (epoll_create_common(td, 0));
}
#endif

int
linux_epoll_create1(struct thread *td, struct linux_epoll_create1_args *args)
{
	int flags;

	if ((args->flags & ~(LINUX_O_CLOEXEC)) != 0)
		return (EINVAL);

	flags = 0;
	if ((args->flags & LINUX_O_CLOEXEC) != 0)
		flags |= O_CLOEXEC;

	return (epoll_create_common(td, flags));
}

/* Structure converting function from epoll to kevent. */
static int
epoll_to_kevent(struct thread *td, int fd, struct epoll_event *l_event,
    struct kevent *kevent, int *nkevents)
{
	uint32_t levents = l_event->events;
	struct linux_pemuldata *pem;
	struct proc *p;
	unsigned short kev_flags = EV_ADD | EV_ENABLE;

	/* flags related to how event is registered */
	if ((levents & LINUX_EPOLLONESHOT) != 0)
		kev_flags |= EV_DISPATCH;
	if ((levents & LINUX_EPOLLET) != 0)
		kev_flags |= EV_CLEAR;
	if ((levents & LINUX_EPOLLERR) != 0)
		kev_flags |= EV_ERROR;
	if ((levents & LINUX_EPOLLRDHUP) != 0)
		kev_flags |= EV_EOF;

	/* flags related to what event is registered */
	if ((levents & LINUX_EPOLL_EVRD) != 0) {
		EV_SET(kevent, fd, EVFILT_READ, kev_flags, 0, 0, 0);
		kevent->ext[0] = l_event->data;
		++kevent;
		++(*nkevents);
	}
	if ((levents & LINUX_EPOLL_EVWR) != 0) {
		EV_SET(kevent, fd, EVFILT_WRITE, kev_flags, 0, 0, 0);
		kevent->ext[0] = l_event->data;
		++kevent;
		++(*nkevents);
	}
	/* zero event mask is legal */
	if ((levents & (LINUX_EPOLL_EVRD | LINUX_EPOLL_EVWR)) == 0) {
		EV_SET(kevent++, fd, EVFILT_READ, EV_ADD|EV_DISABLE, 0, 0, 0);
		++(*nkevents);
	}

	if ((levents & ~(LINUX_EPOLL_EVSUP)) != 0) {
		p = td->td_proc;

		pem = pem_find(p);
		KASSERT(pem != NULL, ("epoll proc emuldata not found.\n"));

		LINUX_PEM_XLOCK(pem);
		if ((pem->flags & LINUX_XUNSUP_EPOLL) == 0) {
			pem->flags |= LINUX_XUNSUP_EPOLL;
			LINUX_PEM_XUNLOCK(pem);
			linux_msg(td, "epoll_ctl unsupported flags: 0x%x",
			    levents);
		} else
			LINUX_PEM_XUNLOCK(pem);
		return (EINVAL);
	}

	return (0);
}

/*
 * Structure converting function from kevent to epoll. In a case
 * this is called on error in registration we store the error in
 * event->data and pick it up later in linux_epoll_ctl().
 */
static void
kevent_to_epoll(struct kevent *kevent, struct epoll_event *l_event)
{

	l_event->data = kevent->ext[0];

	if ((kevent->flags & EV_ERROR) != 0) {
		l_event->events = LINUX_EPOLLERR;
		return;
	}

	/* XXX EPOLLPRI, EPOLLHUP */
	switch (kevent->filter) {
	case EVFILT_READ:
		l_event->events = LINUX_EPOLLIN;
		if ((kevent->flags & EV_EOF) != 0)
			l_event->events |= LINUX_EPOLLRDHUP;
	break;
	case EVFILT_WRITE:
		l_event->events = LINUX_EPOLLOUT;
	break;
	}
}

/*
 * Copyout callback used by kevent. This converts kevent
 * events to epoll events and copies them back to the
 * userspace. This is also called on error on registering
 * of the filter.
 */
static int
epoll_kev_copyout(void *arg, struct kevent *kevp, int count)
{
	struct epoll_copyout_args *args;
	struct epoll_event *eep;
	int error, i;

	args = (struct epoll_copyout_args*) arg;
	eep = malloc(sizeof(*eep) * count, M_EPOLL, M_WAITOK | M_ZERO);

	for (i = 0; i < count; i++)
		kevent_to_epoll(&kevp[i], &eep[i]);

	error = copyout(eep, args->leventlist, count * sizeof(*eep));
	if (error == 0) {
		args->leventlist += count;
		args->count += count;
	} else if (args->error == 0)
		args->error = error;

	free(eep, M_EPOLL);
	return (error);
}

/*
 * Copyin callback used by kevent. This copies already
 * converted filters from kernel memory to the kevent
 * internal kernel memory. Hence the memcpy instead of
 * copyin.
 */
static int
epoll_kev_copyin(void *arg, struct kevent *kevp, int count)
{
	struct epoll_copyin_args *args;

	args = (struct epoll_copyin_args*) arg;

	memcpy(kevp, args->changelist, count * sizeof(*kevp));
	args->changelist += count;

	return (0);
}

/*
 * Load epoll filter, convert it to kevent filter
 * and load it into kevent subsystem.
 */
int
linux_epoll_ctl(struct thread *td, struct linux_epoll_ctl_args *args)
{
	struct file *epfp, *fp;
	struct epoll_copyin_args ciargs;
	struct kevent kev[2];
	struct kevent_copyops k_ops = { &ciargs,
					NULL,
					epoll_kev_copyin};
	struct epoll_event le;
	cap_rights_t rights;
	int nchanges = 0;
	int error;

	if (args->op != LINUX_EPOLL_CTL_DEL) {
		error = copyin(args->event, &le, sizeof(le));
		if (error != 0)
			return (error);
	}

	error = fget(td, args->epfd,
	    cap_rights_init_one(&rights, CAP_KQUEUE_CHANGE), &epfp);
	if (error != 0)
		return (error);
	if (epfp->f_type != DTYPE_KQUEUE) {
		error = EINVAL;
		goto leave1;
	}

	 /* Protect user data vector from incorrectly supplied fd. */
	error = fget(td, args->fd,
		     cap_rights_init_one(&rights, CAP_POLL_EVENT), &fp);
	if (error != 0)
		goto leave1;

	/* Linux disallows spying on himself */
	if (epfp == fp) {
		error = EINVAL;
		goto leave0;
	}

	ciargs.changelist = kev;

	if (args->op != LINUX_EPOLL_CTL_DEL) {
		error = epoll_to_kevent(td, args->fd, &le, kev, &nchanges);
		if (error != 0)
			goto leave0;
	}

	switch (args->op) {
	case LINUX_EPOLL_CTL_MOD:
		error = epoll_delete_all_events(td, epfp, args->fd);
		if (error != 0)
			goto leave0;
		break;

	case LINUX_EPOLL_CTL_ADD:
		if (epoll_fd_registered(td, epfp, args->fd)) {
			error = EEXIST;
			goto leave0;
		}
		break;

	case LINUX_EPOLL_CTL_DEL:
		/* CTL_DEL means unregister this fd with this epoll */
		error = epoll_delete_all_events(td, epfp, args->fd);
		goto leave0;

	default:
		error = EINVAL;
		goto leave0;
	}

	error = kern_kevent_fp(td, epfp, nchanges, 0, &k_ops, NULL);

leave0:
	fdrop(fp, td);

leave1:
	fdrop(epfp, td);
	return (error);
}

/*
 * Wait for a filter to be triggered on the epoll file descriptor.
 */

static int
linux_epoll_wait_ts(struct thread *td, int epfd, struct epoll_event *events,
    int maxevents, struct timespec *tsp, sigset_t *uset)
{
	struct epoll_copyout_args coargs;
	struct kevent_copyops k_ops = { &coargs,
					epoll_kev_copyout,
					NULL};
	cap_rights_t rights;
	struct file *epfp;
	sigset_t omask;
	int error;

	if (maxevents <= 0 || maxevents > LINUX_MAX_EVENTS)
		return (EINVAL);

	error = fget(td, epfd,
	    cap_rights_init_one(&rights, CAP_KQUEUE_EVENT), &epfp);
	if (error != 0)
		return (error);
	if (epfp->f_type != DTYPE_KQUEUE) {
		error = EINVAL;
		goto leave;
	}
	if (uset != NULL) {
		error = kern_sigprocmask(td, SIG_SETMASK, uset,
		    &omask, 0);
		if (error != 0)
			goto leave;
		td->td_pflags |= TDP_OLDMASK;
		/*
		 * Make sure that ast() is called on return to
		 * usermode and TDP_OLDMASK is cleared, restoring old
		 * sigmask.
		 */
		ast_sched(td, TDA_SIGSUSPEND);
	}

	coargs.leventlist = events;
	coargs.p = td->td_proc;
	coargs.count = 0;
	coargs.error = 0;

	error = kern_kevent_fp(td, epfp, 0, maxevents, &k_ops, tsp);
	if (error == 0 && coargs.error != 0)
		error = coargs.error;

	/*
	 * kern_kevent might return ENOMEM which is not expected from epoll_wait.
	 * Maybe we should translate that but I don't think it matters at all.
	 */
	if (error == 0)
		td->td_retval[0] = coargs.count;

	if (uset != NULL)
		error = kern_sigprocmask(td, SIG_SETMASK, &omask,
		    NULL, 0);
leave:
	fdrop(epfp, td);
	return (error);
}

static int
linux_epoll_wait_common(struct thread *td, int epfd, struct epoll_event *events,
    int maxevents, int timeout, sigset_t *uset)
{
	struct timespec ts, *tsp;

	/*
	 * Linux epoll_wait(2) man page states that timeout of -1 causes caller
	 * to block indefinitely. Real implementation does it if any negative
	 * timeout value is passed.
	 */
	if (timeout >= 0) {
		/* Convert from milliseconds to timespec. */
		ts.tv_sec = timeout / 1000;
		ts.tv_nsec = (timeout % 1000) * 1000000;
		tsp = &ts;
	} else {
		tsp = NULL;
	}
	return (linux_epoll_wait_ts(td, epfd, events, maxevents, tsp, uset));

}

#ifdef LINUX_LEGACY_SYSCALLS
int
linux_epoll_wait(struct thread *td, struct linux_epoll_wait_args *args)
{

	return (linux_epoll_wait_common(td, args->epfd, args->events,
	    args->maxevents, args->timeout, NULL));
}
#endif

int
linux_epoll_pwait(struct thread *td, struct linux_epoll_pwait_args *args)
{
	sigset_t mask, *pmask;
	int error;

	error = linux_copyin_sigset(td, args->mask, sizeof(l_sigset_t),
	    &mask, &pmask);
	if (error != 0)
		return (error);

	return (linux_epoll_wait_common(td, args->epfd, args->events,
	    args->maxevents, args->timeout, pmask));
}

#if defined(__i386__) || (defined(__amd64__) && defined(COMPAT_LINUX32))
int
linux_epoll_pwait2_64(struct thread *td, struct linux_epoll_pwait2_64_args *args)
{
	struct timespec ts, *tsa;
	sigset_t mask, *pmask;
	int error;

	error = linux_copyin_sigset(td, args->mask, sizeof(l_sigset_t),
	    &mask, &pmask);
	if (error != 0)
		return (error);

	if (args->timeout) {
		error = linux_get_timespec64(&ts, args->timeout);
		if (error != 0)
			return (error);
		tsa = &ts;
	} else
		tsa = NULL;

	return (linux_epoll_wait_ts(td, args->epfd, args->events,
	    args->maxevents, tsa, pmask));
}
#else
int
linux_epoll_pwait2(struct thread *td, struct linux_epoll_pwait2_args *args)
{
	struct timespec ts, *tsa;
	sigset_t mask, *pmask;
	int error;

	error = linux_copyin_sigset(td, args->mask, sizeof(l_sigset_t),
	    &mask, &pmask);
	if (error != 0)
		return (error);

	if (args->timeout) {
		error = linux_get_timespec(&ts, args->timeout);
		if (error != 0)
			return (error);
		tsa = &ts;
	} else
		tsa = NULL;

	return (linux_epoll_wait_ts(td, args->epfd, args->events,
	    args->maxevents, tsa, pmask));
}
#endif /* __i386__ || (__amd64__ && COMPAT_LINUX32) */

static int
epoll_register_kevent(struct thread *td, struct file *epfp, int fd, int filter,
    unsigned int flags)
{
	struct epoll_copyin_args ciargs;
	struct kevent kev;
	struct kevent_copyops k_ops = { &ciargs,
					NULL,
					epoll_kev_copyin};

	ciargs.changelist = &kev;
	EV_SET(&kev, fd, filter, flags, 0, 0, 0);

	return (kern_kevent_fp(td, epfp, 1, 0, &k_ops, NULL));
}

static int
epoll_fd_registered(struct thread *td, struct file *epfp, int fd)
{
	/*
	 * Set empty filter flags to avoid accidental modification of already
	 * registered events. In the case of event re-registration:
	 * 1. If event does not exists kevent() does nothing and returns ENOENT
	 * 2. If event does exists, it's enabled/disabled state is preserved
	 *    but fflags, data and udata fields are overwritten. So we can not
	 *    set socket lowats and store user's context pointer in udata.
	 */
	if (epoll_register_kevent(td, epfp, fd, EVFILT_READ, 0) != ENOENT ||
	    epoll_register_kevent(td, epfp, fd, EVFILT_WRITE, 0) != ENOENT)
		return (1);

	return (0);
}

static int
epoll_delete_all_events(struct thread *td, struct file *epfp, int fd)
{
	int error1, error2;

	error1 = epoll_register_kevent(td, epfp, fd, EVFILT_READ, EV_DELETE);
	error2 = epoll_register_kevent(td, epfp, fd, EVFILT_WRITE, EV_DELETE);

	/* return 0 if at least one result positive */
	return (error1 == 0 ? 0 : error2);
}

#ifdef LINUX_LEGACY_SYSCALLS
int
linux_eventfd(struct thread *td, struct linux_eventfd_args *args)
{
	struct specialfd_eventfd ae;

	bzero(&ae, sizeof(ae));
	ae.initval = args->initval;
	return (kern_specialfd(td, SPECIALFD_EVENTFD, &ae));
}
#endif

int
linux_eventfd2(struct thread *td, struct linux_eventfd2_args *args)
{
	struct specialfd_eventfd ae;
	int flags;

	if ((args->flags & ~(LINUX_O_CLOEXEC | LINUX_O_NONBLOCK |
	    LINUX_EFD_SEMAPHORE)) != 0)
		return (EINVAL);
	flags = 0;
	if ((args->flags & LINUX_O_CLOEXEC) != 0)
		flags |= EFD_CLOEXEC;
	if ((args->flags & LINUX_O_NONBLOCK) != 0)
		flags |= EFD_NONBLOCK;
	if ((args->flags & LINUX_EFD_SEMAPHORE) != 0)
		flags |= EFD_SEMAPHORE;

	bzero(&ae, sizeof(ae));
	ae.flags = flags;
	ae.initval = args->initval;
	return (kern_specialfd(td, SPECIALFD_EVENTFD, &ae));
}

static void
linux_signalfd_mask(struct linux_signalfd *sfd, sigset_t *mask)
{
	l_sigset_t lmask;
	uint64_t bits;

	bits = atomic_load_acq_64(&sfd->mask);
	memcpy(&lmask, &bits, sizeof(lmask));
	linux_to_bsd_sigset(&lmask, mask);
	SIG_CANTMASK(*mask);
}

static void
linux_signalfd_info(ksiginfo_t *ksi, struct linux_signalfd_siginfo *ssi)
{
	l_siginfo_t lsi;
	int sig;

	bzero(ssi, sizeof(*ssi));
	bzero(&lsi, sizeof(lsi));
	sig = bsd_to_linux_signal(ksi->ksi_signo);
	siginfo_to_lsiginfo(&ksi->ksi_info, &lsi, sig);
	ssi->ssi_signo = sig;
	ssi->ssi_code = lsi.lsi_code;
	if ((ksi->ksi_flags & KSI_LINUX) != 0)
		ssi->ssi_errno = ksi->ksi_linux_errno;
	else if (ksi->ksi_errno > 0 && ksi->ksi_errno <= ELAST)
		ssi->ssi_errno = -bsd_to_linux_errno(ksi->ksi_errno);
	switch (ksi->ksi_code) {
	case SI_TIMER:
		ssi->ssi_tid = ksi->ksi_timerid;
		ssi->ssi_overrun = ksi->ksi_overrun;
		/* FALLTHROUGH */
	case SI_QUEUE:
	case SI_ASYNCIO:
	case SI_MESGQ:
		ssi->ssi_int = ksi->ksi_value.sival_int;
		ssi->ssi_ptr = (uintptr_t)ksi->ksi_value.sival_ptr;
		if (ksi->ksi_code == SI_TIMER || ksi->ksi_code == SI_ASYNCIO)
			break;
		/* FALLTHROUGH */
	case SI_USER:
	case SI_LWP:
		ssi->ssi_pid = ksi->ksi_pid;
		ssi->ssi_uid = ksi->ksi_uid;
		break;
	case LINUX_SI_SIGIO:
		ssi->ssi_band = ksi->ksi_band;
		ssi->ssi_fd = ksi->ksi_fd;
		break;
	default:
		if ((ksi->ksi_flags & KSI_LINUX) != 0 && ksi->ksi_code < 0) {
			ssi->ssi_pid = ksi->ksi_pid;
			ssi->ssi_uid = ksi->ksi_uid;
			ssi->ssi_int = ksi->ksi_value.sival_int;
			ssi->ssi_ptr = (uintptr_t)ksi->ksi_value.sival_ptr;
		} else if (sig == LINUX_SIGCHLD) {
			ssi->ssi_pid = ksi->ksi_pid;
			ssi->ssi_uid = ksi->ksi_uid;
			ssi->ssi_status = lsi.lsi_status;
			if (ksi->ksi_code == CLD_DUMPED || ksi->ksi_code == CLD_TRAPPED)
				ssi->ssi_status = bsd_to_linux_signal(ksi->ksi_status);
			ssi->ssi_utime = ksi->ksi_utime / 1000000 * stclohz +
			    ksi->ksi_utime % 1000000 * stclohz / 1000000;
			ssi->ssi_stime = ksi->ksi_stime / 1000000 * stclohz +
			    ksi->ksi_stime % 1000000 * stclohz / 1000000;
		} else if (sig == LINUX_SIGPOLL) {
			ssi->ssi_band = ksi->ksi_band;
		} else if (sig == LINUX_SIGILL || sig == LINUX_SIGFPE ||
		    sig == LINUX_SIGSEGV || sig == LINUX_SIGBUS ||
		    sig == LINUX_SIGTRAP) {
			ssi->ssi_addr = (uintptr_t)ksi->ksi_addr;
			ssi->ssi_trapno = ksi->ksi_trapno;
		}
		break;
	}
}

/* Do not report a partial record when a later readv segment faults. */
static int
linux_signalfd_move(struct linux_signalfd_siginfo *ssi, struct uio *uio)
{
	struct uio part;
	struct iovec iov;
	char *cp;
	size_t cnt, left;
	int error, i;

	cp = (char *)ssi;
	left = sizeof(*ssi);
	for (i = 0; i < uio->uio_iovcnt && left != 0; i++) {
		iov = uio->uio_iov[i];
		if (iov.iov_len == 0)
			continue;
		cnt = MIN(iov.iov_len, left);
		iov.iov_len = cnt;
		part = *uio;
		part.uio_iov = &iov;
		part.uio_iovcnt = 1;
		part.uio_resid = cnt;
		error = uiomove(cp, cnt, &part);
		if (error != 0)
			return (error);
		cp += cnt;
		left -= cnt;
	}
	if (left != 0)
		return (EINVAL);
	uioadvance(uio, sizeof(*ssi));
	return (0);
}

static int
linux_signalfd_read(struct file *fp, struct uio *uio,
    struct ucred *active_cred, int flags, struct thread *td)
{
	struct linux_signalfd_siginfo ssi;
	struct linux_signalfd *sfd;
	struct proc *p;
	ksiginfo_t ksi;
	sigset_t mask;
	int error, records;
#ifdef SIX
	struct linux_signalfd_admission admission;
	struct six_waiter waiter;
	struct six_wait_link links[6];
	struct six_domain *domain;
	int linked;
	bool bound;
#endif

	if (uio->uio_resid < sizeof(ssi))
		return (EINVAL);
	sfd = fp->f_data;
	p = td->td_proc;
	records = 0;
	error = 0;
#ifdef SIX
	error = linux_signalfd_admission_init(active_cred, p, false, &admission);
	if (error != 0) {
		linux_signalfd_admission_exit(&admission);
		return (error);
	}
	bound = sfd->memory != NULL || admission.domain != NULL;
	linked = 0;
	if (bound) {
		six_waiter_init(&waiter);
		six_wait_link(&links[linked++], &waiter, &p->p_sigsel);
		six_wait_link(&links[linked++], &waiter, sfd);
		if (sfd->memory != NULL) {
			domain = six_domain_charge_domain(sfd->memory);
			six_wait_link(&links[linked++], &waiter, domain);
			six_wait_link(&links[linked++], &waiter,
			    six_domain_grant_set(domain));
		}
		if (admission.domain != NULL) {
			six_wait_link(&links[linked++], &waiter, admission.domain);
			six_wait_link(&links[linked++], &waiter,
			    six_domain_grant_set(admission.domain));
		}
	}
#endif
	PROC_LOCK(p);
	while (uio->uio_resid >= sizeof(ssi)) {
#ifdef SIX
		if (bound)
			six_waiter_prepare(&waiter);
		error = linux_signalfd_admission_resume(sfd, &admission);
		if (error != 0)
			break;
#endif
		linux_signalfd_mask(sfd, &mask);
		if (sigwait_dequeue(td, &mask, &ksi) == 0) {
#ifdef SIX
			linux_signalfd_admission_pause(&admission);
#endif
			if (records != 0)
				break;
			if ((fp->f_flag & FNONBLOCK) != 0) {
				error = EAGAIN;
				break;
			}
#ifdef SIX
			if (bound) {
				PROC_UNLOCK(p);
				error = six_waiter_sleep(&waiter, 0);
				PROC_LOCK(p);
			} else
#endif
				error = msleep(&p->p_sigsel, &p->p_mtx,
				    PPAUSE | PCATCH, "lsigfd", 0);
			if (error != 0)
				break;
			continue;
		}
		PROC_UNLOCK(p);
		linux_signalfd_info(&ksi, &ssi);
		error = linux_signalfd_move(&ssi, uio);
#ifdef SIX
		linux_signalfd_admission_pause(&admission);
#endif
		PROC_LOCK(p);
		if (error != 0)
			break;
		records++;
	}
	PROC_UNLOCK(p);
#ifdef SIX
	if (bound) {
		while (linked != 0)
			six_wait_unlink(&links[--linked]);
		six_waiter_destroy(&waiter);
	}
	linux_signalfd_admission_exit(&admission);
#endif
	return (records != 0 ? 0 : error);
}

static int
linux_signalfd_poll(struct file *fp, int events, struct ucred *active_cred,
    struct thread *td)
{
	sigset_t mask;
	int revents;
#ifdef SIX
	struct linux_signalfd_admission admission;
	int error;
#endif

	revents = 0;
	PROC_LOCK(td->td_proc);
#ifdef SIX
	error = linux_signalfd_admission_init(active_cred, td->td_proc, true,
	    &admission);
	if (error == 0)
		error = linux_signalfd_admission_resume(fp->f_data, &admission);
	if (error != 0) {
		revents = POLLERR;
		if (error != EAGAIN && error != EOVERFLOW)
			revents |= POLLHUP;
		goto out;
	}
#endif
	linux_signalfd_mask(fp->f_data, &mask);
	if (sigwait_pending(td, &mask))
		revents = events & (POLLIN | POLLRDNORM);
	if (revents == 0 && (events & (POLLIN | POLLRDNORM)) != 0)
		selrecord(td, &td->td_proc->p_sigsel);
#ifdef SIX
out:
	linux_signalfd_admission_exit(&admission);
#endif
	PROC_UNLOCK(td->td_proc);
	return (revents);
}

static int
linux_signalfd_kqfilter(struct file *fp, struct knote *kn)
{
	struct proc *p;

	if (kn->kn_filter != EVFILT_READ)
		return (EINVAL);
	p = curproc;
	kn->kn_fop = &linux_signalfd_rfiltops;
	kn->kn_hook = p;
	knlist_add(p->p_klist, kn, 0);
	return (0);
}

static void
filt_linux_signalfd_detach(struct knote *kn)
{

	knlist_remove(kn->kn_knlist, kn, 0);
}

static int
filt_linux_signalfd_read(struct knote *kn, long hint)
{
	struct proc *p;
	struct thread *td;
	sigset_t mask;
#ifdef SIX
	struct linux_signalfd_admission admission;
	int error;
#endif

	p = kn->kn_hook;
	if (p == NULL)
		return (0);
	PROC_LOCK_ASSERT(p, MA_OWNED);
	kn->kn_data = 0;
	if ((hint & NOTE_EXIT) != 0) {
		kn->kn_hook = NULL;
		kn->kn_flags |= EV_DROP;
		return (1);
	}
	if (hint != 0 && (hint & NOTE_SIGNAL) == 0)
		return (0);
#ifdef SIX
	error = linux_signalfd_admission_init(p->p_ucred, p, true, &admission);
	if (error == 0)
		error = linux_signalfd_admission_resume(kn->kn_ptr.p_fp->f_data,
		    &admission);
	if (error != 0) {
		linux_signalfd_admission_exit(&admission);
		if (error == EAGAIN || error == EOVERFLOW)
			return (0);
		kn->kn_flags |= EV_EOF;
		kn->kn_fflags = error;
		return (1);
	}
#endif
	linux_signalfd_mask(kn->kn_ptr.p_fp->f_data, &mask);
	if (hint == 0) {
		/* An inherited epoll registration still watches its parent. */
		if (curproc != p || !sigwait_pending(curthread, &mask))
			goto notready;
	} else {
		/* Wake any waiter, then recheck its own queue during the scan. */
		FOREACH_THREAD_IN_PROC(p, td) {
			if (sigwait_pending(td, &mask))
				break;
		}
		if (td == NULL)
			goto notready;
	}
	kn->kn_data = sizeof(struct linux_signalfd_siginfo);
#ifdef SIX
	linux_signalfd_admission_exit(&admission);
#endif
	return (1);
notready:
#ifdef SIX
	linux_signalfd_admission_exit(&admission);
#endif
	return (0);
}

static int
linux_signalfd_ioctl(struct file *fp, u_long cmd, void *data,
    struct ucred *active_cred, struct thread *td)
{

	return (cmd == FIONBIO ? 0 : ENOTTY);
}

static int
linux_signalfd_stat(struct file *fp, struct stat *st,
    struct ucred *active_cred)
{

	bzero(st, sizeof(*st));
	st->st_mode = S_IFIFO;
	return (0);
}

static int
linux_signalfd_fill_kinfo(struct file *fp, struct kinfo_file *kif,
    struct filedesc *fdp)
{

	kif->kf_type = KF_TYPE_SIGNALFD;
	return (0);
}

static int
linux_signalfd_close(struct file *fp, struct thread *td)
{
	struct linux_signalfd *sfd;
#ifdef SIX
	struct six_domain_charge *memory;
#endif

	sfd = fp->f_data;
#ifdef SIX
	memory = sfd->memory;
#endif
	free(sfd, M_LINUX);
#ifdef SIX
	six_domain_charge_release(memory);
#endif
	return (0);
}

static int
linux_signalfd_common(struct thread *td, int fd, l_sigset_t *mask,
    l_size_t sigsetsize, int flags)
{
	struct linux_signalfd *sfd;
	struct file *fp;
	l_sigset_t lmask;
	uint64_t bits;
#ifdef SIX
	struct six_domain *domain;
	struct six_domain_charge *memory, *file_memory;
	struct six_domain_effect effect;
	struct mac_six_effect_guard guard = { 0 };
	struct mac_six_subject_token subject;
	uint64_t generation, policy_epoch;
	struct linux_signalfd_admission admission;
#endif
	int error, fflags;

	if (sigsetsize != sizeof(lmask) ||
	    (flags & ~(LINUX_SFD_CLOEXEC | LINUX_SFD_NONBLOCK)) != 0)
		return (EINVAL);
	error = copyin(mask, &lmask, sizeof(lmask));
	if (error != 0)
		return (error);
	memcpy(&bits, &lmask, sizeof(bits));
	if (fd != -1) {
		error = fget(td, fd, &cap_read_rights, &fp);
		if (error != 0)
			return (error);
		if (fp->f_type != DTYPE_SIGNALFD) {
			fdrop(fp, td);
			return (EINVAL);
		}
		sfd = fp->f_data;
#ifdef SIX
		error = linux_signalfd_admission_init(td->td_ucred, td->td_proc,
		    false, &admission);
		if (error == 0)
			error = linux_signalfd_admission_resume(sfd, &admission);
		if (error != 0) {
			linux_signalfd_admission_exit(&admission);
			fdrop(fp, td);
			return (error);
		}
#endif
		PROC_LOCK(td->td_proc);
		atomic_store_rel_64(&sfd->mask, bits);
		sigwait_notify(td->td_proc);
		PROC_UNLOCK(td->td_proc);
#ifdef SIX
		six_wait_notify(sfd);
		sigwait_six_notify();
		linux_signalfd_admission_exit(&admission);
#endif
		fdrop(fp, td);
		td->td_retval[0] = fd;
		return (0);
	}
#ifdef SIX
	memory = NULL;
	file_memory = NULL;
	bzero(&effect, sizeof(effect));
	error = mac_six_cred_domain(td->td_ucred, &domain);
	if (error != 0)
		return (error);
	if (domain != NULL) {
		error = mac_six_subject_token(td->td_ucred, &subject);
		if (error != 0)
			goto out;
		generation = subject.mst_domain_generation;
		policy_epoch = subject.mst_policy_epoch;
	} else {
		domain = six_handle_domain_borrow_epoch(td->td_proc, &generation,
		    &policy_epoch);
	}
	if (mac_six_cred_is_managed(td->td_ucred) && domain == NULL)
		return (EACCES);
	if (domain != NULL) {
		error = six_domain_effect_enter(domain, generation, policy_epoch,
		    &effect);
		if (error == 0)
			error = mac_six_effect_guard_enter(six_domain_grant_set(domain),
			    generation, policy_epoch, &guard);
		if (error != 0)
			goto out;
		error = six_domain_charge_try_acquire(domain,
		    SIX_DOMAIN_CHARGE_MEMORY, malloc_size(sizeof(*sfd)),
		    generation, &memory);
		if (error != 0)
			goto out;
		error = six_domain_charge_try_acquire(domain,
		    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*fp), generation,
		    &file_memory);
		if (error != 0) {
			six_domain_charge_release(memory);
			goto out;
		}
	}
#endif
	sfd = malloc(sizeof(*sfd), M_LINUX, M_NOWAIT | M_ZERO);
	if (sfd == NULL) {
		error = ENOMEM;
#ifdef SIX
		six_domain_charge_release(memory);
		six_domain_charge_release(file_memory);
		goto out;
#else
		return (error);
#endif
	}
	atomic_store_rel_64(&sfd->mask, bits);
#ifdef SIX
	sfd->memory = memory;
	sfd->generation = effect.sde_generation;
	sfd->policy_epoch = effect.sde_policy_epoch;
#endif
	/* Domain admission must not wait on global file-zone pressure. */
#ifdef SIX
	if (domain != NULL)
		error = falloc_noinstall_nowait(td, &fp);
	else
#endif
		error = falloc_noinstall(td, &fp);
	if (error != 0) {
		free(sfd, M_LINUX);
#ifdef SIX
		six_domain_charge_release(memory);
		six_domain_charge_release(file_memory);
		goto out;
#else
		return (error);
#endif
	}
	fflags = FREAD;
	if ((flags & LINUX_SFD_NONBLOCK) != 0)
		fflags |= FNONBLOCK;
	finit(fp, fflags, DTYPE_SIGNALFD, sfd, &linux_signalfdops);
#ifdef SIX
	fp->f_six_memory = file_memory;
#endif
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
#ifdef SIX
		goto out;
#else
		return (error);
#endif
	}
#endif
	error = finstall(td, fp, &fd,
	    (flags & LINUX_SFD_CLOEXEC) != 0 ? O_CLOEXEC : 0, NULL);
	fdrop(fp, td);
	if (error == 0)
		td->td_retval[0] = fd;
#ifdef SIX
out:
	mac_six_effect_guard_exit(&guard);
	six_domain_effect_exit(&effect);
	if (domain != NULL)
		six_domain_drop(domain);
#endif
	return (error);
}

#ifdef LINUX_LEGACY_SYSCALLS
int
linux_signalfd(struct thread *td, struct linux_signalfd_args *args)
{

	return (linux_signalfd_common(td, args->fd, args->mask,
	    args->sigsetsize, 0));
}
#endif

int
linux_signalfd4(struct thread *td, struct linux_signalfd4_args *args)
{

	return (linux_signalfd_common(td, args->fd, args->mask,
	    args->sigsetsize, args->flags));
}

int
linux_timerfd_create(struct thread *td, struct linux_timerfd_create_args *args)
{
	clockid_t clockid;
	int error, flags;

	if ((args->flags & ~(LINUX_TFD_CLOEXEC | LINUX_TFD_NONBLOCK)) != 0)
		return (EINVAL);
	error = linux_to_native_clockid(&clockid, args->clockid);
	if (error != 0)
		return (error);
	flags = 0;
	if ((args->flags & LINUX_TFD_CLOEXEC) != 0)
		flags |= O_CLOEXEC;
	if ((args->flags & LINUX_TFD_NONBLOCK) != 0)
		flags |= TFD_NONBLOCK;

	return (kern_timerfd_create(td, clockid, flags));
}

int
linux_timerfd_gettime(struct thread *td, struct linux_timerfd_gettime_args *args)
{
	struct l_itimerspec lots;
	struct itimerspec ots;
	int error;

	error = kern_timerfd_gettime(td, args->fd, &ots);
	if (error != 0)
		return (error);

	error = native_to_linux_itimerspec(&lots, &ots);
	if (error == 0)
		error = copyout(&lots, args->old_value, sizeof(lots));

	return (error);
}

int
linux_timerfd_settime(struct thread *td, struct linux_timerfd_settime_args *args)
{
	struct l_itimerspec lots;
	struct itimerspec nts, ots;
	int error;

	error = copyin(args->new_value, &lots, sizeof(lots));
	if (error != 0)
		return (error);
	error = linux_to_native_itimerspec(&nts, &lots);
	if (error != 0)
		return (error);
	if (args->old_value == NULL)
		error = kern_timerfd_settime(td, args->fd, args->flags, &nts, NULL);
	else
		error = kern_timerfd_settime(td, args->fd, args->flags, &nts, &ots);
	if (error == 0 && args->old_value != NULL) {
		error = native_to_linux_itimerspec(&lots, &ots);
		if (error == 0)
			error = copyout(&lots, args->old_value, sizeof(lots));
	}

	return (error);
}

#if defined(__i386__) || (defined(__amd64__) && defined(COMPAT_LINUX32))
int
linux_timerfd_gettime64(struct thread *td, struct linux_timerfd_gettime64_args *args)
{
	struct l_itimerspec64 lots;
	struct itimerspec ots;
	int error;

	error = kern_timerfd_gettime(td, args->fd, &ots);
	if (error != 0)
		return (error);

	error = native_to_linux_itimerspec64(&lots, &ots);
	if (error == 0)
		error = copyout(&lots, args->old_value, sizeof(lots));

	return (error);
}

int
linux_timerfd_settime64(struct thread *td, struct linux_timerfd_settime64_args *args)
{
	struct l_itimerspec64 lots;
	struct itimerspec nts, ots;
	int error;

	error = copyin(args->new_value, &lots, sizeof(lots));
	if (error != 0)
		return (error);
	error = linux_to_native_itimerspec64(&nts, &lots);
	if (error != 0)
		return (error);
	if (args->old_value == NULL)
		error = kern_timerfd_settime(td, args->fd, args->flags, &nts, NULL);
	else
		error = kern_timerfd_settime(td, args->fd, args->flags, &nts, &ots);
	if (error == 0 && args->old_value != NULL) {
		error = native_to_linux_itimerspec64(&lots, &ots);
		if (error == 0)
			error = copyout(&lots, args->old_value, sizeof(lots));
	}

	return (error);
}
#endif
