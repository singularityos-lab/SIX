/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2014 Dmitry Chagin <dchagin@FreeBSD.org>
 * Copyright (c) 2023 Jake Freeland <jfree@FreeBSD.org>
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
#include <sys/systm.h>
#include <sys/callout.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/filio.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/poll.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/selinfo.h>
#include <sys/stat.h>
#include <sys/sx.h>
#include <sys/syscallsubr.h>
#include <sys/sysctl.h>
#include <sys/sysent.h>
#include <sys/sysproto.h>
#include <sys/timerfd.h>
#include <sys/timespec.h>
#include <sys/uio.h>
#include <sys/user.h>

#include <security/audit/audit.h>
#ifdef SIX
#include <security/mac_six/mac_six.h>
#include <security/mac_six/six_domain.h>
#include <six/six_handle.h>
#include <sys/taskqueue.h>
#endif

static MALLOC_DEFINE(M_TIMERFD, "timerfd", "timerfd structures");

static struct mtx timerfd_list_lock;
static LIST_HEAD(, timerfd) timerfd_list;
MTX_SYSINIT(timerfd, &timerfd_list_lock, "timerfd_list_lock", MTX_DEF);

static struct unrhdr64 tfdino_unr;

#define	TFD_NOJUMP	0	/* Realtime clock has not jumped. */
#define	TFD_READ	1	/* Jumped, tfd has been read since. */
#define	TFD_ZREAD	2	/* Jumped backwards, CANCEL_ON_SET=false. */
#define	TFD_CANCELED	4	/* Jumped, CANCEL_ON_SET=true. */
#define	TFD_JUMPED	(TFD_ZREAD | TFD_CANCELED)

/*
 * One structure allocated per timerfd descriptor.
 *
 * Locking semantics:
 * (t)	locked by tfd_lock mtx
 * (l)	locked by timerfd_list_lock sx
 * (c)	const until freeing
 */
struct timerfd {
	/* User specified. */
	struct itimerspec tfd_time;	/* (t) tfd timer */
	clockid_t	tfd_clockid;	/* (c) timing base */
	int		tfd_flags;	/* (c) creation flags */
	int		tfd_timflags;	/* (t) timer flags */

	/* Used internally. */
	timerfd_t	tfd_count;	/* (t) expiration count since read */
	bool		tfd_expired;	/* (t) true upon initial expiration */
	struct mtx	tfd_lock;	/* tfd mtx lock */
	struct callout	tfd_callout;	/* (t) expiration notification */
	struct selinfo	tfd_sel;	/* (t) I/O alerts */
	struct timespec	tfd_boottim;	/* (t) cached boottime */
	int		tfd_jumped;	/* (t) timer jump status */
	LIST_ENTRY(timerfd) entry;	/* (l) entry in list */

	/* For stat(2). */
	ino_t		tfd_ino;	/* (c) inode number */
	struct timespec	tfd_atim;	/* (t) time of last read */
	struct timespec	tfd_mtim;	/* (t) time of last settime */
	struct timespec tfd_birthtim;	/* (c) creation time */
	struct six_domain_charge *tfd_memory; /* (c) storage owner */
	uint64_t	tfd_generation;	/* (c) admitted domain generation */
	uint64_t	tfd_policy_epoch; /* (c) admitted policy epoch */
	int		tfd_error;	/* (t) terminal domain refusal */
	bool		tfd_realtime_pending; /* (t) unapplied clock update */
	struct timespec tfd_pending_boottim; /* (t) latest clock update */
	int		tfd_pending_jumped; /* (t) deferred jump events */
};

static void timerfd_realtime_update(struct timerfd *);
#ifdef SIX
static void timerfd_retire_worker(void *, int);
static struct timeout_task timerfd_retire_task;
#endif

static void
timerfd_init(void *data)
{
	new_unrhdr64(&tfdino_unr, 1);
#ifdef SIX
	TIMEOUT_TASK_INIT(taskqueue_thread, &timerfd_retire_task, 0,
	    timerfd_retire_worker, NULL);
#endif
}

SYSINIT(timerfd, SI_SUB_VFS, SI_ORDER_ANY, timerfd_init, NULL);

static inline void
timerfd_getboottime(struct timespec *ts)
{
	struct timeval tv;

	getboottime(&tv);
	TIMEVAL_TO_TIMESPEC(&tv, ts);
}

static void
timerfd_wakeup(struct timerfd *tfd)
{
	wakeup(&tfd->tfd_count);
	selwakeup(&tfd->tfd_sel);
	KNOTE_LOCKED(&tfd->tfd_sel.si_note, 0);
}

#ifdef SIX
static void
timerfd_cancel(struct timerfd *tfd, int error)
{

	mtx_assert(&tfd->tfd_lock, MA_OWNED);
	if (error == EAGAIN || error == EOVERFLOW)
		return;
	if (tfd->tfd_error == 0)
		tfd->tfd_error = error;
	timespecclear(&tfd->tfd_time.it_value);
	timespecclear(&tfd->tfd_time.it_interval);
	tfd->tfd_count = 0;
	tfd->tfd_jumped = TFD_NOJUMP;
	tfd->tfd_realtime_pending = false;
	tfd->tfd_pending_jumped = TFD_NOJUMP;
	callout_stop(&tfd->tfd_callout);
	timerfd_wakeup(tfd);
}

static int
timerfd_effect_enter(struct timerfd *tfd, struct six_domain_effect *effect,
    struct mac_six_effect_guard *guard)
{
	struct six_domain *domain;
	int error;

	mtx_assert(&tfd->tfd_lock, MA_OWNED);
	if (tfd->tfd_error != 0)
		return (tfd->tfd_error);
	if (tfd->tfd_memory == NULL) {
		timerfd_realtime_update(tfd);
		return (0);
	}
	domain = six_domain_charge_domain(tfd->tfd_memory);
	error = six_domain_effect_enter(domain, tfd->tfd_generation,
	    tfd->tfd_policy_epoch, effect);
	if (error != 0)
		return (error);
	error = mac_six_effect_guard_enter(six_domain_grant_set(domain),
	    tfd->tfd_generation, tfd->tfd_policy_epoch, guard);
	if (error != 0)
		six_domain_effect_exit(effect);
	else
		timerfd_realtime_update(tfd);
	return (error);
}

/* Called without domain or grant-set locks, after admission is closed. */
void
timerfd_six_retire(struct six_domain *domain, uint64_t policy_epoch)
{
	struct timerfd *tfd;

	mtx_lock(&timerfd_list_lock);
	LIST_FOREACH(tfd, &timerfd_list, entry) {
		if (tfd->tfd_memory == NULL ||
		    six_domain_charge_domain(tfd->tfd_memory) != domain ||
		    (policy_epoch != 0 && tfd->tfd_policy_epoch == policy_epoch))
			continue;
		mtx_lock(&tfd->tfd_lock);
		timerfd_cancel(tfd, policy_epoch != 0 ? ESTALE : ECANCELED);
		mtx_unlock(&tfd->tfd_lock);
	}
	mtx_unlock(&timerfd_list_lock);
}

static void
timerfd_retire_worker(void *arg __unused, int pending __unused)
{
	struct six_domain_status status;
	struct six_domain_effect effect;
	struct mac_six_effect_guard guard;
	struct timerfd *tfd;
	bool retry;
	int error;

	retry = false;
	mtx_lock(&timerfd_list_lock);
	LIST_FOREACH(tfd, &timerfd_list, entry) {
		if (tfd->tfd_memory == NULL)
			continue;
		six_domain_snapshot(six_domain_charge_domain(tfd->tfd_memory),
		    &status);
		mtx_lock(&tfd->tfd_lock);
		if (status.sds_state != SIX_DOMAIN_ACTIVE)
			timerfd_cancel(tfd, ECANCELED);
		else if (tfd->tfd_realtime_pending) {
			memset(&effect, 0, sizeof(effect));
			memset(&guard, 0, sizeof(guard));
			error = timerfd_effect_enter(tfd, &effect, &guard);
			if (error == EAGAIN || error == EOVERFLOW)
				retry = true;
			else if (error != 0)
				timerfd_cancel(tfd, error);
			mac_six_effect_guard_exit(&guard);
			six_domain_effect_exit(&effect);
		}
		mtx_unlock(&tfd->tfd_lock);
	}
	mtx_unlock(&timerfd_list_lock);
	if (retry)
		(void)taskqueue_enqueue_timeout(taskqueue_thread,
		    &timerfd_retire_task, 1);
}

void
timerfd_six_quarantine(void)
{

	(void)taskqueue_enqueue(taskqueue_thread, &timerfd_retire_task.t);
}
#endif

static void
timerfd_realtime_update(struct timerfd *tfd)
{
	struct timespec boottime, diff;
	int jumped;

	mtx_assert(&tfd->tfd_lock, MA_OWNED);
	if (!tfd->tfd_realtime_pending)
		return;
	boottime = tfd->tfd_pending_boottim;
	jumped = tfd->tfd_pending_jumped;
	tfd->tfd_realtime_pending = false;
	tfd->tfd_pending_jumped = TFD_NOJUMP;
	if (tfd->tfd_clockid != CLOCK_REALTIME ||
	    (tfd->tfd_timflags & TFD_TIMER_ABSTIME) == 0)
		return;
	if ((jumped & TFD_CANCELED) != 0)
		tfd->tfd_jumped = TFD_CANCELED;
	else if ((jumped & TFD_ZREAD) != 0)
		tfd->tfd_jumped = TFD_ZREAD;
	if (callout_active(&tfd->tfd_callout)) {
		/* Interval scheduling stays relative after the first expiry. */
		if (!tfd->tfd_expired) {
			timespecsub(&boottime, &tfd->tfd_boottim, &diff);
			timespecsub(&tfd->tfd_time.it_value, &diff,
			    &tfd->tfd_time.it_value);
			if (callout_stop(&tfd->tfd_callout) == 1)
				callout_schedule_sbt(&tfd->tfd_callout,
				    tstosbt_sat(tfd->tfd_time.it_value), 0, C_ABSOLUTE);
		}
	}
	tfd->tfd_boottim = boottime;
	if ((tfd->tfd_jumped & TFD_JUMPED) != 0)
		timerfd_wakeup(tfd);
}

/*
 * Call when a discontinuous jump has occured in CLOCK_REALTIME and
 * update timerfd's cached boottime. A jump can be triggered using
 * functions like clock_settime(2) or settimeofday(2).
 *
 * Timer is marked TFD_CANCELED if TFD_TIMER_CANCEL_ON_SET is set
 * and the realtime clock jumps.
 * Timer is marked TFD_ZREAD if TFD_TIMER_CANCEL_ON_SET is not set,
 * but the realtime clock jumps backwards.
 */
void
timerfd_jumped(void)
{
	struct timerfd *tfd;
	struct timespec boottime, previous;
#ifdef SIX
	struct six_domain_effect effect;
	struct mac_six_effect_guard guard;
	int error;
#endif

	if (LIST_EMPTY(&timerfd_list))
		return;

	timerfd_getboottime(&boottime);
	mtx_lock(&timerfd_list_lock);
	LIST_FOREACH(tfd, &timerfd_list, entry) {
		mtx_lock(&tfd->tfd_lock);
		previous = tfd->tfd_realtime_pending ?
		    tfd->tfd_pending_boottim : tfd->tfd_boottim;
		if (tfd->tfd_clockid != CLOCK_REALTIME ||
		    (tfd->tfd_timflags & TFD_TIMER_ABSTIME) == 0 ||
		    timespeccmp(&boottime, &previous, ==)) {
			mtx_unlock(&tfd->tfd_lock);
			continue;
		}
		if (callout_active(&tfd->tfd_callout)) {
			if ((tfd->tfd_timflags & TFD_TIMER_CANCEL_ON_SET) != 0)
				tfd->tfd_pending_jumped |= TFD_CANCELED;
			else if (timespeccmp(&boottime, &previous, <))
				tfd->tfd_pending_jumped |= TFD_ZREAD;
		}
		tfd->tfd_pending_boottim = boottime;
		tfd->tfd_realtime_pending = true;
#ifdef SIX
		memset(&effect, 0, sizeof(effect));
		memset(&guard, 0, sizeof(guard));
		error = timerfd_effect_enter(tfd, &effect, &guard);
		if (error != 0) {
			if (error == EAGAIN || error == EOVERFLOW)
				(void)taskqueue_enqueue_timeout(taskqueue_thread,
				    &timerfd_retire_task, 1);
			else
				timerfd_cancel(tfd, error);
			goto next;
		}
#else
		timerfd_realtime_update(tfd);
#endif
#ifdef SIX
next:
		mac_six_effect_guard_exit(&guard);
		six_domain_effect_exit(&effect);
#endif
		mtx_unlock(&tfd->tfd_lock);
	}
	mtx_unlock(&timerfd_list_lock);
}

static int
timerfd_read(struct file *fp, struct uio *uio, struct ucred *active_cred,
    int flags, struct thread *td)
{
	struct timerfd *tfd = fp->f_data;
	timerfd_t count;
	int error = 0;
#ifdef SIX
	struct six_domain_effect effect = { 0 };
	struct mac_six_effect_guard guard = { 0 };
#endif

	if (uio->uio_resid < sizeof(timerfd_t))
		return (EINVAL);

	mtx_lock(&tfd->tfd_lock);
retry:
	if (tfd->tfd_error != 0) {
		error = tfd->tfd_error;
		mtx_unlock(&tfd->tfd_lock);
		return (error);
	}
	getnanotime(&tfd->tfd_atim);
	if ((tfd->tfd_jumped & TFD_JUMPED) != 0) {
		if (tfd->tfd_jumped == TFD_CANCELED)
			error = ECANCELED;
		tfd->tfd_jumped = TFD_READ;
		tfd->tfd_count = 0;
		mtx_unlock(&tfd->tfd_lock);
		return (error);
	} else {
		tfd->tfd_jumped = TFD_NOJUMP;
	}
	if (tfd->tfd_count == 0) {
		if ((fp->f_flag & FNONBLOCK) != 0) {
			mtx_unlock(&tfd->tfd_lock);
			return (EAGAIN);
		}
		error = mtx_sleep(&tfd->tfd_count, &tfd->tfd_lock,
		    PCATCH, "tfdrd", 0);
		if (error == 0) {
			goto retry;
		} else {
			mtx_unlock(&tfd->tfd_lock);
			return (error);
		}
	}

#ifdef SIX
	error = timerfd_effect_enter(tfd, &effect, &guard);
	if (error != 0) {
		timerfd_cancel(tfd, error);
		mtx_unlock(&tfd->tfd_lock);
		return (error);
	}
	if ((tfd->tfd_jumped & TFD_JUMPED) != 0) {
		error = tfd->tfd_jumped == TFD_CANCELED ? ECANCELED : 0;
		tfd->tfd_jumped = TFD_READ;
		tfd->tfd_count = 0;
		mac_six_effect_guard_exit(&guard);
		six_domain_effect_exit(&effect);
		mtx_unlock(&tfd->tfd_lock);
		return (error);
	}
#endif
	count = tfd->tfd_count;
	tfd->tfd_count = 0;
	mtx_unlock(&tfd->tfd_lock);
	error = uiomove(&count, sizeof(timerfd_t), uio);
#ifdef SIX
	mac_six_effect_guard_exit(&guard);
	six_domain_effect_exit(&effect);
#endif

	return (error);
}

static int
timerfd_ioctl(struct file *fp, u_long cmd, void *data,
    struct ucred *active_cred, struct thread *td)
{
	switch (cmd) {
	case FIOASYNC:
		if (*(int *)data != 0)
			atomic_set_int(&fp->f_flag, FASYNC);
		else
			atomic_clear_int(&fp->f_flag, FASYNC);
		return (0);
	case FIONBIO:
		if (*(int *)data != 0)
			atomic_set_int(&fp->f_flag, FNONBLOCK);
		else
			atomic_clear_int(&fp->f_flag, FNONBLOCK);
		return (0);
	}
	return (ENOTTY);
}

static int
timerfd_poll(struct file *fp, int events, struct ucred *active_cred,
    struct thread *td)
{
	struct timerfd *tfd = fp->f_data;
	int revents = 0;

	mtx_lock(&tfd->tfd_lock);
	if (tfd->tfd_error != 0)
		revents = POLLERR | POLLHUP;
	else if ((events & (POLLIN | POLLRDNORM)) != 0 &&
	    ((tfd->tfd_jumped & TFD_JUMPED) != 0 ||
	    (tfd->tfd_count > 0 && tfd->tfd_jumped != TFD_READ)))
		revents |= events & (POLLIN | POLLRDNORM);
	if (revents == 0)
		selrecord(td, &tfd->tfd_sel);
	mtx_unlock(&tfd->tfd_lock);

	return (revents);
}

static void
filt_timerfddetach(struct knote *kn)
{
	struct timerfd *tfd = kn->kn_hook;

	mtx_lock(&tfd->tfd_lock);
	knlist_remove(&tfd->tfd_sel.si_note, kn, 1);
	mtx_unlock(&tfd->tfd_lock);
}

static int
filt_timerfdread(struct knote *kn, long hint)
{
	struct timerfd *tfd = kn->kn_hook;

	mtx_assert(&tfd->tfd_lock, MA_OWNED);
	if (tfd->tfd_error != 0) {
		kn->kn_flags |= EV_EOF;
		kn->kn_data = 0;
		return (1);
	}
	kn->kn_data = (int64_t)tfd->tfd_count;
	return ((tfd->tfd_jumped & TFD_JUMPED) != 0 ||
	    (tfd->tfd_count > 0 && tfd->tfd_jumped != TFD_READ));
}

static const struct filterops timerfd_rfiltops = {
	.f_isfd = 1,
	.f_detach = filt_timerfddetach,
	.f_event = filt_timerfdread,
};

static int
timerfd_kqfilter(struct file *fp, struct knote *kn)
{
	struct timerfd *tfd = fp->f_data;

	if (kn->kn_filter != EVFILT_READ)
		return (EINVAL);

	kn->kn_fop = &timerfd_rfiltops;
	kn->kn_hook = tfd;
	knlist_add(&tfd->tfd_sel.si_note, kn, 0);

	return (0);
}

static int
timerfd_stat(struct file *fp, struct stat *sb, struct ucred *active_cred)
{
	struct timerfd *tfd = fp->f_data;

	bzero(sb, sizeof(*sb));
	sb->st_nlink = fp->f_count - 1;
	sb->st_uid = fp->f_cred->cr_uid;
	sb->st_gid = fp->f_cred->cr_gid;
	sb->st_blksize = PAGE_SIZE;
	mtx_lock(&tfd->tfd_lock);
	sb->st_atim = tfd->tfd_atim;
	sb->st_mtim = tfd->tfd_mtim;
	mtx_unlock(&tfd->tfd_lock);
	sb->st_ctim = sb->st_mtim;
	sb->st_ino = tfd->tfd_ino;
	sb->st_birthtim = tfd->tfd_birthtim;

	return (0);
}

static int
timerfd_close(struct file *fp, struct thread *td)
{
	struct timerfd *tfd = fp->f_data;
#ifdef SIX
	struct six_domain_charge *memory = tfd->tfd_memory;
#endif

	mtx_lock(&timerfd_list_lock);
	LIST_REMOVE(tfd, entry);
	mtx_unlock(&timerfd_list_lock);

	callout_drain(&tfd->tfd_callout);
	seldrain(&tfd->tfd_sel);
	knlist_destroy(&tfd->tfd_sel.si_note);
	mtx_destroy(&tfd->tfd_lock);
	free(tfd, M_TIMERFD);
#ifdef SIX
	six_domain_charge_release(memory);
#endif
	fp->f_ops = &badfileops;

	return (0);
}

static int
timerfd_fill_kinfo(struct file *fp, struct kinfo_file *kif,
    struct filedesc *fdp)
{
	struct timerfd *tfd = fp->f_data;

	kif->kf_type = KF_TYPE_TIMERFD;
	kif->kf_un.kf_timerfd.kf_timerfd_clockid = tfd->tfd_clockid;
	kif->kf_un.kf_timerfd.kf_timerfd_flags = tfd->tfd_flags;
	kif->kf_un.kf_timerfd.kf_timerfd_addr = (uintptr_t)tfd;

	return (0);
}

static const struct fileops timerfdops = {
	.fo_read = timerfd_read,
	.fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = timerfd_ioctl,
	.fo_poll = timerfd_poll,
	.fo_kqfilter = timerfd_kqfilter,
	.fo_stat = timerfd_stat,
	.fo_close = timerfd_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_fill_kinfo = timerfd_fill_kinfo,
	.fo_cmp = file_kcmp_generic,
	.fo_flags = DFLAG_PASSABLE,
};

static void
timerfd_curval(struct timerfd *tfd, struct itimerspec *old_value)
{
	struct timespec curr_value;

	mtx_assert(&tfd->tfd_lock, MA_OWNED);
	*old_value = tfd->tfd_time;
	if (timespecisset(&tfd->tfd_time.it_value)) {
		nanouptime(&curr_value);
		timespecsub(&tfd->tfd_time.it_value, &curr_value,
		    &old_value->it_value);
	}
}

static void
timerfd_expire(void *arg)
{
	struct timerfd *tfd = (struct timerfd *)arg;
	sbintime_t exp, interval, now, next, diff;
#ifdef SIX
	struct six_domain_effect effect = { 0 };
	struct mac_six_effect_guard guard = { 0 };
	bool realtime_pending;
	int error;

	realtime_pending = tfd->tfd_realtime_pending;
	error = timerfd_effect_enter(tfd, &effect, &guard);
	if (error != 0) {
		if (error == EAGAIN || error == EOVERFLOW)
			callout_schedule(&tfd->tfd_callout, 1);
		else
			timerfd_cancel(tfd, error);
		return;
	}
	if (realtime_pending && !tfd->tfd_expired &&
	    tstosbt_sat(tfd->tfd_time.it_value) > sbinuptime()) {
		callout_schedule_sbt(&tfd->tfd_callout,
		    tstosbt_sat(tfd->tfd_time.it_value), 0, C_ABSOLUTE);
		mac_six_effect_guard_exit(&guard);
		six_domain_effect_exit(&effect);
		return;
	}
#endif

	++tfd->tfd_count;
	tfd->tfd_expired = true;
	if (timespecisset(&tfd->tfd_time.it_interval)) {
		exp = tstosbt_sat(tfd->tfd_time.it_value);
		interval = tstosbt_sat(tfd->tfd_time.it_interval);
		now = sbinuptime();
		next = now > SBT_MAX - interval ? SBT_MAX : now + interval;

		/* Count missed events. */
		if (now > exp) {
			diff = now - exp;
			tfd->tfd_count += diff / interval;
			next -= diff % interval;
		}

		callout_schedule_sbt(&tfd->tfd_callout, next, 0, C_ABSOLUTE);
		tfd->tfd_time.it_value = sbttots(next);
	} else {
		/* Single shot timer. */
		callout_deactivate(&tfd->tfd_callout);
		timespecclear(&tfd->tfd_time.it_value);
	}

	timerfd_wakeup(tfd);
#ifdef SIX
	mac_six_effect_guard_exit(&guard);
	six_domain_effect_exit(&effect);
#endif
}

int
kern_timerfd_create(struct thread *td, int clockid, int flags)
{
	struct file *fp;
	struct timerfd *tfd;
	int error, fd, fflags, mflags;
#ifdef SIX
	struct six_domain *domain;
	struct six_domain_charge *memory, *file_memory;
	struct six_domain_effect effect = { 0 };
	struct mac_six_effect_guard guard = { 0 };
	struct mac_six_subject_token subject;
	uint64_t generation, policy_epoch;
#endif

	AUDIT_ARG_VALUE(clockid);
	AUDIT_ARG_FFLAGS(flags);

	switch (clockid) {
	case CLOCK_REALTIME:
		/* FALLTHROUGH */
	case CLOCK_MONOTONIC:
		/* FALLTHROUGH */
	case CLOCK_UPTIME:
		/*
		 * CLOCK_BOOTTIME should be added once different from
		 * CLOCK_UPTIME
		 */
		break;
	default:
		return (EINVAL);
	}
	if ((flags & ~(TFD_CLOEXEC | TFD_NONBLOCK)) != 0)
		return (EINVAL);

	fflags = FREAD;
	if ((flags & TFD_CLOEXEC) != 0)
		fflags |= O_CLOEXEC;
	if ((flags & TFD_NONBLOCK) != 0)
		fflags |= FNONBLOCK;

	mflags = M_WAITOK;
#ifdef SIX
	domain = NULL;
	memory = NULL;
	file_memory = NULL;
	generation = 0;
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
		return (EAUTH);
	if (domain != NULL) {
		error = six_domain_effect_enter(domain, generation, policy_epoch,
		    &effect);
		if (error == 0)
			error = mac_six_effect_guard_enter(six_domain_grant_set(
			    domain), generation, effect.sde_policy_epoch, &guard);
		if (error == 0)
			error = six_domain_charge_try_acquire(domain,
			    SIX_DOMAIN_CHARGE_MEMORY, malloc_size(sizeof(*tfd)),
			    generation, &memory);
		if (error == 0)
			error = six_domain_charge_try_acquire(domain,
			    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*fp), generation,
			    &file_memory);
		if (error != 0)
			goto out;
		mflags = M_NOWAIT;
	}
#endif
	tfd = malloc(sizeof(*tfd), M_TIMERFD, mflags | M_ZERO);
	if (tfd == NULL) {
		error = ENOMEM;
#ifdef SIX
		goto out;
#else
		return (error);
#endif
	}
#ifdef SIX
	if (domain != NULL)
		error = falloc_noinstall_nowait(td, &fp);
	else
#endif
		error = falloc_noinstall(td, &fp);
	if (error != 0) {
		free(tfd, M_TIMERFD);
#ifdef SIX
		goto out;
#else
		return (error);
#endif
	}
#ifdef SIX
	tfd->tfd_memory = memory;
	memory = NULL;
	tfd->tfd_generation = generation;
	tfd->tfd_policy_epoch = effect.sde_policy_epoch;
#endif
	tfd->tfd_clockid = (clockid_t)clockid;
	tfd->tfd_flags = flags;
	tfd->tfd_ino = alloc_unr64(&tfdino_unr);
	mtx_init(&tfd->tfd_lock, "timerfd", NULL, MTX_DEF);
	callout_init_mtx(&tfd->tfd_callout, &tfd->tfd_lock, 0);
	knlist_init_mtx(&tfd->tfd_sel.si_note, &tfd->tfd_lock);
	timerfd_getboottime(&tfd->tfd_boottim);
	getnanotime(&tfd->tfd_birthtim);
	mtx_lock(&timerfd_list_lock);
	LIST_INSERT_HEAD(&timerfd_list, tfd, entry);
	mtx_unlock(&timerfd_list_lock);

	finit(fp, fflags, DTYPE_TIMERFD, tfd, &timerfdops);
#ifdef SIX
	fp->f_six_memory = file_memory;
	file_memory = NULL;
#endif
	error = finstall(td, fp, &fd, fflags & O_CLOEXEC, NULL);
	fdrop(fp, td);

	if (error == 0)
		td->td_retval[0] = fd;
#ifdef SIX
out:
	six_domain_charge_release(memory);
	six_domain_charge_release(file_memory);
	mac_six_effect_guard_exit(&guard);
	six_domain_effect_exit(&effect);
	if (domain != NULL)
		six_domain_drop(domain);
#endif
	return (error);
}

int
kern_timerfd_gettime(struct thread *td, int fd, struct itimerspec *curr_value)
{
	struct file *fp;
	struct timerfd *tfd;
	int error;
#ifdef SIX
	struct six_domain_effect effect = { 0 };
	struct mac_six_effect_guard guard = { 0 };
#endif

	error = fget(td, fd, &cap_write_rights, &fp);
	if (error != 0)
		return (error);
	if (fp->f_type != DTYPE_TIMERFD) {
		fdrop(fp, td);
		return (EINVAL);
	}
	tfd = fp->f_data;

	mtx_lock(&tfd->tfd_lock);
	error = tfd->tfd_error;
#ifdef SIX
	if (error == 0)
		error = timerfd_effect_enter(tfd, &effect, &guard);
#endif
	if (error == 0)
		timerfd_curval(tfd, curr_value);
#ifdef SIX
	mac_six_effect_guard_exit(&guard);
	six_domain_effect_exit(&effect);
#endif
	mtx_unlock(&tfd->tfd_lock);

	fdrop(fp, td);
	return (error);
}

int
kern_timerfd_settime(struct thread *td, int fd, int flags,
    const struct itimerspec *new_value, struct itimerspec *old_value)
{
	struct file *fp;
	struct timerfd *tfd;
	struct timespec ts;
	int error = 0;
#ifdef SIX
	struct six_domain_effect effect = { 0 };
	struct mac_six_effect_guard guard = { 0 };
#endif

	if ((flags & ~(TFD_TIMER_ABSTIME | TFD_TIMER_CANCEL_ON_SET)) != 0)
		return (EINVAL);
	if (!timespecvalid_interval(&new_value->it_value) ||
	    !timespecvalid_interval(&new_value->it_interval))
		return (EINVAL);

	error = fget(td, fd, &cap_write_rights, &fp);
	if (error != 0)
		return (error);
	if (fp->f_type != DTYPE_TIMERFD) {
		fdrop(fp, td);
		return (EINVAL);
	}
	tfd = fp->f_data;

	mtx_lock(&tfd->tfd_lock);
	error = tfd->tfd_error;
#ifdef SIX
	if (error == 0)
		error = timerfd_effect_enter(tfd, &effect, &guard);
	if (error != 0)
		timerfd_cancel(tfd, error);
#endif
	if (error != 0)
		goto out;
	getnanotime(&tfd->tfd_mtim);
	tfd->tfd_timflags = flags;

	/* Store old itimerspec, if applicable. */
	if (old_value != NULL)
		timerfd_curval(tfd, old_value);

	/* Set new expiration. */
	tfd->tfd_time = *new_value;
	if (timespecisset(&tfd->tfd_time.it_value)) {
		if ((flags & TFD_TIMER_ABSTIME) == 0) {
			nanouptime(&ts);
			timespecadd(&tfd->tfd_time.it_value, &ts,
			    &tfd->tfd_time.it_value);
		} else if (tfd->tfd_clockid == CLOCK_REALTIME) {
			/* ECANCELED if unread jump is pending. */
			if (tfd->tfd_jumped == TFD_CANCELED)
				error = ECANCELED;
			timerfd_getboottime(&tfd->tfd_boottim);
			/* Convert from CLOCK_REALTIME to CLOCK_BOOTTIME. */
			timespecsub(&tfd->tfd_time.it_value, &tfd->tfd_boottim,
			    &tfd->tfd_time.it_value);
		}
		callout_reset_sbt(&tfd->tfd_callout,
		    tstosbt_sat(tfd->tfd_time.it_value),
		    0, timerfd_expire, tfd, C_ABSOLUTE);
	} else {
		callout_stop(&tfd->tfd_callout);
	}
	tfd->tfd_count = 0;
	tfd->tfd_expired = false;
	tfd->tfd_jumped = TFD_NOJUMP;
out:
#ifdef SIX
	mac_six_effect_guard_exit(&guard);
	six_domain_effect_exit(&effect);
#endif
	mtx_unlock(&tfd->tfd_lock);

	fdrop(fp, td);
	return (error);
}

int
sys_timerfd_create(struct thread *td, struct timerfd_create_args *uap)
{
	return (kern_timerfd_create(td, uap->clockid, uap->flags));
}

int
sys_timerfd_gettime(struct thread *td, struct timerfd_gettime_args *uap)
{
	struct itimerspec curr_value;
	int error;

	error = kern_timerfd_gettime(td, uap->fd, &curr_value);
	if (error == 0)
		error = copyout(&curr_value, uap->curr_value,
		    sizeof(curr_value));

	return (error);
}

int
sys_timerfd_settime(struct thread *td, struct timerfd_settime_args *uap)
{
	struct itimerspec new_value, old_value;
	int error;

	error = copyin(uap->new_value, &new_value, sizeof(new_value));
	if (error != 0)
		return (error);
	if (uap->old_value == NULL) {
		error = kern_timerfd_settime(td, uap->fd, uap->flags,
		    &new_value, NULL);
	} else {
		error = kern_timerfd_settime(td, uap->fd, uap->flags,
		    &new_value, &old_value);
		if (error == 0)
			error = copyout(&old_value, uap->old_value,
			    sizeof(old_value));
	}
	return (error);
}
