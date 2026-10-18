/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <sys/param.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/systm.h>
#include <sys/taskqueue.h>
#include <machine/atomic.h>

#include <six/six_wait.h>

#define SIX_WAIT_BUCKETS 64

static struct mtx six_wait_lock;
MTX_SYSINIT(six_wait_lock, &six_wait_lock, "six wait", MTX_DEF);
static LIST_HEAD(, six_wait_link) six_wait_buckets[SIX_WAIT_BUCKETS];
static volatile u_int six_authority_ready;
static volatile u_int six_authority_pending;
static char six_authority_key;

static void
six_authority_worker(void *arg __unused, int pending __unused)
{

	atomic_store_rel_int(&six_authority_pending, 0);
	EVENTHANDLER_INVOKE(six_authority_changed);
}

static struct task six_authority_task =
    TASK_INITIALIZER(0, six_authority_worker, NULL);

void
six_wait_authority_notify(void)
{

	six_wait_notify_authority(&six_authority_key);
	atomic_store_rel_int(&six_authority_pending, 1);
	if (atomic_load_acq_int(&six_authority_ready) != 0)
		(void)taskqueue_enqueue(taskqueue_thread, &six_authority_task);
}

static void
six_authority_init(void *arg __unused)
{

	atomic_store_rel_int(&six_authority_ready, 1);
	if (atomic_load_acq_int(&six_authority_pending) != 0)
		(void)taskqueue_enqueue(taskqueue_thread, &six_authority_task);
}
SYSINIT(six_authority, SI_SUB_VFS, SI_ORDER_ANY, six_authority_init, NULL);

void
six_waiter_init(struct six_waiter *waiter)
{

	cv_init(&waiter->sw_cv, "six wait");
	waiter->sw_notified = false;
	waiter->sw_authority_notified = false;
}

void
six_waiter_destroy(struct six_waiter *waiter)
{

	cv_destroy(&waiter->sw_cv);
}

void
six_wait_link(struct six_wait_link *link, struct six_waiter *waiter,
    const void *key)
{
	u_int bucket;

	KASSERT(key != NULL, ("null SIX wait key"));
	bucket = ((uintptr_t)key >> 4) % SIX_WAIT_BUCKETS;
	link->swl_waiter = waiter;
	link->swl_key = key;
	mtx_lock(&six_wait_lock);
	LIST_INSERT_HEAD(&six_wait_buckets[bucket], link, swl_link);
	mtx_unlock(&six_wait_lock);
}

void
six_wait_link_authority(struct six_wait_link *link, struct six_waiter *waiter)
{

	six_wait_link(link, waiter, &six_authority_key);
}

void
six_wait_unlink(struct six_wait_link *link)
{

	mtx_lock(&six_wait_lock);
	LIST_REMOVE(link, swl_link);
	link->swl_key = NULL;
	mtx_unlock(&six_wait_lock);
}

static void
six_wait_notify_impl(const void *key, bool authority)
{
	struct six_wait_link *link;
	u_int bucket;

	bucket = ((uintptr_t)key >> 4) % SIX_WAIT_BUCKETS;
	mtx_lock(&six_wait_lock);
	LIST_FOREACH(link, &six_wait_buckets[bucket], swl_link) {
		if (link->swl_key == key) {
			link->swl_waiter->sw_notified = true;
			if (authority)
				link->swl_waiter->sw_authority_notified = true;
			cv_signal(&link->swl_waiter->sw_cv);
		}
	}
	mtx_unlock(&six_wait_lock);
}

void
six_wait_notify(const void *key)
{

	six_wait_notify_impl(key, false);
}

void
six_wait_notify_authority(const void *key)
{

	six_wait_notify_impl(key, true);
}

/* Prepare precedes readiness sampling; a notification during sampling sticks. */
void
six_waiter_prepare(struct six_waiter *waiter)
{

	(void)six_waiter_prepare_authority(waiter);
}

bool
six_waiter_prepare_authority(struct six_waiter *waiter)
{
	bool authority;

	mtx_lock(&six_wait_lock);
	authority = waiter->sw_authority_notified;
	waiter->sw_authority_notified = false;
	waiter->sw_notified = false;
	mtx_unlock(&six_wait_lock);
	return (authority);
}

int
six_waiter_sleep(struct six_waiter *waiter, sbintime_t deadline)
{

	return (six_waiter_sleep_sbt(waiter, deadline, 0, true));
}

int
six_waiter_sleep_sbt(struct six_waiter *waiter, sbintime_t deadline,
    sbintime_t precision, bool interruptible)
{
	int error;

	mtx_lock(&six_wait_lock);
	if (waiter->sw_notified)
		error = 0;
	else if (deadline != 0 && interruptible)
		error = cv_timedwait_sig_sbt(&waiter->sw_cv, &six_wait_lock,
		    deadline, precision, C_ABSOLUTE);
	else if (deadline != 0)
		error = cv_timedwait_sbt(&waiter->sw_cv, &six_wait_lock,
		    deadline, precision, C_ABSOLUTE);
	else if (interruptible)
		error = cv_wait_sig(&waiter->sw_cv, &six_wait_lock);
	else {
		cv_wait(&waiter->sw_cv, &six_wait_lock);
		error = 0;
	}
	mtx_unlock(&six_wait_lock);
	return (error);
}
