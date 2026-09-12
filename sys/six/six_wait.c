/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <sys/param.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/systm.h>

#include <six/six_wait.h>

#define SIX_WAIT_BUCKETS 64

static struct mtx six_wait_lock;
MTX_SYSINIT(six_wait_lock, &six_wait_lock, "six wait", MTX_DEF);
static LIST_HEAD(, six_wait_link) six_wait_buckets[SIX_WAIT_BUCKETS];

void
six_waiter_init(struct six_waiter *waiter)
{

	cv_init(&waiter->sw_cv, "six wait");
	waiter->sw_notified = false;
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
six_wait_unlink(struct six_wait_link *link)
{

	mtx_lock(&six_wait_lock);
	LIST_REMOVE(link, swl_link);
	link->swl_key = NULL;
	mtx_unlock(&six_wait_lock);
}

void
six_wait_notify(const void *key)
{
	struct six_wait_link *link;
	u_int bucket;

	bucket = ((uintptr_t)key >> 4) % SIX_WAIT_BUCKETS;
	mtx_lock(&six_wait_lock);
	LIST_FOREACH(link, &six_wait_buckets[bucket], swl_link) {
		if (link->swl_key == key) {
			link->swl_waiter->sw_notified = true;
			cv_signal(&link->swl_waiter->sw_cv);
		}
	}
	mtx_unlock(&six_wait_lock);
}

/* Prepare precedes readiness sampling; a notification during sampling sticks. */
void
six_waiter_prepare(struct six_waiter *waiter)
{

	mtx_lock(&six_wait_lock);
	waiter->sw_notified = false;
	mtx_unlock(&six_wait_lock);
}

int
six_waiter_sleep(struct six_waiter *waiter, sbintime_t deadline)
{
	int error;

	mtx_lock(&six_wait_lock);
	if (waiter->sw_notified)
		error = 0;
	else if (deadline != 0)
		error = cv_timedwait_sig_sbt(&waiter->sw_cv, &six_wait_lock,
		    deadline, 0, C_ABSOLUTE);
	else
		error = cv_wait_sig(&waiter->sw_cv, &six_wait_lock);
	mtx_unlock(&six_wait_lock);
	return (error);
}
