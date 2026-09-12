/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _SIX_WAIT_H_
#define	_SIX_WAIT_H_

#include <sys/condvar.h>
#include <sys/queue.h>
#include <sys/time.h>

struct six_waiter {
	struct cv sw_cv;
	bool sw_notified;
};

struct six_wait_link {
	LIST_ENTRY(six_wait_link) swl_link;
	struct six_waiter *swl_waiter;
	const void *swl_key;
};

void six_waiter_init(struct six_waiter *);
void six_waiter_destroy(struct six_waiter *);
void six_waiter_prepare(struct six_waiter *);
int six_waiter_sleep(struct six_waiter *, sbintime_t);
void six_wait_link(struct six_wait_link *, struct six_waiter *, const void *);
void six_wait_unlink(struct six_wait_link *);
void six_wait_notify(const void *);

#endif
