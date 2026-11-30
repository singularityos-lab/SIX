/* SPDX-License-Identifier: BSD-2-Clause */

#ifndef _LINUXKPI_LINUX_RATELIMIT_TYPES_H_
#define	_LINUXKPI_LINUX_RATELIMIT_TYPES_H_

#include <linux/jiffies.h>

#define	DEFAULT_RATELIMIT_INTERVAL	(5 * HZ)
#define	DEFAULT_RATELIMIT_BURST		10
#define	RATELIMIT_MSG_ON_RELEASE	0x01

struct ratelimit_state {
	int interval;
	int burst;
	volatile unsigned int busy;
	volatile unsigned int flags;
	volatile unsigned int missed;
	unsigned long begin;
	int remaining;
	bool started;
};

#define	RATELIMIT_STATE_INIT_FLAGS(_name, _interval, _burst, _flags)	\
	{ .interval = (_interval), .burst = (_burst), .flags = (_flags) }
#define	RATELIMIT_STATE_INIT(_name, _interval, _burst)			\
	RATELIMIT_STATE_INIT_FLAGS(_name, _interval, _burst, 0)
#define	RATELIMIT_STATE_INIT_DISABLED					\
	RATELIMIT_STATE_INIT(ratelimit_state, 0, DEFAULT_RATELIMIT_BURST)
#define	DEFINE_RATELIMIT_STATE(_name, _interval, _burst)			\
	struct ratelimit_state _name =					\
	    RATELIMIT_STATE_INIT(_name, _interval, _burst)

int ___ratelimit(struct ratelimit_state *, const char *);
#define	__ratelimit(_state)	___ratelimit(_state, __func__)

#endif /* _LINUXKPI_LINUX_RATELIMIT_TYPES_H_ */
