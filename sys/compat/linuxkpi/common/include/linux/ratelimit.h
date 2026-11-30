/* Public domain. */

#ifndef _LINUXKPI_LINUX_RATELIMIT_H
#define _LINUXKPI_LINUX_RATELIMIT_H

#include <machine/atomic.h>

#include <linux/ratelimit_types.h>

static inline void
ratelimit_state_init(struct ratelimit_state *state, int interval, int burst)
{
	*state = (struct ratelimit_state){
		.interval = interval,
		.burst = burst,
	};
}

static inline void
ratelimit_set_flags(struct ratelimit_state *state, unsigned int flags)
{
	atomic_store_rel_int(&state->flags, flags);
}

void ratelimit_state_exit(struct ratelimit_state *);

#define	WARN_RATELIMIT(condition, ...) ({		\
	bool __ret_warn_on = (condition);		\
	if (unlikely(__ret_warn_on))			\
		pr_warn_ratelimited(__VA_ARGS__);	\
	unlikely(__ret_warn_on);			\
})

#endif
