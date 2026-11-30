/* SPDX-License-Identifier: BSD-2-Clause */

#include <sys/param.h>
#include <sys/systm.h>

#include <linux/compiler.h>
#include <linux/ratelimit.h>

int
___ratelimit(struct ratelimit_state *state, const char *function)
{
	unsigned long now;
	unsigned int missed;
	int burst, interval;
	bool allowed;

	interval = READ_ONCE(state->interval);
	burst = READ_ONCE(state->burst);
	if (interval <= 0 || burst <= 0)
		return (interval == 0 || burst > 0);

	/* A diagnostic must not wait for another caller using the state. */
	if (!atomic_cmpset_acq_int(&state->busy, 0, 1)) {
		atomic_add_int(&state->missed, 1);
		return (0);
	}

	now = READ_ONCE(jiffies);
	missed = 0;
	if (!state->started || now - state->begin >= (unsigned long)interval) {
		if (state->started &&
		    (atomic_load_acq_int(&state->flags) & RATELIMIT_MSG_ON_RELEASE) == 0)
			missed = atomic_readandclear_int(&state->missed);
		state->started = true;
		state->begin = now;
		state->remaining = burst;
	}
	allowed = state->remaining > 0;
	if (allowed)
		state->remaining--;
	else
		atomic_add_int(&state->missed, 1);
	atomic_store_rel_int(&state->busy, 0);

	if (missed != 0)
		printf("%s: %u callbacks suppressed\n", function, missed);
	return (allowed);
}

void
ratelimit_state_exit(struct ratelimit_state *state)
{
	unsigned int missed;

	if ((atomic_load_acq_int(&state->flags) & RATELIMIT_MSG_ON_RELEASE) == 0)
		return;
	missed = atomic_readandclear_int(&state->missed);
	if (missed != 0)
		printf("%s: %u callbacks suppressed\n", __func__, missed);
}
