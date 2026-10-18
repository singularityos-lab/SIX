/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include "six-domain-harness.h"

#undef malloc
#undef free

static volatile size_t six_harness_live;
static volatile size_t six_harness_attempts;
static volatile unsigned int six_harness_fail_nowait;

void *
six_harness_malloc(size_t size, int flags)
{
	void *pointer;

	(void)__atomic_fetch_add(&six_harness_attempts, 1, __ATOMIC_RELAXED);
	if ((flags & M_NOWAIT) != 0 && __atomic_exchange_n(
	    &six_harness_fail_nowait, 0, __ATOMIC_ACQ_REL) != 0)
		return (NULL);
	pointer = (flags & M_ZERO) != 0 ? calloc(1, size) : malloc(size);
	if (pointer == NULL) {
		(void)fprintf(stderr, "harness allocation failed\n");
		abort();
	}
	(void)__atomic_fetch_add(&six_harness_live, 1, __ATOMIC_RELAXED);
	return (pointer);
}

void
six_harness_free(void *pointer)
{

	if (pointer == NULL)
		return;
	(void)__atomic_fetch_sub(&six_harness_live, 1, __ATOMIC_RELAXED);
	free(pointer);
}

size_t
six_harness_outstanding(void)
{

	return (__atomic_load_n(&six_harness_live, __ATOMIC_ACQUIRE));
}

size_t
six_harness_allocations(void)
{

	return (__atomic_load_n(&six_harness_attempts, __ATOMIC_ACQUIRE));
}

void
six_harness_fail_next_nowait(void)
{

	__atomic_store_n(&six_harness_fail_nowait, 1, __ATOMIC_RELEASE);
}

struct six_grant_set {
	u_int		mgs_refs;
	struct mtx	mgs_lock;
	struct cv	mgs_drain;
	uint64_t	mgs_domain_generation;
	uint64_t	mgs_policy_epoch;
	u_int		mgs_active_effects;
	int		mgs_state;
	bool		mgs_epoch_retiring;
	bool		mgs_revoke_active;
	bool		mgs_quarantined;
};

struct six_grant_set *
mac_six_grant_set_alloc(uint64_t domain_generation, uint64_t policy_epoch)
{
	struct six_grant_set *grant_set;

	if (domain_generation == 0 || policy_epoch == 0)
		return (NULL);
	grant_set = six_harness_malloc(sizeof(*grant_set), M_ZERO);
	refcount_init(&grant_set->mgs_refs, 1);
	mtx_init(&grant_set->mgs_lock, "SIX grant set", NULL, MTX_DEF);
	cv_init(&grant_set->mgs_drain, "SIX effect drain");
	grant_set->mgs_domain_generation = domain_generation;
	grant_set->mgs_policy_epoch = policy_epoch;
	grant_set->mgs_state = SIX_HARNESS_GRANT_SET_ACTIVE;
	return (grant_set);
}

void
mac_six_grant_set_hold(struct six_grant_set *grant_set)
{

	refcount_acquire(&grant_set->mgs_refs);
}

void
mac_six_grant_set_drop(struct six_grant_set *grant_set)
{

	if (!refcount_release(&grant_set->mgs_refs))
		return;
	cv_destroy(&grant_set->mgs_drain);
	mtx_destroy(&grant_set->mgs_lock);
	six_harness_free(grant_set);
}

int
mac_six_grant_set_epoch_check(struct six_grant_set *grant_set,
    uint64_t policy_epoch)
{
	int error;

	mtx_lock(&grant_set->mgs_lock);
	if (grant_set->mgs_state != SIX_HARNESS_GRANT_SET_ACTIVE)
		error = ECANCELED;
	else if (grant_set->mgs_active_effects != 0)
		error = EBUSY;
	else if (policy_epoch <= grant_set->mgs_policy_epoch)
		error = ESTALE;
	else
		error = 0;
	mtx_unlock(&grant_set->mgs_lock);
	return (error);
}

int
mac_six_grant_set_advance_epoch(struct six_grant_set *grant_set,
    uint64_t policy_epoch, int (*prepare)(void *), void *arg)
{
	int error;

	mtx_lock(&grant_set->mgs_lock);
	if (grant_set->mgs_state != SIX_HARNESS_GRANT_SET_ACTIVE)
		error = ECANCELED;
	else if (grant_set->mgs_active_effects != 0)
		error = EBUSY;
	else if (policy_epoch <= grant_set->mgs_policy_epoch)
		error = ESTALE;
	else {
		grant_set->mgs_state = SIX_HARNESS_GRANT_SET_REVOKING;
		grant_set->mgs_epoch_retiring = true;
		error = 0;
	}
	mtx_unlock(&grant_set->mgs_lock);
	if (error != 0)
		return (error);
	error = prepare == NULL ? 0 : prepare(arg);
	mtx_lock(&grant_set->mgs_lock);
	if (error == 0 && grant_set->mgs_quarantined)
		error = ECANCELED;
	if (error == 0) {
		grant_set->mgs_policy_epoch = policy_epoch;
		grant_set->mgs_state = SIX_HARNESS_GRANT_SET_ACTIVE;
	}
	grant_set->mgs_epoch_retiring = false;
	cv_broadcast(&grant_set->mgs_drain);
	mtx_unlock(&grant_set->mgs_lock);
	return (error);
}

void
mac_six_grant_set_quarantine(struct six_grant_set *grant_set)
{

	mtx_lock(&grant_set->mgs_lock);
	grant_set->mgs_quarantined = true;
	if (grant_set->mgs_state != SIX_HARNESS_GRANT_SET_DEAD)
		grant_set->mgs_state = SIX_HARNESS_GRANT_SET_REVOKING;
	cv_broadcast(&grant_set->mgs_drain);
	mtx_unlock(&grant_set->mgs_lock);
}

int
mac_six_grant_set_retire(struct six_grant_set *grant_set)
{

	mtx_lock(&grant_set->mgs_lock);
	while (grant_set->mgs_epoch_retiring)
		cv_wait(&grant_set->mgs_drain, &grant_set->mgs_lock);
	if (grant_set->mgs_state == SIX_HARNESS_GRANT_SET_DEAD) {
		mtx_unlock(&grant_set->mgs_lock);
		return (0);
	}
	grant_set->mgs_state = SIX_HARNESS_GRANT_SET_REVOKING;
	while (grant_set->mgs_active_effects != 0)
		cv_wait(&grant_set->mgs_drain, &grant_set->mgs_lock);
	mtx_unlock(&grant_set->mgs_lock);
	return (0);
}

int
mac_six_grant_set_revoke(struct six_grant_set *grant_set)
{
	int error;

	error = mac_six_grant_set_retire(grant_set);
	if (error != 0)
		return (error);
	mtx_lock(&grant_set->mgs_lock);
	while (grant_set->mgs_revoke_active)
		cv_wait(&grant_set->mgs_drain, &grant_set->mgs_lock);
	if (grant_set->mgs_state == SIX_HARNESS_GRANT_SET_DEAD) {
		mtx_unlock(&grant_set->mgs_lock);
		return (0);
	}
	grant_set->mgs_revoke_active = true;
	mtx_unlock(&grant_set->mgs_lock);
	/* The host model has no resource backing to release. */
	mtx_lock(&grant_set->mgs_lock);
	grant_set->mgs_state = SIX_HARNESS_GRANT_SET_DEAD;
	grant_set->mgs_revoke_active = false;
	cv_broadcast(&grant_set->mgs_drain);
	mtx_unlock(&grant_set->mgs_lock);
	return (0);
}

uint64_t
mac_six_grant_set_policy_epoch(struct six_grant_set *grant_set)
{
	uint64_t policy_epoch;

	mtx_lock(&grant_set->mgs_lock);
	policy_epoch = grant_set->mgs_policy_epoch;
	mtx_unlock(&grant_set->mgs_lock);
	return (policy_epoch);
}

int
mac_six_grant_set_state(struct six_grant_set *grant_set)
{
	int state;

	mtx_lock(&grant_set->mgs_lock);
	state = grant_set->mgs_state;
	mtx_unlock(&grant_set->mgs_lock);
	return (state);
}

/*
 * Deterministic cookies: the test needs reproducible runs, and cookie
 * unpredictability is a kernel property proven by arc4random_buf, not by
 * this harness.
 */
static volatile uint64_t six_harness_cookie;

uint64_t
mac_six_random_cookie(void)
{

	return (__atomic_add_fetch(&six_harness_cookie, 1, __ATOMIC_RELAXED));
}
