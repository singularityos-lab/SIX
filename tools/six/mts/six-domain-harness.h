/*-
 * SPDX-License-Identifier: MPL-2.0
 */

/*
 * Userspace harness for the MTS domain control record.
 *
 * The harness supplies the kernel primitives that sys/security/mac_six/
 * six_domain.c depends on so that the same source file can be executed and
 * raced by a deterministic test program.  Only the primitives are modelled;
 * every decision under test comes from the kernel source itself.
 *
 * The root grant set is modelled here rather than compiled from
 * sys/security/mac_six/mac_six.c, which needs the MAC framework and the
 * credential subsystem.  Results from this harness are therefore evidence
 * about the domain control record, not about the grant set implementation.
 */

#ifndef _SIX_DOMAIN_HARNESS_H_
#define	_SIX_DOMAIN_HARNESS_H_

#include <errno.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

typedef unsigned int u_int;

struct mtx {
	pthread_mutex_t	mtx_pthread;
};

struct cv {
	pthread_cond_t	cv_pthread;
};

#define	MTX_DEF			0
#define	MA_OWNED		0

#define	mtx_init(mp, name, type, opts)	\
	((void)pthread_mutex_init(&(mp)->mtx_pthread, NULL))
#define	mtx_destroy(mp)		((void)pthread_mutex_destroy(&(mp)->mtx_pthread))
#define	mtx_lock(mp)		((void)pthread_mutex_lock(&(mp)->mtx_pthread))
#define	mtx_unlock(mp)		((void)pthread_mutex_unlock(&(mp)->mtx_pthread))
#define	mtx_assert(mp, what)	((void)0)

#define	cv_init(cvp, desc)	((void)pthread_cond_init(&(cvp)->cv_pthread, NULL))
#define	cv_destroy(cvp)		((void)pthread_cond_destroy(&(cvp)->cv_pthread))
#define	cv_wait(cvp, mp)	((void)pthread_cond_wait(&(cvp)->cv_pthread, \
				    &(mp)->mtx_pthread))
#define	cv_broadcast(cvp)	((void)pthread_cond_broadcast(&(cvp)->cv_pthread))

#define	KASSERT(exp, msg)	do {					\
	if (!(exp)) {							\
		(void)fprintf(stderr, "KASSERT %s:%d: ", __FILE__,	\
		    __LINE__);						\
		(void)printf msg;					\
		(void)fputc('\n', stderr);				\
		abort();						\
	}								\
} while (0)

#define	atomic_load_acq_64(p)	__atomic_load_n((p), __ATOMIC_ACQUIRE)
#define	atomic_store_rel_64(p, v) __atomic_store_n((p), (v), __ATOMIC_RELEASE)
#define	atomic_load_acq_int(p)	__atomic_load_n((p), __ATOMIC_ACQUIRE)
#define	atomic_store_rel_int(p, v) __atomic_store_n((p), (v), __ATOMIC_RELEASE)

static inline bool
atomic_cmpset_acq_int(volatile u_int *value, u_int expected, u_int desired)
{

	return (__atomic_compare_exchange_n(value, &expected, desired, false,
	    __ATOMIC_ACQUIRE, __ATOMIC_RELAXED));
}

static inline void
refcount_init(u_int *count, u_int value)
{

	__atomic_store_n(count, value, __ATOMIC_RELEASE);
}

static inline void
refcount_acquire(u_int *count)
{

	(void)__atomic_fetch_add(count, 1, __ATOMIC_RELAXED);
}

static inline bool
refcount_release(u_int *count)
{

	return (__atomic_fetch_sub(count, 1, __ATOMIC_ACQ_REL) == 1);
}

static inline u_int
refcount_load(u_int *count)
{

	return (__atomic_load_n(count, __ATOMIC_ACQUIRE));
}

#define	M_WAITOK		0x0001
#define	M_NOWAIT		0x0002
#define	M_ZERO			0x0100
#define	M_SIX_DOMAIN		0

void	*six_harness_malloc(size_t, int);
void	six_harness_free(void *);
size_t	six_harness_outstanding(void);
size_t	six_harness_allocations(void);
void	six_harness_fail_next_nowait(void);

#define	malloc(size, type, flags)	six_harness_malloc((size), (flags))
#define	free(pointer, type)		six_harness_free((pointer))

/*
 * Grant set model.  It mirrors the state machine that
 * sys/security/mac_six/mac_six.c implements for the root grant set.
 */
struct six_grant_set;

struct six_grant_set *mac_six_grant_set_alloc(uint64_t, uint64_t);
void	mac_six_grant_set_hold(struct six_grant_set *);
void	mac_six_grant_set_drop(struct six_grant_set *);
int	mac_six_grant_set_epoch_check(struct six_grant_set *, uint64_t);
int	mac_six_grant_set_advance_epoch(struct six_grant_set *, uint64_t,
	    int (*)(void *), void *);
void	mac_six_grant_set_quarantine(struct six_grant_set *);
int	mac_six_grant_set_retire(struct six_grant_set *);
int	mac_six_grant_set_revoke(struct six_grant_set *);
uint64_t mac_six_grant_set_policy_epoch(struct six_grant_set *);
int	mac_six_grant_set_state(struct six_grant_set *);
uint64_t mac_six_random_cookie(void);

#define	SIX_HARNESS_GRANT_SET_ACTIVE	1
#define	SIX_HARNESS_GRANT_SET_REVOKING	2
#define	SIX_HARNESS_GRANT_SET_DEAD	3

#define	sigwait_six_notify()	do { } while (0)

#endif /* !_SIX_DOMAIN_HARNESS_H_ */
