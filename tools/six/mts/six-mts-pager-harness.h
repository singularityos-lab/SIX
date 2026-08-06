/*-
 * SPDX-License-Identifier: MPL-2.0
 */

/*
 * Userspace harness for the SIX MTS pager accounting core.
 *
 * The harness supplies the kernel primitives that sys/vm/six_mts_pager.c and
 * sys/vm/six_mts_tier.c depend on -- a real owner-tracking mutex, malloc, a
 * modelled vm_object / vm_page pair with a swap-backing set, the
 * vm_pager_has_page() / swap_pager_freespace() queries, a modelled domainset,
 * and a modelled six_domain charge API -- so that the SAME source files are
 * compiled, executed, raced, and mutated by six-mts-pager-test.c.
 *
 * Only the primitives are modelled; every accounting decision under test comes
 * from the kernel source.  Unlike the pre-existing domain harness, mtx_assert()
 * here is a REAL ownership check (it aborts if the caller does not hold the
 * lock), so a mutation that removes a lock is caught deterministically and not
 * only under the thread sanitizer.
 */

#ifndef _SIX_MTS_PAGER_HARNESS_H_
#define	_SIX_MTS_PAGER_HARNESS_H_

#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/queue.h>
#include <sys/types.h>
#include <unistd.h>

/* C11/gnu17 permits redefining a typedef to the same type. */
typedef unsigned int	u_int;

typedef uint64_t	vm_pindex_t;
typedef uint64_t	vm_ooffset_t;
typedef uint64_t	vm_size_t;
typedef int		boolean_t;

#ifndef TRUE
#define	TRUE	1
#endif
#ifndef FALSE
#define	FALSE	0
#endif

#define	PAGE_SIZE	4096

/* ------------------------------------------------------------------ */
/* Real owner-tracking mutex (R6).                                     */
/* ------------------------------------------------------------------ */
struct mtx {
	pthread_mutex_t		mtx_pthread;
	_Atomic(unsigned long)	mtx_owner;	/* self-tid of holder, 0 idle */
};

#define	MTX_DEF		0
#define	MA_OWNED	1
#define	MA_NOTOWNED	2

static inline unsigned long
six_mts_self(void)
{

	return ((unsigned long)pthread_self());
}

#define	mtx_init(mp, name, type, opts)	do {				\
	(void)pthread_mutex_init(&(mp)->mtx_pthread, NULL);		\
	atomic_store_explicit(&(mp)->mtx_owner, 0UL,			\
	    memory_order_relaxed);					\
} while (0)

#define	mtx_destroy(mp)	((void)pthread_mutex_destroy(&(mp)->mtx_pthread))

#define	mtx_lock(mp)	do {						\
	(void)pthread_mutex_lock(&(mp)->mtx_pthread);			\
	atomic_store_explicit(&(mp)->mtx_owner, six_mts_self(),		\
	    memory_order_relaxed);					\
} while (0)

#define	mtx_unlock(mp)	do {						\
	atomic_store_explicit(&(mp)->mtx_owner, 0UL,			\
	    memory_order_relaxed);					\
	(void)pthread_mutex_unlock(&(mp)->mtx_pthread);			\
} while (0)

void	six_mts_mtx_assert(struct mtx *, int, const char *, int);
#define	mtx_assert(mp, what)	six_mts_mtx_assert((mp), (what), __FILE__, __LINE__)

#include <stdatomic.h>

#define	atomic_add_64(p, v)	((void)atomic_fetch_add((_Atomic(uint64_t) *)(p), (v)))
#define	atomic_subtract_64(p, v) ((void)atomic_fetch_sub((_Atomic(uint64_t) *)(p), (v)))
#define	atomic_load_64(p)	atomic_load((_Atomic(uint64_t) *)(p))

#define	KASSERT(exp, msg)	do {					\
	if (!(exp)) {							\
		(void)fprintf(stderr, "KASSERT %s:%d: ", __FILE__,	\
		    __LINE__);						\
		(void)printf msg;					\
		(void)fputc('\n', stderr);				\
		abort();						\
	}								\
} while (0)

/* ------------------------------------------------------------------ */
/* Tracked allocator.                                                  */
/* ------------------------------------------------------------------ */
#define	M_WAITOK	0x0001
#define	M_ZERO		0x0100
#define	M_SIX_MTS	0

void	*six_mts_malloc(size_t, int);
void	 six_mts_free(void *);
size_t	 six_mts_outstanding(void);

#define	malloc(size, type, flags)	six_mts_malloc((size), (flags))
#define	free(pointer, type)		six_mts_free((pointer))

/* ------------------------------------------------------------------ */
/* Modelled domainset (Phase 3).                                       */
/* ------------------------------------------------------------------ */
#define	SIX_MTS_HARNESS_MAXDOM	16

typedef struct {
	unsigned long	__bits[4];
} domainset_t;

struct domainset {
	domainset_t	ds_mask;
	uint16_t	ds_policy;
	int		ds_prefer;
};

#define	DOMAINSET_POLICY_PREFER	3

#define	DOMAINSET_ZERO(p)	memset((p), 0, sizeof(*(p)))
#define	DOMAINSET_SET(n, p)						\
	((p)->__bits[(n) / (8 * sizeof(unsigned long))] |=		\
	    1UL << ((n) % (8 * sizeof(unsigned long))))

extern int	vm_ndomains;
struct domainset *domainset_create(const struct domainset *);

/* ------------------------------------------------------------------ */
/* Modelled vm_object / vm_page.                                       */
/* ------------------------------------------------------------------ */
#define	OBJ_PAGERPRIV1	0x00004000u

struct six_mts_vm_object {
	u_int		flags;
	vm_pindex_t	size;
	int		type;
	struct {
		struct {
			void	*swp_priv;
		} swp;
	} un_pager;
	struct {
		struct domainset *dr_policy;
	} domain;
	unsigned char	*backed;	/* [size]: 1 if pindex has swap backing */
};
typedef struct six_mts_vm_object *vm_object_t;

struct six_mts_vm_page {
	vm_pindex_t	pindex;
};
typedef struct six_mts_vm_page *vm_page_t;

static inline boolean_t
vm_pager_has_page(vm_object_t object, vm_pindex_t pindex, int *before,
    int *after)
{

	(void)before;
	(void)after;
	if (object->backed == NULL || pindex >= object->size)
		return (FALSE);
	return (object->backed[pindex] != 0 ? TRUE : FALSE);
}

static inline void
swap_pager_freespace(vm_object_t object, vm_pindex_t start, vm_size_t size,
    vm_size_t *freed)
{
	vm_size_t i, count;

	count = 0;
	for (i = start; i < start + size && i < object->size; i++) {
		if (object->backed != NULL && object->backed[i] != 0) {
			object->backed[i] = 0;
			count++;
		}
	}
	if (freed != NULL)
		*freed = count;
}

/* ------------------------------------------------------------------ */
/* Modelled six_domain charge record (see six-mts-pager-harness.c).    */
/* ------------------------------------------------------------------ */
#include <security/mac_six/six_domain.h>

struct six_domain *six_mts_domain_create(uint64_t id, uint64_t generation,
	    uint64_t memory_limit);
void	six_mts_domain_destroy(struct six_domain *);
uint64_t six_mts_domain_used_memory(struct six_domain *);

/* ------------------------------------------------------------------ */
/* Test-side vm_object / vm_page factory.                              */
/* ------------------------------------------------------------------ */
vm_object_t six_mts_object_create(vm_pindex_t size, struct six_domain *domain,
	    uint64_t generation);
void	six_mts_object_destroy(vm_object_t);
void	six_mts_object_set_backed(vm_object_t, vm_pindex_t, int);
vm_page_t six_mts_page_create(vm_pindex_t pindex);
void	six_mts_page_destroy(vm_page_t);

#endif /* !_SIX_MTS_PAGER_HARNESS_H_ */
