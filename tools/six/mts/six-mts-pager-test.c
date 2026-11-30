/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * Proving tests and negative controls for the SIX MTS pager accounting core.
 *
 * These tests compile and run the REAL sys/vm/six_mts_pager.c and
 * sys/vm/six_mts_tier.c against the harness, so a mutation of that source is
 * observed here.  They honour the six anti-blind-spot rules:
 *
 *   R1 every sm_lock holder has a named racer (>= 8 threads x >= 2000 ops,
 *      threads live for the whole window);
 *   R2 the races are bidirectional -- increments and decrements run
 *      concurrently on the same counter with an exact-total assertion;
 *   R3 each lock has a lock-removal mutation gate that must build under
 *      SIX_MTS_SANITIZE=2 (thread) and fail;
 *   R4 the gate asserts the REASON (the SIX_MTS_CHECK_FAIL token);
 *   R5 check-mts-lock-coverage.py fails the build if any mtx_lock() holder in
 *      six_mts_pager.c has no racer declared below;
 *   R6 mtx_assert(MA_OWNED) is a real owner check in the harness, so a removed
 *      lock is caught deterministically, not only under TSAN.
 */

#include "six-mts-pager-harness.h"

#include <vm/six_mts_pager.h>

/*
 * Lock-coverage declarations (R5).  Every function in six_mts_pager.c that
 * takes sm_lock must be reachable from one of these raced entry points; the
 * checker refuses to build otherwise.  six_mts_charge/uncharge are reached
 * through page_inserted/page_removed; six_mts_charged is raced directly.
 */
#define	SIX_MTS_RACED(fn, why)		extern int six_mts_race_##fn
#define	SIX_MTS_RACE_WAIVED(fn, why)	extern int six_mts_waive_##fn

SIX_MTS_RACED(six_mts_page_inserted, "P1b insert phase and mixed phase");
SIX_MTS_RACED(six_mts_page_removed, "P1b remove phase and mixed phase");
SIX_MTS_RACED(six_mts_charged, "P1b mixed phase concurrent reader");
SIX_MTS_RACED(six_mts_page_reserve, "P1b insert phase and mixed phase");
SIX_MTS_RACED(six_mts_page_transfer, "P2e bidirectional charge transfer");
SIX_MTS_RACED(six_mts_page_abort, "P2i concurrent reserve and cancellation");
SIX_MTS_RACE_WAIVED(six_mts_pager_runtime_test,
    "Boot-time VM fixture outside the host harness");

#define	N_THREADS	8
#define	N_OPS		2000
#define	MEMORY_LIMIT	(1024ULL * 1024 * 1024)

static int six_mts_checks;
static int six_mts_failures;

#define	CHECK(cond, what)	do {					\
	six_mts_checks++;						\
	if (!(cond)) {							\
		six_mts_failures++;					\
		(void)fprintf(stderr, "SIX_MTS_CHECK_FAIL %s (%s:%d)\n",	\
		    (what), __FILE__, __LINE__);			\
	}								\
} while (0)

/* ------------------------------------------------------------------ */
/* P1a -- single-threaded charge accounting.                           */
/* ------------------------------------------------------------------ */
static void
test_p1a(void)
{
	struct six_domain *domain;
	vm_object_t object;
	struct six_mts_softc *sc;
	vm_page_t m;
	uint64_t k;
	const uint64_t pages = 32;

	domain = six_mts_domain_create(1, 1, MEMORY_LIMIT);
	object = six_mts_object_create(pages, domain, 1);
	sc = object->un_pager.swp.swp_priv;

	for (k = 0; k < pages; k++) {
		m = six_mts_page_create(k);
		(void)six_mts_page_reserve(object, k);
		six_mts_page_inserted(object, m);
		six_mts_page_destroy(m);
	}
	CHECK(six_mts_charged(sc) == pages * PAGE_SIZE,
	    "P1a: pager charged K*PAGE_SIZE after K inserts");
	CHECK(six_mts_domain_used_memory(domain) ==
	    pages * six_mts_page_charge_size(),
	    "P1a: domain usage includes K frames and K list nodes");

	for (k = 0; k < pages; k++) {
		m = six_mts_page_create(k);
		six_mts_page_removed(object, m);
		six_mts_page_destroy(m);
	}
	CHECK(six_mts_charged(sc) == 0,
	    "P1a: pager charged back to 0 after removing all");
	CHECK(six_mts_domain_used_memory(domain) == 0,
	    "P1a: domain used[MEMORY] back to 0 after removing all");

	six_mts_object_destroy(object);
	six_mts_domain_destroy(domain);
}

/* ------------------------------------------------------------------ */
/* P1b -- concurrent accumulate (R1 + R2).                             */
/* ------------------------------------------------------------------ */
struct race_ctx {
	vm_object_t		object;
	pthread_barrier_t	barrier;
	int			ops;
};

static void *
p1b_insert_worker(void *arg)
{
	struct race_ctx *ctx;
	struct six_mts_vm_page page;
	int i;

	ctx = arg;
	page.pindex = 0;
	(void)pthread_barrier_wait(&ctx->barrier);
	for (i = 0; i < ctx->ops; i++) {
		(void)six_mts_page_reserve(ctx->object, page.pindex);
		six_mts_page_inserted(ctx->object, &page);
	}
	return (NULL);
}

static void *
p1b_remove_worker(void *arg)
{
	struct race_ctx *ctx;
	struct six_mts_vm_page page;
	int i;

	ctx = arg;
	page.pindex = 0;
	(void)pthread_barrier_wait(&ctx->barrier);
	for (i = 0; i < ctx->ops; i++)
		six_mts_page_removed(ctx->object, &page);
	return (NULL);
}

static void *
p1b_mixed_worker(void *arg)
{
	struct race_ctx *ctx;
	struct six_mts_softc *sc;
	struct six_mts_vm_page page;
	int i;

	ctx = arg;
	sc = ctx->object->un_pager.swp.swp_priv;
	page.pindex = 0;
	(void)pthread_barrier_wait(&ctx->barrier);
	for (i = 0; i < ctx->ops; i++) {
		(void)six_mts_page_reserve(ctx->object, page.pindex);
		six_mts_page_inserted(ctx->object, &page);
		(void)six_mts_charged(sc);
		six_mts_page_removed(ctx->object, &page);
	}
	return (NULL);
}

/*
 * Each phase spawns its workers with the worker named literally at the
 * pthread_create() call, so check-mts-lock-coverage.py can resolve which
 * six_mts_pager.c functions actually run under a race (a function pointer
 * passed through a helper would hide that from the checker).
 */
static void
join_workers(pthread_t *thread)
{
	int index;

	for (index = 0; index < N_THREADS; index++)
		(void)pthread_join(thread[index], NULL);
}

static void
test_p1b(void)
{
	struct six_domain *domain;
	struct race_ctx ctx;
	struct six_mts_softc *sc;
	pthread_t thread[N_THREADS];
	int index;

	domain = six_mts_domain_create(2, 1, MEMORY_LIMIT);
	/* Unbacked object: every insert charges, every remove uncharges. */
	ctx.object = six_mts_object_create(1, domain, 1);
	ctx.ops = N_OPS;
	sc = ctx.object->un_pager.swp.swp_priv;

	/* Concurrent increments: exact total after the join (R2). */
	(void)pthread_barrier_init(&ctx.barrier, NULL, N_THREADS);
	for (index = 0; index < N_THREADS; index++)
		CHECK(pthread_create(&thread[index], NULL, p1b_insert_worker,
		    &ctx) == 0, "P1b: insert worker spawned");
	join_workers(thread);
	(void)pthread_barrier_destroy(&ctx.barrier);
	CHECK(six_mts_charged(sc) == (uint64_t)N_THREADS * N_OPS * PAGE_SIZE,
	    "P1b: charged == N*M*PAGE_SIZE after concurrent inserts");
	CHECK(six_mts_domain_used_memory(domain) ==
	    (uint64_t)N_THREADS * N_OPS * six_mts_page_charge_size(),
	    "P1b: domain usage includes every concurrent frame and list node");

	/* Concurrent decrements: exact total back to zero (R2). */
	(void)pthread_barrier_init(&ctx.barrier, NULL, N_THREADS);
	for (index = 0; index < N_THREADS; index++)
		CHECK(pthread_create(&thread[index], NULL, p1b_remove_worker,
		    &ctx) == 0, "P1b: remove worker spawned");
	join_workers(thread);
	(void)pthread_barrier_destroy(&ctx.barrier);
	CHECK(six_mts_charged(sc) == 0,
	    "P1b: charged == 0 after concurrent removes");
	CHECK(six_mts_domain_used_memory(domain) == 0,
	    "P1b: domain used == 0 after concurrent removes");

	/* Increments and decrements concurrent on one counter (R1 + R2). */
	(void)pthread_barrier_init(&ctx.barrier, NULL, N_THREADS);
	for (index = 0; index < N_THREADS; index++)
		CHECK(pthread_create(&thread[index], NULL, p1b_mixed_worker,
		    &ctx) == 0, "P1b: mixed worker spawned");
	join_workers(thread);
	(void)pthread_barrier_destroy(&ctx.barrier);
	CHECK(six_mts_charged(sc) == 0,
	    "P1b: charged balanced to 0 after concurrent mixed insert/remove");
	CHECK(six_mts_domain_used_memory(domain) == 0,
	    "P1b: domain used balanced to 0 after mixed insert/remove");

	six_mts_object_destroy(ctx.object);
	six_mts_domain_destroy(domain);
}

/* ------------------------------------------------------------------ */
/* P1c -- freespace uncharges the exact swap-freed count (P1-N5).      */
/* ------------------------------------------------------------------ */
static void
test_p1c(void)
{
	struct six_domain *domain;
	vm_object_t object;
	struct six_mts_softc *sc;
	vm_pindex_t i;
	const uint64_t charged = 5;
	const uint64_t backed = 3;

	domain = six_mts_domain_create(3, 1, MEMORY_LIMIT);
	object = six_mts_object_create(8, domain, 1);
	sc = object->un_pager.swp.swp_priv;

	/* Five outstanding page charges. */
	six_mts_charge(sc, (u_int)charged);
	/* Three of the range [0,4) carry swap backing to be freed. */
	for (i = 0; i < backed; i++)
		six_mts_object_set_backed(object, i, 1);

	six_mts_freespace(object, 0, 4);
	CHECK(six_mts_charged(sc) == charged * PAGE_SIZE,
	    "P1c: freeing swap preserves resident page charges");
	CHECK(object->backed[0] == 0 && object->backed[1] == 0 &&
	    object->backed[2] == 0,
	    "P1c: freespace removes the requested swap backing");

	six_mts_object_destroy(object);
	six_mts_domain_destroy(domain);
}

/* ------------------------------------------------------------------ */
/* P2a -- admission boundary (P2-N1 / P2-N2).                          */
/* ------------------------------------------------------------------ */
static void
test_p2a(void)
{
	struct six_domain *domain;
	vm_object_t object;
	vm_page_t m;
	uint64_t k;
	const uint64_t limit_pages = 16;
	int admitted;

	domain = six_mts_domain_create(4, 1,
	    limit_pages * six_mts_page_charge_size());
	object = six_mts_object_create(limit_pages + 2, domain, 1);

	admitted = 1;
	for (k = 0; k < limit_pages; k++) {
		if (!six_mts_can_alloc_page(object, k))
			admitted = 0;
		if (!six_mts_page_reserve(object, k))
			admitted = 0;
		m = six_mts_page_create(k);
		six_mts_page_inserted(object, m);
		six_mts_page_destroy(m);
	}
	/* The exact-K page must be admitted: the > vs >= boundary (P2-N2). */
	CHECK(admitted == 1,
	    "P2a: every one of exactly K pages was admitted");
	/* The K+1th must be vetoed: unconditional true would pass (P2-N1). */
	CHECK(six_mts_can_alloc_page(object, limit_pages) == FALSE,
	    "P2a: the K+1th page is vetoed at the MEMORY limit");

	six_mts_object_destroy(object);
	six_mts_domain_destroy(domain);
}

/* ------------------------------------------------------------------ */
/* P2b -- modelled fault failure versus a nullable page allocator.     */
/* The native fixture, not this model, covers actual VM caller errors. */
/* ------------------------------------------------------------------ */
enum fault_outcome { OUTCOME_CONTINUE, OUTCOME_FAILURE, OUTCOME_NULL };

static enum fault_outcome
caller_vm_fault(vm_object_t object, vm_pindex_t pindex)
{

	if (!six_mts_can_alloc_page(object, pindex))
		return (OUTCOME_FAILURE);
	return (OUTCOME_CONTINUE);
}

static enum fault_outcome
caller_vm_page_alloc(vm_object_t object, vm_pindex_t pindex)
{

	if (!six_mts_can_alloc_page(object, pindex))
		return (OUTCOME_NULL);
	return (OUTCOME_CONTINUE);
}

static void
test_p2b(void)
{
	struct six_domain *domain;
	vm_object_t object;
	vm_page_t m;
	uint64_t k;
	const uint64_t limit_pages = 4;

	domain = six_mts_domain_create(5, 1,
	    limit_pages * six_mts_page_charge_size());
	object = six_mts_object_create(limit_pages + 1, domain, 1);
	for (k = 0; k < limit_pages; k++) {
		(void)six_mts_page_reserve(object, k);
		m = six_mts_page_create(k);
		six_mts_page_inserted(object, m);
		six_mts_page_destroy(m);
	}
	/* Over quota, the two callers disagree on the meaning of the veto. */
	CHECK(caller_vm_fault(object, limit_pages) == OUTCOME_FAILURE,
	    "P2b: fault-path veto is FAULT_FAILURE (a kill)");
	CHECK(caller_vm_page_alloc(object, limit_pages) == OUTCOME_NULL,
	    "P2b: page-alloc-path veto returns no page");
	CHECK(caller_vm_fault(object, limit_pages) !=
	    caller_vm_page_alloc(object, limit_pages),
	    "P2b: one veto, two different caller outcomes");

	six_mts_object_destroy(object);
	six_mts_domain_destroy(domain);
}

/* ------------------------------------------------------------------ */
/* P2c -- swap-in reserves resident memory (P2-N3).                    */
/* ------------------------------------------------------------------ */
static void
test_p2c(void)
{
	struct six_domain *domain;
	vm_object_t object;
	struct six_mts_softc *sc;
	struct six_mts_vm_page page;
	uint64_t before;

	domain = six_mts_domain_create(6, 1, MEMORY_LIMIT);
	object = six_mts_object_create(4, domain, 1);
	sc = object->un_pager.swp.swp_priv;

	/* pindex 0 already carries swap backing. */
	six_mts_object_set_backed(object, 0, 1);
	before = six_mts_charged(sc);
	page.pindex = 0;
	CHECK(six_mts_page_reserve(object, page.pindex) == TRUE,
	    "P2c: swap-in acquires a resident page reservation");
	six_mts_page_inserted(object, &page);
	CHECK(six_mts_charged(sc) == before + PAGE_SIZE,
	    "P2c: swap backing does not exempt resident memory from charging");
	six_mts_page_removed(object, &page);
	CHECK(six_mts_charged(sc) == before,
	    "P2c: removal releases the resident charge despite swap backing");

	six_mts_object_destroy(object);
	six_mts_domain_destroy(domain);
}

/* ------------------------------------------------------------------ */
/* P2d -- authoritative reservation and fail-closed bindings.          */
/* ------------------------------------------------------------------ */
static void
test_p2d(void)
{
	struct six_domain *domain;
	struct six_mts_softc *sc;
	vm_object_t candidate, consumer, stale, missing, unmanaged;
	struct six_mts_vm_page page;

	domain = six_mts_domain_create(9, 1, six_mts_page_charge_size());
	candidate = six_mts_object_create(2, domain, 1);
	consumer = six_mts_object_create(1, domain, 1);

	CHECK(six_mts_can_alloc_page(candidate, 0) == TRUE,
	    "P2d: advisory check sees the final free page");
	CHECK(six_mts_page_reserve(consumer, 0) == TRUE,
	    "P2d: a competing object acquires the final page atomically");
	page.pindex = 0;
	six_mts_page_inserted(consumer, &page);
	CHECK(six_mts_page_reserve(candidate, 0) == FALSE,
	    "P2d: authoritative reserve closes the admission race");
	sc = candidate->un_pager.swp.swp_priv;
	CHECK(six_mts_charged(sc) == 0,
	    "P2d: a refused reservation leaves no local charge");
	CHECK(six_mts_can_alloc_page(candidate, 0) == FALSE,
	    "P2d: advisory check observes the consumed budget");

	six_mts_object_set_backed(consumer, 0, 1);
	six_mts_domain_set_state(domain, SIX_DOMAIN_REVOKING);
	CHECK(six_mts_can_alloc_page(consumer, 0) == FALSE,
	    "P2d: a backed page is refused after domain revocation");
	CHECK(six_mts_page_reserve(consumer, 0) == FALSE,
	    "P2d: reserve fails closed after domain revocation");
	six_mts_domain_set_state(domain, SIX_DOMAIN_ACTIVE);

	stale = six_mts_object_create(1, domain, 2);
	CHECK(six_mts_can_alloc_page(stale, 0) == FALSE,
	    "P2d: advisory check rejects a stale generation");
	CHECK(six_mts_page_reserve(stale, 0) == FALSE,
	    "P2d: reserve rejects a stale generation");

	missing = six_mts_object_create(1, NULL, 0);
	sc = missing->un_pager.swp.swp_priv;
	sc->sm_flags |= SIX_MTS_SOFTC_MANAGED;
	CHECK(six_mts_can_alloc_page(missing, 0) == FALSE,
	    "P2d: managed object without a domain fails closed");
	CHECK(six_mts_page_reserve(missing, 0) == FALSE,
	    "P2d: managed reservation without a domain fails closed");

	unmanaged = six_mts_object_create(1, NULL, 0);
	CHECK(six_mts_can_alloc_page(unmanaged, 0) == TRUE,
	    "P2d: unmanaged object keeps the base pager behavior");
	CHECK(six_mts_page_reserve(unmanaged, 0) == TRUE,
	    "P2d: unmanaged object needs no domain reservation");
	CHECK(six_mts_can_alloc_page(candidate, 2) == FALSE,
	    "P2d: advisory check rejects an out-of-range pindex");
	CHECK(six_mts_page_reserve(candidate, 2) == FALSE,
	    "P2d: reserve rejects an out-of-range pindex");

	six_mts_object_destroy(unmanaged);
	six_mts_object_destroy(missing);
	six_mts_object_destroy(stale);
	six_mts_object_destroy(candidate);
	six_mts_object_destroy(consumer);
	six_mts_domain_destroy(domain);
}

static void
test_p2f(void)
{
	struct six_domain *domain;
	struct six_mts_softc *sc;
	struct six_mts_vm_page page;
	vm_object_t object;
	boolean_t reserved;

	domain = six_mts_domain_create(72, 1, 4 * PAGE_SIZE);
	object = six_mts_object_create(1, domain, 1);
	sc = object->un_pager.swp.swp_priv;
	CHECK(six_mts_can_alloc_page(object, 0) == TRUE,
	    "P2f: initial object page is admitted");
	/* Model the size update made by vm_object_coalesce. */
	object->size = 3;
	CHECK(six_mts_can_alloc_page(object, 2) == TRUE,
	    "P2f: coalesced extension uses the current object size");
	reserved = six_mts_page_reserve(object, 2);
	CHECK(reserved == TRUE,
	    "P2f: coalesced extension can reserve a resident page");
	page.pindex = 2;
	if (reserved)
		six_mts_page_inserted(object, &page);
	CHECK(six_mts_charged(sc) == PAGE_SIZE,
	    "P2f: extended page remains charged to its domain");
	CHECK(six_mts_can_alloc_page(object, 3) == FALSE,
	    "P2f: current size remains an exclusive admission bound");
	CHECK(six_mts_page_reserve(object, 3) == FALSE,
	    "P2f: current size remains an exclusive reservation bound");
	if (reserved)
		six_mts_page_removed(object, &page);
	CHECK(six_mts_charged(sc) == 0,
	    "P2f: extended page removal releases its charge");
	object->size = 1;
	CHECK(six_mts_can_alloc_page(object, 1) == FALSE,
	    "P2f: shrink removes admission beyond the current object");
	CHECK(six_mts_page_reserve(object, 1) == FALSE,
	    "P2f: shrink removes reservations beyond the current object");
	six_mts_object_destroy(object);
	six_mts_domain_destroy(domain);
}

/* ------------------------------------------------------------------ */
/* P3a / P3-N1 / P3-N2 -- tier selection and placement.                */
/* ------------------------------------------------------------------ */
static void
test_p3a(void)
{
	struct six_domain *domain_a;
	struct six_domain *domain_b;
	vm_object_t object;
	int tier_a, tier_b;
	int saved_ndomains;

	saved_ndomains = vm_ndomains;
	vm_ndomains = 4;

	/* Domain ids 5 and 4 land on tiers 1 and 0 on a 4-domain host. */
	domain_a = six_mts_domain_create(5, 1, MEMORY_LIMIT);
	domain_b = six_mts_domain_create(4, 1, MEMORY_LIMIT);
	tier_a = six_mts_tier_for(domain_a, vm_ndomains);
	tier_b = six_mts_tier_for(domain_b, vm_ndomains);
	CHECK(tier_a == 1, "P3a: domain id 5 selects tier 1 on 4 domains");
	CHECK(tier_b == 0, "P3a: domain id 4 selects tier 0 on 4 domains");

	object = six_mts_object_create(1, domain_a, 1);
	six_mts_tier_place(object, tier_a);
	/* P3-N1: a placement that never sets dr_policy leaves this NULL. */
	CHECK(object->domain.dr_policy != NULL,
	    "P3a: tier placement set object->domain.dr_policy");
	if (object->domain.dr_policy != NULL) {
		CHECK(object->domain.dr_policy->ds_policy ==
		    DOMAINSET_POLICY_PREFER,
		    "P3a: placement policy is DOMAINSET_POLICY_PREFER");
		/* P3-N2: tier lookup pinned to 0 makes ds_prefer 0, not 1. */
		CHECK(object->domain.dr_policy->ds_prefer == tier_a,
		    "P3a: placement prefers the selected tier");
	}

	six_mts_object_destroy(object);
	six_mts_domain_destroy(domain_a);
	six_mts_domain_destroy(domain_b);
	vm_ndomains = saved_ndomains;
}

/* ------------------------------------------------------------------ */
/* P3b -- object policy takes precedence over thread policy.           */
/* Models vm_domainset.c:262-271.                                      */
/* ------------------------------------------------------------------ */
static struct domainset *
select_policy(vm_object_t object, struct domainset *thread_policy)
{

	if (object != NULL && object->domain.dr_policy != NULL)
		return (object->domain.dr_policy);
	return (thread_policy);
}

static void
test_p3b(void)
{
	struct six_domain *domain;
	vm_object_t object;
	struct domainset thread_policy;
	struct domainset *chosen;
	int saved_ndomains;

	saved_ndomains = vm_ndomains;
	vm_ndomains = 4;
	memset(&thread_policy, 0, sizeof(thread_policy));
	thread_policy.ds_policy = DOMAINSET_POLICY_PREFER;
	thread_policy.ds_prefer = 2;

	domain = six_mts_domain_create(5, 1, MEMORY_LIMIT);
	object = six_mts_object_create(1, domain, 1);
	six_mts_tier_place(object, 1);

	chosen = select_policy(object, &thread_policy);
	CHECK(chosen == object->domain.dr_policy,
	    "P3b: object NUMA policy wins over the thread policy");
	CHECK(chosen->ds_prefer == 1,
	    "P3b: the winning policy prefers the object's tier, not the thread's");

	six_mts_object_destroy(object);
	six_mts_domain_destroy(domain);
	vm_ndomains = saved_ndomains;
}

/* ------------------------------------------------------------------ */
/* P4 -- tier migration.                                               */
/*                                                                     */
/* P4a and P4c drive the REAL sys/vm/six_mts_migrate.c: they build an  */
/* MTS object with resident frames and call six_mts_migrate_page() /   */
/* six_mts_migrate_object() under the object write lock.  The harness  */
/* models the vm_page primitives, and each modelled primitive enforces */
/* the ordering the migration relies on (exclusive busy before read,   */
/* every mapping dropped before the copy, copy before publish), so the */
/* P4-N1/N2/N3 mutations of the real source are caught deterministically*/
/* -- the R6 discipline extended to the migration path.                */
/*                                                                     */
/* P4b keeps a concurrent-reader model of the same slot: it is the     */
/* design-sanctioned race MODEL and does NOT reproduce the kernel's     */
/* real busy/pmap/replace race, which stays a boot obligation.         */
/* ------------------------------------------------------------------ */
#define	FRAME_MAGIC	0x5158u

struct mts_frame {
	_Atomic(unsigned)	content;
	int			tier;
};

struct mts_slot {
	_Atomic(struct mts_frame *) mapping;	/* the (object,pindex) slot */
	pthread_barrier_t	barrier;
	_Atomic(int)		stop;
	_Atomic(unsigned long)	violations;	/* readers that saw bad content */
	_Atomic(unsigned long)	reads;		/* total reads performed */
};

static struct mts_frame *
frame_alloc(int tier, unsigned content)
{
	struct mts_frame *frame;

	frame = six_mts_malloc(sizeof(*frame), M_ZERO);
	frame->tier = tier;
	atomic_store(&frame->content, content);
	return (frame);
}

static void
test_p4a(void)
{
	struct six_domain *domain;
	vm_object_t object;
	struct six_mts_softc *sc;
	vm_page_t m;
	uint64_t k;
	uint64_t charged_before;
	const uint64_t pages = 8;
	int saved_ndomains;
	int rc_ok, content_ok, tier_ok, mapping_ok;

	saved_ndomains = vm_ndomains;
	vm_ndomains = 2;	/* two tiers so a 0 -> 1 migration is real. */

	domain = six_mts_domain_create(7, 1, MEMORY_LIMIT);
	object = six_mts_migrate_object_create(pages, domain, 1, 1);
	sc = object->un_pager.swp.swp_priv;

	/* Resident frames on tier 0, each with a distinct content sentinel. */
	for (k = 0; k < pages; k++)
		(void)six_mts_radix_insert(object, k, 0,
		    (unsigned)(FRAME_MAGIC + k), 1);

	/* Charge those pages so the migration's charge-invariance is testable. */
	six_mts_charge(sc, (u_int)pages);
	charged_before = six_mts_charged(sc);

	rc_ok = content_ok = tier_ok = mapping_ok = 1;

	six_mts_obj_wlock(object);
	for (k = 0; k < pages; k++) {
		m = vm_page_lookup(object, k);
		if (six_mts_migrate_page(object, m, 1) != 0)
			rc_ok = 0;
	}
	six_mts_obj_wunlock(object);

	for (k = 0; k < pages; k++) {
		m = vm_page_lookup(object, k);
		if (m == NULL ||
		    atomic_load(&m->content) != (unsigned)(FRAME_MAGIC + k))
			content_ok = 0;
		if (m == NULL || vm_page_domain(m) != 1)
			tier_ok = 0;
		if (m == NULL || m->pindex != k)
			mapping_ok = 0;
	}

	CHECK(rc_ok == 1, "P4a: every resident page migrated (returned 0)");
	CHECK(content_ok == 1, "P4a: migration preserved each page's content");
	CHECK(tier_ok == 1,
	    "P4a: every migrated page now lives on the target tier");
	CHECK(mapping_ok == 1, "P4a: each (object,pindex) mapping is intact");
	CHECK(six_mts_charged(sc) == charged_before,
	    "P4a: the MEMORY charge is invariant across migration");

	six_mts_object_destroy(object);
	six_mts_domain_destroy(domain);
	vm_ndomains = saved_ndomains;
}

static void *
p4b_reader(void *arg)
{
	struct mts_slot *slot;
	struct mts_frame *frame;
	unsigned content;

	slot = arg;
	(void)pthread_barrier_wait(&slot->barrier);
	while (atomic_load(&slot->stop) == 0) {
		frame = atomic_load(&slot->mapping);
		content = atomic_load(&frame->content);
		/*
		 * A deterministic CHECK count matters for the driver, so the
		 * per-read verdict is folded into an atomic counter here and
		 * asserted exactly once after the join, not per iteration.
		 */
		atomic_fetch_add(&slot->reads, 1UL);
		if (content != FRAME_MAGIC)
			atomic_fetch_add(&slot->violations, 1UL);
	}
	return (NULL);
}

static void
test_p4b(void)
{
	struct mts_slot slot;
	struct mts_frame *frames[N_OPS + 1];
	pthread_t reader[N_THREADS];
	int index, i;

	frames[0] = frame_alloc(0, FRAME_MAGIC);
	atomic_store(&slot.mapping, frames[0]);
	atomic_store(&slot.stop, 0);
	atomic_store(&slot.violations, 0UL);
	atomic_store(&slot.reads, 0UL);
	(void)pthread_barrier_init(&slot.barrier, NULL, N_THREADS + 1);

	for (index = 0; index < N_THREADS; index++)
		(void)pthread_create(&reader[index], NULL, p4b_reader, &slot);

	(void)pthread_barrier_wait(&slot.barrier);
	for (i = 1; i <= N_OPS; i++) {
		/* Copy content BEFORE publishing, mirroring the kernel order. */
		frames[i] = frame_alloc(i & 1, 0);
		atomic_store(&frames[i]->content,
		    atomic_load(&frames[i - 1]->content));
		atomic_store(&slot.mapping, frames[i]);
	}
	atomic_store(&slot.stop, 1);

	for (index = 0; index < N_THREADS; index++)
		(void)pthread_join(reader[index], NULL);
	(void)pthread_barrier_destroy(&slot.barrier);

	CHECK(atomic_load(&slot.mapping) == frames[N_OPS],
	    "P4b: slot resolves to the last migrated frame");
	CHECK(atomic_load(&slot.violations) == 0UL,
	    "P4b: no reader ever observed uninitialised content mid-migration");
	for (i = 0; i <= N_OPS; i++)
		six_mts_free(frames[i]);
}

/* ------------------------------------------------------------------ */
/* P4c -- object-wide migration through the real six_mts_migrate_object.*/
/* Sparse residency proves the walk skips empty slots and counts only   */
/* the pages it actually relocated.                                     */
/* ------------------------------------------------------------------ */
static void
test_p4c(void)
{
	struct six_domain *domain;
	vm_object_t object;
	vm_page_t m;
	uint64_t k;
	const uint64_t pages = 6;
	int saved_ndomains, migrated, all_tier1;

	saved_ndomains = vm_ndomains;
	vm_ndomains = 2;

	domain = six_mts_domain_create(8, 1, MEMORY_LIMIT);
	object = six_mts_migrate_object_create(pages, domain, 1, 1);

	/* Three resident frames on tier 0; slots 1, 3, 4 stay empty. */
	(void)six_mts_radix_insert(object, 0, 0, FRAME_MAGIC + 0, 1);
	(void)six_mts_radix_insert(object, 2, 0, FRAME_MAGIC + 2, 1);
	(void)six_mts_radix_insert(object, 5, 0, FRAME_MAGIC + 5, 1);

	six_mts_obj_wlock(object);
	migrated = six_mts_migrate_object(object, 1);
	six_mts_obj_wunlock(object);

	CHECK(migrated == 3,
	    "P4c: migrate_object relocated exactly the resident pages");

	all_tier1 = 1;
	for (k = 0; k < pages; k++) {
		m = vm_page_lookup(object, k);
		if (m != NULL && vm_page_domain(m) != 1)
			all_tier1 = 0;
	}
	CHECK(all_tier1 == 1,
	    "P4c: every resident page ended on the target tier");

	six_mts_object_destroy(object);
	six_mts_domain_destroy(domain);
	vm_ndomains = saved_ndomains;
}

struct transfer_ctx {
	vm_object_t		first;
	vm_object_t		second;
	pthread_barrier_t	*barrier;
	_Atomic(int)		*failures;
};

static void *
p2e_transfer_worker(void *arg)
{
	struct transfer_ctx *ctx;
	struct six_mts_vm_page page;
	int i;

	ctx = arg;
	page.pindex = 0;
	(void)pthread_barrier_wait(ctx->barrier);
	for (i = 0; i < N_OPS; i++) {
		if (!six_mts_page_transfer(ctx->first, ctx->second)) {
			atomic_fetch_add(ctx->failures, 1);
			break;
		}
		six_mts_page_removed(ctx->first, &page);
		six_mts_page_inserted(ctx->second, &page);
		(void)six_mts_charged(ctx->second->un_pager.swp.swp_priv);
		if (!six_mts_page_transfer(ctx->second, ctx->first)) {
			atomic_fetch_add(ctx->failures, 1);
			break;
		}
		six_mts_page_removed(ctx->second, &page);
		six_mts_page_inserted(ctx->first, &page);
	}
	return (NULL);
}

/* Exercises pager mutexes; the kernel VM also serializes object renames. */
static void
test_p2e(void)
{
	struct six_domain *domain, *other_domain;
	struct six_mts_softc *left_sc, *right_sc;
	struct transfer_ctx ctx[N_THREADS];
	struct six_mts_vm_page page;
	pthread_barrier_t barrier;
	pthread_t thread[N_THREADS];
	vm_object_t left, right, other, unmanaged;
	_Atomic(int) failures;
	int admitted, i;

	domain = six_mts_domain_create(10, 1,
	    2 * N_THREADS * six_mts_page_charge_size());
	other_domain = six_mts_domain_create(11, 1, MEMORY_LIMIT);
	left = six_mts_object_create(N_THREADS, domain, 1);
	right = six_mts_object_create(N_THREADS, domain, 1);
	other = six_mts_object_create(1, other_domain, 1);
	unmanaged = six_mts_object_create(1, NULL, 0);
	unmanaged->flags &= ~OBJ_SIX_MTS;
	left_sc = left->un_pager.swp.swp_priv;
	right_sc = right->un_pager.swp.swp_priv;
	CHECK(six_mts_object_compatible(left, right),
	    "P2e: same domain and generation are compatible");
	CHECK(!six_mts_page_transfer(left, left),
	    "P2e: self transfer refuses a recursive pager lock");
	right_sc->sm_generation = 2;
	CHECK(!six_mts_page_transfer(left, right),
	    "P2e: generation mismatch refuses charge transfer");
	right_sc->sm_generation = 1;
	CHECK(!six_mts_page_transfer(left, other),
	    "P2e: another domain cannot inherit the source charge");
	CHECK(!six_mts_page_transfer(left, unmanaged),
	    "P2e: unmanaged destination cannot inherit a charge");
	CHECK(!six_mts_page_transfer(left, right),
	    "P2e: empty source cannot transfer a charge");
	admitted = 1;
	for (i = 0; i < N_THREADS; i++) {
		page.pindex = i;
		if (!six_mts_page_reserve(left, i) ||
		    !six_mts_page_reserve(right, i)) {
			admitted = 0;
			break;
		}
		six_mts_page_inserted(left, &page);
		six_mts_page_inserted(right, &page);
	}
	CHECK(admitted, "P2e: resident reservations fill the exact quota");
	page.pindex = 0;
	CHECK(six_mts_page_transfer(left, right),
	    "P2e: full quota permits transfer without a new charge");
	CHECK(six_mts_charged(left_sc) == (N_THREADS - 1) * PAGE_SIZE &&
	    six_mts_charged(right_sc) == (N_THREADS + 1) * PAGE_SIZE,
	    "P2e: transfer moves one page of ownership");
	CHECK(six_mts_domain_used_memory(domain) ==
	    2 * N_THREADS * six_mts_page_charge_size(),
	    "P2e: transfer preserves domain memory usage");
	six_mts_page_removed(left, &page);
	six_mts_page_inserted(right, &page);
	CHECK(left_sc->sm_transfer_out == 0 && right_sc->sm_reserved == 0,
	    "P2e: rename callbacks consume both transfer counters");
	CHECK(six_mts_page_transfer(right, left),
	    "P2e: reverse transfer preserves the original reservation");
	six_mts_page_removed(right, &page);
	six_mts_page_inserted(left, &page);
	atomic_init(&failures, 0);
	(void)pthread_barrier_init(&barrier, NULL, N_THREADS);
	for (i = 0; i < N_THREADS; i++) {
		ctx[i].first = i % 2 == 0 ? left : right;
		ctx[i].second = i % 2 == 0 ? right : left;
		ctx[i].barrier = &barrier;
		ctx[i].failures = &failures;
		if (pthread_create(&thread[i], NULL, p2e_transfer_worker,
		    &ctx[i]) != 0)
			abort();
	}
	CHECK(i == N_THREADS, "P2e: every transfer worker was started");
	join_workers(thread);
	(void)pthread_barrier_destroy(&barrier);
	CHECK(atomic_load(&failures) == 0,
	    "P2e: all bidirectional transfers complete at full quota");
	CHECK(six_mts_charged(left_sc) == N_THREADS * PAGE_SIZE &&
	    six_mts_charged(right_sc) == N_THREADS * PAGE_SIZE,
	    "P2e: concurrent round trips preserve per-object charges");
	CHECK(six_mts_domain_used_memory(domain) ==
	    2 * N_THREADS * six_mts_page_charge_size(),
	    "P2e: concurrent transfer never duplicates domain charges");
	six_mts_object_destroy(left);
	six_mts_object_destroy(right);
	six_mts_object_destroy(other);
	six_mts_object_destroy(unmanaged);
	CHECK(six_mts_domain_used_memory(domain) == 0,
	    "P2e: teardown releases every transferred charge");
	six_mts_domain_destroy(domain);
	six_mts_domain_destroy(other_domain);
}

/* Frame headroom alone must not admit an unaccounted list node. */
static void
test_p2g(void)
{
	struct six_domain *domain;
	struct six_mts_softc *sc;
	struct six_mts_vm_page page;
	vm_object_t object;
	uint64_t cost, resident_before;
	size_t allocated_before, node_baseline;
	boolean_t reserved;

	allocated_before = six_mts_outstanding();
	resident_before = atomic_load_64(&six_mts_total_charged);
	cost = six_mts_page_charge_size();
	CHECK(cost > PAGE_SIZE, "P2g: admission includes list-node metadata");
	CHECK(cost == PAGE_SIZE + malloc_size(sizeof(struct six_mts_charge_node)) +
	    pctrie_node_size(), "P2g: admission includes a live radix-node reserve");
	domain = six_mts_domain_create(73, 1, PAGE_SIZE);
	object = six_mts_object_create(1, domain, 1);
	sc = object->un_pager.swp.swp_priv;
	CHECK(six_mts_can_alloc_page(object, 0) == FALSE,
	    "P2g: frame-only budget refuses advisory admission");
	CHECK(six_mts_page_reserve(object, 0) == FALSE,
	    "P2g: frame-only budget refuses authoritative reservation");
	CHECK(six_mts_domain_used_memory(domain) == 0,
	    "P2g: refused metadata leaves no domain charge");
	CHECK(six_mts_charged(sc) == 0 && sc->sm_reserved == 0,
	    "P2g: refused metadata leaves no resident reservation");
	six_mts_object_destroy(object);
	six_mts_domain_destroy(domain);

	domain = six_mts_domain_create(74, 1, cost);
	object = six_mts_object_create(1, domain, 1);
	sc = object->un_pager.swp.swp_priv;
	CHECK(six_mts_can_alloc_page(object, 0) == TRUE,
	    "P2g: exact frame and node budget passes advisory admission");
	node_baseline = six_mts_outstanding();
	six_mts_fail_next_nowait(sizeof(struct six_mts_charge_node));
	CHECK(six_mts_page_reserve(object, 0) == FALSE,
	    "P2g: injected node allocation failure refuses publication");
	CHECK(six_mts_domain_used_memory(domain) == 0 &&
	    six_mts_charged(sc) == 0 && sc->sm_reserved == 0,
	    "P2g: failed node allocation refunds the complete reservation");
	CHECK(six_mts_outstanding() == node_baseline,
	    "P2g: failed node allocation releases its charge record");
	reserved = six_mts_page_reserve(object, 0);
	CHECK(reserved == TRUE, "P2g: retry uses the refunded exact budget");
	page.pindex = 0;
	if (reserved)
		six_mts_page_inserted(object, &page);
	CHECK(six_mts_domain_used_memory(domain) == cost,
	    "P2g: published page retains frame and node quota");
	CHECK(six_mts_charged(sc) == PAGE_SIZE &&
	    atomic_load_64(&six_mts_total_charged) == resident_before + PAGE_SIZE,
	    "P2g: resident counters exclude metadata");
	if (reserved)
		six_mts_page_removed(object, &page);
	CHECK(six_mts_domain_used_memory(domain) == 0 &&
	    six_mts_charged(sc) == 0 && sc->sm_reserved == 0,
	    "P2g: removal releases both frame and node quota");
	CHECK(atomic_load_64(&six_mts_total_charged) == resident_before,
	    "P2g: removal restores the global resident counter");
	six_mts_object_destroy(object);
	six_mts_domain_destroy(domain);
	CHECK(six_mts_outstanding() == allocated_before,
	    "P2g: fixture retains no allocations");
}

/* Primitive model: publication drain, not native revoke/PTE completion. */
static void
test_p2h(void)
{
	struct six_domain *domain;
	struct six_mts_softc *sc;
	struct six_mts_vm_page page;
	vm_object_t left, right;
	size_t baseline;
	boolean_t reserved;
	bool transferred;

	baseline = six_mts_outstanding();
	domain = six_mts_domain_create(75, 1,
	    2 * six_mts_page_charge_size());
	left = six_mts_object_create(2, domain, 1);
	right = six_mts_object_create(2, domain, 1);
	sc = left->un_pager.swp.swp_priv;
	page.pindex = 0;
	six_mts_fail_next_nowait(sizeof(struct six_mts_charge_node));
	(void)six_mts_page_reserve(left, 0);
	CHECK(six_mts_domain_active_effects(domain) == 0,
	    "P2h: failed node allocation retires its publication effect");
	reserved = six_mts_page_reserve(left, 0);
	CHECK(reserved == TRUE, "P2h: fresh reservation admitted");
	CHECK(six_mts_domain_active_effects(domain) == 1,
	    "P2h: unpublished page retains one domain effect");
	CHECK(six_mts_domain_advance_epoch(domain) == EBUSY,
	    "P2h: pending publication prevents epoch advance");
	CHECK(!six_mts_page_transfer(left, right),
	    "P2h: transfer cannot consume an unpublished charge");
	six_mts_uncharge(sc, 1);
	CHECK(six_mts_domain_active_effects(domain) == 1 &&
	    six_mts_domain_used_memory(domain) == six_mts_page_charge_size(),
	    "P2h: resident removal cannot consume a pending reservation");
	six_mts_domain_set_state(domain, SIX_DOMAIN_REVOKING);
	CHECK(six_mts_page_reserve(left, 1) == FALSE,
	    "P2h: revocation refuses fresh admission");
	CHECK(six_mts_domain_active_effects(domain) == 1,
	    "P2h: revocation leaves the admitted effect for publication");
	if (reserved)
		six_mts_page_inserted(left, &page);
	CHECK(six_mts_domain_active_effects(domain) == 0 &&
	    sc->sm_reserved == 0,
	    "P2h: publication retires the admitted effect");
	transferred = six_mts_page_transfer(left, right);
	CHECK(transferred, "P2h: existing charge moves during revocation");
	CHECK(six_mts_domain_active_effects(domain) == 0,
	    "P2h: ownership transfer needs no new domain effect");
	if (transferred) {
		six_mts_page_removed(left, &page);
		six_mts_page_inserted(right, &page);
	}
	CHECK(six_mts_charged(sc) == 0 &&
	    six_mts_domain_used_memory(domain) == six_mts_page_charge_size(),
	    "P2h: transfer callbacks preserve the existing domain charge");
	six_mts_object_destroy(left);
	six_mts_object_destroy(right);
	CHECK(six_mts_domain_used_memory(domain) == 0,
	    "P2h: revoked objects release their resident charges");
	six_mts_domain_destroy(domain);

	domain = six_mts_domain_create(76, 1,
	    2 * six_mts_page_charge_size());
	left = six_mts_object_create(2, domain, 1);
	sc = left->un_pager.swp.swp_priv;
	CHECK(six_mts_page_reserve(left, 0) && six_mts_page_reserve(left, 1),
	    "P2h: independent pending reservations admitted");
	CHECK(six_mts_domain_active_effects(domain) == 2,
	    "P2h: each pending reservation owns its effect");
	six_mts_uncharge(sc, SIX_MTS_UNCHARGE_ALL);
	CHECK(six_mts_domain_active_effects(domain) == 0 &&
	    six_mts_domain_used_memory(domain) == 0 && sc->sm_reserved == 0,
	    "P2h: full cancellation drains pending charges and effects");
	CHECK(six_mts_domain_advance_epoch(domain) == 0,
	    "P2h: cancelled publication no longer blocks epoch advance");
	six_mts_object_destroy(left);
	six_mts_domain_destroy(domain);
	CHECK(six_mts_outstanding() == baseline,
	    "P2h: fixture retains no allocations");
}

struct cancel_ctx {
	vm_object_t object;
	pthread_barrier_t barrier;
	_Atomic(int) failures;
};

static void *
p2i_cancel_worker(void *arg)
{
	struct cancel_ctx *ctx;
	int i;

	ctx = arg;
	(void)pthread_barrier_wait(&ctx->barrier);
	for (i = 0; i < N_OPS; i++) {
		if (!six_mts_page_reserve(ctx->object, 0)) {
			atomic_fetch_add(&ctx->failures, 1);
			continue;
		}
		six_mts_page_abort(ctx->object, 0);
	}
	return (NULL);
}

/* Cancellation primitives, not injected native radix-allocation failures. */
static void
test_p2i(void)
{
	struct six_domain *domain;
	struct six_mts_softc *sc;
	struct cancel_ctx ctx;
	pthread_t thread[N_THREADS];
	vm_object_t object;
	uint64_t resident_before;
	size_t baseline, node_baseline;
	boolean_t reserved;
	int i;

	baseline = six_mts_outstanding();
	resident_before = atomic_load_64(&six_mts_total_charged);
	domain = six_mts_domain_create(77, 1,
	    2 * six_mts_page_charge_size());
	object = six_mts_object_create(1, domain, 1);
	sc = object->un_pager.swp.swp_priv;
	node_baseline = six_mts_outstanding();
	reserved = six_mts_page_reserve(object, 0);
	CHECK(reserved == TRUE, "P2i: insertion reservation admitted");
	CHECK(six_mts_domain_active_effects(domain) == 1 &&
	    six_mts_charged(sc) == PAGE_SIZE && sc->sm_reserved == 1,
	    "P2i: reservation owns quota and publication guard");
	if (reserved)
		six_mts_page_abort(object, 0);
	CHECK(six_mts_domain_used_memory(domain) == 0 &&
	    six_mts_domain_active_effects(domain) == 0 && sc->sm_reserved == 0,
	    "P2i: abort refunds quota and retires its guard");
	reserved = six_mts_page_reserve(object, 0);
	CHECK(reserved == TRUE, "P2i: cancelled quota can be reserved again");
	six_mts_domain_set_state(domain, SIX_DOMAIN_REVOKING);
	if (reserved)
		six_mts_page_abort(object, 0);
	CHECK(six_mts_domain_used_memory(domain) == 0 &&
	    six_mts_domain_active_effects(domain) == 0 && sc->sm_reserved == 0,
	    "P2i: cancellation remains available during revocation");
	CHECK(six_mts_outstanding() == node_baseline,
	    "P2i: cancellation frees both node and charge record");
	six_mts_object_destroy(object);
	six_mts_domain_destroy(domain);

	domain = six_mts_domain_create(78, 1, MEMORY_LIMIT);
	object = six_mts_object_create(1, domain, 1);
	sc = object->un_pager.swp.swp_priv;
	ctx.object = object;
	atomic_init(&ctx.failures, 0);
	(void)pthread_barrier_init(&ctx.barrier, NULL, N_THREADS);
	for (i = 0; i < N_THREADS; i++) {
		if (pthread_create(&thread[i], NULL, p2i_cancel_worker, &ctx) != 0)
			abort();
	}
	CHECK(i == N_THREADS, "P2i: every cancellation worker was started");
	join_workers(thread);
	(void)pthread_barrier_destroy(&ctx.barrier);
	CHECK(atomic_load(&ctx.failures) == 0,
	    "P2i: concurrent reservations and cancellations complete");
	CHECK(six_mts_domain_used_memory(domain) == 0,
	    "P2i: concurrent cancellation refunds all domain quota");
	CHECK(six_mts_charged(sc) == 0 && sc->sm_reserved == 0,
	    "P2i: concurrent cancellation drains pending page counters");
	CHECK(six_mts_domain_active_effects(domain) == 0,
	    "P2i: concurrent cancellation drains every publication guard");
	CHECK(atomic_load_64(&six_mts_total_charged) == resident_before,
	    "P2i: cancellation restores the global page counter");
	six_mts_object_destroy(object);
	six_mts_domain_destroy(domain);
	CHECK(six_mts_outstanding() == baseline,
	    "P2i: fixture retains no allocations");
}

/* ------------------------------------------------------------------ */
int
main(void)
{

	test_p1a();
	test_p1b();
	test_p1c();
	test_p2a();
	test_p2b();
	test_p2c();
	test_p2d();
	test_p2f();
	test_p2e();
	test_p2g();
	test_p2h();
	test_p2i();
	test_p3a();
	test_p3b();
	test_p4a();
	test_p4b();
	test_p4c();

	if (six_mts_failures != 0) {
		(void)fprintf(stderr, "SIX_MTS_PAGER_FAIL checks=%d failures=%d\n",
		    six_mts_checks, six_mts_failures);
		return (1);
	}
	if (six_mts_outstanding() != 0) {
		(void)fprintf(stderr,
		    "SIX_MTS_PAGER_FAIL leaked=%zu allocations\n",
		    six_mts_outstanding());
		return (1);
	}
	(void)printf("SIX_MTS_PAGER_OK checks=%d p1a=1 p1b=1 p1c=1 p2a=1 p2b=1 "
	    "p2c=1 p2d=1 p2e=1 p2f=1 p2g=1 p2h=1 p2i=1 p3a=1 p3b=1 p4a=1 p4b=1 p4c=1 leaked=0\n",
	    six_mts_checks);
	return (0);
}
