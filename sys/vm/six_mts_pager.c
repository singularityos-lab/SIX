/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * SIX Memory-Tiering Subsystem (MTS) pager.
 *
 * Phase 0: dynamic pager-type registration and vm_object lifecycle.
 * Phase 1: per-object domain binding + MEMORY charge accounting.
 * Phase 2: advisory admission plus atomic pre-publication reservation.
 * Phase 5: sysctl reporting and SYSINIT registration.
 *
 * MTS claims exactly one dynamic pager type derived from OBJT_SWAP.  The swap
 * pager gates on the OBJ_SWAP object flag rather than on type == OBJT_SWAP
 * (swap_pager.c:581, 608, 1093, 1278, 1371, 1918, 2492), so an OBJT_SWAP-
 * derived dynamic type uses the swap machinery once its objects carry
 * OBJ_SWAP.  Every swap op left NULL in six_mts_pager_ops is inherited
 * from swappagerops through FIX() in vm_pager_alloc_dyn_type()
 * (vm_pager.c:414-437).  This mirrors, op-for-op, the in-tree template
 * tmpfs_pager_ops (fs/tmpfs/tmpfs_subr.c:305).
 *
 * The accounting core and its pager callbacks carry the pager's own
 * mtx_lock() calls and are compiled both into the kernel and into the host
 * test harness so that the same source is raced and mutated by the suite in
 * tools/six/mts/.
 */

#ifndef SIX_MTS_HOST_HARNESS
#include "opt_six.h"
#endif

#ifdef SIX_MTS_HOST_HARNESS
#include "six-mts-pager-harness.h"
#else /* !SIX_MTS_HOST_HARNESS */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/kthread.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/pctrie.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/rwlock.h>
#include <sys/sysctl.h>
#include <sys/user.h>		/* KVME_TYPE_SWAP */
#ifdef SIX_DEVELOPMENT_NATIVE
#include <sys/priv.h>
#include <sys/sx.h>
#endif

#include <machine/atomic.h>

#include <vm/vm.h>
#include <vm/vm_param.h>
#include <vm/vm_object.h>
#include <vm/vm_page.h>
#include <vm/vm_pager.h>
#include <vm/swap_pager.h>

#include <security/mac_six/mac_six.h>
#include <security/mac_six/six_domain.h>
#include <six/six_handle.h>
#endif /* SIX_MTS_HOST_HARNESS */

#include <vm/six_mts_pager.h>

#ifndef SIX_MTS_HOST_HARNESS
static MALLOC_DEFINE(M_SIX_MTS, "six_mts", "SIX MTS pager private data");

int	six_mts_pager_type = -1;
#endif

volatile uint64_t six_mts_total_charged;

/*
 * ------------------------------------------------------------------------
 * Phase 1: MEMORY charge accounting.
 *
 * Every resident page of an MTS object reserves MEMORY for its frame and the
 * allocation bucket of its charge-list node and one live radix node.  A
 * compressed trie has at most one internal node per page.  Records are held on
 * published or pending LIFO stacks; sm_charged counts only page bytes
 * and six_mts_total_charged mirrors that sum across all objects.
 * Only the stack manipulation and the two counters are guarded by sm_lock; the
 * domain charge_acquire/release calls (which take the domain's own lock) run
 * outside sm_lock to keep sm_lock a leaf.
 * ------------------------------------------------------------------------
 */

uint64_t
six_mts_page_charge_size(void)
{

	return (PAGE_SIZE + malloc_size(sizeof(struct six_mts_charge_node)) +
	    pctrie_node_size());
}

/*
 * Add a resident-page charge.  Modelled on tmpfs_page_inserted's counter
 * bump (fs/tmpfs/tmpfs_subr.c:262-263) but against the SIX domain rather than
 * a tmpfs mount.  The increment of sm_charged is the mutation target of the
 * P1-N1 negative control.
 */
static boolean_t
six_mts_charge_one(struct six_mts_softc *sc, int flags, bool reserve)
{
	struct six_mts_charge_node *node;
	struct six_domain_charge *charge;
	struct six_domain_effect effect;
	int error;

	error = six_domain_effect_enter(sc->sm_domain, sc->sm_generation,
	    six_domain_policy_epoch(sc->sm_domain), &effect);
	if (error != 0)
		return (FALSE);
	if ((flags & M_NOWAIT) != 0)
		error = six_domain_charge_try_acquire(sc->sm_domain,
		    SIX_DOMAIN_CHARGE_MEMORY, six_mts_page_charge_size(),
		    sc->sm_generation, &charge);
	else
		error = six_domain_charge_acquire(sc->sm_domain,
		    SIX_DOMAIN_CHARGE_MEMORY, six_mts_page_charge_size(),
		    sc->sm_generation, &charge);
	if (error != 0) {
		six_domain_effect_exit(&effect);
		return (FALSE);
	}
	node = malloc(sizeof(*node), M_SIX_MTS, flags);
	if (node == NULL) {
		six_domain_charge_release(charge);
		six_domain_effect_exit(&effect);
		return (FALSE);
	}
	node->scn_charge = charge;
	memset(&node->scn_effect, 0, sizeof(node->scn_effect));
	if (reserve)
		node->scn_effect = effect;

	mtx_lock(&sc->sm_lock);
	mtx_assert(&sc->sm_lock, MA_OWNED);
	sc->sm_charged += PAGE_SIZE;
	if (reserve) {
		SLIST_INSERT_HEAD(&sc->sm_pending, node, scn_link);
		sc->sm_reserved++;
	} else {
		SLIST_INSERT_HEAD(&sc->sm_charges, node, scn_link);
	}
	mtx_unlock(&sc->sm_lock);

	atomic_add_64(&six_mts_total_charged, PAGE_SIZE);
	if (!reserve)
		six_domain_effect_exit(&effect);
	return (TRUE);
}

void
six_mts_charge(struct six_mts_softc *sc, u_int npages)
{
	u_int i;

	for (i = 0; i < npages; i++) {
		if (!six_mts_charge_one(sc, M_WAITOK, false))
			break;
	}
}

bool
six_mts_is_object(vm_object_t object)
{

	if (object == NULL || (object->flags & OBJ_SIX_MTS) == 0)
		return (false);
#ifndef SIX_MTS_HOST_HARNESS
	if (six_mts_pager_type == -1 || object->type != six_mts_pager_type)
		return (false);
#endif
	return (true);
}

static void
six_mts_charge_node_free(struct six_mts_charge_node *node)
{
	struct six_domain_charge *charge;
	struct six_domain_effect effect;

	charge = node->scn_charge;
	effect = node->scn_effect;
	free(node, M_SIX_MTS);
	six_domain_charge_release(charge);
	atomic_subtract_64(&six_mts_total_charged, PAGE_SIZE);
	six_domain_effect_exit(&effect);
}

/*
 * six_mts_uncharge()
 *
 * Release up to npages charges (SIX_MTS_UNCHARGE_ALL drains the stack).
 * Modelled on tmpfs_page_removed's counter decrement
 * (fs/tmpfs/tmpfs_subr.c:293-300).  The decrement of sm_charged is the
 * mutation target of the P1-N2 negative control.
 */
void
six_mts_uncharge(struct six_mts_softc *sc, u_int npages)
{
	struct six_mts_charge_node *node;
	u_int i;

	for (i = 0; i < npages; i++) {
		mtx_lock(&sc->sm_lock);
		mtx_assert(&sc->sm_lock, MA_OWNED);
		node = SLIST_FIRST(&sc->sm_charges);
		if (node != NULL) {
			SLIST_REMOVE_HEAD(&sc->sm_charges, scn_link);
		} else if (npages == SIX_MTS_UNCHARGE_ALL &&
		    (node = SLIST_FIRST(&sc->sm_pending)) != NULL) {
			SLIST_REMOVE_HEAD(&sc->sm_pending, scn_link);
			sc->sm_reserved--;
		}
		if (node == NULL) {
			mtx_unlock(&sc->sm_lock);
			break;
		}
		sc->sm_charged -= PAGE_SIZE;
		mtx_unlock(&sc->sm_lock);

		six_mts_charge_node_free(node);
	}
}

/*
 * six_mts_charged()
 *
 * Read the object's current MEMORY footprint under sm_lock.
 */
uint64_t
six_mts_charged(struct six_mts_softc *sc)
{
	uint64_t bytes;

	mtx_lock(&sc->sm_lock);
	mtx_assert(&sc->sm_lock, MA_OWNED);
	bytes = sc->sm_charged;
	mtx_unlock(&sc->sm_lock);
	return (bytes);
}

/*
 * six_mts_page_inserted()  <-  tmpfs_page_inserted (fs/tmpfs/tmpfs_subr.c:248)
 *
 * Consume the reservation established by six_mts_page_reserve().  Charges
 * track resident pages, so a page read back from swap reserves again.
 */
void
six_mts_page_inserted(vm_object_t object, vm_page_t m)
{
	struct six_mts_softc *sc;
	struct six_mts_charge_node *node;
	struct six_domain_effect effect;

	if (!six_mts_is_object(object))
		return;
	sc = object->un_pager.swp.swp_priv;
	if (sc == NULL || sc->sm_domain == NULL)
		return;
	mtx_lock(&sc->sm_lock);
	mtx_assert(&sc->sm_lock, MA_OWNED);
	KASSERT(sc->sm_reserved != 0,
	    ("six mts: page inserted without a MEMORY reservation"));
	node = SLIST_FIRST(&sc->sm_pending);
	KASSERT(node != NULL,
	    ("six mts: page inserted without a pending charge"));
	SLIST_REMOVE_HEAD(&sc->sm_pending, scn_link);
	effect = node->scn_effect;
	memset(&node->scn_effect, 0, sizeof(node->scn_effect));
	SLIST_INSERT_HEAD(&sc->sm_charges, node, scn_link);
	sc->sm_reserved--;
	mtx_unlock(&sc->sm_lock);
	/* The VM has published the page before invoking this callback. */
	six_domain_effect_exit(&effect);
}

/*
 * six_mts_page_removed()  <-  tmpfs_page_removed (fs/tmpfs/tmpfs_subr.c:267)
 *
 * Uncharge one resident page.  Swap backing is not resident-memory ownership.
 * Making this a no-op is the P1-N4 negative control.
 */
void
six_mts_page_removed(vm_object_t object, vm_page_t m)
{
	struct six_mts_softc *sc;

	if (!six_mts_is_object(object))
		return;
	sc = object->un_pager.swp.swp_priv;
	if (sc == NULL || sc->sm_domain == NULL)
		return;
	mtx_lock(&sc->sm_lock);
	if (sc->sm_transfer_out != 0) {
		sc->sm_transfer_out--;
		mtx_unlock(&sc->sm_lock);
		return;
	}
	mtx_unlock(&sc->sm_lock);
	six_mts_uncharge(sc, 1);
}

/*
 * six_mts_freespace()  <-  tmpfs_pager_freespace (fs/tmpfs/tmpfs_subr.c:224)
 *
 * Free swap for [start, start+size).  Resident-page removal owns frame and
 * list-node accounting; the swap pager releases any persistent metadata
 * charge when its leaf is removed.
 */
void
six_mts_freespace(vm_object_t object, vm_pindex_t start, vm_size_t size)
{

	swap_pager_freespace(object, start, size, NULL);
}

/*
 * ------------------------------------------------------------------------
 * Phase 2: admission control.
 *
 * Pager refusal is distinct from global physical pressure.  Fault allocation
 * returns FAULT_FAILURE, page allocation returns NULL with EDQUOT internally,
 * and valid-page grab returns VM_PAGER_ERROR.  None waits for global memory
 * after a refused reservation.
 * ------------------------------------------------------------------------
 */

/*
 * six_mts_can_alloc_page()  <-  tmpfs_can_alloc_page (fs/tmpfs/tmpfs_subr.c:302)
 *
 * Admit a new page only if the bound domain has headroom for its frame,
 * charge-list node and live radix reserve.  The operator is the mutation target
 * of P2-N2 (> to >=)
 * and the whole body is the target of P2-N1 (unconditional true).
 */
boolean_t
six_mts_can_alloc_page(vm_object_t object, vm_pindex_t pindex)
{
	struct six_mts_softc *sc;
	struct six_domain_status status;
	uint64_t charge_size;

	if (!six_mts_is_object(object))
		return (TRUE);
	sc = object->un_pager.swp.swp_priv;
	/* Coalescing can extend the object beyond its allocation-time size. */
	if (sc == NULL || pindex >= object->size)
		return (FALSE);
	if (sc->sm_domain == NULL)
		return ((sc->sm_flags & SIX_MTS_SOFTC_MANAGED) == 0);
	six_domain_snapshot(sc->sm_domain, &status);
	if (status.sds_state != SIX_DOMAIN_ACTIVE ||
	    status.sds_generation != sc->sm_generation)
		return (FALSE);
	charge_size = six_mts_page_charge_size();
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] >
	    status.sds_limit[SIX_DOMAIN_CHARGE_MEMORY] ||
	    charge_size > status.sds_limit[SIX_DOMAIN_CHARGE_MEMORY] -
	    status.sds_used[SIX_DOMAIN_CHARGE_MEMORY])
		return (FALSE);
	return (TRUE);
}

boolean_t
six_mts_page_reserve(vm_object_t object, vm_pindex_t pindex)
{
	struct six_mts_softc *sc;
	struct six_domain_status status;

	if (!six_mts_is_object(object))
		return (TRUE);
	sc = object->un_pager.swp.swp_priv;
	if (sc == NULL || pindex >= object->size)
		return (FALSE);
	if (sc->sm_domain == NULL)
		return ((sc->sm_flags & SIX_MTS_SOFTC_MANAGED) == 0);
	six_domain_snapshot(sc->sm_domain, &status);
	if (status.sds_state != SIX_DOMAIN_ACTIVE ||
	    status.sds_generation != sc->sm_generation)
		return (FALSE);
	return (six_mts_charge_one(sc, M_NOWAIT, true));
}

void
six_mts_report_denial(const char *where, vm_object_t object, vm_pindex_t pindex)
{
	struct six_mts_softc *sc;
	struct six_domain_status status;

	if (!six_mts_is_object(object)) {
		printf("SIX_FAULT %s plain type=%d pindex=%ju size=%ju\n", where,
		    object->type, (uintmax_t)pindex, (uintmax_t)object->size);
		return;
	}
	sc = object->un_pager.swp.swp_priv;
	if (sc == NULL || sc->sm_domain == NULL) {
		printf("SIX_FAULT %s nodomain sc=%p pindex=%ju size=%ju\n", where,
		    sc, (uintmax_t)pindex, (uintmax_t)object->size);
		return;
	}
	six_domain_snapshot(sc->sm_domain, &status);
	printf("SIX_FAULT %s pindex=%ju size=%ju state=%d gen=%ju/%ju used=%ju limit=%ju\n",
	    where, (uintmax_t)pindex, (uintmax_t)object->size,
	    (int)status.sds_state, (uintmax_t)status.sds_generation,
	    (uintmax_t)sc->sm_generation,
	    (uintmax_t)status.sds_used[SIX_DOMAIN_CHARGE_MEMORY],
	    (uintmax_t)status.sds_limit[SIX_DOMAIN_CHARGE_MEMORY]);
}

/* The object lock serializes admission, radix failure and this cancellation. */
void
six_mts_page_abort(vm_object_t object, vm_pindex_t pindex)
{
	struct six_mts_charge_node *node;
	struct six_mts_softc *sc;

	if (!six_mts_is_object(object))
		return;
	sc = object->un_pager.swp.swp_priv;
	if (sc == NULL || sc->sm_domain == NULL)
		return;
#ifndef SIX_MTS_HOST_HARNESS
	VM_OBJECT_ASSERT_WLOCKED(object);
#endif
	mtx_lock(&sc->sm_lock);
	mtx_assert(&sc->sm_lock, MA_OWNED);
	node = SLIST_FIRST(&sc->sm_pending);
	KASSERT(node != NULL && sc->sm_reserved != 0,
	    ("six mts: abort without a page reservation at %ju",
	    (uintmax_t)pindex));
	SLIST_REMOVE_HEAD(&sc->sm_pending, scn_link);
	sc->sm_reserved--;
	sc->sm_charged -= PAGE_SIZE;
	mtx_unlock(&sc->sm_lock);
	six_mts_charge_node_free(node);
}

#ifndef SIX_MTS_HOST_HARNESS
/*
 * ------------------------------------------------------------------------
 * Kernel pager plumbing (not compiled into the host harness).
 * ------------------------------------------------------------------------
 */

static vm_object_t	six_mts_pager_alloc(void *handle, vm_ooffset_t size,
			    vm_prot_t prot, vm_ooffset_t offset,
			    struct ucred *cred);
static void		six_mts_pager_dealloc(vm_object_t object);

/*
 * Only pgo_alloc, pgo_dealloc and the accounting ops are provided; every
 * other op is inherited from swappagerops by FIX() at registration.
 * pgo_kvme_type is an int, not in the FIX() list, so it keeps KVME_TYPE_SWAP.
 */
struct pagerops six_mts_pager_ops = {
	.pgo_kvme_type = KVME_TYPE_SWAP,
	.pgo_alloc = six_mts_pager_alloc,
	.pgo_dealloc = six_mts_pager_dealloc,
	.pgo_freespace = six_mts_freespace,
	.pgo_page_insert_pre = six_mts_page_reserve,
	.pgo_page_insert_abort = six_mts_page_abort,
	.pgo_page_inserted = six_mts_page_inserted,
	.pgo_page_removed = six_mts_page_removed,
	.pgo_can_alloc_page = six_mts_can_alloc_page,
};

struct six_mts_alloc {
	struct six_domain *sma_domain;
	uint64_t	sma_generation;
	uint32_t	sma_flags;
	void		*sma_swap_handle;
	bool		sma_anonymous;
};

/*
 * six_mts_pager_alloc()  <-  tmpfs_pager_alloc (fs/tmpfs/tmpfs_subr.c:88)
 *
 * Allocate the OBJT_SWAP-derived object (OBJ_COLORED | OBJ_SWAP so the swap
 * pctrie is initialised at vm_object.c:236) and complete swap state with
 * swap_pager_init_object().  The pager size is bytes; vm_object stores pages.
 * An explicit allocation descriptor carries ownership for native memory and
 * vmspace COW.  Legacy callers resolve the current process domain once here.
 * The fault path never resolves process credentials or handle state.  An
 * unmanaged caller may use the swap-backed object without domain charging.
 */
static vm_object_t
six_mts_pager_alloc(void *handle, vm_ooffset_t size, vm_prot_t prot,
    vm_ooffset_t offset, struct ucred *cred)
{
	vm_object_t object;
	struct six_mts_alloc *allocation;
	struct six_mts_softc *sc;
	struct six_domain *domain;
	struct six_domain_charge *memory;
	struct six_domain_effect effect;
	struct mac_six_effect_guard guard = { 0 };
	struct mac_six_subject_token subject;
	uint64_t generation, policy_epoch;
	uint32_t flags;
	int error, mflags;
	bool managed;

	MPASS(offset == 0);
	if (size == 0 || size > UINT64_MAX - PAGE_MASK)
		return (NULL);

	managed = mac_six_cred_is_managed(cred);
	allocation = handle;
	flags = 0;
	memory = NULL;
	policy_epoch = 0;
	memset(&effect, 0, sizeof(effect));
	if (allocation != NULL) {
		domain = allocation->sma_domain;
		generation = allocation->sma_generation;
		flags = allocation->sma_flags;
		if (domain == NULL || generation == 0 ||
		    (flags & ~(SIX_MTS_SOFTC_MANAGED |
		    SIX_MTS_SOFTC_NONTIER)) != 0)
			return (NULL);
		allocation->sma_domain = NULL;
		policy_epoch = six_domain_policy_epoch(domain);
	} else {
		generation = 0;
		if (mac_six_cred_domain(cred, &domain) != 0)
			return (NULL);
		if (domain != NULL) {
			error = mac_six_subject_token(cred, &subject);
			if (error != 0)
				goto failed;
			generation = subject.mst_domain_generation;
			policy_epoch = subject.mst_policy_epoch;
		} else {
			domain = six_handle_domain_borrow_epoch(curproc,
			    &generation, &policy_epoch);
		}
		if (managed && domain == NULL)
			return (NULL);
		if (managed)
			flags |= SIX_MTS_SOFTC_MANAGED;
	}

	mflags = domain != NULL ? M_NOWAIT : M_WAITOK;
	if (domain != NULL) {
		error = six_domain_effect_enter(domain, generation, policy_epoch,
		    &effect);
		if (error == 0 && allocation == NULL)
			error = mac_six_effect_guard_enter(six_domain_grant_set(domain),
			    generation, policy_epoch, &guard);
		if (error != 0)
			goto failed;
		error = six_domain_charge_try_acquire(domain,
		    SIX_DOMAIN_CHARGE_MEMORY,
		    sizeof(*object) + malloc_size(sizeof(*sc)),
		    generation, &memory);
		if (error != 0)
			goto failed;
	}
	object = vm_object_allocate_dyn_flags(six_mts_pager_type,
	    OFF_TO_IDX(PAGE_MASK + size),
	    OBJ_COLORED | OBJ_SWAP, mflags);
	if (object == NULL) {
		six_domain_charge_release(memory);
		goto failed;
	}
	object->six_memory_charge = memory;
	object->un_pager.swp.swp_priv = NULL;
	if (allocation != NULL && allocation->sma_anonymous)
		vm_object_set_flag(object, OBJ_ANON);
	if (!swap_pager_init_object(object,
	    allocation != NULL ? allocation->sma_swap_handle : NULL,
	    NULL, size, 0)) {
		vm_object_deallocate(object);
		goto failed;
	}

	sc = malloc(sizeof(*sc), M_SIX_MTS, mflags | M_ZERO);
	if (sc == NULL) {
		vm_object_deallocate(object);
		goto failed;
	}
	sc->sm_magic = SIX_MTS_SOFTC_MAGIC;
	sc->sm_object = object;
	sc->sm_size = object->size;
	sc->sm_flags = flags;
	sc->sm_domain = domain;
	sc->sm_generation = generation;
	sc->sm_tier = domain != NULL ? six_mts_tier_for(domain, vm_ndomains) : -1;
	mtx_init(&sc->sm_lock, "six mts", NULL, MTX_DEF);
	SLIST_INIT(&sc->sm_charges);
	SLIST_INIT(&sc->sm_pending);
	object->un_pager.swp.swp_priv = sc;
	vm_object_set_flag(object, OBJ_SIX_MTS);

	/* Phase 3: bias the object's pages toward its tier's NUMA domain. */
	if (sc->sm_tier >= 0)
		six_mts_tier_place(object, sc->sm_tier);

	mac_six_effect_guard_exit(&guard);
	six_domain_effect_exit(&effect);
	return (object);
failed:
	mac_six_effect_guard_exit(&guard);
	six_domain_effect_exit(&effect);
	if (domain != NULL)
		six_domain_drop(domain);
	return (NULL);
}

/*
 * six_mts_pager_dealloc()
 *
 * Release every outstanding charge, drop the domain reference, destroy the
 * lock, free the softc, then chain to the swap pager's own teardown through
 * pagertab[OBJT_SWAP] (swap_pager_dealloc is static; this is the exact
 * function FIX() would have inlined).  The caller holds the object write lock
 * and has set OBJ_DEAD, satisfying swap_pager_dealloc's KASSERT
 * (swap_pager.c:869).
 */
static void
six_mts_pager_dealloc(vm_object_t object)
{
	struct six_mts_softc *sc;

	VM_OBJECT_ASSERT_WLOCKED(object);

	sc = object->un_pager.swp.swp_priv;
	if (sc != NULL) {
		MPASS(sc->sm_magic == SIX_MTS_SOFTC_MAGIC);
		MPASS(sc->sm_object == object);
		six_mts_uncharge(sc, SIX_MTS_UNCHARGE_ALL);
		KASSERT(sc->sm_charged == 0 && sc->sm_reserved == 0,
		    ("six mts: object %p leaked %ju bytes and %u reservations",
		    object, (uintmax_t)sc->sm_charged, sc->sm_reserved));
		object->un_pager.swp.swp_priv = NULL;
		if (sc->sm_domain != NULL)
			six_domain_drop(sc->sm_domain);
		mtx_destroy(&sc->sm_lock);
		free(sc, M_SIX_MTS);
	}

	pagertab[OBJT_SWAP]->pgo_dealloc(object);
}

/*
 * ------------------------------------------------------------------------
 * Phase 5: sysctl reporting.
 * ------------------------------------------------------------------------
 */
SYSCTL_NODE(_vm, OID_AUTO, six_mts, CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
    "SIX memory-tiering pager");

SYSCTL_INT(_vm_six_mts, OID_AUTO, pager_type, CTLFLAG_RD,
    &six_mts_pager_type, 0,
    "Dynamic pager type claimed by MTS, or -1 if unregistered");

static int
six_mts_sysctl_charged(SYSCTL_HANDLER_ARGS)
{
	uint64_t value;

	value = atomic_load_64(&six_mts_total_charged);
	return (sysctl_handle_64(oidp, &value, 0, req));
}

SYSCTL_PROC(_vm_six_mts, OID_AUTO, charged,
    CTLTYPE_U64 | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    six_mts_sysctl_charged, "QU",
    "Resident page bytes charged to MEMORY across all MTS objects");

/*
 * six_mts_object_alloc()
 *
 * Integration seam: create a swap-backed vm_object of the MTS type through the
 * generic vm_pager_allocate() path (which dispatches to six_mts_pager_alloc).
 * If the pager never registered or a managed caller has no bound domain, this
 * returns NULL.  A managed caller must treat NULL as denial rather than fall
 * back to an unaccounted object.  Native memory objects use the explicit
 * domain-bound entry point below.
 */
vm_object_t
six_mts_object_alloc(vm_ooffset_t size, struct ucred *cred)
{

	if (six_mts_pager_type == -1)
		return (NULL);
	return (vm_pager_allocate(six_mts_pager_type, NULL, size,
	    VM_PROT_DEFAULT, 0, cred));
}

vm_object_t
six_mts_object_alloc_domain(vm_ooffset_t size, struct six_domain *domain,
    uint64_t generation, uint32_t flags, struct ucred *cred)
{
	struct six_mts_alloc allocation;
	vm_object_t object;

	if (six_mts_pager_type == -1 || domain == NULL || generation == 0 ||
	    size == 0 || (flags & ~(SIX_MTS_SOFTC_MANAGED |
	    SIX_MTS_SOFTC_NONTIER)) != 0)
		return (NULL);
	memset(&allocation, 0, sizeof(allocation));
	six_domain_hold(domain);
	allocation.sma_domain = domain;
	allocation.sma_generation = generation;
	allocation.sma_flags = flags | SIX_MTS_SOFTC_MANAGED;
	object = vm_pager_allocate(six_mts_pager_type, &allocation, size,
	    VM_PROT_DEFAULT, 0, cred);
	if (allocation.sma_domain != NULL)
		six_domain_drop(allocation.sma_domain);
	return (object);
}

struct six_domain *
six_mts_object_domain(vm_object_t object, uint64_t *generationp,
    uint32_t *flagsp)
{
	struct six_mts_softc *sc;
	struct six_domain *domain;

	if (!six_mts_is_object(object))
		return (NULL);
	sc = object->un_pager.swp.swp_priv;
	if (sc == NULL || sc->sm_magic != SIX_MTS_SOFTC_MAGIC ||
	    sc->sm_domain == NULL)
		return (NULL);
	domain = sc->sm_domain;
	six_domain_hold(domain);
	if (generationp != NULL)
		*generationp = sc->sm_generation;
	if (flagsp != NULL)
		*flagsp = sc->sm_flags;
	return (domain);
}

vm_object_t
six_mts_object_alloc_anon(vm_pindex_t size, vm_object_t backing_object,
    struct ucred *cred, struct six_domain *domain, uint64_t generation)
{
	struct six_mts_alloc allocation;
	struct six_domain *backing_domain;
	vm_object_t object;
	uint64_t backing_generation;
	uint32_t flags;
	bool held;

	if (six_mts_pager_type == -1 || size == 0 ||
	    size > OFF_TO_IDX(UINT64_MAX - PAGE_MASK))
		return (NULL);
	memset(&allocation, 0, sizeof(allocation));
	held = false;
	flags = SIX_MTS_SOFTC_MANAGED;
	backing_domain = backing_object == NULL ? NULL :
	    six_mts_object_domain(backing_object, &backing_generation, &flags);
	if (domain == NULL && backing_domain != NULL) {
		domain = backing_domain;
		generation = backing_generation;
		held = true;
	} else if (backing_domain != NULL) {
		six_domain_drop(backing_domain);
	}
	if (domain == NULL || generation == 0)
		return (NULL);
	if (!held)
		six_domain_hold(domain);
	allocation.sma_domain = domain;
	allocation.sma_generation = generation;
	allocation.sma_flags = flags | SIX_MTS_SOFTC_MANAGED;
	allocation.sma_anonymous = true;
	if (backing_object != NULL &&
	    (backing_object->flags & OBJ_ANON) != 0)
		allocation.sma_swap_handle = backing_object->handle;
	else
		allocation.sma_swap_handle = backing_object;
	object = vm_pager_allocate(six_mts_pager_type, &allocation,
	    ptoa(size), VM_PROT_DEFAULT, 0, NULL);
	if (allocation.sma_domain != NULL)
		six_domain_drop(allocation.sma_domain);
	if (object == NULL)
		return (NULL);
	object->cred = cred;
	vm_object_set_flag(object, OBJ_ANON | OBJ_ONEMAPPING);
	return (object);
}

#endif /* !SIX_MTS_HOST_HARNESS */

bool
six_mts_object_compatible(vm_object_t first, vm_object_t second)
{
	struct six_mts_softc *first_sc, *second_sc;
	bool first_mts, second_mts;

	first_mts = six_mts_is_object(first);
	second_mts = six_mts_is_object(second);
	if (!first_mts || !second_mts)
		return (first_mts == second_mts);
	first_sc = first->un_pager.swp.swp_priv;
	second_sc = second->un_pager.swp.swp_priv;
	return (first_sc != NULL && second_sc != NULL &&
	    first_sc->sm_magic == SIX_MTS_SOFTC_MAGIC &&
	    second_sc->sm_magic == SIX_MTS_SOFTC_MAGIC &&
	    first_sc->sm_domain == second_sc->sm_domain &&
	    first_sc->sm_generation == second_sc->sm_generation);
}

bool
six_mts_page_transfer(vm_object_t old_object, vm_object_t new_object)
{
	struct six_mts_charge_node *node;
	struct six_mts_softc *first, *old_sc, *new_sc, *second;

	if (!six_mts_object_compatible(old_object, new_object) ||
	    !six_mts_is_object(old_object))
		return (false);
	old_sc = old_object->un_pager.swp.swp_priv;
	new_sc = new_object->un_pager.swp.swp_priv;
	if (old_sc == new_sc)
		return (false);
	if ((uintptr_t)old_sc < (uintptr_t)new_sc) {
		first = old_sc;
		second = new_sc;
	} else {
		first = new_sc;
		second = old_sc;
	}
	mtx_lock(&first->sm_lock);
	mtx_lock(&second->sm_lock);
	mtx_assert(&first->sm_lock, MA_OWNED);
	mtx_assert(&second->sm_lock, MA_OWNED);
	node = SLIST_FIRST(&old_sc->sm_charges);
	if (node == NULL) {
		mtx_unlock(&second->sm_lock);
		mtx_unlock(&first->sm_lock);
		return (false);
	}
	KASSERT(!node->scn_effect.sde_active,
	    ("six mts: resident transfer retained a publication effect"));
	SLIST_REMOVE_HEAD(&old_sc->sm_charges, scn_link);
	old_sc->sm_charged -= PAGE_SIZE;
	old_sc->sm_transfer_out++;
	/* Existing ownership can move during teardown without new admission. */
	SLIST_INSERT_HEAD(&new_sc->sm_pending, node, scn_link);
	new_sc->sm_charged += PAGE_SIZE;
	new_sc->sm_reserved++;
	mtx_unlock(&second->sm_lock);
	mtx_unlock(&first->sm_lock);
	return (true);
}

#ifndef SIX_MTS_HOST_HARNESS
/*
 * six_mts_object_migrate()
 *
 * In-kernel tier-migration seam and the counterpart of six_mts_object_alloc():
 * a real, lock-correct, pager-coherent path that a migration policy (a future
 * MTS balancer, or an madvise-style hint) calls to move an MTS object between
 * tiers.  The target tier chooses the direction, so this single entry serves
 * both promote (toward a faster tier) and demote (toward a slower one).
 *
 * The object write lock is taken here, matching the lock six_mts_migrate_page()
 * asserts it holds, so the walk and every per-page relocation run against a
 * stable object.  Migration preserves each (object, pindex) mapping and its
 * contents, so the object's MEMORY charge is invariant across it: the KASSERT
 * turns that documented invariant into a checked one under INVARIANTS.  On a
 * successful move sc->sm_tier and the object's NUMA policy are updated so pages
 * faulted in after the migration prefer the new tier too.  Returns the number
 * of pages migrated, or -1 if the object is not an MTS object.
 */
int
six_mts_object_migrate(vm_object_t object, int tier)
{
	struct six_mts_softc *sc;
	uint64_t charged_before __diagused;
	int migrated;

	VM_OBJECT_WLOCK(object);
	if (!six_mts_is_object(object)) {
		VM_OBJECT_WUNLOCK(object);
		return (-1);
	}
	sc = object->un_pager.swp.swp_priv;
	if (sc == NULL || (sc->sm_flags & SIX_MTS_SOFTC_NONTIER) != 0 ||
	    tier < 0 || tier >= vm_ndomains) {
		VM_OBJECT_WUNLOCK(object);
		return (0);
	}

	charged_before = sc->sm_domain != NULL ? six_mts_charged(sc) : 0;
	migrated = six_mts_migrate_object(object, tier);
	if (sc->sm_domain != NULL)
		KASSERT(six_mts_charged(sc) == charged_before,
		    ("six mts: migration changed charge on object %p from %ju",
		    object, (uintmax_t)charged_before));

	if (migrated > 0) {
		sc->sm_tier = tier;
		six_mts_tier_place(object, tier);
	}
	VM_OBJECT_WUNLOCK(object);
	return (migrated);
}

/*
 * six_mts_pager_register()  <-  tmpfs_subr_init (fs/tmpfs/tmpfs_subr.c:368)
 */
int
six_mts_pager_register(void)
{
	six_mts_pager_type = vm_pager_alloc_dyn_type(&six_mts_pager_ops,
	    OBJT_SWAP);
	if (six_mts_pager_type == -1)
		return (EINVAL);
	return (0);
}

/*
 * six_mts_pager_unregister()  <-  tmpfs_subr_uninit (fs/tmpfs/tmpfs_subr.c:384)
 */
void
six_mts_pager_unregister(void)
{
	if (six_mts_pager_type != -1)
		vm_pager_free_dyn_type(six_mts_pager_type);
	six_mts_pager_type = -1;
}

bool
six_mts_available(void)
{

	return (six_mts_pager_type != -1);
}

static void
six_mts_pager_sysinit(void *arg __unused)
{
	if (six_mts_pager_register() != 0)
		printf("six_mts_pager: no free dynamic pager slot; "
		    "MTS pager disabled\n");
}

/*
 * Register strictly after vm_pager_init() (SI_SUB_VM/SI_ORDER_FIRST), which
 * initialises pagertab_lock (vm_pager.c:178).  SI_SUB_KMEM sorts strictly
 * later, so the lock and the static pagertab[OBJT_SWAP] entry are both in
 * place.
 */
SYSINIT(six_mts_pager, SI_SUB_KMEM, SI_ORDER_ANY, six_mts_pager_sysinit, NULL);

#ifdef SIX_DEVELOPMENT_NATIVE
static struct sx six_mts_swap_test_sx;
SX_SYSINIT(six_mts_swap_test, &six_mts_swap_test_sx, "SIX swap copy test");
static uint64_t six_mts_swap_test_generation;

static int
six_mts_sysctl_swap_copy_test(SYSCTL_HANDLER_ARGS)
{
	struct six_domain_config config;
	struct six_domain_controller controller;
	struct six_domain *domain;
	struct six_grant_set *grants;
	int error, trigger;

	error = priv_check(req->td, PRIV_SWAPON);
	if (error != 0)
		return (error);
	trigger = 0;
	error = sysctl_handle_int(oidp, &trigger, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (trigger != 1)
		return (EINVAL);
	if (!sx_try_xlock(&six_mts_swap_test_sx))
		return (EBUSY);
	if (six_mts_swap_test_generation == UINT64_MAX) {
		error = EOVERFLOW;
		goto unlock;
	}
	memset(&config, 0, sizeof(config));
	memset(&controller, 0, sizeof(controller));
	config.sdc_id = 0x4d545343;
	config.sdc_generation = ++six_mts_swap_test_generation;
	config.sdc_policy_epoch = 1;
	config.sdc_image_id = 1;
	grants = mac_six_grant_set_alloc(1, config.sdc_generation);
	if (grants == NULL) {
		error = ENOMEM;
		goto unlock;
	}
	config.sdc_grant_set = grants;
	six_domain_limits_default(&config.sdc_limits);
	config.sdc_limits.sdl_limit[SIX_DOMAIN_CHARGE_MEMORY] = 1024 * 1024;
	domain = six_domain_alloc(&config);
	if (domain == NULL) {
		error = ENOMEM;
		goto grants_out;
	}
	error = six_domain_controller_bind(domain, SIX_DOMAIN_RIGHTS_CONTROLLER,
	    &controller);
	if (error == 0)
		error = swap_pager_mts_copy_test(domain, &controller);
	six_domain_controller_release(&controller);
	six_domain_drop(domain);
grants_out:
	mac_six_grant_set_drop(grants);
unlock:
	sx_xunlock(&six_mts_swap_test_sx);
	if (error == 0)
		printf("SIX_MTS_SWAP_COPY_OK backing=reserved preflight=partial-denial "
		    "source=preserved destination=kept pin=retained "
		    "metadata=charged cleanup=refunded\n");
	return (error);
}

SYSCTL_PROC(_vm_six_mts, OID_AUTO, swap_copy_test,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0,
    six_mts_sysctl_swap_copy_test, "I", "Run reserved-backing copy checks");

static int
six_mts_pager_transition_test(vm_object_t object)
{
	const u_short transitions[] = { OBJ_SPLIT, OBJ_COLLAPSING, OBJ_DEAD };
	vm_pindex_t size;
	bool coalesced;
	u_int i;
	int error;

	VM_OBJECT_WLOCK(object);
	size = object->size;
	VM_OBJECT_WUNLOCK(object);
	for (i = 0; i < nitems(transitions); i++) {
		VM_OBJECT_WLOCK(object);
		vm_object_set_flag(object, transitions[i]);
		VM_OBJECT_WUNLOCK(object);
		coalesced = vm_object_coalesce(object, 0, ptoa(size), PAGE_SIZE,
		    OBJCO_NO_REMOVE | OBJCO_NO_CHARGE);
		VM_OBJECT_WLOCK(object);
		error = coalesced || object->size != size ||
		    object->backing_object != NULL ||
		    (object->flags & transitions[i]) != transitions[i] ? EIO : 0;
		vm_object_clear_flag(object, transitions[i]);
		VM_OBJECT_WUNLOCK(object);
		if (error != 0)
			return (error);
	}
	coalesced = vm_object_coalesce(object, 0, ptoa(size), PAGE_SIZE,
	    OBJCO_NO_REMOVE | OBJCO_NO_CHARGE);
	VM_OBJECT_WLOCK(object);
	error = !coalesced || object->size != size + 1 ||
	    object->backing_object != NULL ? EIO : 0;
	VM_OBJECT_WUNLOCK(object);
	return (error);
}

static int
six_mts_pager_metadata_test(void)
{
	struct pctrie_iter pages;
	struct six_domain_config config;
	struct six_domain_controller controller;
	struct six_domain_status status;
	struct six_domain *domain;
	struct six_grant_set *grants;
	vm_object_t object, denied, shadow;
	vm_page_t page;
	vm_ooffset_t offset;
	uint64_t memory, swap_metadata;
	int error, page_error;

	memset(&config, 0, sizeof(config));
	memset(&controller, 0, sizeof(controller));
	object = NULL;
	shadow = NULL;
	grants = mac_six_grant_set_alloc(1, 1);
	if (grants == NULL)
		return (ENOMEM);
	config.sdc_id = 0x4d545350;
	config.sdc_generation = 1;
	config.sdc_policy_epoch = 1;
	config.sdc_image_id = 1;
	config.sdc_grant_set = grants;
	six_domain_limits_default(&config.sdc_limits);
	memory = sizeof(struct vm_object) +
	    malloc_size(sizeof(struct six_mts_softc));
	config.sdc_limits.sdl_limit[SIX_DOMAIN_CHARGE_MEMORY] = memory - 1;
	domain = six_domain_alloc(&config);
	if (domain == NULL) {
		mac_six_grant_set_drop(grants);
		return (ENOMEM);
	}
	error = six_domain_controller_bind(domain, SIX_DOMAIN_RIGHTS_CONTROLLER,
	    &controller);
	if (error != 0)
		goto out;
	denied = six_mts_object_alloc_domain(PAGE_SIZE, domain, 1, 0, NULL);
	if (denied != NULL) {
		vm_object_deallocate(denied);
		error = EIO;
		goto out;
	}
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != 0 ||
	    status.sds_active_effects != 0) {
		error = EIO;
		goto out;
	}
	error = six_domain_set_limit(&controller, SIX_DOMAIN_CHARGE_MEMORY,
	    memory);
	if (error != 0)
		goto out;
	denied = six_mts_object_alloc_domain(PAGE_SIZE, domain, 2, 0, NULL);
	if (denied != NULL) {
		vm_object_deallocate(denied);
		error = EIO;
		goto out;
	}
	object = six_mts_object_alloc_domain(PAGE_SIZE, domain, 1, 0, NULL);
	if (object == NULL) {
		error = ENOMEM;
		goto out;
	}
	VM_OBJECT_WLOCK(object);
	page = vm_page_alloc(object, 0, VM_ALLOC_NORMAL | VM_ALLOC_NOWAIT);
	if (page != NULL)
		vm_page_free(page);
	VM_OBJECT_WUNLOCK(object);
	if (page != NULL) {
		error = EIO;
		goto out;
	}
	VM_OBJECT_WLOCK(object);
	vm_page_iter_init(&pages, object);
	page = vm_page_alloc_iter_err(object, 0, VM_ALLOC_WAITOK, &pages,
	    &page_error);
	if (page != NULL)
		vm_page_free(page);
	VM_OBJECT_WUNLOCK(object);
	if (page != NULL || page_error != EDQUOT) {
		error = EIO;
		goto out;
	}
	VM_OBJECT_WLOCK(object);
	page = vm_page_grab(object, 0, VM_ALLOC_WAITOK);
	if (page != NULL)
		vm_page_free(page);
	VM_OBJECT_WUNLOCK(object);
	if (page != NULL) {
		error = EIO;
		goto out;
	}
	VM_OBJECT_WLOCK(object);
	page_error = vm_page_grab_valid(&page, object, 0, 0);
	if (page != NULL)
		vm_page_free(page);
	VM_OBJECT_WUNLOCK(object);
	if (page != NULL || page_error != VM_PAGER_ERROR) {
		error = EIO;
		goto out;
	}
	error = six_domain_set_limit(&controller, SIX_DOMAIN_CHARGE_MEMORY,
	    memory + PAGE_SIZE);
	if (error != 0)
		goto out;
	VM_OBJECT_WLOCK(object);
	vm_page_iter_init(&pages, object);
	page = vm_page_alloc_iter_err(object, 0, VM_ALLOC_WAITOK, &pages,
	    &page_error);
	if (page != NULL)
		vm_page_free(page);
	VM_OBJECT_WUNLOCK(object);
	six_domain_snapshot(domain, &status);
	if (page != NULL || page_error != EDQUOT ||
	    status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != memory) {
		error = EIO;
		goto out;
	}
	error = six_domain_set_limit(&controller, SIX_DOMAIN_CHARGE_MEMORY,
	    memory + PAGE_SIZE + malloc_size(sizeof(struct six_mts_charge_node)));
	if (error != 0)
		goto out;
	VM_OBJECT_WLOCK(object);
	vm_page_iter_init(&pages, object);
	page = vm_page_alloc_iter_err(object, 0, VM_ALLOC_WAITOK, &pages,
	    &page_error);
	if (page != NULL)
		vm_page_free(page);
	VM_OBJECT_WUNLOCK(object);
	six_domain_snapshot(domain, &status);
	if (page != NULL || page_error != EDQUOT ||
	    status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != memory ||
	    status.sds_active_effects != 0) {
		error = EIO;
		goto out;
	}
	error = six_domain_set_limit(&controller, SIX_DOMAIN_CHARGE_MEMORY,
	    memory + six_mts_page_charge_size());
	if (error != 0)
		goto out;
	/* Exercise native callback cancellation without forcing radix failure. */
	VM_OBJECT_WLOCK(object);
	if (!vm_pager_page_insert_pre(object, 0)) {
		error = ENOMEM;
	} else {
		six_domain_snapshot(domain, &status);
		if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] !=
		    memory + six_mts_page_charge_size() ||
		    status.sds_active_effects != 1 || object->resident_page_count != 0)
			error = EIO;
		vm_pager_page_insert_abort(object, 0);
	}
	VM_OBJECT_WUNLOCK(object);
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != memory ||
	    status.sds_active_effects != 0 ||
	    six_mts_charged(object->un_pager.swp.swp_priv) != 0)
		error = EIO;
	if (error != 0)
		goto out;
	VM_OBJECT_WLOCK(object);
	vm_page_iter_init(&pages, object);
	page = vm_page_alloc_iter_err(object, 0, VM_ALLOC_WAITOK, &pages,
	    &page_error);
	six_domain_snapshot(domain, &status);
	if (page == NULL || page_error != 0 ||
	    status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] !=
	    memory + six_mts_page_charge_size() ||
	    six_mts_charged(object->un_pager.swp.swp_priv) != PAGE_SIZE)
		error = EIO;
	if (page != NULL)
		vm_page_free(page);
	VM_OBJECT_WUNLOCK(object);
	if (error != 0)
		goto out;
	error = six_domain_set_limit(&controller, SIX_DOMAIN_CHARGE_MEMORY,
	    memory);
	if (error != 0)
		goto out;
	VM_OBJECT_WLOCK(object);
	error = swap_pager_mts_metadata_test(object, &controller, &swap_metadata);
	VM_OBJECT_WUNLOCK(object);
	if (error != 0)
		goto out;
	vm_object_reference(object);
	vm_object_deallocate(object);
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != memory + swap_metadata ||
	    status.sds_active_effects != 0) {
		error = EIO;
		goto out;
	}
	vm_object_deallocate(object);
	object = NULL;
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != 0) {
		error = EIO;
		goto out;
	}
	error = six_domain_set_limit(&controller, SIX_DOMAIN_CHARGE_MEMORY,
	    memory);
	if (error != 0)
		goto out;
	object = six_mts_object_alloc_anon(2, NULL, NULL, domain, 1);
	if (object == NULL) {
		error = ENOMEM;
		goto out;
	}
	error = six_mts_pager_transition_test(object);
	if (error != 0)
		goto out;
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != memory ||
	    status.sds_active_effects != 0) {
		error = EIO;
		goto out;
	}
	vm_object_reference(object);
	shadow = object;
	offset = PAGE_SIZE;
	error = vm_object_shadow_six(&shadow, &offset, PAGE_SIZE, NULL, false,
	    domain, 1);
	if (error != KERN_RESOURCE_SHORTAGE || shadow != object ||
	    offset != PAGE_SIZE) {
		error = EIO;
		goto out;
	}
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != memory) {
		error = EIO;
		goto out;
	}
	error = six_domain_set_limit(&controller, SIX_DOMAIN_CHARGE_MEMORY,
	    memory * 2);
	if (error != 0)
		goto out;
	error = vm_object_shadow_six(&shadow, &offset, PAGE_SIZE, NULL, false,
	    domain, 1);
	if (error != KERN_SUCCESS || shadow == object || offset != 0) {
		error = EIO;
		goto out;
	}
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != memory * 2) {
		error = EIO;
		goto out;
	}
	vm_object_deallocate(shadow);
	shadow = NULL;
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != memory) {
		error = EIO;
		goto out;
	}
	vm_object_deallocate(object);
	object = NULL;
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != 0) {
		error = EIO;
		goto out;
	}
	six_domain_quarantine(domain);
	denied = six_mts_object_alloc_domain(PAGE_SIZE, domain, 1, 0, NULL);
	if (denied != NULL) {
		vm_object_deallocate(denied);
		error = EIO;
		goto out;
	}
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != 0 ||
	    status.sds_active_effects != 0)
		error = EIO;
out:
	if (shadow != NULL)
		vm_object_deallocate(shadow);
	if (object != NULL)
		vm_object_deallocate(object);
	six_domain_controller_release(&controller);
	six_domain_drop(domain);
	mac_six_grant_set_drop(grants);
	return (error);
}

static void
six_mts_pager_runtime_test(void *arg __unused)
{
	struct six_mts_softc *sc;
	vm_object_t object;
	vm_page_t page;
	int error, migrated;

	error = six_mts_pager_metadata_test();
	if (error != 0)
		goto out;
	object = six_mts_object_alloc(PAGE_SIZE, curthread->td_ucred);
	if (object == NULL) {
		error = ENOMEM;
		goto out;
	}
	VM_OBJECT_WLOCK(object);
	sc = object->un_pager.swp.swp_priv;
	if (!six_mts_is_object(object) || (object->flags & OBJ_SWAP) == 0 ||
	    sc == NULL ||
	    sc->sm_magic != SIX_MTS_SOFTC_MAGIC)
		error = EINVAL;
	page = error == 0 ? vm_page_grab(object, 0,
	    VM_ALLOC_WAITOK | VM_ALLOC_ZERO) : NULL;
	if (error == 0 && page == NULL)
		error = ENOMEM;
	if (page != NULL) {
		page->valid = VM_PAGE_BITS_ALL;
		vm_page_xunbusy(page);
	}
	VM_OBJECT_WUNLOCK(object);
	if (error == 0) {
		migrated = six_mts_object_migrate(object, 0);
		if (migrated < 0 || migrated > 1)
			error = EIO;
	}
	if (error == 0) {
		VM_OBJECT_WLOCK(object);
		six_mts_uncharge(sc, SIX_MTS_UNCHARGE_ALL);
		mtx_lock(&sc->sm_lock);
		if (sc->sm_charged != 0 || sc->sm_reserved != 0 ||
		    !SLIST_EMPTY(&sc->sm_charges) ||
		    !SLIST_EMPTY(&sc->sm_pending))
			error = EIO;
		mtx_unlock(&sc->sm_lock);
		VM_OBJECT_WUNLOCK(object);
	}
	vm_object_deallocate(object);
out:
	if (error == 0)
		printf("SIX_MTS_PAGER_KERNEL_OK pager=registered object=swap "
		    "page=resident migration=checked\n");
	else
		printf("SIX_MTS_PAGER_KERNEL_FAIL error=%d\n", error);
	if (error == 0)
		printf("SIX_MTS_PAGER_METADATA_OK admission=bounded "
		    "lifetime=last-reference stale=denied revoked=denied "
		    "shadow=checked wait=denied page_node=accounted page_abort=checked "
		    "radix=reserved object_bucket=accounted swap_constructor=checked "
		    "swap_reserve=denied swap_io_record=checked pager_identity=checked "
		    "swap_copy_pin=checked coalesce_transition=checked\n");
}

static void
six_mts_pager_runtime_thread(void *arg __unused)
{

	while (!swap_pager_mts_ready())
		pause("sixmtsw", hz / 100);
	six_mts_pager_runtime_test(NULL);
	kproc_exit(0);
}

static void
six_mts_pager_runtime_start(void *arg __unused)
{
	int error;

	error = kproc_create(six_mts_pager_runtime_thread, NULL, NULL, 0, 0,
	    "sixmtstest");
	if (error != 0)
		printf("SIX_MTS_PAGER_KERNEL_FAIL error=%d\n", error);
}

SYSINIT(six_mts_pager_runtime, SI_SUB_KTHREAD_VM, SI_ORDER_ANY,
	    six_mts_pager_runtime_start, NULL);
#endif

#endif /* !SIX_MTS_HOST_HARNESS */
