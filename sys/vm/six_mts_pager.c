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
 * derived dynamic type runs the swap machinery unmodified once its objects
 * carry OBJ_SWAP.  Every swap op left NULL in six_mts_pager_ops is inherited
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
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/rwlock.h>
#include <sys/sysctl.h>
#include <sys/user.h>		/* KVME_TYPE_SWAP */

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
 * Every resident page of an MTS object costs one SIX_DOMAIN_CHARGE_MEMORY
 * charge of PAGE_SIZE against the object's bound domain.  The charge records
 * are held on a fungible LIFO stack in the softc; sm_charged mirrors the stack
 * depth in bytes and six_mts_total_charged mirrors the sum across all objects.
 * Only the stack manipulation and the two counters are guarded by sm_lock; the
 * domain charge_acquire/release calls (which take the domain's own lock) run
 * outside sm_lock to keep sm_lock a leaf.
 * ------------------------------------------------------------------------
 */

/*
 * six_mts_charge()
 *
 * Add npages PAGE_SIZE charges.  Modelled on tmpfs_page_inserted's counter
 * bump (fs/tmpfs/tmpfs_subr.c:262-263) but against the SIX domain rather than
 * a tmpfs mount.  The increment of sm_charged is the mutation target of the
 * P1-N1 negative control.
 */
static boolean_t
six_mts_charge_one(struct six_mts_softc *sc, int flags, bool reserve)
{
	struct six_mts_charge_node *node;
	struct six_domain_charge *charge;
	int error;

	if ((flags & M_NOWAIT) != 0)
		error = six_domain_charge_try_acquire(sc->sm_domain,
		    SIX_DOMAIN_CHARGE_MEMORY, PAGE_SIZE, sc->sm_generation,
		    &charge);
	else
		error = six_domain_charge_acquire(sc->sm_domain,
		    SIX_DOMAIN_CHARGE_MEMORY, PAGE_SIZE, sc->sm_generation,
		    &charge);
	if (error != 0)
		return (FALSE);
	node = malloc(sizeof(*node), M_SIX_MTS, flags);
	if (node == NULL) {
		six_domain_charge_release(charge);
		return (FALSE);
	}
	node->scn_charge = charge;

	mtx_lock(&sc->sm_lock);
	mtx_assert(&sc->sm_lock, MA_OWNED);
	SLIST_INSERT_HEAD(&sc->sm_charges, node, scn_link);
	sc->sm_charged += PAGE_SIZE;
	if (reserve)
		sc->sm_reserved++;
	mtx_unlock(&sc->sm_lock);

	atomic_add_64(&six_mts_total_charged, PAGE_SIZE);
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
		if (node == NULL) {
			mtx_unlock(&sc->sm_lock);
			break;
		}
		SLIST_REMOVE_HEAD(&sc->sm_charges, scn_link);
		sc->sm_charged -= PAGE_SIZE;
		mtx_unlock(&sc->sm_lock);

		six_domain_charge_release(node->scn_charge);
		free(node, M_SIX_MTS);

		atomic_subtract_64(&six_mts_total_charged, PAGE_SIZE);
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

	if ((object->flags & OBJ_SIX_MTS) == 0)
		return;
	sc = object->un_pager.swp.swp_priv;
	if (sc == NULL || sc->sm_domain == NULL)
		return;
	mtx_lock(&sc->sm_lock);
	mtx_assert(&sc->sm_lock, MA_OWNED);
	KASSERT(sc->sm_reserved != 0,
	    ("six mts: page inserted without a MEMORY reservation"));
	sc->sm_reserved--;
	mtx_unlock(&sc->sm_lock);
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

	if ((object->flags & OBJ_SIX_MTS) == 0)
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
 * Free swap for [start, start+size).  Nonresident swap blocks carry no MTS
 * MEMORY charge; the resident-page removal callback owns that accounting.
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
 * pgo_can_alloc_page means three different things by caller: at
 * vm_fault.c:1359 a false return is FAULT_FAILURE (a SIGSEGV -- a kill); at
 * vm_page.c:2117 it is NULL then FAULT_RESTART; at vm_page.c:4977 it is
 * VM_PAGER_AGAIN.  MTS treats an over-quota mapping as a kill and does NOT
 * edit vm_fault.c to convert the kill into a stall; that choice is the one
 * thing that would require touching the fault path, and it is declined.
 * ------------------------------------------------------------------------
 */

/*
 * six_mts_can_alloc_page()  <-  tmpfs_can_alloc_page (fs/tmpfs/tmpfs_subr.c:302)
 *
 * Admit a new page only if the bound domain has at least PAGE_SIZE of MEMORY
 * headroom.  The relational operator is the mutation target of P2-N2 (> to >=)
 * and the whole body is the target of P2-N1 (unconditional true).
 */
boolean_t
six_mts_can_alloc_page(vm_object_t object, vm_pindex_t pindex)
{
	struct six_mts_softc *sc;
	struct six_domain_status status;

	if ((object->flags & OBJ_SIX_MTS) == 0)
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
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] >
	    status.sds_limit[SIX_DOMAIN_CHARGE_MEMORY] ||
	    PAGE_SIZE > status.sds_limit[SIX_DOMAIN_CHARGE_MEMORY] -
	    status.sds_used[SIX_DOMAIN_CHARGE_MEMORY])
		return (FALSE);
	return (TRUE);
}

boolean_t
six_mts_page_reserve(vm_object_t object, vm_pindex_t pindex)
{
	struct six_mts_softc *sc;
	struct six_domain_status status;

	if ((object->flags & OBJ_SIX_MTS) == 0)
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
	.pgo_page_inserted = six_mts_page_inserted,
	.pgo_page_removed = six_mts_page_removed,
	.pgo_can_alloc_page = six_mts_can_alloc_page,
};

struct six_mts_alloc {
	struct six_domain *sma_domain;
	uint64_t	sma_generation;
	uint32_t	sma_flags;
	void		*sma_swap_handle;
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
	uint64_t generation;
	uint32_t flags;
	bool managed;

	MPASS(offset == 0);

	managed = mac_six_cred_is_managed(cred);
	allocation = handle;
	flags = 0;
	if (allocation != NULL) {
		domain = allocation->sma_domain;
		generation = allocation->sma_generation;
		flags = allocation->sma_flags;
		if (domain == NULL || generation == 0 ||
		    (flags & ~(SIX_MTS_SOFTC_MANAGED |
		    SIX_MTS_SOFTC_NONTIER)) != 0)
			return (NULL);
		allocation->sma_domain = NULL;
	} else {
		generation = 0;
		if (mac_six_developer_domain(cred, &domain) != 0)
			return (NULL);
		if (domain != NULL)
			generation = six_domain_generation(domain);
		else
			domain = six_handle_domain_borrow(curproc, &generation);
		if (managed && domain == NULL)
			return (NULL);
		if (managed)
			flags |= SIX_MTS_SOFTC_MANAGED;
	}

	object = vm_object_allocate_dyn(six_mts_pager_type,
	    OFF_TO_IDX(PAGE_MASK + size),
	    OBJ_COLORED | OBJ_SWAP);
	if (!swap_pager_init_object(object,
	    allocation != NULL ? allocation->sma_swap_handle : NULL,
	    NULL, size, 0)) {
		vm_object_deallocate(object);
		if (domain != NULL)
			six_domain_drop(domain);
		return (NULL);
	}

	sc = malloc(sizeof(*sc), M_SIX_MTS, M_WAITOK | M_ZERO);
	sc->sm_magic = SIX_MTS_SOFTC_MAGIC;
	sc->sm_object = object;
	sc->sm_size = object->size;
	sc->sm_flags = flags;
	sc->sm_domain = domain;
	sc->sm_generation = generation;
	sc->sm_tier = domain != NULL ? six_mts_tier_for(domain, vm_ndomains) : -1;
	mtx_init(&sc->sm_lock, "six mts", NULL, MTX_DEF);
	SLIST_INIT(&sc->sm_charges);
	object->un_pager.swp.swp_priv = sc;
	vm_object_set_flag(object, OBJ_SIX_MTS);

	/* Phase 3: bias the object's pages toward its tier's NUMA domain. */
	if (sc->sm_tier >= 0)
		six_mts_tier_place(object, sc->sm_tier);

	return (object);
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
    "Bytes currently charged to MEMORY across all MTS objects");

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

	if (object == NULL || (object->flags & OBJ_SIX_MTS) == 0)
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

	if (six_mts_pager_type == -1 || size == 0)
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

	if ((first->flags & OBJ_SIX_MTS) == 0 ||
	    (second->flags & OBJ_SIX_MTS) == 0)
		return ((first->flags & OBJ_SIX_MTS) ==
		    (second->flags & OBJ_SIX_MTS));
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
	    (old_object->flags & OBJ_SIX_MTS) == 0)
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
	SLIST_REMOVE_HEAD(&old_sc->sm_charges, scn_link);
	old_sc->sm_charged -= PAGE_SIZE;
	old_sc->sm_transfer_out++;
	SLIST_INSERT_HEAD(&new_sc->sm_charges, node, scn_link);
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
	if ((object->flags & OBJ_SIX_MTS) == 0) {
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
static void
six_mts_pager_runtime_test(void *arg __unused)
{
	struct six_mts_softc *sc;
	vm_object_t object;
	vm_page_t page;
	uint64_t charged_before;
	int error, migrated;

	charged_before = atomic_load_64(&six_mts_total_charged);
	error = 0;
	object = six_mts_object_alloc(PAGE_SIZE, curthread->td_ucred);
	if (object == NULL) {
		error = ENOMEM;
		goto out;
	}
	VM_OBJECT_WLOCK(object);
	sc = object->un_pager.swp.swp_priv;
	if ((object->flags & (OBJ_SIX_MTS | OBJ_SWAP)) !=
	    (OBJ_SIX_MTS | OBJ_SWAP) || sc == NULL ||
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
	vm_object_deallocate(object);
	if (error == 0 && atomic_load_64(&six_mts_total_charged) !=
	    charged_before)
		error = EIO;
out:
	if (error == 0)
		printf("SIX_MTS_PAGER_KERNEL_OK pager=registered object=swap "
		    "page=resident migration=checked\n");
	else
		printf("SIX_MTS_PAGER_KERNEL_FAIL error=%d\n", error);
}

SYSINIT(six_mts_pager_runtime, SI_SUB_KTHREAD_VM, SI_ORDER_ANY,
	    six_mts_pager_runtime_test, NULL);
#endif

#endif /* !SIX_MTS_HOST_HARNESS */
