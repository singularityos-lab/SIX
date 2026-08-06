/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * SIX Memory-Tiering Subsystem (MTS) pager.
 *
 * Phase 0: dynamic pager-type registration and vm_object lifecycle only.
 *
 * MTS claims exactly one dynamic pager type derived from OBJT_SWAP.  The swap
 * pager gates on the OBJ_SWAP object flag rather than on type == OBJT_SWAP
 * (swap_pager.c:581, 608, 1093, 1278, 1371, 1918, 2492), so an OBJT_SWAP-
 * derived dynamic type runs the swap machinery unmodified once its objects
 * carry OBJ_SWAP.  Every swap op left NULL in six_mts_pager_ops is inherited
 * from swappagerops through the FIX() mechanism in vm_pager_alloc_dyn_type()
 * (vm_pager.c:414-437).
 *
 * This mirrors, op-for-op, the in-tree template tmpfs_pager_ops
 * (fs/tmpfs/tmpfs_subr.c:305) and its allocator tmpfs_pager_alloc
 * (fs/tmpfs/tmpfs_subr.c:88).  No memory charging is performed here; that is
 * introduced in Phase 1.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/user.h>		/* KVME_TYPE_SWAP */

#include <vm/vm.h>
#include <vm/vm_param.h>
#include <vm/vm_object.h>
#include <vm/vm_page.h>
#include <vm/vm_pager.h>
#include <vm/swap_pager.h>
#include <vm/six_mts_pager.h>

static MALLOC_DEFINE(M_SIX_MTS, "six_mts", "SIX MTS pager private data");

int	six_mts_pager_type = -1;

static vm_object_t	six_mts_pager_alloc(void *handle, vm_ooffset_t size,
			    vm_prot_t prot, vm_ooffset_t offset,
			    struct ucred *cred);
static void		six_mts_pager_dealloc(vm_object_t object);

/*
 * Only pgo_alloc and pgo_dealloc are provided; every other op is inherited
 * from swappagerops by FIX() at registration.  pgo_kvme_type is not a function
 * pointer and is therefore NOT touched by FIX(); it is set to KVME_TYPE_SWAP so
 * that procstat/kinfo report these objects as swap-backed, matching their
 * underlying storage.
 *
 * Fidelity: modelled on tmpfs_pager_ops (fs/tmpfs/tmpfs_subr.c:305-317).  MTS
 * overrides fewer ops than tmpfs because Phase 0 adds no accounting; the tmpfs
 * writecount / freespace / page_inserted / page_removed / can_alloc_page
 * overrides are Phase 1+ concerns and are intentionally absent here.
 */
struct pagerops six_mts_pager_ops = {
	.pgo_kvme_type = KVME_TYPE_SWAP,
	.pgo_alloc = six_mts_pager_alloc,
	.pgo_dealloc = six_mts_pager_dealloc,
};

/*
 * six_mts_pager_alloc()
 *
 * Mirror of tmpfs_pager_alloc (fs/tmpfs/tmpfs_subr.c:88-101):
 *   - vm_object_allocate_dyn() with OBJ_COLORED | OBJ_SWAP.  The OBJ_SWAP flag
 *     is what makes _vm_object_allocate() initialise the swap pctrie
 *     (vm_object.c:236-239); without it the swap machinery's OBJ_SWAP asserts
 *     fail and the object has no swp_blks trie.
 *   - swap_pager_init_object() (swap_pager.c:776-789) completes swap-pager
 *     state.  Called with handle == NULL and cred == NULL, exactly as tmpfs
 *     does, so no swap reservation / crhold happens in Phase 0.
 *
 * The swp_priv attachment and the OBJ_SIX_MTS flag set mirror the assignment
 * tmpfs performs in its node-creation path (fs/tmpfs/tmpfs_subr.c:666-667:
 * "swp_priv = nnode; vm_object_set_flag(..., OBJ_TMPFS)").  MTS objects are
 * created through the generic vm_pager_allocate() path rather than a bespoke
 * node path, so the attachment is folded into pgo_alloc, on the freshly
 * allocated object before vm_pager_allocate() publishes it (the object is not
 * yet on any list and its type is set by vm_pager_allocate() only after this
 * returns, so no lock is required for vm_object_set_flag(), which is a plain
 * "flags |= bits" at vm_object.h:295-298).
 *
 * Like tmpfs_pager_alloc, this does not NULL-check the object:
 * vm_object_allocate_dyn() uses uma_zalloc(..., M_WAITOK) (vm_object.c:434-442)
 * and never returns NULL.
 */
static vm_object_t
six_mts_pager_alloc(void *handle, vm_ooffset_t size, vm_prot_t prot,
    vm_ooffset_t offset, struct ucred *cred)
{
	vm_object_t object;
	struct six_mts_softc *sc;

	MPASS(handle == NULL);
	MPASS(offset == 0);

	object = vm_object_allocate_dyn(six_mts_pager_type, size,
	    OBJ_COLORED | OBJ_SWAP);
	if (!swap_pager_init_object(object, NULL, NULL, size, 0)) {
		vm_object_deallocate(object);
		return (NULL);
	}

	sc = malloc(sizeof(*sc), M_SIX_MTS, M_WAITOK | M_ZERO);
	sc->sm_magic = SIX_MTS_SOFTC_MAGIC;
	sc->sm_object = object;
	sc->sm_size = object->size;
	object->un_pager.swp.swp_priv = sc;
	vm_object_set_flag(object, OBJ_SIX_MTS);

	return (object);
}

/*
 * six_mts_pager_dealloc()
 *
 * Phase 0 teardown: release the MTS softc, then chain to the swap pager's own
 * teardown.  swap_pager_dealloc() (swap_pager.c:865-909) is static, so it is
 * reached through pagertab[OBJT_SWAP] -- the exact same function the FIX()
 * mechanism (vm_pager.c:414-437) would have inlined into pgo_dealloc had this
 * op been left NULL.  Overriding pgo_dealloc (instead of inheriting it) is the
 * minimal way to run MTS-owned cleanup: the softc is allocated in pgo_alloc, so
 * it must be freed here.
 *
 * Ordering: the softc is freed and swp_priv NULLed while the object is still
 * typed as MTS and still OBJ_SWAP; the chained swap_pager_dealloc() then frees
 * the swap metadata, sets type = OBJT_DEAD and clears OBJ_SWAP.  The caller
 * (vm_object_terminate -> vm_pager_deallocate) holds the object write lock and
 * has already set OBJ_DEAD, satisfying the KASSERT at swap_pager.c:869 -- the
 * same invariant tmpfs relies on for its FIX()-inherited dealloc.
 *
 * Phase 0 owns no charge, so freeing swp_priv is the whole of MTS teardown.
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
		object->un_pager.swp.swp_priv = NULL;
		free(sc, M_SIX_MTS);
	}

	pagertab[OBJT_SWAP]->pgo_dealloc(object);
}

/*
 * six_mts_pager_register()
 *
 * Mirror of tmpfs_subr_init (fs/tmpfs/tmpfs_subr.c:368-372).  base_type
 * OBJT_SWAP drives the FIX() inheritance that fills every op left NULL in
 * six_mts_pager_ops (getpages, getpages_async, putpages, haspage,
 * pageunswapped, update_writecount, release_writecount, freespace, ...) from
 * swappagerops.  Returns EINVAL if no dynamic slot is free (all 6 remaining
 * OBJT_FIRST_DYN..15 slots taken), matching tmpfs.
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
 * six_mts_pager_unregister()
 *
 * Mirror of tmpfs_subr_uninit (fs/tmpfs/tmpfs_subr.c:384-388).  Provided for
 * symmetry and for the host test harness; the compiled-in subsystem has no
 * unload path, so it is not wired to a SYSUNINIT.
 */
void
six_mts_pager_unregister(void)
{
	if (six_mts_pager_type != -1)
		vm_pager_free_dyn_type(six_mts_pager_type);
	six_mts_pager_type = -1;
}

static void
six_mts_pager_sysinit(void *arg __unused)
{
	if (six_mts_pager_register() != 0)
		printf("six_mts_pager: no free dynamic pager slot; "
		    "MTS pager disabled\n");
}

/*
 * Register strictly after vm_pager_init().  vm_pager_init() runs inside
 * vm_mem_init() at SI_SUB_VM / SI_ORDER_FIRST (vm_init.c:101, :160) and is what
 * initialises pagertab_lock (vm_pager.c:178).  SI_SUB_KMEM (0x1800000) is a
 * whole subsystem later than SI_SUB_VM (0x1000000), so the lock and the static
 * pagertab[OBJT_SWAP] = &swappagerops entry are both fully in place.  (An
 * equally valid choice would be SI_SUB_VM / SI_ORDER_ANY, which also sorts
 * strictly after SI_ORDER_FIRST.)
 */
SYSINIT(six_mts_pager, SI_SUB_KMEM, SI_ORDER_ANY, six_mts_pager_sysinit, NULL);
