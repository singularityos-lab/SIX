/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * SIX Memory-Tiering Subsystem (MTS) pager.
 *
 * Phase 0: dynamic pager-type registration and vm_object lifecycle.
 * Phase 1: per-object domain binding and MEMORY charge accounting.
 * Phase 2: advisory admission plus atomic pre-publication reservation.
 * Phase 3: NUMA tier placement (sys/vm/six_mts_tier.c).
 */

#ifndef _VM_SIX_MTS_PAGER_H_
#define	_VM_SIX_MTS_PAGER_H_

#ifdef SIX_MTS_HOST_HARNESS
/*
 * Host test harness build.  The harness supplies the kernel primitives the
 * accounting core depends on (struct mtx, malloc, the vm_object/vm_page model,
 * vm_pager_has_page, swap_pager_freespace) and the modelled domain-charge API,
 * so that the real accounting functions in six_mts_pager.c can be executed and
 * raced host side.  See tools/six/mts/six-mts-pager-harness.h.
 */
#include "six-mts-pager-harness.h"
#else /* !SIX_MTS_HOST_HARNESS */
#ifdef _KERNEL

#include <sys/queue.h>
#include <sys/lock.h>
#include <sys/mutex.h>

#include <vm/vm.h>
#include <vm/vm_object.h>

#include <security/mac_six/six_domain.h>

#endif /* _KERNEL */
#endif /* SIX_MTS_HOST_HARNESS */

/*
 * OBJ_SIX_MTS marks a vm_object owned by the MTS pager.  It aliases
 * OBJ_PAGERPRIV1 (vm/vm_object.h:201), exactly as tmpfs aliases the same bit
 * for OBJ_TMPFS (fs/tmpfs/tmpfs.h:46).  The bit is only interpreted by the
 * owning pager, and a single object is never both a tmpfs object and an MTS
 * object.  Generic VM and swap paths must also check the dynamic pager type
 * with six_mts_is_object() before interpreting the private state.
 */
#define	OBJ_SIX_MTS	OBJ_PAGERPRIV1

/* Cheap corruption / wrong-type guard for the lifecycle asserts. */
#define	SIX_MTS_SOFTC_MAGIC	0x736d7473u	/* "smts" */
#define	SIX_MTS_SOFTC_MANAGED	0x00000001u
#define	SIX_MTS_SOFTC_NONTIER	0x00000002u

/* Drain sentinel for six_mts_uncharge(): release every outstanding charge. */
#define	SIX_MTS_UNCHARGE_ALL	((u_int)~0U)

/*
 * MEMORY reservation for one page, its list node and one live radix node.
 * Published charges are fungible.  Pending charges retain their publication
 * effect until the insertion callback and cannot be removed as resident pages.
 */
struct six_mts_charge_node {
	SLIST_ENTRY(six_mts_charge_node) scn_link;
	struct six_domain_charge	*scn_charge;
	struct six_domain_effect scn_effect;
};

SLIST_HEAD(six_mts_charge_list, six_mts_charge_node);

/*
 * Per-object MTS private state, stored in object->un_pager.swp.swp_priv, the
 * pager-private slot every swap-derived dynamic pager uses (tmpfs at
 * fs/tmpfs/tmpfs_subr.c:666, POSIX shm at kern/uipc_shm.c:956).
 *
 * sm_domain is supplied explicitly by native memory and vmspace COW paths, or
 * resolved once in pgo_alloc for legacy callers, and held for the object's
 * life.  It is never resolved per fault.  sm_lock guards the accounting fields
 * and charge list; it is the pager's own lock and the subject of the R1-R6
 * race/mutation/coverage suite.
 */
struct six_mts_softc {
	uint32_t	sm_magic;	/* SIX_MTS_SOFTC_MAGIC */
	uint32_t	sm_flags;	/* SIX_MTS_SOFTC_* */
	vm_object_t	sm_object;	/* owning object (back pointer) */
	vm_pindex_t	sm_size;	/* object size in pages at pgo_alloc */
	int		sm_tier;	/* NUMA tier (domain id) or -1 */
	struct mtx	sm_lock;	/* guards counters and both charge lists */
	struct six_domain *sm_domain;	/* bound domain, held; NULL = no charge */
	uint64_t	sm_generation;	/* domain generation at bind time */
	uint64_t	sm_charged;	/* resident-page bytes, excluding metadata */
	u_int		sm_reserved;	/* admitted pages not yet published */
	u_int		sm_transfer_out; /* removals already moved to a peer */
	struct six_mts_charge_list sm_charges; /* page and list-node charges */
	struct six_mts_charge_list sm_pending; /* unpublished reservations */
};

/*
 * Accounting core.  These functions carry the pager's own mtx_lock() calls and
 * are compiled both into the kernel and into the host harness.
 */
void	six_mts_charge(struct six_mts_softc *sc, u_int npages);
bool	six_mts_is_object(vm_object_t object);
void	six_mts_uncharge(struct six_mts_softc *sc, u_int npages);
uint64_t six_mts_page_charge_size(void);
uint64_t six_mts_charged(struct six_mts_softc *sc);

void	six_mts_page_inserted(vm_object_t object, vm_page_t m);
void	six_mts_page_removed(vm_object_t object, vm_page_t m);
void	six_mts_freespace(vm_object_t object, vm_pindex_t start, vm_size_t size);
boolean_t six_mts_can_alloc_page(vm_object_t object, vm_pindex_t pindex);
void	six_mts_report_denial(const char *where, vm_object_t object, vm_pindex_t pindex);
boolean_t six_mts_page_reserve(vm_object_t object, vm_pindex_t pindex);
void	six_mts_page_abort(vm_object_t object, vm_pindex_t pindex);
bool	six_mts_object_compatible(vm_object_t, vm_object_t);
bool	six_mts_page_transfer(vm_object_t, vm_object_t);

/*
 * Phase 3: tier placement.  six_mts_tier_for() is the pure tier-selection core
 * (compiled host side too); six_mts_tier_place() applies the NUMA policy and is
 * kernel only.
 */
int	six_mts_tier_for(struct six_domain *domain, int ndomains);
void	six_mts_tier_place(vm_object_t object, int tier);

/*
 * Phase 4: page migration between NUMA tiers.  The ordering core is compiled
 * host side too (six_mts_migrate.c under SIX_MTS_HOST_HARNESS) so the proving
 * suite executes and mutates the real source; only the vm_page primitives it
 * calls are modelled there.
 */
int	six_mts_migrate_page(vm_object_t object, vm_page_t m, int tier);
int	six_mts_migrate_object(vm_object_t object, int tier);

/* Running total of bytes charged across every MTS object; drives the sysctl. */
extern volatile uint64_t six_mts_total_charged;

#ifndef SIX_MTS_HOST_HARNESS
#ifdef _KERNEL

/*
 * Non-const because vm_pager_alloc_dyn_type() rewrites the NULL entries in
 * place via FIX() (vm/vm_pager.c:414-437), as tmpfs_pager_ops is
 * (fs/tmpfs/tmpfs_subr.c:305).
 */
extern struct pagerops six_mts_pager_ops;

/* Dynamic pager type, or -1 before registration / after teardown. */
extern int six_mts_pager_type;

int	six_mts_pager_register(void);
void	six_mts_pager_unregister(void);
bool	six_mts_available(void);

/*
 * Phase 5 integration seam.  Managed callers fail closed until MTS bindings
 * survive COW shadow and collapse.
 */
vm_object_t six_mts_object_alloc(vm_ooffset_t size, struct ucred *cred);
vm_object_t six_mts_object_alloc_domain(vm_ooffset_t, struct six_domain *,
    uint64_t, uint32_t, struct ucred *);
vm_object_t six_mts_object_alloc_anon(vm_pindex_t, vm_object_t, struct ucred *,
    struct six_domain *, uint64_t);
struct six_domain *six_mts_object_domain(vm_object_t, uint64_t *, uint32_t *);

/*
 * Phase 4 integration seam: migrate every resident page of an MTS object to a
 * NUMA tier and re-home the object there (promote or demote, per the target
 * tier).  Takes the object write lock; returns the pages migrated, or -1 for a
 * non-MTS object.
 */
int	six_mts_object_migrate(vm_object_t object, int tier);

#endif /* _KERNEL */
#endif /* !SIX_MTS_HOST_HARNESS */

#endif /* !_VM_SIX_MTS_PAGER_H_ */
