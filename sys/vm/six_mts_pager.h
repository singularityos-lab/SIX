/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * SIX Memory-Tiering Subsystem (MTS) pager.
 *
 * Phase 0: dynamic pager-type registration and vm_object lifecycle only.
 * No memory charging is performed here; that is introduced in Phase 1.
 */

#ifndef _VM_SIX_MTS_PAGER_H_
#define	_VM_SIX_MTS_PAGER_H_

#ifdef _KERNEL

#include <vm/vm.h>
#include <vm/vm_object.h>

/*
 * OBJ_SIX_MTS marks a vm_object owned by the MTS pager.  It aliases
 * OBJ_PAGERPRIV1 (vm/vm_object.h:201), the first pager-private flag bit,
 * exactly as tmpfs aliases the same bit for OBJ_TMPFS (fs/tmpfs/tmpfs.h:46).
 * The bit is only ever interpreted by the pager that owns the object, and a
 * single object is never simultaneously a tmpfs object and an MTS object, so
 * sharing the numeric bit value between the two aliases is safe.
 */
#define	OBJ_SIX_MTS	OBJ_PAGERPRIV1

/*
 * Identifies the MTS softc reached through object->un_pager.swp.swp_priv.
 * Cheap corruption / wrong-type guard for the lifecycle asserts.
 */
#define	SIX_MTS_SOFTC_MAGIC	0x736d7473u	/* "smts" */

/*
 * Per-object MTS private state.  Stored in object->un_pager.swp.swp_priv,
 * the pager-private slot used by every swap-derived dynamic pager (tmpfs at
 * fs/tmpfs/tmpfs_subr.c:666, POSIX shm at kern/uipc_shm.c:956).
 *
 * Phase 0 carries no charge.  The domain binding and the memory charge land
 * in Phase 1 as additional fields here (a struct six_domain * bound once at
 * pgo_alloc and a struct six_domain_charge * released at pgo_dealloc); Phase 0
 * deliberately leaves that space unmodelled beyond the reserved sm_flags word.
 */
struct six_mts_softc {
	uint32_t	sm_magic;	/* SIX_MTS_SOFTC_MAGIC */
	uint32_t	sm_flags;	/* reserved for Phase 1+ */
	vm_object_t	sm_object;	/* owning object (back pointer) */
	vm_pindex_t	sm_size;	/* object size in pages at pgo_alloc */
};

/*
 * The ops table is non-const because vm_pager_alloc_dyn_type() rewrites the
 * NULL entries in place via its FIX() macro (vm/vm_pager.c:414-437), exactly
 * as tmpfs_pager_ops (fs/tmpfs/tmpfs_subr.c:305) is non-const for the same
 * reason.
 */
extern struct pagerops six_mts_pager_ops;

/*
 * Dynamic pager type claimed at registration, or -1 before registration /
 * after teardown.  Callers in later phases MUST check for -1 before creating
 * an MTS object.
 */
extern int six_mts_pager_type;

int	six_mts_pager_register(void);
void	six_mts_pager_unregister(void);

#endif /* _KERNEL */

#endif /* !_VM_SIX_MTS_PAGER_H_ */
