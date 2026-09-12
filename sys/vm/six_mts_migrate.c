/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * SIX Memory-Tiering Subsystem (MTS) pager -- Phase 4: page migration.
 *
 * FreeBSD 15 has no page-migration primitive: sys/vm defines neither
 * vm_page_migrate nor vm_page_relocate.  The only in-tree relocation is inside
 * vm_page_reclaim_run() (vm_page.c:2974), which moves a page's contents to a
 * fresh physical page under exclusive busy: it drops every mapping with
 * vm_page_try_remove_all(), copies with pmap_copy_page(), and swaps the new
 * page in for (object, pindex) with vm_page_replace() while holding the object
 * write lock.  This file reuses that exact mechanism to move a page between
 * NUMA tiers, allocating the destination on the target domain with
 * vm_page_alloc_noobj_domain().  It is the highest-risk part of the design and
 * is deliberately NOT certified by the host harness alone; the harness models
 * this race, it does not reproduce the kernel's.
 *
 * The (object, pindex) mapping and the page contents are preserved, so the
 * object's MEMORY charge is invariant across a migration: nothing here touches
 * six_mts_charge()/six_mts_uncharge().
 */

#ifdef SIX_MTS_HOST_HARNESS
/*
 * Host harness build.  The harness models the vm_page primitives this file
 * calls -- the exclusive busy, the domain allocator, the unmap, the copy and
 * the radix replace -- and each modelled primitive enforces the ordering
 * contract this file depends on, so the SAME source is executed and mutated by
 * the P4 proving controls.  The harness does NOT reproduce the kernel's real
 * concurrent busy/pmap/replace race; that stays a boot-time obligation.
 */
#include "six-mts-pager-harness.h"
#else /* !SIX_MTS_HOST_HARNESS */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/rwlock.h>

#include <vm/vm.h>
#include <vm/vm_param.h>
#include <vm/vm_object.h>
#include <vm/vm_page.h>
#include <vm/vm_pager.h>
#include <vm/pmap.h>

#include <security/mac_six/six_domain.h>
#endif /* SIX_MTS_HOST_HARNESS */

#include <vm/six_mts_pager.h>

/*
 * six_mts_migrate_page()
 *
 * Move the resident page m of object to NUMA tier, preserving its contents and
 * its (object, m->pindex) mapping.  The object write lock must be held on
 * entry and is still held on return.  Returns 0 on success, or EBUSY / ENOMEM
 * if the page could not be exclusively acquired, could not be fully unmapped,
 * or no destination page was available on the tier.
 *
 * The order of operations is load-bearing and is the target of the phase-4
 * negative controls:
 *   - the exclusive busy is acquired BEFORE anything reads or copies the page
 *     (P4-N1 removes it, exposing the copy/replace to a concurrent fault);
 *   - all mappings are dropped BEFORE the copy (P4-N2 skips it, leaving a
 *     stale PTE through which a reader sees the old page);
 *   - the copy completes BEFORE the new page is published in the radix (P4-N3
 *     swaps the two, so a reader sees uninitialised content).
 */
int
six_mts_migrate_page(vm_object_t object, vm_page_t m, int tier)
{
	vm_page_t m_new;
	int req;

	VM_OBJECT_ASSERT_WLOCKED(object);
	KASSERT(m->object == object,
	    ("six mts: page %p not in object %p", m, object));
	KASSERT(tier >= 0 && tier < vm_ndomains,
	    ("six mts: tier %d out of range", tier));

	/*
	 * Take exclusive ownership of the page.  Until this succeeds no reader
	 * or writer of the page can be excluded, so every step below depends on
	 * it.  A busy page belongs to another operation: report EBUSY rather
	 * than block, so a caller iterating an object makes progress elsewhere.
	 */
	if (vm_page_tryxbusy(m) == 0)
		return (EBUSY);

	/* Nothing to do if the page already lives on the target tier. */
	if (vm_page_domain(m) == tier) {
		vm_page_xunbusy(m);
		return (0);
	}

	req = VM_ALLOC_NORMAL;
	if ((m->flags & PG_NODUMP) != 0)
		req |= VM_ALLOC_NODUMP;
	m_new = vm_page_alloc_noobj_domain(tier, req);
	if (m_new == NULL) {
		vm_page_xunbusy(m);
		return (ENOMEM);
	}

	/*
	 * Drop every mapping of the old page and pick up any wiring that a
	 * concurrent pmap lookup may have installed.  A wired page cannot be
	 * relocated: undo and report EBUSY.
	 */
	if (object->ref_count != 0 && !vm_page_try_remove_all(m)) {
		vm_page_xunbusy(m);
		vm_page_free(m_new);
		return (EBUSY);
	}

	/*
	 * Copy the contents into the destination BEFORE it becomes reachable
	 * through the object's radix, mirroring vm_page_reclaim_run()
	 * (vm_page.c:3086-3096).
	 */
	m_new->a.flags = m->a.flags & ~PGA_QUEUE_STATE_MASK;
	m_new->oflags = 0;
	pmap_copy_page(m, m_new);
	m_new->valid = m->valid;
	m_new->dirty = m->dirty;
	m->flags &= ~PG_ZERO;
	vm_page_dequeue(m);

	/*
	 * Publish the destination in place of the old page.  vm_page_replace()
	 * requires m_new exclusively busied (it is, from the noobj allocation),
	 * swaps it into (object, m->pindex), and frees the old page.
	 */
	vm_page_replace(m_new, object, m->pindex, m);

	/*
	 * The replacement must be requeued before the object lock is dropped,
	 * then released so a waiting fault can map it.
	 */
	vm_page_deactivate(m_new);
	vm_page_xunbusy(m_new);
	return (0);
}

/*
 * six_mts_migrate_object()
 *
 * Migrate every resident page of an MTS object toward tier.  Pages are located
 * by pindex with vm_page_lookup() rather than by walking object->memq, because
 * vm_page_replace() rewrites the resident-page structures underneath an memq
 * walk.  Pages that are busy or wired are left where they are; the count of
 * successfully migrated pages is returned.
 */
int
six_mts_migrate_object(vm_object_t object, int tier)
{
	vm_page_t m;
	vm_pindex_t pindex;
	int migrated;

	VM_OBJECT_ASSERT_WLOCKED(object);
	KASSERT((object->flags & OBJ_SIX_MTS) != 0,
	    ("six mts: migrate on non-MTS object %p", object));

	if (tier < 0 || tier >= vm_ndomains)
		return (0);

	migrated = 0;
	for (pindex = 0; pindex < object->size; pindex++) {
		m = vm_page_lookup(object, pindex);
		if (m == NULL)
			continue;
		if (vm_page_domain(m) == tier)
			continue;
		if (six_mts_migrate_page(object, m, tier) == 0)
			migrated++;
	}
	return (migrated);
}
