/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * SIX Memory-Tiering Subsystem (MTS) pager -- Phase 3: tier placement.
 *
 * A tier is a NUMA memory domain.  This is the only tier model FreeBSD 15
 * supports without new infrastructure (see the charter under-specification
 * note in the design): struct swdevt has no priority field and there is no
 * CXL / far-memory / compressed tier abstraction in tree.  Placement is
 * expressed through the object's NUMA policy: pgo_alloc points
 * object->domain.dr_policy (vm/vm_object.h:103, a domainset_ref -- NOT a SIX
 * domain) at a DOMAINSET_POLICY_PREFER set naming the tier's NUMA domain, so
 * every page the swap pager allocates for the object prefers that domain.
 * Object policy takes precedence over thread policy at vm_domainset.c:262-271,
 * and a pager setting object->domain.dr_policy is precedented by the vnode
 * pager (vnode_pager.c:280).
 *
 * The tier-selection core (six_mts_tier_for) and the placement
 * (six_mts_tier_place) are compiled into the host harness too, against a
 * modelled multi-domain host and a fake domainset that records ds_policy and
 * ds_prefer, so P3a / P3-N1 / P3-N2 exercise the real code.  Only the sysctl
 * override plumbing is kernel only.
 */

#ifdef SIX_MTS_HOST_HARNESS
#include "six-mts-pager-harness.h"
#else /* !SIX_MTS_HOST_HARNESS */
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/sysctl.h>
#include <sys/domainset.h>

#include <vm/vm.h>
#include <vm/vm_param.h>
#include <vm/vm_object.h>

#include <security/mac_six/six_domain.h>
#endif /* SIX_MTS_HOST_HARNESS */

#include <vm/six_mts_pager.h>

/*
 * six_mts_tier_for()
 *
 * Choose the NUMA tier (domain id in [0, ndomains)) for a SIX domain.  The
 * policy is deliberately simple and declared as an inference, not a charter
 * requirement: spread domains across the available NUMA nodes by identity, so
 * distinct SIX domains land on distinct tiers where the hardware allows it.
 *
 * Returning a constant 0 regardless of the argument is the P3-N2 negative
 * control (it collapses every domain onto tier 0, so the tier-1 case of P3a
 * fails).
 */
int
six_mts_tier_for(struct six_domain *domain, int ndomains)
{

	if (domain == NULL || ndomains <= 1)
		return (0);
	return ((int)(six_domain_id(domain) % (uint64_t)ndomains));
}

#ifndef SIX_MTS_HOST_HARNESS

SYSCTL_DECL(_vm_six_mts);

/*
 * Runtime override of the default tier NUMA policy, driven exactly as the
 * vnode pager drives vnode_domainset (vnode_pager.c:124-126).
 */
static struct domainset *six_mts_tier_domainset = NULL;

SYSCTL_PROC(_vm_six_mts, OID_AUTO, tier_domainset,
    CTLTYPE_STRING | CTLFLAG_MPSAFE | CTLFLAG_RW, &six_mts_tier_domainset, 0,
    sysctl_handle_domainset, "A", "Default MTS tier NUMA policy");

static struct domainset *
six_mts_tier_override(void)
{

	return (six_mts_tier_domainset);
}

#else /* SIX_MTS_HOST_HARNESS */

static struct domainset *
six_mts_tier_override(void)
{

	return (NULL);
}

#endif /* !SIX_MTS_HOST_HARNESS */

/*
 * six_mts_tier_place()
 *
 * Point object->domain.dr_policy at a DOMAINSET_POLICY_PREFER set naming the
 * tier's NUMA domain.  Called from pgo_alloc before the object is published,
 * so the assignment is unlocked, exactly as vnode_pager_alloc sets
 * object->domain.dr_policy at vnode_pager.c:280.
 *
 * An operator override wins when set.  Otherwise a PREFER set is built for the
 * tier; domainset_create() canonicalises it and, on a host where the tier's
 * domain is empty, drops ds_prefer to -1 (kern_cpuset.c:554), which is the
 * single-NUMA degradation the design flags.  Failing to set dr_policy at all
 * is the P3-N1 negative control.
 */
void
six_mts_tier_place(vm_object_t object, int tier)
{
	struct domainset key;
	struct domainset *ds, *override;

	override = six_mts_tier_override();
	if (override != NULL) {
		object->domain.dr_policy = override;
		return;
	}
	if (tier < 0 || tier >= vm_ndomains)
		return;
	memset(&key, 0, sizeof(key));
	DOMAINSET_ZERO(&key.ds_mask);
	DOMAINSET_SET(tier, &key.ds_mask);
	key.ds_policy = DOMAINSET_POLICY_PREFER;
	key.ds_prefer = tier;
	ds = domainset_create(&key);
	if (ds != NULL)
		object->domain.dr_policy = ds;
}
