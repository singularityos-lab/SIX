/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _SIX_VFS_H_
#define	_SIX_VFS_H_

#include <sys/types.h>
#include <security/mac_six/mac_six.h>
#include <security/mac_six/six_domain.h>

struct proc;
struct ucred;

struct cache_allocation {
	struct six_domain *ca_domain;
	struct six_domain *ca_owner;
	uint64_t ca_owner_generation;
	struct six_domain_effect ca_effect;
	struct mac_six_effect_guard ca_mac;
	struct six_domain_effect ca_owner_effect;
	struct mac_six_effect_guard ca_owner_mac;
};

/* Zero before bind; exit once after publication or failed construction. */
int	cache_allocation_bind(struct proc *, struct ucred *,
	    struct cache_allocation *);
void	cache_allocation_exit(struct cache_allocation *);
char	*cache_symlink_alloc_guarded(size_t, int, struct cache_allocation *);

#endif
