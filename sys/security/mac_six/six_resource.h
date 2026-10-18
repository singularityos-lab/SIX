/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _SECURITY_MAC_SIX_SIX_RESOURCE_H_
#define	_SECURITY_MAC_SIX_SIX_RESOURCE_H_

#include <sys/types.h>

#include <security/mac_six/mac_six.h>

enum six_resource_class {
	SIX_RESOURCE_FILE = 1,
	SIX_RESOURCE_STATE,
	SIX_RESOURCE_IPC,
	SIX_RESOURCE_NETWORK,
	SIX_RESOURCE_DEVICE,
	SIX_RESOURCE_DISPLAY,
	SIX_RESOURCE_SECRET,
	SIX_RESOURCE_PORTAL,
	SIX_RESOURCE_MEMORY,
};

#define	SIX_RESOURCE_KEY_SEALED		0x00000001
#define	SIX_RESOURCE_KEY_TEMPORARY	0x00000002
#define	SIX_RESOURCE_KEY_DIRECTIONAL	0x00000004
#define	SIX_RESOURCE_KEY_FLAGS_ALL	(SIX_RESOURCE_KEY_SEALED | \
					 SIX_RESOURCE_KEY_TEMPORARY | \
					 SIX_RESOURCE_KEY_DIRECTIONAL)

/*
 * Keys contain stable kernel identities, never paths or userspace handles.
 * The meaning of scope and object is class-specific.  Generation prevents
 * inode, endpoint, device, or request identity reuse.
 */
struct six_resource_key {
	uint64_t	srk_scope;
	uint64_t	srk_object;
	uint64_t	srk_generation;
	uint32_t	srk_class;
	uint32_t	srk_flags;
};

struct six_resource_grant;
struct six_resource_tag;
struct six_domain;
struct ucred;

struct six_resource_guard {
	struct six_resource_tag *srg_tag;
	struct six_resource_grant *srg_grant;
	struct mac_six_effect_guard srg_domain_guard;
	uint64_t	srg_rights;
	bool		srg_active;
};

/* Unowned tags are for kernel device registration, not domain imports. */
int	six_resource_tag_alloc(const struct six_resource_key *,
	    struct six_resource_tag **);
int	six_resource_tag_alloc_domain(const struct six_resource_key *,
	    struct six_domain *, uint64_t, struct six_resource_tag **);
int	six_resource_tag_alloc_cache(const struct six_resource_key *,
	    struct six_domain *, uint64_t, struct six_resource_tag **);
int	six_resource_tag_alloc_cache_cred(const struct six_resource_key *,
	    const struct ucred *, struct six_resource_tag **);
void	six_resource_tag_hold(struct six_resource_tag *);
void	six_resource_tag_drop(struct six_resource_tag *);
int	six_resource_tag_key(struct six_resource_tag *,
	    struct six_resource_key *);
bool	six_resource_tag_revoked(struct six_resource_tag *);
void	six_resource_tag_revoke_begin(struct six_resource_tag *);
void	six_resource_tag_revoke_drain(struct six_resource_tag *);
void	six_resource_tag_revoke_mappings(struct six_resource_tag *);

int	six_resource_grant_alloc(struct six_resource_tag *,
	    struct six_resource_grant *, const struct ucred *, uint64_t,
	    struct six_resource_grant **);
int	six_resource_grant_alloc_domain(struct six_resource_tag *,
	    struct six_resource_grant *, const struct ucred *, uint64_t,
	    struct six_domain *, struct six_resource_grant **);
void	six_resource_grant_hold(struct six_resource_grant *);
void	six_resource_grant_drop(struct six_resource_grant *);
bool	six_resource_grant_revoked(struct six_resource_grant *);
void	six_resource_grant_revoke_begin(struct six_resource_grant *);
/* Close admissions and drain effects without releasing mapping backing. */
void	six_resource_grant_retire(struct six_resource_grant *);
void	six_resource_grant_revoke_drain(struct six_resource_grant *);
void	six_resource_grant_revoke_descendants(struct six_resource_grant *);
bool	six_resource_grant_descends(struct six_resource_grant *,
	    struct six_resource_grant *);
bool	six_resource_grant_has_tag(struct six_resource_grant *,
	    struct six_resource_tag *);
/* Protection ceiling only; the caller still needs a live mapping guard. */
int	six_resource_grant_map_protection(struct six_resource_grant *, int *);
void	six_resource_grant_revoke_mappings(struct six_resource_grant *);
void	six_resource_grant_set_revoke(struct six_grant_set *);

int	six_resource_guard_enter(struct six_resource_tag *,
	    struct six_resource_grant *, const struct ucred *, uint64_t,
	    struct six_resource_guard *);
int	six_resource_mapping_guard_enter(struct six_resource_grant *,
	    const struct ucred *, struct six_resource_guard *);
int	six_resource_guard_lookup(struct six_resource_tag *,
	    const struct ucred *, uint64_t, struct six_resource_guard *);
void	six_resource_guard_exit(struct six_resource_guard *);

#endif /* !_SECURITY_MAC_SIX_SIX_RESOURCE_H_ */
