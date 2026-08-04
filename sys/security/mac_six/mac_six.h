/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _SECURITY_MAC_SIX_MAC_SIX_H_
#define	_SECURITY_MAC_SIX_MAC_SIX_H_

#include <sys/types.h>

#define	MAC_SIX_CONTEXT_MANAGED		0x00000001
#define	MAC_SIX_CONTEXT_NATIVE		0x00000002
#define	MAC_SIX_CONTEXT_LAUNCH_ROOT	0x00000004
#define	MAC_SIX_CONTEXT_COMPAT		0x00000008
#define	MAC_SIX_CONTEXT_FLAGS_ALL	(MAC_SIX_CONTEXT_MANAGED | \
					 MAC_SIX_CONTEXT_NATIVE | \
					 MAC_SIX_CONTEXT_LAUNCH_ROOT | \
					 MAC_SIX_CONTEXT_COMPAT)

enum mac_six_grant_set_state {
	MAC_SIX_GRANT_SET_ACTIVE = 1,
	MAC_SIX_GRANT_SET_REVOKING,
	MAC_SIX_GRANT_SET_DEAD,
};

struct six_grant_set;
struct ucred;

struct mac_six_subject_token {
	uint64_t	mst_principal_id;
	uint64_t	mst_domain_id;
	uint64_t	mst_domain_generation;
	uint64_t	mst_policy_epoch;
	uint32_t	mst_personality;
	uint32_t	mst_confinement_flags;
};

struct mac_six_effect_guard {
	struct six_grant_set *meg_grant_set;
	bool		meg_active;
};

struct six_grant_set *mac_six_grant_set_alloc(uint64_t, uint64_t);
void	mac_six_grant_set_hold(struct six_grant_set *);
void	mac_six_grant_set_drop(struct six_grant_set *);
uint64_t mac_six_grant_set_domain_generation(struct six_grant_set *);
uint64_t mac_six_grant_set_policy_epoch(struct six_grant_set *);
int	mac_six_grant_set_advance_epoch(struct six_grant_set *, uint64_t);
int	mac_six_grant_set_revoke(struct six_grant_set *);
void	mac_six_grant_set_snapshot(struct six_grant_set *,
	    enum mac_six_grant_set_state *, u_int *);

/*
 * mac_six_cred_bind() holds a guard until context publication completes.
 * mac_six_cred_bind_guarded() requires a caller-owned guard that remains
 * active until the function returns.
 */
int	mac_six_cred_bind(struct ucred *, struct six_grant_set *, uint64_t,
	    uint64_t, uint64_t, uint64_t, uint32_t, uint32_t);
int	mac_six_cred_bind_guarded(struct ucred *, struct six_grant_set *,
	    uint64_t, uint64_t, uint64_t, uint64_t, uint32_t, uint32_t,
	    const struct mac_six_effect_guard *);
int	mac_six_cred_match(const struct ucred *, struct six_grant_set *,
	    uint64_t, uint64_t, uint64_t, uint64_t, uint32_t, uint32_t);
int	mac_six_cred_verify(const struct ucred *, struct six_grant_set *,
	    uint64_t, uint64_t, uint64_t, uint64_t, uint32_t, uint32_t);
int	mac_six_subject_token(const struct ucred *,
	    struct mac_six_subject_token *);
bool	mac_six_cred_managed(const struct ucred *);

int	mac_six_effect_guard_enter(struct six_grant_set *, uint64_t,
	    uint64_t, struct mac_six_effect_guard *);
void	mac_six_effect_guard_exit(struct mac_six_effect_guard *);

#ifdef SIX_DEVELOPMENT_NATIVE
int	mac_six_cred_clear_private(struct ucred *);
#endif

#endif /* !_SECURITY_MAC_SIX_MAC_SIX_H_ */
