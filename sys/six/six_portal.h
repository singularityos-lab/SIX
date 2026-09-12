/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _SIX_SIX_PORTAL_H_
#define	_SIX_SIX_PORTAL_H_

#include <sys/types.h>
#include <security/mac_six/mac_six.h>

struct six_domain_controller;
struct six_portal_session;
struct ucred;

struct six_portal_context {
	uint64_t	spc_seat;
	uint64_t	spc_session;
	uint64_t	spc_focus;
	uint64_t	spc_generation;
};

struct six_portal_guard {
	struct six_portal_session *spg_session;
	struct mac_six_effect_guard spg_effect;
};

/* Callers retain a session reference until each operation returns. */
int	six_portal_session_create(const struct six_domain_controller *,
	    const struct ucred *, uint64_t, uint64_t, uint64_t, uint64_t,
	    struct six_portal_session **);
void	six_portal_session_hold(struct six_portal_session *);
void	six_portal_session_drop(struct six_portal_session *);
void	six_portal_session_revoke(struct six_portal_session *);
/* Borrowed for the lifetime of the caller's session reference. */
struct six_grant_set *six_portal_session_grant_set(struct six_portal_session *);
int	six_portal_session_update(struct six_portal_session *,
	    const struct ucred *, uint64_t, uint64_t, uint64_t, bool);
int	six_portal_session_snapshot(struct six_portal_session *,
	    struct six_portal_context *);
int	six_portal_session_requester_check(struct six_portal_session *,
	    const struct ucred *);
int	six_portal_session_enter(struct six_portal_session *,
	    const struct six_portal_context *, struct six_portal_guard *);
int	six_portal_broker_enter(struct six_portal_session *,
	    const struct ucred *, uint64_t, uint64_t,
	    const struct six_portal_context *, struct six_portal_guard *);
void	six_portal_session_exit(struct six_portal_guard *);

#endif /* !_SIX_SIX_PORTAL_H_ */
