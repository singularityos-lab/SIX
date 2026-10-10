/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <sys/param.h>
#include <sys/errno.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/refcount.h>
#include <sys/sx.h>
#include <sys/systm.h>
#include <sys/ucred.h>

#include <security/mac_six/six_domain.h>
#include <six/six_portal.h>
#include <six/six_wait.h>

static MALLOC_DEFINE(M_SIX_PORTAL, "six_portal", "SIX portal sessions");

struct six_portal_session {
	u_int		sps_refs;
	struct sx	sps_lock;
	struct mac_six_subject_token sps_subject;
	struct six_grant_set *sps_grant_set;
	uint64_t	sps_table_id;
	uint64_t	sps_task_generation;
	struct six_portal_context sps_context;
	bool		sps_locked;
	bool		sps_revoked;
};

static int
six_portal_broker_check(struct six_portal_session *session,
    const struct ucred *cred, uint64_t table_id, uint64_t task_generation)
{
	const struct mac_six_subject_token *subject;

	if (cred == NULL || table_id != session->sps_table_id ||
	    task_generation != session->sps_task_generation)
		return (ENOTCAPABLE);
	subject = &session->sps_subject;
	return (mac_six_cred_verify(cred, session->sps_grant_set,
	    subject->mst_principal_id, subject->mst_domain_id,
	    subject->mst_domain_generation, subject->mst_policy_epoch,
	    subject->mst_personality, subject->mst_confinement_flags));
}

int
six_portal_session_create(const struct six_domain_controller *controller,
    const struct ucred *broker_cred, uint64_t table_id,
    uint64_t task_generation, uint64_t seat, uint64_t session_id,
    struct six_portal_session **sessionp)
{
	struct six_portal_session *session;
	struct six_domain_effect effect;
	int error;

	if (sessionp == NULL)
		return (EINVAL);
	*sessionp = NULL;
	if (controller == NULL || broker_cred == NULL || table_id == 0 ||
	    task_generation == 0 || seat == 0 || session_id == 0)
		return (EINVAL);
	error = six_domain_controller_check(controller,
	    SIX_DOMAIN_RIGHT_POLICY_EPOCH);
	if (error != 0)
		return (error);
	error = six_domain_effect_enter(controller->sdc_domain,
	    six_domain_generation(controller->sdc_domain),
	    six_domain_policy_epoch(controller->sdc_domain), &effect);
	if (error != 0)
		return (error);
	session = malloc(sizeof(*session), M_SIX_PORTAL, M_WAITOK | M_ZERO);
	error = mac_six_subject_acquire(broker_cred, &session->sps_subject,
	    &session->sps_grant_set);
	if (error != 0) {
		free(session, M_SIX_PORTAL);
		six_domain_effect_exit(&effect);
		return (error);
	}
	refcount_init(&session->sps_refs, 1);
	sx_init(&session->sps_lock, "six portal session");
	session->sps_table_id = table_id;
	session->sps_task_generation = task_generation;
	session->sps_context.spc_seat = seat;
	session->sps_context.spc_session = session_id;
	session->sps_context.spc_generation = 1;
	/* The trusted UI must announce a live focus before showing a prompt. */
	session->sps_locked = true;
	*sessionp = session;
	six_domain_effect_exit(&effect);
	return (0);
}

int
six_portal_session_requester_check(struct six_portal_session *session,
    const struct ucred *cred)
{
	struct mac_six_subject_token subject;
	int error;

	error = mac_six_subject_token(cred, &subject);
	if (error != 0)
		return (error);
	if (subject.mst_principal_id != session->sps_subject.mst_principal_id)
		return (ENOTCAPABLE);
	return (0);
}

void
six_portal_session_hold(struct six_portal_session *session)
{

	refcount_acquire(&session->sps_refs);
}

void
six_portal_session_drop(struct six_portal_session *session)
{

	if (!refcount_release(&session->sps_refs))
		return;
	sx_destroy(&session->sps_lock);
	mac_six_grant_set_drop(session->sps_grant_set);
	free(session, M_SIX_PORTAL);
}

void
six_portal_session_revoke(struct six_portal_session *session)
{

	sx_xlock(&session->sps_lock);
	session->sps_revoked = true;
	session->sps_locked = true;
	sx_xunlock(&session->sps_lock);
	six_wait_notify(session);
}

struct six_grant_set *
six_portal_session_grant_set(struct six_portal_session *session)
{

	return (session->sps_grant_set);
}

int
six_portal_session_update(struct six_portal_session *session,
    const struct ucred *cred, uint64_t table_id, uint64_t task_generation,
    uint64_t focus, bool locked)
{
	struct mac_six_effect_guard effect;
	int error;

	if (!locked && focus == 0)
		return (EINVAL);
	error = six_portal_broker_check(session, cred, table_id,
	    task_generation);
	if (error != 0)
		return (error);
	error = mac_six_effect_guard_enter(session->sps_grant_set,
	    session->sps_subject.mst_domain_generation,
	    session->sps_subject.mst_policy_epoch, &effect);
	if (error != 0)
		return (error);
	sx_xlock(&session->sps_lock);
	if (session->sps_revoked)
		error = ECANCELED;
	else if (session->sps_context.spc_generation == UINT64_MAX) {
		session->sps_revoked = true;
		session->sps_locked = true;
		error = EOVERFLOW;
	} else {
		session->sps_context.spc_generation++;
		session->sps_context.spc_focus = locked ? 0 : focus;
		session->sps_locked = locked;
	}
	sx_xunlock(&session->sps_lock);
	six_wait_notify(session);
	mac_six_effect_guard_exit(&effect);
	return (error);
}

int
six_portal_session_enter(struct six_portal_session *session,
    const struct six_portal_context *context, struct six_portal_guard *guard)
{
	int error;

	memset(guard, 0, sizeof(*guard));
	if (session == NULL)
		return (ENOTCAPABLE);
	error = mac_six_effect_guard_enter(session->sps_grant_set,
	    session->sps_subject.mst_domain_generation,
	    session->sps_subject.mst_policy_epoch, &guard->spg_effect);
	if (error != 0)
		return (error);
	sx_slock(&session->sps_lock);
	if (session->sps_revoked || session->sps_locked)
		error = ECANCELED;
	else if (context != NULL &&
	    (context->spc_seat != session->sps_context.spc_seat ||
	    context->spc_session != session->sps_context.spc_session ||
	    context->spc_focus != session->sps_context.spc_focus ||
	    context->spc_generation != session->sps_context.spc_generation))
		error = ESTALE;
	if (error != 0) {
		sx_sunlock(&session->sps_lock);
		mac_six_effect_guard_exit(&guard->spg_effect);
		return (error);
	}
	six_portal_session_hold(session);
	guard->spg_session = session;
	return (0);
}

int
six_portal_broker_enter(struct six_portal_session *session,
    const struct ucred *cred, uint64_t table_id, uint64_t task_generation,
    const struct six_portal_context *context, struct six_portal_guard *guard)
{
	int error;

	memset(guard, 0, sizeof(*guard));
	if (session == NULL || context == NULL)
		return (ENOTCAPABLE);
	error = six_portal_broker_check(session, cred, table_id,
	    task_generation);
	if (error != 0)
		return (error);
	return (six_portal_session_enter(session, context, guard));
}

void
six_portal_session_exit(struct six_portal_guard *guard)
{
	struct six_portal_session *session;

	session = guard->spg_session;
	if (session == NULL)
		return;
	guard->spg_session = NULL;
	sx_sunlock(&session->sps_lock);
	mac_six_effect_guard_exit(&guard->spg_effect);
	six_portal_session_drop(session);
}

int
six_portal_session_snapshot(struct six_portal_session *session,
    struct six_portal_context *context)
{
	struct six_portal_guard guard;
	int error;

	error = six_portal_session_enter(session, NULL, &guard);
	if (error != 0)
		return (error);
	*context = session->sps_context;
	six_portal_session_exit(&guard);
	return (0);
}
