/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include "opt_six.h"

#include <sys/param.h>
#include <sys/condvar.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/kernel.h>
#include <sys/kthread.h>
#include <sys/libkern.h>
#include <sys/lock.h>
#include <sys/mac.h>
#include <sys/malloc.h>
#include <sys/module.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/refcount.h>
#include <sys/six_abi.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/ucred.h>
#include <sys/unistd.h>

#include <machine/atomic.h>

#include <security/mac/mac_framework.h>
#include <security/mac/mac_internal.h>
#include <security/mac/mac_policy.h>
#include <security/mac_six/mac_six.h>

struct six_grant_set {
	u_int		mgs_refs;
	struct mtx	mgs_lock;
	struct cv	mgs_drain;
	uint64_t	mgs_domain_generation;
	uint64_t	mgs_policy_epoch;
	u_int		mgs_active_effects;
	enum mac_six_grant_set_state mgs_state;
};

struct mac_six_context {
	u_int		msc_refs;
	struct six_grant_set *msc_grant_set;
	uint64_t	msc_principal_id;
	uint64_t	msc_domain_id;
	uint64_t	msc_domain_generation;
	uint64_t	msc_policy_epoch;
	uint32_t	msc_personality;
	uint32_t	msc_confinement_flags;
};

struct mac_six_procdesc_tag {
	u_int		mpt_refs;
	struct mtx	mpt_lock;
	struct cv	mpt_drain;
	struct six_grant_set *mpt_grant_set;
	struct mac_six_subject_token mpt_target;
	u_int		mpt_active_effects;
	u_int		mpt_grant_refs;
	struct thread	*mpt_close_thread;
	bool		mpt_revoked;
	bool		mpt_close_active;
	bool		mpt_close_control;
	bool		mpt_close_pending;
};

struct mac_six_procdesc_grant {
	struct mac_six_procdesc_grant *mpg_parent;
	struct mac_six_procdesc_tag *mpg_tag;
	uint32_t	mpg_rights;
	u_int		mpg_active_effects;
	bool		mpg_registered;
	bool		mpg_revoked;
};

static MALLOC_DEFINE(M_MAC_SIX, "mac_six", "SIX security contexts");
static int mac_six_slot;

#ifdef SIX_DEVELOPMENT_NATIVE
static void mac_six_bind_test_pause(struct six_grant_set *);
#endif

#define	MAC_SIX_SLOT(label)	((struct mac_six_context *)mac_label_get( \
				    (label), mac_six_slot))
#define	MAC_SIX_SLOT_SET(label, context)	mac_label_set((label), \
				    mac_six_slot, (intptr_t)(context))

static struct mac_six_context *
mac_six_context_get(const struct ucred *cred)
{

	if (cred == NULL || cred->cr_label == NULL)
		return (NULL);
	return (MAC_SIX_SLOT(cred->cr_label));
}

bool
mac_six_cred_managed(const struct ucred *cred)
{

	return (cred != NULL &&
	    ((cred->cr_flags & CRED_FLAG_SIX_SHADOW) != 0 ||
	    mac_six_context_get(cred) != NULL));
}

bool
mac_six_cred_is_managed(const struct ucred *cred)
{

	return (mac_six_cred_managed(cred));
}

/*
 * A cookie proves that its holder received a kernel-issued reference rather
 * than fabricating the structure that carries it.  It is never exported.
 */
uint64_t
mac_six_random_cookie(void)
{
	uint64_t cookie;

	do {
		arc4random_buf(&cookie, sizeof(cookie));
	} while (cookie == 0);
	return (cookie);
}

struct six_grant_set *
mac_six_grant_set_alloc(uint64_t domain_generation, uint64_t policy_epoch)
{
	struct six_grant_set *grant_set;

	if (domain_generation == 0 || policy_epoch == 0)
		return (NULL);
	grant_set = malloc(sizeof(*grant_set), M_MAC_SIX, M_WAITOK | M_ZERO);
	refcount_init(&grant_set->mgs_refs, 1);
	mtx_init(&grant_set->mgs_lock, "SIX grant set", NULL, MTX_DEF);
	cv_init(&grant_set->mgs_drain, "SIX effect drain");
	grant_set->mgs_domain_generation = domain_generation;
	grant_set->mgs_policy_epoch = policy_epoch;
	grant_set->mgs_state = MAC_SIX_GRANT_SET_ACTIVE;
	return (grant_set);
}

void
mac_six_grant_set_hold(struct six_grant_set *grant_set)
{

	refcount_acquire(&grant_set->mgs_refs);
}

void
mac_six_grant_set_drop(struct six_grant_set *grant_set)
{

	if (!refcount_release(&grant_set->mgs_refs))
		return;
	KASSERT(grant_set->mgs_active_effects == 0,
	    ("destroying active SIX grant set"));
	cv_destroy(&grant_set->mgs_drain);
	mtx_destroy(&grant_set->mgs_lock);
	free(grant_set, M_MAC_SIX);
}

uint64_t
mac_six_grant_set_domain_generation(struct six_grant_set *grant_set)
{
	uint64_t generation;

	mtx_lock(&grant_set->mgs_lock);
	generation = grant_set->mgs_domain_generation;
	mtx_unlock(&grant_set->mgs_lock);
	return (generation);
}

uint64_t
mac_six_grant_set_policy_epoch(struct six_grant_set *grant_set)
{
	uint64_t policy_epoch;

	mtx_lock(&grant_set->mgs_lock);
	policy_epoch = grant_set->mgs_policy_epoch;
	mtx_unlock(&grant_set->mgs_lock);
	return (policy_epoch);
}

int
mac_six_grant_set_epoch_check(struct six_grant_set *grant_set,
    uint64_t policy_epoch)
{
	int error;

	mtx_lock(&grant_set->mgs_lock);
	if (grant_set->mgs_state != MAC_SIX_GRANT_SET_ACTIVE)
		error = ECANCELED;
	else if (grant_set->mgs_active_effects != 0)
		error = EBUSY;
	else if (policy_epoch <= grant_set->mgs_policy_epoch)
		error = ESTALE;
	else
		error = 0;
	mtx_unlock(&grant_set->mgs_lock);
	return (error);
}

int
mac_six_grant_set_advance_epoch(struct six_grant_set *grant_set,
    uint64_t policy_epoch)
{
	int error;

	mtx_lock(&grant_set->mgs_lock);
	if (grant_set->mgs_state != MAC_SIX_GRANT_SET_ACTIVE)
		error = ECANCELED;
	else if (grant_set->mgs_active_effects != 0)
		error = EBUSY;
	else if (policy_epoch <= grant_set->mgs_policy_epoch)
		error = ESTALE;
	else {
		grant_set->mgs_policy_epoch = policy_epoch;
		error = 0;
	}
	mtx_unlock(&grant_set->mgs_lock);
	return (error);
}

int
mac_six_grant_set_revoke(struct six_grant_set *grant_set)
{

	mtx_lock(&grant_set->mgs_lock);
	if (grant_set->mgs_state == MAC_SIX_GRANT_SET_DEAD) {
		mtx_unlock(&grant_set->mgs_lock);
		return (0);
	}
	grant_set->mgs_state = MAC_SIX_GRANT_SET_REVOKING;
	while (grant_set->mgs_active_effects != 0)
		cv_wait(&grant_set->mgs_drain, &grant_set->mgs_lock);
	grant_set->mgs_state = MAC_SIX_GRANT_SET_DEAD;
	cv_broadcast(&grant_set->mgs_drain);
	mtx_unlock(&grant_set->mgs_lock);
	return (0);
}

void
mac_six_grant_set_snapshot(struct six_grant_set *grant_set,
    enum mac_six_grant_set_state *state, u_int *active_effects)
{

	mtx_lock(&grant_set->mgs_lock);
	if (state != NULL)
		*state = grant_set->mgs_state;
	if (active_effects != NULL)
		*active_effects = grant_set->mgs_active_effects;
	mtx_unlock(&grant_set->mgs_lock);
}

static struct mac_six_context *
mac_six_context_alloc(struct six_grant_set *grant_set,
    uint64_t principal_id, uint64_t domain_id, uint64_t domain_generation,
    uint64_t policy_epoch, uint32_t personality, uint32_t confinement_flags)
{
	struct mac_six_context *context;

	context = malloc(sizeof(*context), M_MAC_SIX, M_WAITOK | M_ZERO);
	refcount_init(&context->msc_refs, 1);
	mac_six_grant_set_hold(grant_set);
	context->msc_grant_set = grant_set;
	context->msc_principal_id = principal_id;
	context->msc_domain_id = domain_id;
	context->msc_domain_generation = domain_generation;
	context->msc_policy_epoch = policy_epoch;
	context->msc_personality = personality;
	context->msc_confinement_flags = confinement_flags;
	return (context);
}

static void
mac_six_context_hold(struct mac_six_context *context)
{

	refcount_acquire(&context->msc_refs);
}

static void
mac_six_context_drop(struct mac_six_context *context)
{
	struct six_grant_set *grant_set;

	if (!refcount_release(&context->msc_refs))
		return;
	grant_set = context->msc_grant_set;
	context->msc_grant_set = NULL;
	free(context, M_MAC_SIX);
	mac_six_grant_set_drop(grant_set);
}

static int
mac_six_grant_set_check(struct six_grant_set *grant_set,
    uint64_t domain_generation, uint64_t policy_epoch)
{
	int error;

	mtx_lock(&grant_set->mgs_lock);
	if (grant_set->mgs_state != MAC_SIX_GRANT_SET_ACTIVE)
		error = ECANCELED;
	else if (grant_set->mgs_domain_generation != domain_generation ||
	    grant_set->mgs_policy_epoch != policy_epoch)
		error = ESTALE;
	else
		error = 0;
	mtx_unlock(&grant_set->mgs_lock);
	return (error);
}

static int
mac_six_effect_guard_check(const struct mac_six_effect_guard *guard,
    struct six_grant_set *grant_set, uint64_t domain_generation,
    uint64_t policy_epoch)
{
	int error;

	if (guard == NULL || !guard->meg_active ||
	    guard->meg_grant_set != grant_set)
		return (EAUTH);
	mtx_lock(&grant_set->mgs_lock);
	if (grant_set->mgs_state != MAC_SIX_GRANT_SET_ACTIVE &&
	    grant_set->mgs_state != MAC_SIX_GRANT_SET_REVOKING)
		error = ECANCELED;
	else if (grant_set->mgs_domain_generation != domain_generation ||
	    grant_set->mgs_policy_epoch != policy_epoch)
		error = ESTALE;
	else
		error = 0;
	mtx_unlock(&grant_set->mgs_lock);
	return (error);
}

static bool
mac_six_context_valid(uint32_t personality, uint32_t confinement_flags)
{
	uint32_t kind;

	if ((confinement_flags & MAC_SIX_CONTEXT_MANAGED) == 0 ||
	    (confinement_flags & ~MAC_SIX_CONTEXT_FLAGS_ALL) != 0)
		return (false);
	kind = confinement_flags &
	    (MAC_SIX_CONTEXT_NATIVE | MAC_SIX_CONTEXT_COMPAT);
	if (personality == SIX_PERSONALITY_NATIVE)
		return (kind == MAC_SIX_CONTEXT_NATIVE);
	if (personality == SIX_PERSONALITY_BSD ||
	    personality == SIX_PERSONALITY_LINUX)
		return (kind == MAC_SIX_CONTEXT_COMPAT &&
		    (confinement_flags & MAC_SIX_CONTEXT_LAUNCH_ROOT) == 0);
	return (false);
}

static int
mac_six_cred_bind_validate(struct ucred *cred,
    struct six_grant_set *grant_set,
    uint64_t principal_id, uint64_t domain_id, uint64_t domain_generation,
    uint64_t policy_epoch, uint32_t personality, uint32_t confinement_flags)
{
	bool private;

	if (cred == NULL || grant_set == NULL || cred->cr_label == NULL ||
	    principal_id == 0 || domain_id == 0 || domain_generation == 0 ||
	    policy_epoch == 0 ||
	    !mac_six_context_valid(personality, confinement_flags) ||
	    (cred->cr_flags & CRED_FLAG_SIX_SHADOW) == 0)
		return (EINVAL);
	mtx_lock(&cred->cr_mtx);
	private = cred->cr_ref == 1 && cred->cr_users == 0;
	mtx_unlock(&cred->cr_mtx);
	if (!private)
		return (EBUSY);
	return (0);
}

static int
mac_six_cred_bind_impl(struct ucred *cred,
    struct six_grant_set *grant_set,
    uint64_t principal_id, uint64_t domain_id, uint64_t domain_generation,
    uint64_t policy_epoch, uint32_t personality, uint32_t confinement_flags,
    const struct mac_six_effect_guard *guard)
{
	struct mac_six_context *context, *old_context;
	int error;

	error = mac_six_cred_bind_validate(cred, grant_set, principal_id,
	    domain_id, domain_generation, policy_epoch, personality,
	    confinement_flags);
	if (error != 0)
		return (error);
	error = mac_six_effect_guard_check(guard, grant_set,
	    domain_generation, policy_epoch);
	if (error != 0)
		return (error);
	context = mac_six_context_alloc(grant_set, principal_id, domain_id,
	    domain_generation, policy_epoch, personality, confinement_flags);
	old_context = MAC_SIX_SLOT(cred->cr_label);
	MAC_SIX_SLOT_SET(cred->cr_label, context);
	if (old_context != NULL)
		mac_six_context_drop(old_context);
	return (0);
}

int
mac_six_cred_bind(struct ucred *cred, struct six_grant_set *grant_set,
    uint64_t principal_id, uint64_t domain_id, uint64_t domain_generation,
    uint64_t policy_epoch, uint32_t personality, uint32_t confinement_flags)
{
	struct mac_six_effect_guard guard;
	int error;

	error = mac_six_cred_bind_validate(cred, grant_set, principal_id,
	    domain_id, domain_generation, policy_epoch, personality,
	    confinement_flags);
	if (error != 0)
		return (error);
	error = mac_six_effect_guard_enter(grant_set, domain_generation,
	    policy_epoch, &guard);
	if (error != 0)
		return (error);
#ifdef SIX_DEVELOPMENT_NATIVE
	mac_six_bind_test_pause(grant_set);
#endif
	error = mac_six_cred_bind_impl(cred, grant_set, principal_id,
	    domain_id, domain_generation, policy_epoch, personality,
	    confinement_flags, &guard);
	mac_six_effect_guard_exit(&guard);
	return (error);
}

int
mac_six_cred_bind_guarded(struct ucred *cred,
    struct six_grant_set *grant_set,
    uint64_t principal_id, uint64_t domain_id, uint64_t domain_generation,
    uint64_t policy_epoch, uint32_t personality, uint32_t confinement_flags,
    const struct mac_six_effect_guard *guard)
{

	return (mac_six_cred_bind_impl(cred, grant_set, principal_id,
	    domain_id, domain_generation, policy_epoch, personality,
	    confinement_flags, guard));
}

#ifdef SIX_DEVELOPMENT_NATIVE
int
mac_six_cred_clear_private(struct ucred *cred)
{
	struct mac_six_context *context;
	bool private;

	if (cred == NULL || cred->cr_label == NULL ||
	    (cred->cr_flags & CRED_FLAG_SIX_SHADOW) == 0)
		return (EINVAL);
	mtx_lock(&cred->cr_mtx);
	private = cred->cr_ref == 1 && cred->cr_users == 0;
	mtx_unlock(&cred->cr_mtx);
	if (!private)
		return (EBUSY);
	context = MAC_SIX_SLOT(cred->cr_label);
	MAC_SIX_SLOT_SET(cred->cr_label, NULL);
	if (context != NULL)
		mac_six_context_drop(context);
	return (0);
}
#endif

int
mac_six_cred_match(const struct ucred *cred,
    struct six_grant_set *grant_set, uint64_t principal_id,
    uint64_t domain_id, uint64_t domain_generation, uint64_t policy_epoch,
    uint32_t personality, uint32_t confinement_flags)
{
	struct mac_six_context *context;

	if (cred == NULL || (cred->cr_flags & CRED_FLAG_SIX_SHADOW) == 0)
		return (EAUTH);
	context = mac_six_context_get(cred);
	if (context == NULL || grant_set == NULL)
		return (EAUTH);
	if (context->msc_grant_set != grant_set ||
	    context->msc_principal_id != principal_id ||
	    context->msc_domain_id != domain_id ||
	    context->msc_domain_generation != domain_generation ||
	    context->msc_policy_epoch != policy_epoch ||
	    context->msc_personality != personality ||
	    context->msc_confinement_flags != confinement_flags)
		return (EAUTH);
	return (0);
}

int
mac_six_cred_verify(const struct ucred *cred,
    struct six_grant_set *grant_set, uint64_t principal_id,
    uint64_t domain_id, uint64_t domain_generation, uint64_t policy_epoch,
    uint32_t personality, uint32_t confinement_flags)
{
	int error;

	error = mac_six_cred_match(cred, grant_set, principal_id, domain_id,
	    domain_generation, policy_epoch, personality, confinement_flags);
	if (error != 0)
		return (error);
	return (mac_six_grant_set_check(grant_set, domain_generation,
	    policy_epoch));
}

int
mac_six_subject_token(const struct ucred *cred,
    struct mac_six_subject_token *token)
{
	struct mac_six_context *context;
	int error;

	if (token == NULL)
		return (EINVAL);
	memset(token, 0, sizeof(*token));
	if (cred == NULL || (cred->cr_flags & CRED_FLAG_SIX_SHADOW) == 0)
		return (EAUTH);
	context = mac_six_context_get(cred);
	if (context == NULL)
		return (EAUTH);
	error = mac_six_grant_set_check(context->msc_grant_set,
	    context->msc_domain_generation, context->msc_policy_epoch);
	if (error != 0)
		return (error);
	token->mst_principal_id = context->msc_principal_id;
	token->mst_domain_id = context->msc_domain_id;
	token->mst_domain_generation = context->msc_domain_generation;
	token->mst_policy_epoch = context->msc_policy_epoch;
	token->mst_personality = context->msc_personality;
	token->mst_confinement_flags = context->msc_confinement_flags;
	return (0);
}

int
mac_six_process_check(const struct ucred *subject, const struct ucred *target)
{
	struct mac_six_subject_token subject_token, target_token;
	bool subject_managed, target_managed;

	subject_managed = mac_six_cred_managed(subject);
	target_managed = mac_six_cred_managed(target);
	if (!subject_managed && !target_managed)
		return (0);
	if (!subject_managed || !target_managed)
		return (ESRCH);
	if (mac_six_subject_token(subject, &subject_token) != 0 ||
	    mac_six_subject_token(target, &target_token) != 0)
		return (ESRCH);
	if (subject_token.mst_domain_id != target_token.mst_domain_id ||
	    subject_token.mst_domain_generation !=
	    target_token.mst_domain_generation)
		return (ESRCH);
	return (0);
}

int
mac_six_effect_guard_enter(struct six_grant_set *grant_set,
    uint64_t domain_generation, uint64_t policy_epoch,
    struct mac_six_effect_guard *guard)
{
	int error;

	if (grant_set == NULL || guard == NULL || domain_generation == 0 ||
	    policy_epoch == 0)
		return (EINVAL);
	memset(guard, 0, sizeof(*guard));
	mac_six_grant_set_hold(grant_set);
	mtx_lock(&grant_set->mgs_lock);
	if (grant_set->mgs_state != MAC_SIX_GRANT_SET_ACTIVE)
		error = ECANCELED;
	else if (grant_set->mgs_domain_generation != domain_generation ||
	    grant_set->mgs_policy_epoch != policy_epoch)
		error = ESTALE;
	else if (grant_set->mgs_active_effects == ~0U)
		error = EOVERFLOW;
	else {
		grant_set->mgs_active_effects++;
		guard->meg_grant_set = grant_set;
		guard->meg_active = true;
		error = 0;
	}
	mtx_unlock(&grant_set->mgs_lock);
	if (error != 0)
		mac_six_grant_set_drop(grant_set);
	return (error);
}

void
mac_six_effect_guard_exit(struct mac_six_effect_guard *guard)
{
	struct six_grant_set *grant_set;

	if (guard == NULL || !guard->meg_active)
		return;
	grant_set = guard->meg_grant_set;
	mtx_lock(&grant_set->mgs_lock);
	KASSERT(grant_set->mgs_active_effects != 0,
	    ("SIX effect guard underflow"));
	grant_set->mgs_active_effects--;
	if (grant_set->mgs_active_effects == 0)
		cv_broadcast(&grant_set->mgs_drain);
	mtx_unlock(&grant_set->mgs_lock);
	guard->meg_grant_set = NULL;
	guard->meg_active = false;
	mac_six_grant_set_drop(grant_set);
}

int
mac_six_procdesc_tag_alloc(const struct ucred *target,
    struct mac_six_procdesc_tag **tagp)
{
	struct mac_six_context *context;
	struct mac_six_procdesc_tag *tag;
	struct mac_six_subject_token token;
	int error;

	if (tagp == NULL)
		return (EINVAL);
	*tagp = NULL;
	error = mac_six_subject_token(target, &token);
	if (error != 0)
		return (error);
	context = mac_six_context_get(target);
	if (context == NULL)
		return (EAUTH);
	tag = malloc(sizeof(*tag), M_MAC_SIX, M_NOWAIT | M_ZERO);
	if (tag == NULL)
		return (ENOMEM);
	refcount_init(&tag->mpt_refs, 1);
	mtx_init(&tag->mpt_lock, "SIX procdesc", NULL, MTX_DEF);
	cv_init(&tag->mpt_drain, "SIX procdesc drain");
	mac_six_grant_set_hold(context->msc_grant_set);
	tag->mpt_grant_set = context->msc_grant_set;
	tag->mpt_target = token;
	*tagp = tag;
	return (0);
}

void
mac_six_procdesc_tag_hold(struct mac_six_procdesc_tag *tag)
{

	refcount_acquire(&tag->mpt_refs);
}

void
mac_six_procdesc_tag_drop(struct mac_six_procdesc_tag *tag)
{

	if (tag == NULL || !refcount_release(&tag->mpt_refs))
		return;
	KASSERT(tag->mpt_active_effects == 0 && tag->mpt_grant_refs == 0 &&
	    tag->mpt_close_thread == NULL && !tag->mpt_close_active &&
	    !tag->mpt_close_control && !tag->mpt_close_pending,
	    ("destroying live SIX procdesc tag"));
	mac_six_grant_set_drop(tag->mpt_grant_set);
	cv_destroy(&tag->mpt_drain);
	mtx_destroy(&tag->mpt_lock);
	free(tag, M_MAC_SIX);
}

static bool
mac_six_procdesc_rights_bounded(uint32_t rights)
{

	return ((rights & ~MAC_SIX_PROCDESC_RIGHTS_ALL) == 0);
}

int
mac_six_procdesc_grant_alloc(struct mac_six_procdesc_tag *tag,
    struct mac_six_procdesc_grant *parent, uint32_t rights,
    struct mac_six_procdesc_grant **grantp)
{
	struct mac_six_procdesc_grant *cursor;
	struct mac_six_procdesc_grant *grant;
	int error;

	if (tag == NULL || grantp == NULL ||
	    !mac_six_procdesc_rights_bounded(rights))
		return (EINVAL);
	grant = malloc(sizeof(*grant), M_MAC_SIX, M_NOWAIT | M_ZERO);
	if (grant == NULL)
		return (ENOMEM);
	mtx_lock(&tag->mpt_lock);
	error = tag->mpt_revoked ? ECANCELED : 0;
	if (error == 0 && (tag->mpt_close_thread != NULL ||
	    tag->mpt_close_active))
		error = ECANCELED;
	if (error == 0 && parent != NULL && !parent->mpg_registered)
		error = ECANCELED;
	for (cursor = parent; error == 0 && cursor != NULL;
	    cursor = cursor->mpg_parent) {
		if (cursor->mpg_tag != tag || cursor->mpg_revoked)
			error = ECANCELED;
		else if ((rights & ~cursor->mpg_rights) != 0)
			error = ENOTCAPABLE;
	}
	if (error == 0 && tag->mpt_grant_refs == ~0U)
		error = EOVERFLOW;
	if (error == 0) {
		tag->mpt_grant_refs++;
		tag->mpt_close_pending = false;
		grant->mpg_parent = parent;
		grant->mpg_tag = tag;
		grant->mpg_rights = rights;
		grant->mpg_registered = true;
		mac_six_procdesc_tag_hold(tag);
		*grantp = grant;
		error = 0;
	}
	mtx_unlock(&tag->mpt_lock);
	if (error != 0)
		free(grant, M_MAC_SIX);
	return (error);
}

void
mac_six_procdesc_grant_drop(struct mac_six_procdesc_grant *grant)
{
	struct mac_six_procdesc_tag *tag;

	if (grant == NULL)
		return;
	tag = grant->mpg_tag;
	mtx_lock(&tag->mpt_lock);
	KASSERT(!grant->mpg_registered && grant->mpg_active_effects == 0,
	    ("destroying live SIX procdesc grant"));
	mtx_unlock(&tag->mpt_lock);
	free(grant, M_MAC_SIX);
	mac_six_procdesc_tag_drop(tag);
}

int
mac_six_procdesc_grant_update_begin(
    struct mac_six_procdesc_grant *grant, uint32_t new_rights)
{
	struct mac_six_procdesc_tag *tag;
	int error;

	if (grant == NULL || !mac_six_procdesc_rights_bounded(new_rights))
		return (EINVAL);
	tag = grant->mpg_tag;
	mtx_lock(&tag->mpt_lock);
	if (tag->mpt_revoked || !grant->mpg_registered)
		error = ECANCELED;
	else if ((new_rights & ~grant->mpg_rights) != 0)
		error = EINVAL;
	else {
		grant->mpg_rights = new_rights;
		error = 0;
	}
	mtx_unlock(&tag->mpt_lock);
	return (error);
}

void
mac_six_procdesc_grant_unregister_begin(
    struct mac_six_procdesc_grant *grant, bool close_authorized)
{
	struct mac_six_procdesc_tag *tag;

	if (grant == NULL)
		return;
	tag = grant->mpg_tag;
	mtx_lock(&tag->mpt_lock);
	KASSERT(grant->mpg_registered && tag->mpt_grant_refs != 0,
	    ("unregistering stale SIX procdesc grant"));
	grant->mpg_registered = false;
	tag->mpt_grant_refs--;
	tag->mpt_close_pending = tag->mpt_grant_refs == 0 &&
	    close_authorized && !tag->mpt_revoked &&
	    (grant->mpg_rights & MAC_SIX_PROCDESC_CONTROL) != 0;
	mtx_unlock(&tag->mpt_lock);
}

void
mac_six_procdesc_grant_revoke_begin(
    struct mac_six_procdesc_grant *grant)
{
	struct mac_six_procdesc_tag *tag;

	if (grant == NULL)
		return;
	tag = grant->mpg_tag;
	mtx_lock(&tag->mpt_lock);
	KASSERT(grant->mpg_registered && tag->mpt_grant_refs != 0,
	    ("revoking stale SIX procdesc grant"));
	grant->mpg_registered = false;
	grant->mpg_revoked = true;
	tag->mpt_grant_refs--;
	tag->mpt_close_pending = false;
	mtx_unlock(&tag->mpt_lock);
}

void
mac_six_procdesc_grant_drain(struct mac_six_procdesc_grant *grant)
{
	struct mac_six_procdesc_tag *tag;

	if (grant == NULL)
		return;
	tag = grant->mpg_tag;
	mtx_lock(&tag->mpt_lock);
	while (grant->mpg_active_effects != 0)
		cv_wait(&tag->mpt_drain, &tag->mpt_lock);
	mtx_unlock(&tag->mpt_lock);
}

void
mac_six_procdesc_tag_revoke_begin(struct mac_six_procdesc_tag *tag)
{

	if (tag == NULL)
		return;
	mtx_lock(&tag->mpt_lock);
	tag->mpt_revoked = true;
	tag->mpt_close_pending = false;
	tag->mpt_close_thread = NULL;
	tag->mpt_close_control = false;
	mtx_unlock(&tag->mpt_lock);
}

void
mac_six_procdesc_tag_revoke_drain(struct mac_six_procdesc_tag *tag)
{

	if (tag == NULL)
		return;
	mtx_lock(&tag->mpt_lock);
	while (tag->mpt_active_effects != 0)
		cv_wait(&tag->mpt_drain, &tag->mpt_lock);
	mtx_unlock(&tag->mpt_lock);
}

int
mac_six_procdesc_close_arm(struct mac_six_procdesc_tag *tag,
    struct thread *td)
{
	int error;

	if (tag == NULL || td == NULL)
		return (EINVAL);
	mtx_lock(&tag->mpt_lock);
	if (tag->mpt_close_thread != NULL || tag->mpt_close_active)
		error = ENOTCAPABLE;
	else if (tag->mpt_grant_refs != 0)
		error = tag->mpt_revoked ? ECANCELED : ENOTCAPABLE;
	else {
		tag->mpt_close_control = tag->mpt_close_pending &&
		    !tag->mpt_revoked;
		tag->mpt_close_pending = false;
		tag->mpt_close_thread = td;
		error = 0;
	}
	mtx_unlock(&tag->mpt_lock);
	return (error);
}

void
mac_six_procdesc_close_disarm(struct mac_six_procdesc_tag *tag,
    struct thread *td)
{

	if (tag == NULL || td == NULL)
		return;
	mtx_lock(&tag->mpt_lock);
	tag->mpt_close_pending = false;
	if (tag->mpt_close_thread == td) {
		tag->mpt_close_thread = NULL;
		tag->mpt_close_control = false;
	}
	mtx_unlock(&tag->mpt_lock);
}

static int
mac_six_procdesc_guard_enter_impl(struct mac_six_procdesc_tag *tag,
    struct mac_six_procdesc_grant *grant, const struct ucred *subject,
    struct thread *close_td, bool *close_controlp, uint32_t rights,
    bool close, bool internal, struct mac_six_procdesc_guard *guard)
{
	struct mac_six_procdesc_grant *cursor;
	struct mac_six_subject_token subject_token;
	bool allowed, grant_revoked;
	int error;

	if (guard == NULL)
		return (EINVAL);
	memset(guard, 0, sizeof(*guard));
	if (rights == 0 || !mac_six_procdesc_rights_bounded(rights))
		return (EINVAL);
	if (close_controlp != NULL)
		*close_controlp = false;
	if (tag == NULL)
		return (mac_six_cred_managed(subject) ? EAUTH : 0);
	if (!internal && subject == NULL)
		return (EAUTH);
	if (!internal) {
		error = mac_six_subject_token(subject, &subject_token);
		if (error != 0 ||
		    subject_token.mst_domain_id !=
		    tag->mpt_target.mst_domain_id ||
		    subject_token.mst_domain_generation !=
		    tag->mpt_target.mst_domain_generation)
			return (EAUTH);
	}
	error = mac_six_effect_guard_enter(tag->mpt_grant_set,
	    tag->mpt_target.mst_domain_generation,
	    tag->mpt_target.mst_policy_epoch, &guard->mpg_domain_guard);
	if (error != 0)
		return (error);
	mac_six_procdesc_tag_hold(tag);
	mtx_lock(&tag->mpt_lock);
	grant_revoked = false;
	if (!internal && close)
		allowed = close_td != NULL && tag->mpt_close_thread == close_td;
	else {
		allowed = !tag->mpt_revoked;
	}
	if (allowed && !internal && !close) {
		allowed = grant != NULL && grant->mpg_tag == tag &&
		    grant->mpg_registered &&
		    (rights & ~grant->mpg_rights) == 0;
		for (cursor = grant; allowed && cursor != NULL;
		    cursor = cursor->mpg_parent) {
			if (cursor->mpg_revoked) {
				grant_revoked = true;
				allowed = false;
			} else
				allowed = (rights & ~cursor->mpg_rights) == 0;
		}
	}
	if (!allowed)
		error = tag->mpt_revoked || grant_revoked ? ECANCELED :
		    ENOTCAPABLE;
	else if (tag->mpt_active_effects == ~0U)
		error = EOVERFLOW;
	else {
		for (cursor = grant; cursor != NULL;
		    cursor = cursor->mpg_parent) {
			if (cursor->mpg_active_effects == ~0U) {
				error = EOVERFLOW;
				break;
			}
		}
	}
	if (allowed && error == 0) {
		tag->mpt_active_effects++;
		for (cursor = grant; cursor != NULL;
		    cursor = cursor->mpg_parent)
			cursor->mpg_active_effects++;
		if (close) {
			KASSERT(!tag->mpt_close_active,
			    ("concurrent SIX procdesc close"));
			if (close_controlp != NULL)
				*close_controlp = tag->mpt_close_control;
			tag->mpt_revoked = true;
			tag->mpt_close_pending = false;
			tag->mpt_close_thread = NULL;
			tag->mpt_close_active = true;
			tag->mpt_close_control = false;
			guard->mpg_close = true;
		}
		guard->mpg_grant = grant;
		guard->mpg_tag = tag;
		guard->mpg_active = true;
	}
	mtx_unlock(&tag->mpt_lock);
	if (error != 0) {
		mac_six_procdesc_tag_drop(tag);
		mac_six_effect_guard_exit(&guard->mpg_domain_guard);
	}
	return (error);
}

int
mac_six_procdesc_guard_enter(struct mac_six_procdesc_tag *tag,
    struct mac_six_procdesc_grant *grant, const struct ucred *subject,
    uint32_t rights, struct mac_six_procdesc_guard *guard)
{

	return (mac_six_procdesc_guard_enter_impl(tag, grant, subject, NULL,
	    NULL, rights, false, false, guard));
}

int
mac_six_procdesc_close_guard_enter(struct mac_six_procdesc_tag *tag,
    struct thread *td, const struct ucred *subject,
    struct mac_six_procdesc_guard *guard)
{

	return (mac_six_procdesc_close_guard_enter_mode(tag, td, subject,
	    NULL, guard));
}

int
mac_six_procdesc_close_guard_enter_mode(struct mac_six_procdesc_tag *tag,
    struct thread *td, const struct ucred *subject, bool *controlp,
    struct mac_six_procdesc_guard *guard)
{

	return (mac_six_procdesc_guard_enter_impl(tag, NULL, subject, td,
	    controlp, MAC_SIX_PROCDESC_CONTROL, true, false, guard));
}

int
mac_six_procdesc_tag_live(struct mac_six_procdesc_tag *tag)
{
	struct mac_six_procdesc_guard guard;
	int error;

	error = mac_six_procdesc_guard_enter_impl(tag, NULL, NULL, NULL, NULL,
	    MAC_SIX_PROCDESC_OBSERVE, false, true, &guard);
	mac_six_procdesc_guard_exit(&guard);
	return (error);
}

void
mac_six_procdesc_guard_exit(struct mac_six_procdesc_guard *guard)
{
	struct mac_six_procdesc_grant *grant;
	struct mac_six_procdesc_tag *tag;

	if (guard == NULL || !guard->mpg_active)
		return;
	grant = guard->mpg_grant;
	tag = guard->mpg_tag;
	mtx_lock(&tag->mpt_lock);
	KASSERT(tag->mpt_active_effects != 0,
	    ("SIX procdesc effect guard underflow"));
	if (guard->mpg_close) {
		KASSERT(tag->mpt_close_active,
		    ("SIX procdesc close guard inactive"));
		tag->mpt_close_active = false;
	}
	tag->mpt_active_effects--;
	for (; grant != NULL; grant = grant->mpg_parent) {
		KASSERT(grant->mpg_active_effects != 0,
		    ("SIX procdesc grant effect underflow"));
		grant->mpg_active_effects--;
	}
	if (tag->mpt_active_effects == 0 ||
	    guard->mpg_grant != NULL)
		cv_broadcast(&tag->mpt_drain);
	mtx_unlock(&tag->mpt_lock);
	guard->mpg_grant = NULL;
	guard->mpg_tag = NULL;
	guard->mpg_active = false;
	guard->mpg_close = false;
	mac_six_procdesc_tag_drop(tag);
	mac_six_effect_guard_exit(&guard->mpg_domain_guard);
}

static void
mac_six_cred_init_label(struct label *label)
{

	MAC_SIX_SLOT_SET(label, NULL);
}

static void
mac_six_cred_copy_label(struct label *src, struct label *dest)
{
	struct mac_six_context *context, *old_context;

	context = src == NULL ? NULL : MAC_SIX_SLOT(src);
	if (context != NULL)
		mac_six_context_hold(context);
	old_context = MAC_SIX_SLOT(dest);
	MAC_SIX_SLOT_SET(dest, context);
	if (old_context != NULL)
		mac_six_context_drop(old_context);
}

static void
mac_six_cred_destroy_label(struct label *label)
{
	struct mac_six_context *context;

	context = MAC_SIX_SLOT(label);
	MAC_SIX_SLOT_SET(label, NULL);
	if (context != NULL)
		mac_six_context_drop(context);
}

static int
mac_six_cred_check_relabel(struct ucred *cred, struct label *newlabel)
{

	if (mac_six_cred_managed(cred) ||
	    (newlabel != NULL && MAC_SIX_SLOT(newlabel) != NULL))
		return (EPERM);
	return (0);
}

static int
mac_six_cred_check_setcred(u_int flags __unused,
    const struct ucred *old_cred, struct ucred *new_cred)
{

	if (mac_six_cred_managed(old_cred) || mac_six_cred_managed(new_cred))
		return (EPERM);
	return (0);
}

static int
mac_six_cred_check_setegid(struct ucred *cred, gid_t egid __unused)
{

	return (mac_six_cred_managed(cred) ? EPERM : 0);
}

static int
mac_six_cred_check_seteuid(struct ucred *cred, uid_t euid __unused)
{

	return (mac_six_cred_managed(cred) ? EPERM : 0);
}

static int
mac_six_cred_check_setgid(struct ucred *cred, gid_t gid __unused)
{

	return (mac_six_cred_managed(cred) ? EPERM : 0);
}

static int
mac_six_cred_check_setgroups(struct ucred *cred, int ngroups __unused,
    gid_t *gidset __unused)
{

	return (mac_six_cred_managed(cred) ? EPERM : 0);
}

static int
mac_six_cred_check_setregid(struct ucred *cred, gid_t rgid __unused,
    gid_t egid __unused)
{

	return (mac_six_cred_managed(cred) ? EPERM : 0);
}

static int
mac_six_cred_check_setresgid(struct ucred *cred, gid_t rgid __unused,
    gid_t egid __unused, gid_t sgid __unused)
{

	return (mac_six_cred_managed(cred) ? EPERM : 0);
}

static int
mac_six_cred_check_setresuid(struct ucred *cred, uid_t ruid __unused,
    uid_t euid __unused, uid_t suid __unused)
{

	return (mac_six_cred_managed(cred) ? EPERM : 0);
}

static int
mac_six_cred_check_setreuid(struct ucred *cred, uid_t ruid __unused,
    uid_t euid __unused)
{

	return (mac_six_cred_managed(cred) ? EPERM : 0);
}

static int
mac_six_cred_check_setuid(struct ucred *cred, uid_t uid __unused)
{

	return (mac_six_cred_managed(cred) ? EPERM : 0);
}

static int
mac_six_cred_check_visible(struct ucred *subject, struct ucred *target)
{

	return (mac_six_process_check(subject, target));
}

static int
mac_six_priv_check(struct ucred *cred, int priv __unused)
{

	return (mac_six_cred_managed(cred) ? EPERM : 0);
}

static int
mac_six_system_check_sysctl(struct ucred *cred,
    struct sysctl_oid *oidp __unused, void *arg1 __unused,
    int arg2 __unused, struct sysctl_req *req __unused)
{
	struct mac_six_context *context;

	context = mac_six_context_get(cred);
	return (context != NULL &&
	    (context->msc_confinement_flags & MAC_SIX_CONTEXT_COMPAT) != 0 ?
	    EPERM : 0);
}

static int
mac_six_proc_check_debug(struct ucred *cred, struct proc *p)
{

	return (mac_six_process_check(cred, p->p_ucred));
}

static int
mac_six_proc_check_sched(struct ucred *cred, struct proc *p)
{

	return (mac_six_process_check(cred, p->p_ucred));
}

static int
mac_six_proc_check_signal(struct ucred *cred, struct proc *p,
    int signum __unused)
{

	return (mac_six_process_check(cred, p->p_ucred));
}

static int
mac_six_process_check_wait(const struct ucred *cred,
    const struct ucred *target, bool final_reap)
{

	if (final_reap)
		return (0);
	return (mac_six_process_check(cred, target));
}

static int
mac_six_proc_check_wait(struct ucred *cred, struct proc *p)
{
	bool final_reap;

	/*
	 * p_canwait binds cred to curproc and enters this hook with both the
	 * process tree and target process locked.  A detached managed task is
	 * handed to p_reaper so its zombie and PID have a final owner.  Admit
	 * only that final reap; live state remains hidden across domains.
	 */
	sx_assert(&proctree_lock, SA_LOCKED);
	final_reap = p->p_reaper == curproc && p->p_pptr == curproc &&
	    p->p_procdesc == NULL && p->p_state == PRS_ZOMBIE;
	return (mac_six_process_check_wait(cred, p->p_ucred, final_reap));
}

#ifdef SIX_DEVELOPMENT_NATIVE
static volatile u_int mac_six_selftest_status;

enum mac_six_bind_test_operation {
	MAC_SIX_BIND_TEST_BIND = 1,
	MAC_SIX_BIND_TEST_REVOKE,
};

struct mac_six_bind_test_gate {
	struct mtx	mbtg_lock;
	struct cv	mbtg_cv;
	struct cv	mbtg_drain_cv;
	struct six_grant_set *mbtg_grant_set;
	u_int		mbtg_readers;
	bool		mbtg_reached;
	bool		mbtg_release;
};

struct mac_six_bind_test_work {
	struct mac_six_bind_test_gate *mbtw_gate;
	struct six_grant_set *mbtw_grant_set;
	struct ucred	*mbtw_cred;
	enum mac_six_bind_test_operation mbtw_operation;
	uint64_t	mbtw_domain_generation;
	uint64_t	mbtw_policy_epoch;
	int		mbtw_error;
	bool		mbtw_created;
	bool		mbtw_done;
};

static struct mac_six_bind_test_gate *mac_six_bind_test_gate;
static struct mtx mac_six_bind_test_registry_lock;
MTX_SYSINIT(mac_six_bind_test_registry, &mac_six_bind_test_registry_lock,
    "SIX MAC bind test registry", MTX_DEF);

static void
mac_six_bind_test_pause(struct six_grant_set *grant_set)
{
	struct mac_six_bind_test_gate *gate;

	mtx_lock(&mac_six_bind_test_registry_lock);
	gate = mac_six_bind_test_gate;
	if (gate != NULL && gate->mbtg_grant_set == grant_set)
		gate->mbtg_readers++;
	else
		gate = NULL;
	mtx_unlock(&mac_six_bind_test_registry_lock);
	if (gate == NULL)
		return;
	mtx_lock(&gate->mbtg_lock);
	gate->mbtg_reached = true;
	cv_broadcast(&gate->mbtg_cv);
	while (!gate->mbtg_release)
		cv_wait(&gate->mbtg_cv, &gate->mbtg_lock);
	mtx_unlock(&gate->mbtg_lock);
	mtx_lock(&mac_six_bind_test_registry_lock);
	KASSERT(gate->mbtg_readers != 0,
	    ("SIX MAC bind test reader underflow"));
	gate->mbtg_readers--;
	if (gate->mbtg_readers == 0)
		cv_broadcast(&gate->mbtg_drain_cv);
	mtx_unlock(&mac_six_bind_test_registry_lock);
}

static void
mac_six_bind_test_gate_init(struct mac_six_bind_test_gate *gate,
    struct six_grant_set *grant_set)
{

	memset(gate, 0, sizeof(*gate));
	mtx_init(&gate->mbtg_lock, "SIX MAC bind test", NULL, MTX_DEF);
	cv_init(&gate->mbtg_cv, "SIX MAC bind test");
	cv_init(&gate->mbtg_drain_cv, "SIX MAC bind test drain");
	gate->mbtg_grant_set = grant_set;
	mtx_lock(&mac_six_bind_test_registry_lock);
	KASSERT(mac_six_bind_test_gate == NULL,
	    ("SIX MAC bind test gate already active"));
	mac_six_bind_test_gate = gate;
	mtx_unlock(&mac_six_bind_test_registry_lock);
}

static int
mac_six_bind_test_wait(struct mac_six_bind_test_gate *gate, bool *condition)
{
	int error;

	error = 0;
	mtx_lock(&gate->mbtg_lock);
	while (!*condition) {
		error = cv_timedwait(&gate->mbtg_cv, &gate->mbtg_lock, 5 * hz);
		if (error != 0)
			break;
	}
	mtx_unlock(&gate->mbtg_lock);
	return (error == EWOULDBLOCK ? ETIMEDOUT : error);
}

static bool
mac_six_bind_test_done(struct mac_six_bind_test_work *work)
{
	bool done;

	mtx_lock(&work->mbtw_gate->mbtg_lock);
	done = work->mbtw_done;
	mtx_unlock(&work->mbtw_gate->mbtg_lock);
	return (done);
}

static void
mac_six_bind_test_worker(void *arg)
{
	struct mac_six_bind_test_work *work;
	int error;

	work = arg;
	switch (work->mbtw_operation) {
	case MAC_SIX_BIND_TEST_BIND:
		error = mac_six_cred_bind(work->mbtw_cred,
		    work->mbtw_grant_set, 1, 2,
		    work->mbtw_domain_generation, work->mbtw_policy_epoch, 1,
		    MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE);
		break;
	case MAC_SIX_BIND_TEST_REVOKE:
		error = mac_six_grant_set_revoke(work->mbtw_grant_set);
		break;
	default:
		error = EINVAL;
		break;
	}
	mtx_lock(&work->mbtw_gate->mbtg_lock);
	work->mbtw_error = error;
	work->mbtw_done = true;
	cv_broadcast(&work->mbtw_gate->mbtg_cv);
	mtx_unlock(&work->mbtw_gate->mbtg_lock);
	kthread_exit();
}

static int
mac_six_bind_test_work_start(struct mac_six_bind_test_work *work,
    struct mac_six_bind_test_gate *gate, struct six_grant_set *grant_set,
    struct ucred *cred, enum mac_six_bind_test_operation operation,
    uint64_t domain_generation, uint64_t policy_epoch)
{
	int error;

	memset(work, 0, sizeof(*work));
	work->mbtw_gate = gate;
	work->mbtw_grant_set = grant_set;
	work->mbtw_cred = cred;
	work->mbtw_operation = operation;
	work->mbtw_domain_generation = domain_generation;
	work->mbtw_policy_epoch = policy_epoch;
	error = kthread_add(mac_six_bind_test_worker, work, curproc, NULL, 0, 0,
	    "six MAC bind race");
	if (error == 0)
		work->mbtw_created = true;
	return (error);
}

static int
mac_six_bind_test_gate_stop(struct mac_six_bind_test_gate *gate,
    struct mac_six_bind_test_work *bind_work,
    struct mac_six_bind_test_work *revoke_work)
{
	int error;

	mtx_lock(&gate->mbtg_lock);
	gate->mbtg_release = true;
	cv_broadcast(&gate->mbtg_cv);
	mtx_unlock(&gate->mbtg_lock);
	error = 0;
	if (bind_work->mbtw_created)
		error = mac_six_bind_test_wait(gate, &bind_work->mbtw_done);
	if (error == 0 && revoke_work->mbtw_created)
		error = mac_six_bind_test_wait(gate, &revoke_work->mbtw_done);
	if (error != 0)
		panic("SIX MAC bind race worker timeout");
	mtx_lock(&mac_six_bind_test_registry_lock);
	KASSERT(mac_six_bind_test_gate == gate,
	    ("SIX MAC bind test gate changed during test"));
	mac_six_bind_test_gate = NULL;
	while (gate->mbtg_readers != 0)
		cv_wait(&gate->mbtg_drain_cv,
		    &mac_six_bind_test_registry_lock);
	mtx_unlock(&mac_six_bind_test_registry_lock);
	cv_destroy(&gate->mbtg_drain_cv);
	cv_destroy(&gate->mbtg_cv);
	mtx_destroy(&gate->mbtg_lock);
	return (0);
}

static int
mac_six_bind_test_wait_revoking(struct six_grant_set *grant_set,
    struct mac_six_bind_test_work *revoke_work)
{
	enum mac_six_grant_set_state state;
	u_int active_effects, attempt;

	for (attempt = 0; attempt < 5 * hz; attempt++) {
		mac_six_grant_set_snapshot(grant_set, &state, &active_effects);
		if (state == MAC_SIX_GRANT_SET_REVOKING)
			return (active_effects == 1 &&
			    !mac_six_bind_test_done(revoke_work) ? 0 : EIO);
		if (state != MAC_SIX_GRANT_SET_ACTIVE ||
		    mac_six_bind_test_done(revoke_work))
			return (EIO);
		pause("sixmrv", 1);
	}
	return (ETIMEDOUT);
}

static int
mac_six_effect_guard_selftest(void)
{
	const uint64_t domain_generation = UINT64_C(0x707);
	const uint64_t policy_epoch = UINT64_C(0x808);
	struct mac_six_bind_test_work bind_work, revoke_work;
	struct mac_six_bind_test_gate gate;
	struct six_grant_set *grant_set;
	struct ucred *admitted, *rejected;
	u_int active_effects;
	enum mac_six_grant_set_state state;
	int error, stop_error;

	memset(&bind_work, 0, sizeof(bind_work));
	memset(&revoke_work, 0, sizeof(revoke_work));
	grant_set = mac_six_grant_set_alloc(domain_generation, policy_epoch);
	admitted = crdup(curthread->td_ucred);
	rejected = crdup(curthread->td_ucred);
	admitted->cr_flags |= CRED_FLAG_SIX_SHADOW;
	rejected->cr_flags |= CRED_FLAG_SIX_SHADOW;
	if (mac_six_cred_bind(rejected, grant_set, 1, 2,
	    domain_generation + 1, policy_epoch, 1,
	    MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE) != ESTALE ||
	    mac_six_cred_bind(rejected, grant_set, 1, 2,
	    domain_generation, policy_epoch + 1, 1,
	    MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE) != ESTALE) {
		error = EIO;
		goto out;
	}
	mac_six_bind_test_gate_init(&gate, grant_set);
	error = mac_six_bind_test_work_start(&bind_work, &gate, grant_set,
	    admitted, MAC_SIX_BIND_TEST_BIND, domain_generation, policy_epoch);
	if (error == 0)
		error = mac_six_bind_test_wait(&gate, &gate.mbtg_reached);
	if (error == 0) {
		mac_six_grant_set_snapshot(grant_set, &state, &active_effects);
		if (state != MAC_SIX_GRANT_SET_ACTIVE || active_effects != 1 ||
		    mac_six_bind_test_done(&bind_work))
			error = EIO;
	}
	if (error == 0)
		error = mac_six_bind_test_work_start(&revoke_work, &gate,
		    grant_set, NULL, MAC_SIX_BIND_TEST_REVOKE,
		    domain_generation, policy_epoch);
	if (error == 0)
		error = mac_six_bind_test_wait_revoking(grant_set,
		    &revoke_work);
	if (error == 0 &&
	    mac_six_cred_bind(rejected, grant_set, 1, 2,
	    domain_generation, policy_epoch, 1,
	    MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE) != ECANCELED)
		error = EIO;
	stop_error = mac_six_bind_test_gate_stop(&gate, &bind_work,
	    &revoke_work);
	if (error == 0)
		error = stop_error;
	mac_six_grant_set_snapshot(grant_set, &state, &active_effects);
	if (error == 0 && (bind_work.mbtw_error != 0 ||
	    revoke_work.mbtw_error != 0 ||
	    state != MAC_SIX_GRANT_SET_DEAD || active_effects != 0 ||
	    mac_six_cred_match(admitted, grant_set, 1, 2,
	    domain_generation, policy_epoch, 1,
	    MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE) != 0 ||
	    mac_six_cred_bind(rejected, grant_set, 1, 2,
	    domain_generation, policy_epoch, 1,
	    MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE) != ECANCELED))
		error = EIO;
out:
	crfree(admitted);
	crfree(rejected);
	mac_six_grant_set_drop(grant_set);
	return (error);
}

static int
mac_six_selftest(void)
{
	const uint64_t principal_id = UINT64_C(0x101);
	const uint64_t domain_id = UINT64_C(0x202);
	struct mac_six_subject_token token;
	struct six_grant_set *grant_set;
	struct label *newlabel;
	struct ucred *compat, *copy, *corrupt, *cred, *plain, *unbound;
	int error;

	grant_set = mac_six_grant_set_alloc(1, 1);
	error = mac_six_effect_guard_selftest();
	if (error != 0) {
		mac_six_grant_set_drop(grant_set);
		return (error);
	}
	cred = crdup(curthread->td_ucred);
	compat = crdup(curthread->td_ucred);
	corrupt = crdup(curthread->td_ucred);
	plain = crdup(curthread->td_ucred);
	unbound = crdup(curthread->td_ucred);
	plain->cr_flags |= CRED_FLAG_SIX_SHADOW;
	error = mac_six_cred_clear_private(plain);
	plain->cr_flags &= ~CRED_FLAG_SIX_SHADOW;
	if (error != 0)
		goto out;
	cred->cr_flags |= CRED_FLAG_SIX_SHADOW;
	compat->cr_flags |= CRED_FLAG_SIX_SHADOW;
	corrupt->cr_flags |= CRED_FLAG_SIX_SHADOW;
	unbound->cr_flags |= CRED_FLAG_SIX_SHADOW;
	error = mac_six_cred_verify(unbound, grant_set, principal_id,
	    domain_id, 1, 1, 1, MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_NATIVE);
	if (error != EAUTH || mac_six_subject_token(unbound, &token) != EAUTH ||
	    mac_cred_check_relabel(corrupt, NULL) != EPERM ||
	    mac_cred_check_setcred(0, unbound, corrupt) != EPERM ||
	    mac_cred_check_setuid(corrupt, UID_NOBODY) != EPERM ||
	    mac_cred_check_setgid(corrupt, GID_NOBODY) != EPERM ||
	    mac_cred_check_setgroups(corrupt, 0, NULL) != EPERM ||
	    mac_priv_check(corrupt, 0) != EPERM ||
	    mac_six_cred_bind(cred, grant_set, 0,
	    domain_id, 1, 1, 1, MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_NATIVE) != EINVAL ||
	    mac_six_cred_bind(cred, grant_set, principal_id, 0, 1, 1, 1,
	    MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE) != EINVAL ||
	    mac_six_cred_bind(cred, grant_set, principal_id, domain_id, 0, 1,
	    1, MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE) != EINVAL ||
	    mac_six_cred_bind(cred, grant_set, principal_id, domain_id, 1, 0,
	    1, MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE) != EINVAL) {
		error = EIO;
		goto out;
	}
	error = mac_six_cred_bind(cred, grant_set, principal_id, domain_id,
	    1, 1, 1, MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE);
	if (error != 0)
		goto out;
	if (mac_six_cred_bind(compat, grant_set, principal_id, domain_id,
	    1, 1, SIX_PERSONALITY_BSD, MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_NATIVE) != EINVAL ||
	    mac_six_cred_bind(compat, grant_set, principal_id, domain_id,
	    1, 1, SIX_PERSONALITY_BSD, MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_COMPAT | MAC_SIX_CONTEXT_LAUNCH_ROOT) != EINVAL) {
		error = EIO;
		goto out;
	}
	error = mac_six_cred_bind(compat, grant_set, principal_id, domain_id,
	    1, 1, SIX_PERSONALITY_BSD, MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_COMPAT);
	if (error != 0)
		goto out;
	if (mac_six_subject_token(compat, &token) != 0 ||
	    token.mst_personality != SIX_PERSONALITY_BSD ||
	    token.mst_confinement_flags != (MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_COMPAT) ||
	    mac_six_system_check_sysctl(compat, NULL, NULL, 0, NULL) !=
	    EPERM || mac_six_system_check_sysctl(plain, NULL, NULL, 0,
	    NULL) != 0 || mac_six_system_check_sysctl(cred, NULL, NULL, 0,
	    NULL) != 0) {
		error = EIO;
		goto out;
	}
	if (mac_six_cred_verify(cred, grant_set, principal_id, domain_id,
	    1, 1, 1, MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE) != 0 ||
	    mac_six_cred_verify(cred, grant_set, principal_id + 1, domain_id,
	    1, 1, 1, MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_NATIVE) != EAUTH ||
	    mac_six_cred_verify(cred, grant_set, principal_id, domain_id + 1,
	    1, 1, 1, MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_NATIVE) != EAUTH ||
	    mac_six_subject_token(cred, &token) != 0 ||
	    token.mst_principal_id != principal_id ||
	    token.mst_domain_id != domain_id ||
	    token.mst_domain_generation != 1 || token.mst_policy_epoch != 1) {
		error = EIO;
		goto out;
	}
	copy = crdup(cred);
	crfree(cred);
	cred = copy;
	if (mac_six_cred_verify(cred, grant_set, principal_id, domain_id,
	    1, 1, 1, MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE) != 0) {
		error = EIO;
		goto out;
	}
	newlabel = mac_cred_label_alloc();
	mac_six_cred_copy_label(cred->cr_label, newlabel);
	if (mac_cred_check_relabel(plain, newlabel) != EPERM ||
	    mac_cred_check_relabel(cred, NULL) != EPERM ||
	    mac_cred_check_setcred(0, cred, cred) != EPERM ||
	    mac_cred_check_setuid(cred, UID_NOBODY) != EPERM ||
	    mac_cred_check_seteuid(cred, UID_NOBODY) != EPERM ||
	    mac_cred_check_setreuid(cred, UID_NOBODY,
	    UID_NOBODY) != EPERM ||
	    mac_cred_check_setresuid(cred, UID_NOBODY, UID_NOBODY,
	    UID_NOBODY) != EPERM ||
	    mac_cred_check_setgid(cred, GID_NOBODY) != EPERM ||
	    mac_cred_check_setegid(cred, GID_NOBODY) != EPERM ||
	    mac_cred_check_setregid(cred, GID_NOBODY,
	    GID_NOBODY) != EPERM ||
	    mac_cred_check_setresgid(cred, GID_NOBODY, GID_NOBODY,
	    GID_NOBODY) != EPERM ||
	    mac_cred_check_setgroups(cred, 0, NULL) != EPERM ||
	    mac_priv_check(cred, 0) != EPERM) {
		error = EIO;
		mac_cred_label_free(newlabel);
		goto out;
	}
	mac_cred_label_free(newlabel);
	mtx_lock(&cred->cr_mtx);
	cred->cr_users = 1;
	mtx_unlock(&cred->cr_mtx);
	if (mac_six_cred_bind(cred, grant_set, principal_id, domain_id, 1, 1,
	    1, MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE) != EBUSY) {
		error = EIO;
		goto out_users;
	}
	error = 0;
out_users:
	mtx_lock(&cred->cr_mtx);
	cred->cr_users = 0;
	mtx_unlock(&cred->cr_mtx);
	if (error != 0)
		goto out;
	if (mac_six_grant_set_advance_epoch(grant_set, 2) != 0 ||
	    mac_six_cred_verify(cred, grant_set, principal_id, domain_id, 1,
	    1, 1, MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_NATIVE) != ESTALE ||
	    mac_six_subject_token(cred, &token) != ESTALE)
		error = EIO;
out:
	crfree(compat);
	crfree(corrupt);
	crfree(plain);
	crfree(unbound);
	crfree(cred);
	mac_six_grant_set_drop(grant_set);
	return (error);
}

static int
mac_six_process_selftest(void)
{
	const uint64_t principal_id = UINT64_C(0x301);
	const uint64_t domain_id = UINT64_C(0x401);
	struct mac_six_procdesc_guard active_guard, guard;
	struct mac_six_procdesc_grant *control, *observe, *revoked_grant;
	struct mac_six_procdesc_tag *tag;
	struct six_grant_set *domain, *other_domain;
	struct proc target;
	struct ucred *cross, *first, *plain, *second;
	bool close_control;
	int error;

	control = NULL;
	observe = NULL;
	revoked_grant = NULL;

	domain = mac_six_grant_set_alloc(7, 1);
	other_domain = mac_six_grant_set_alloc(8, 1);
	first = crdup(curthread->td_ucred);
	second = crdup(curthread->td_ucred);
	cross = crdup(curthread->td_ucred);
	plain = crdup(curthread->td_ucred);
	first->cr_flags |= CRED_FLAG_SIX_SHADOW;
	second->cr_flags |= CRED_FLAG_SIX_SHADOW;
	cross->cr_flags |= CRED_FLAG_SIX_SHADOW;
	error = mac_six_cred_bind(first, domain, principal_id, domain_id, 7, 1,
	    1, MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE);
	if (error == 0)
		error = mac_six_cred_bind(second, domain, principal_id + 1,
		    domain_id, 7, 1, 1, MAC_SIX_CONTEXT_MANAGED |
		    MAC_SIX_CONTEXT_NATIVE);
	if (error == 0)
		error = mac_six_cred_bind(cross, other_domain, principal_id,
		    domain_id + 1, 8, 1, 1, MAC_SIX_CONTEXT_MANAGED |
		    MAC_SIX_CONTEXT_NATIVE);
	if (error != 0)
		goto out;
	memset(&target, 0, sizeof(target));
	target.p_ucred = second;
	if (mac_six_process_check(first, second) != 0 ||
	    mac_six_cred_check_visible(first, second) != 0 ||
	    mac_six_proc_check_debug(first, &target) != 0 ||
	    mac_six_proc_check_sched(first, &target) != 0 ||
	    mac_six_proc_check_signal(first, &target, 1) != 0 ||
	    mac_six_process_check_wait(first, second, false) != 0 ||
	    mac_six_process_check_wait(first, cross, false) != ESRCH ||
	    mac_six_process_check_wait(first, cross, true) != 0 ||
	    mac_six_process_check(first, cross) != ESRCH ||
	    mac_six_process_check(cross, first) != ESRCH ||
	    mac_six_process_check(first, plain) != ESRCH ||
	    mac_six_process_check(plain, first) != ESRCH ||
	    mac_six_process_check(plain, plain) != 0) {
		error = EIO;
		goto out;
	}
	error = mac_six_procdesc_tag_alloc(first, &tag);
	if (error != 0) {
		error = EIO;
		goto out;
	}
	error = mac_six_procdesc_grant_alloc(tag, NULL,
	    MAC_SIX_PROCDESC_OBSERVE,
	    &observe);
	if (error == 0)
		error = mac_six_procdesc_guard_enter(tag, observe, second,
		    MAC_SIX_PROCDESC_OBSERVE, &guard);
	if (error == 0)
		mac_six_procdesc_guard_exit(&guard);
	if (error != 0 || mac_six_procdesc_guard_enter(tag, observe, second,
	    MAC_SIX_PROCDESC_CONTROL, &guard) != ENOTCAPABLE ||
	    mac_six_procdesc_guard_enter(tag, NULL, second,
	    MAC_SIX_PROCDESC_OBSERVE, &guard) != ENOTCAPABLE ||
	    mac_six_procdesc_guard_enter(tag, observe, NULL,
	    MAC_SIX_PROCDESC_OBSERVE, &guard) != EAUTH ||
	    mac_six_procdesc_tag_live(tag) != 0 ||
	    mac_six_procdesc_guard_enter(tag, observe, cross,
	    MAC_SIX_PROCDESC_OBSERVE, &guard) != EAUTH ||
	    mac_six_procdesc_guard_enter(tag, observe, plain,
	    MAC_SIX_PROCDESC_OBSERVE, &guard) != EAUTH ||
	    mac_six_procdesc_grant_update_begin(observe, 0) != 0) {
		error = EIO;
		goto out_tag;
	}
	mac_six_procdesc_grant_drain(observe);
	if (mac_six_procdesc_guard_enter(tag, observe, second,
	    MAC_SIX_PROCDESC_OBSERVE, &guard) != ENOTCAPABLE) {
		error = EIO;
		goto out_tag;
	}
	mac_six_procdesc_grant_unregister_begin(observe, false);
	mac_six_procdesc_grant_drain(observe);
	mac_six_procdesc_grant_drop(observe);
	observe = NULL;
	if (mac_six_procdesc_grant_alloc(tag, NULL,
	    MAC_SIX_PROCDESC_CONTROL,
	    &control) != 0 || mac_six_procdesc_grant_alloc(tag,
	    NULL, MAC_SIX_PROCDESC_OBSERVE, &observe) != 0) {
		error = EIO;
		goto out_tag;
	}
	mac_six_procdesc_grant_unregister_begin(control, true);
	mac_six_procdesc_grant_drain(control);
	if (mac_six_procdesc_close_guard_enter(tag, curthread, second,
	    &guard) !=
	    ENOTCAPABLE) {
		error = EIO;
		goto out_tag;
	}
	mac_six_procdesc_grant_drop(control);
	control = NULL;
	mac_six_procdesc_grant_unregister_begin(observe, false);
	mac_six_procdesc_grant_drain(observe);
	mac_six_procdesc_grant_drop(observe);
	observe = NULL;
	if (mac_six_procdesc_close_guard_enter(tag, curthread, second,
	    &guard) !=
	    ENOTCAPABLE || mac_six_procdesc_grant_alloc(tag,
	    NULL, MAC_SIX_PROCDESC_CONTROL, &control) != 0) {
		error = EIO;
		goto out_tag;
	}
	mac_six_procdesc_grant_unregister_begin(control, true);
	mac_six_procdesc_grant_drain(control);
	mac_six_procdesc_grant_drop(control);
	control = NULL;
	if (mac_six_procdesc_close_arm(tag, curthread) != 0) {
		error = EIO;
		goto out_tag;
	}
	if (mac_six_procdesc_grant_alloc(tag, NULL,
	    MAC_SIX_PROCDESC_CONTROL, &control) != ECANCELED) {
		error = EIO;
		goto out_tag;
	}
	mac_six_procdesc_close_disarm(tag, curthread);
	if (mac_six_procdesc_close_guard_enter(tag, curthread, second,
	    &guard) != ENOTCAPABLE || mac_six_procdesc_grant_alloc(tag, NULL,
	    MAC_SIX_PROCDESC_CONTROL, &control) != 0) {
		error = EIO;
		goto out_tag;
	}
	mac_six_procdesc_grant_unregister_begin(control, true);
	mac_six_procdesc_grant_drain(control);
	mac_six_procdesc_grant_drop(control);
	control = NULL;
	if (mac_six_procdesc_close_arm(tag, curthread) != 0) {
		error = EIO;
		goto out_tag;
	}
	close_control = false;
	error = mac_six_procdesc_close_guard_enter_mode(tag, curthread, second,
	    &close_control, &guard);
	if (error == 0 && mac_six_procdesc_grant_alloc(tag, NULL,
	    MAC_SIX_PROCDESC_CONTROL, &control) != ECANCELED)
		error = EIO;
	if (guard.mpg_active)
		mac_six_procdesc_guard_exit(&guard);
	if (error != 0 || !close_control ||
	    mac_six_procdesc_close_guard_enter(tag, curthread,
	    second, &guard) != ECANCELED) {
		error = EIO;
		goto out_tag;
	}
	mac_six_procdesc_tag_drop(tag);
	if (mac_six_procdesc_tag_alloc(first, &tag) != 0 ||
	    mac_six_procdesc_grant_alloc(tag, NULL,
	    MAC_SIX_PROCDESC_RIGHTS_ALL, &control) != 0 ||
	    mac_six_procdesc_grant_alloc(tag, control,
	    MAC_SIX_PROCDESC_OBSERVE, &observe) != 0) {
		error = EIO;
		goto out_tag;
	}
	error = mac_six_procdesc_guard_enter(tag, observe, second,
	    MAC_SIX_PROCDESC_OBSERVE, &active_guard);
	if (error != 0)
		goto out_tag;
	mac_six_procdesc_grant_revoke_begin(control);
	if (mac_six_procdesc_guard_enter(tag, observe, second,
	    MAC_SIX_PROCDESC_OBSERVE, &guard) != ECANCELED) {
		mac_six_procdesc_guard_exit(&active_guard);
		error = EIO;
		goto out_tag;
	}
	mac_six_procdesc_guard_exit(&active_guard);
	mac_six_procdesc_grant_drain(control);
	mac_six_procdesc_grant_unregister_begin(observe, false);
	mac_six_procdesc_grant_drain(observe);
	mac_six_procdesc_grant_drop(observe);
	observe = NULL;
	mac_six_procdesc_grant_drop(control);
	control = NULL;
	if (mac_six_procdesc_grant_alloc(tag, NULL,
	    MAC_SIX_PROCDESC_RIGHTS_ALL,
	    &revoked_grant) != 0) {
		error = EIO;
		goto out_tag;
	}
	error = mac_six_procdesc_guard_enter(tag, revoked_grant, second,
	    MAC_SIX_PROCDESC_OBSERVE, &active_guard);
	if (error != 0)
		goto out_tag;
	mac_six_procdesc_tag_revoke_begin(tag);
	if (mac_six_procdesc_guard_enter(tag, revoked_grant, second,
	    MAC_SIX_PROCDESC_OBSERVE, &guard) != ECANCELED) {
		mac_six_procdesc_guard_exit(&active_guard);
		error = EIO;
		goto out_tag;
	}
	mac_six_procdesc_guard_exit(&active_guard);
	mac_six_procdesc_tag_revoke_drain(tag);
	if (mac_six_procdesc_guard_enter(tag, revoked_grant, second,
	    MAC_SIX_PROCDESC_CONTROL, &guard) != ECANCELED ||
	    mac_six_procdesc_close_arm(tag, curthread) != ECANCELED ||
	    mac_six_procdesc_close_guard_enter(tag, curthread, second,
	    &guard) !=
	    ECANCELED)
		error = EIO;
	else
		error = 0;
	mac_six_procdesc_grant_unregister_begin(revoked_grant, false);
	mac_six_procdesc_grant_drain(revoked_grant);
	mac_six_procdesc_grant_drop(revoked_grant);
	revoked_grant = NULL;
	error = mac_six_procdesc_close_arm(tag, curthread);
	if (error == 0) {
		close_control = true;
		error = mac_six_procdesc_close_guard_enter_mode(tag, curthread,
		    second, &close_control, &guard);
		if (error == 0) {
			mac_six_procdesc_guard_exit(&guard);
			if (close_control)
				error = EIO;
		}
	}
	if (error != 0) {
		error = EIO;
		goto out_tag;
	}
out_tag:
	if (revoked_grant != NULL) {
		if (revoked_grant->mpg_registered)
			mac_six_procdesc_grant_unregister_begin(revoked_grant,
			    false);
		mac_six_procdesc_grant_drain(revoked_grant);
		mac_six_procdesc_grant_drop(revoked_grant);
	}
	if (observe != NULL) {
		if (observe->mpg_registered)
			mac_six_procdesc_grant_unregister_begin(observe, false);
		mac_six_procdesc_grant_drain(observe);
		mac_six_procdesc_grant_drop(observe);
	}
	if (control != NULL) {
		if (control->mpg_registered)
			mac_six_procdesc_grant_unregister_begin(control, false);
		mac_six_procdesc_grant_drain(control);
		mac_six_procdesc_grant_drop(control);
	}
	mac_six_procdesc_close_disarm(tag, curthread);
	mac_six_procdesc_tag_drop(tag);
	if (error == 0 &&
	    (mac_six_grant_set_advance_epoch(other_domain, 2) != 0 ||
	    mac_six_process_check(cross, cross) != ESRCH))
		error = EIO;
out:
	crfree(plain);
	crfree(cross);
	crfree(second);
	crfree(first);
	mac_six_grant_set_drop(other_domain);
	mac_six_grant_set_drop(domain);
	return (error);
}

static void
mac_six_selftest_main(void)
{
	int error;

	error = mac_six_selftest();
	if (error == 0)
		error = mac_six_process_selftest();
	if (error == 0) {
		printf("SIX_MAC_CONTEXT_OK immutable=1 credentials=locked "
		    "subject=kernel\n");
		printf("SIX_MAC_EFFECT_GUARD_OK bind-race=1 "
		    "stale-generation=1 stale-epoch=1 revoking=1 "
		    "revoked=1 drain=1\n");
		printf("SIX_MAC_NEGATIVE_OK missing=1 zero=4 relabel=2 "
		    "credentials=11 privilege=1 corrupt=6 lifetime=1 "
		    "mismatch=2 stale=2 compat=3 sysctl=1\n");
		printf("SIX_S1_PROCESS_CONTROL_OK hooks=5 exact_grant=1 "
		    "close_ticket=1 lineage=1\n");
		printf("SIX_S1_PROCESS_NEGATIVE_OK cross_domain=2 "
		    "managed_boundary=2 missing_right=3 close_order=4 "
		    "transfer_guard=1 root_bypass=1 stale=1\n");
		atomic_store_rel_int(&mac_six_selftest_status, 1);
	} else {
		printf("SIX_MAC_CONTEXT_FAIL error=%d\n", error);
		atomic_store_rel_int(&mac_six_selftest_status, 2);
	}
	kproc_exit(0);
}

static int
mac_six_selftest_sysctl(SYSCTL_HANDLER_ARGS)
{
	int status;

	status = atomic_load_acq_int(&mac_six_selftest_status);
	return (sysctl_handle_int(oidp, &status, 0, req));
}

static struct kproc_desc mac_six_selftest_kp = {
	.arg0 = "six_mac_context",
	.func = mac_six_selftest_main,
};
SYSINIT(mac_six_selftest, SI_SUB_KTHREAD_INIT, SI_ORDER_ANY, kproc_start,
    &mac_six_selftest_kp);

static SYSCTL_NODE(_security_mac, OID_AUTO, six,
	CTLFLAG_RD | CTLFLAG_MPSAFE, 0, "SIX MAC policy");
SYSCTL_PROC(_security_mac_six, OID_AUTO, selftest_status,
	CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
	mac_six_selftest_sysctl, "I", "SIX MAC context self-test status");
#endif

static struct mac_policy_ops mac_six_ops = {
	.mpo_cred_check_relabel = mac_six_cred_check_relabel,
	.mpo_cred_check_setcred = mac_six_cred_check_setcred,
	.mpo_cred_check_setegid = mac_six_cred_check_setegid,
	.mpo_cred_check_seteuid = mac_six_cred_check_seteuid,
	.mpo_cred_check_setgid = mac_six_cred_check_setgid,
	.mpo_cred_check_setgroups = mac_six_cred_check_setgroups,
	.mpo_cred_check_setregid = mac_six_cred_check_setregid,
	.mpo_cred_check_setresgid = mac_six_cred_check_setresgid,
	.mpo_cred_check_setresuid = mac_six_cred_check_setresuid,
	.mpo_cred_check_setreuid = mac_six_cred_check_setreuid,
	.mpo_cred_check_setuid = mac_six_cred_check_setuid,
	.mpo_cred_check_visible = mac_six_cred_check_visible,
	.mpo_cred_copy_label = mac_six_cred_copy_label,
	.mpo_cred_destroy_label = mac_six_cred_destroy_label,
	.mpo_cred_init_label = mac_six_cred_init_label,
	.mpo_priv_check = mac_six_priv_check,
	.mpo_system_check_sysctl = mac_six_system_check_sysctl,
	.mpo_proc_check_debug = mac_six_proc_check_debug,
	.mpo_proc_check_sched = mac_six_proc_check_sched,
	.mpo_proc_check_signal = mac_six_proc_check_signal,
	.mpo_proc_check_wait = mac_six_proc_check_wait,
};

MAC_POLICY_SET(&mac_six_ops, mac_six, "SIX immutable security context",
    MPC_LOADTIME_FLAG_NOTLATE, &mac_six_slot);
