/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include "opt_six.h"

#include <sys/param.h>
#include <sys/condvar.h>
#include <sys/errno.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mman.h>
#include <sys/mutex.h>
#include <sys/queue.h>
#include <sys/refcount.h>
#include <sys/six_abi.h>
#include <sys/systm.h>
#include <sys/ucred.h>

#include <security/mac_six/mac_six.h>
#include <security/mac_six/six_domain.h>
#include <security/mac_six/six_resource.h>
#include <six/six_wait.h>

#define	SIX_RESOURCE_GRANT_MAX_DEPTH	64

enum six_resource_state {
	SIX_RESOURCE_ACTIVE = 1,
	SIX_RESOURCE_REVOKING,
	SIX_RESOURCE_DEAD,
};

struct six_resource_tag {
	u_int		srt_refs;
	struct mtx	srt_lock;
	struct cv	srt_drain;
	struct six_resource_key srt_key;
	struct six_domain_charge *srt_memory_charge;
	TAILQ_HEAD(, six_resource_grant) srt_grants;
	u_int		srt_active_effects;
	enum six_resource_state srt_state;
};

struct six_resource_grant {
	TAILQ_ENTRY(six_resource_grant) srg_link;
	LIST_ENTRY(six_resource_grant) srg_global_link;
	u_int		srg_refs;
	struct six_resource_tag *srg_tag;
	struct six_resource_grant *srg_parent;
	struct six_grant_set *srg_grant_set;
	struct six_domain_charge *srg_memory_charge;
	struct mac_six_subject_token srg_subject;
	uint64_t	srg_rights;
	u_int		srg_active_effects;
	uint32_t	srg_depth;
	bool		srg_registered;
	bool		srg_global_registered;
	bool		srg_domain_revoked;
	bool		srg_ancestor_revoked;
	bool		srg_revoked;
};

static MALLOC_DEFINE(M_SIX_RESOURCE, "six_resource",
    "SIX typed resource grants");
static LIST_HEAD(, six_resource_grant) six_resource_grants =
    LIST_HEAD_INITIALIZER(six_resource_grants);
static struct mtx six_resource_grants_lock;
MTX_SYSINIT(six_resource_grants, &six_resource_grants_lock,
    "SIX resource grants", MTX_DEF);

static bool
six_resource_key_valid(const struct six_resource_key *key)
{

	return (key != NULL && key->srk_scope != 0 &&
	    key->srk_object != 0 && key->srk_generation != 0 &&
	    key->srk_class >= SIX_RESOURCE_FILE &&
	    key->srk_class <= SIX_RESOURCE_MEMORY &&
	    (key->srk_flags & ~SIX_RESOURCE_KEY_FLAGS_ALL) == 0);
}

static bool
six_resource_subject_equal(const struct mac_six_subject_token *first,
    const struct mac_six_subject_token *second)
{

	return (first->mst_principal_id == second->mst_principal_id &&
	    first->mst_domain_id == second->mst_domain_id &&
	    first->mst_domain_generation == second->mst_domain_generation &&
	    first->mst_policy_epoch == second->mst_policy_epoch);
}

static bool
six_resource_grant_live_locked(struct six_resource_grant *grant)
{

	mtx_assert(&grant->srg_tag->srt_lock, MA_OWNED);
	for (; grant != NULL; grant = grant->srg_parent) {
		if (grant->srg_revoked)
			return (false);
	}
	return (true);
}

bool
six_resource_grant_revoked(struct six_resource_grant *grant)
{
	bool revoked;

	mtx_lock(&grant->srg_tag->srt_lock);
	revoked = grant->srg_tag->srt_state != SIX_RESOURCE_ACTIVE ||
	    !six_resource_grant_live_locked(grant);
	mtx_unlock(&grant->srg_tag->srt_lock);
	return (revoked);
}

static int
six_resource_tag_alloc_impl(const struct six_resource_key *key,
    struct six_domain *domain, uint64_t generation,
    struct six_resource_tag **tagp)
{
	struct six_resource_tag *tag;
	struct six_domain_charge *memory;
	int error;

	if (!six_resource_key_valid(key) || tagp == NULL)
		return (EINVAL);
	*tagp = NULL;
	memory = NULL;
	if (domain != NULL) {
		error = six_domain_charge_try_acquire(domain,
		    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*tag), generation, &memory);
		if (error != 0)
			return (error);
	}
	tag = malloc(sizeof(*tag), M_SIX_RESOURCE, M_WAITOK | M_ZERO);
	refcount_init(&tag->srt_refs, 1);
	mtx_init(&tag->srt_lock, "SIX resource", NULL, MTX_DEF);
	cv_init(&tag->srt_drain, "SIX resource drain");
	TAILQ_INIT(&tag->srt_grants);
	tag->srt_key = *key;
	tag->srt_memory_charge = memory;
	tag->srt_state = SIX_RESOURCE_ACTIVE;
	*tagp = tag;
	return (0);
}

int
six_resource_tag_alloc(const struct six_resource_key *key,
    struct six_resource_tag **tagp)
{

	return (six_resource_tag_alloc_impl(key, NULL, 0, tagp));
}

int
six_resource_tag_alloc_domain(const struct six_resource_key *key,
    struct six_domain *domain, uint64_t generation,
    struct six_resource_tag **tagp)
{

	if (!six_resource_key_valid(key) || tagp == NULL || generation == 0)
		return (EINVAL);
	*tagp = NULL;
	if (domain == NULL)
		return (ENOTCAPABLE);
	return (six_resource_tag_alloc_impl(key, domain, generation, tagp));
}

int
six_resource_tag_alloc_cache(const struct six_resource_key *key,
    struct six_domain *domain, uint64_t generation,
    struct six_resource_tag **tagp)
{
	struct six_domain *owner;
	struct six_domain_effect effect;
	int error;

	if (!six_resource_key_valid(key) || tagp == NULL || generation == 0)
		return (EINVAL);
	*tagp = NULL;
	if (domain == NULL)
		return (ENOTCAPABLE);
	if (six_domain_generation(domain) != generation)
		return (ESTALE);
	error = six_domain_effect_enter(domain, generation,
	    six_domain_policy_epoch(domain), &effect);
	if (error != 0)
		return (error);
	/* Cached vnode labels must not pin an application's retired generation. */
	owner = six_domain_cache_owner_hold(domain);
	error = six_resource_tag_alloc_domain(key, owner,
	    six_domain_generation(owner), tagp);
	six_domain_drop(owner);
	six_domain_effect_exit(&effect);
	return (error);
}

int
six_resource_tag_alloc_cache_cred(const struct six_resource_key *key,
    const struct ucred *cred, struct six_resource_tag **tagp)
{
	struct six_domain *domain;
	int error;

	if (!six_resource_key_valid(key) || cred == NULL || tagp == NULL)
		return (EINVAL);
	*tagp = NULL;
	error = mac_six_cred_domain(cred, &domain);
	if (error != 0)
		return (error);
	if (domain != NULL)
		error = six_resource_tag_alloc_cache(key, domain,
		    six_domain_generation(domain), tagp);
	else
		error = six_resource_tag_alloc(key, tagp);
	if (domain != NULL)
		six_domain_drop(domain);
	return (error);
}

void
six_resource_tag_hold(struct six_resource_tag *tag)
{

	refcount_acquire(&tag->srt_refs);
}

void
six_resource_tag_drop(struct six_resource_tag *tag)
{
	struct six_domain_charge *memory;

	if (tag == NULL || !refcount_release(&tag->srt_refs))
		return;
	KASSERT(tag->srt_active_effects == 0,
	    ("destroying active SIX resource"));
	KASSERT(TAILQ_EMPTY(&tag->srt_grants),
	    ("destroying SIX resource with registered grants"));
	cv_destroy(&tag->srt_drain);
	mtx_destroy(&tag->srt_lock);
	memory = tag->srt_memory_charge;
	free(tag, M_SIX_RESOURCE);
	six_domain_charge_release(memory);
}

int
six_resource_tag_key(struct six_resource_tag *tag,
    struct six_resource_key *key)
{

	if (tag == NULL || key == NULL)
		return (EINVAL);
	mtx_lock(&tag->srt_lock);
	*key = tag->srt_key;
	mtx_unlock(&tag->srt_lock);
	return (0);
}

void
six_resource_tag_revoke_begin(struct six_resource_tag *tag)
{

	mtx_lock(&tag->srt_lock);
	if (tag->srt_state == SIX_RESOURCE_ACTIVE)
		tag->srt_state = SIX_RESOURCE_REVOKING;
	mtx_unlock(&tag->srt_lock);
	six_wait_notify(tag);
	six_wait_authority_notify();
}

bool
six_resource_tag_revoked(struct six_resource_tag *tag)
{
	bool revoked;

	mtx_lock(&tag->srt_lock);
	revoked = tag->srt_state != SIX_RESOURCE_ACTIVE;
	mtx_unlock(&tag->srt_lock);
	return (revoked);
}

void
six_resource_tag_revoke_drain(struct six_resource_tag *tag)
{

	mtx_lock(&tag->srt_lock);
	if (tag->srt_state == SIX_RESOURCE_ACTIVE)
		tag->srt_state = SIX_RESOURCE_REVOKING;
	six_wait_notify(tag);
	six_wait_authority_notify();
	while (tag->srt_active_effects != 0)
		cv_wait(&tag->srt_drain, &tag->srt_lock);
	tag->srt_state = SIX_RESOURCE_DEAD;
	cv_broadcast(&tag->srt_drain);
	mtx_unlock(&tag->srt_lock);
	six_resource_tag_revoke_mappings(tag);
	six_wait_authority_notify();
}

bool
six_resource_grant_has_tag(struct six_resource_grant *grant,
    struct six_resource_tag *tag)
{

	return (grant != NULL && tag != NULL && grant->srg_tag == tag);
}

void
six_resource_grant_hold(struct six_resource_grant *grant)
{

	refcount_acquire(&grant->srg_refs);
}

void
six_resource_grant_drop(struct six_resource_grant *grant)
{
	struct six_resource_grant *parent;
	struct six_resource_tag *tag;
	struct six_grant_set *grant_set;
	struct six_domain_charge *memory;

	if (grant == NULL || !refcount_release(&grant->srg_refs))
		return;
	KASSERT(grant->srg_active_effects == 0,
	    ("destroying active SIX resource grant"));
	tag = grant->srg_tag;
	mtx_lock(&six_resource_grants_lock);
	if (grant->srg_global_registered) {
		LIST_REMOVE(grant, srg_global_link);
		grant->srg_global_registered = false;
	}
	mtx_unlock(&six_resource_grants_lock);
	mtx_lock(&tag->srt_lock);
	if (grant->srg_registered) {
		TAILQ_REMOVE(&tag->srt_grants, grant, srg_link);
		grant->srg_registered = false;
	}
	mtx_unlock(&tag->srt_lock);
	parent = grant->srg_parent;
	grant_set = grant->srg_grant_set;
	memory = grant->srg_memory_charge;
	free(grant, M_SIX_RESOURCE);
	if (parent != NULL)
		six_resource_grant_drop(parent);
	mac_six_grant_set_drop(grant_set);
	six_resource_tag_drop(tag);
	six_domain_charge_release(memory);
}

static int
six_resource_grant_alloc_impl(struct six_resource_tag *tag,
    struct six_resource_grant *parent, const struct ucred *target,
    uint64_t rights, struct six_domain *domain,
    struct six_resource_grant **grantp)
{
	struct mac_six_subject_token subject;
	struct six_resource_grant *grant;
	struct six_grant_set *grant_set;
	struct six_domain_charge *memory;
	int error;

	if (tag == NULL || target == NULL || rights == 0 || grantp == NULL)
		return (EINVAL);
	*grantp = NULL;
	error = mac_six_subject_acquire(target, &subject, &grant_set);
	if (error != 0)
		return (error);
	memory = NULL;
	if (domain != NULL) {
		if (six_domain_id(domain) != subject.mst_domain_id ||
		    six_domain_grant_set(domain) != grant_set)
			error = EAUTH;
		else
			error = six_domain_charge_try_acquire(domain,
			    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*grant),
			    subject.mst_domain_generation, &memory);
		if (error != 0) {
			mac_six_grant_set_drop(grant_set);
			return (error);
		}
	}
	grant = malloc(sizeof(*grant), M_SIX_RESOURCE, M_WAITOK | M_ZERO);
	refcount_init(&grant->srg_refs, 1);
	grant->srg_tag = tag;
	six_resource_tag_hold(tag);
	grant->srg_grant_set = grant_set;
	grant->srg_memory_charge = memory;
	grant->srg_subject = subject;
	grant->srg_rights = rights;

	mtx_lock(&tag->srt_lock);
	if (tag->srt_state != SIX_RESOURCE_ACTIVE)
		error = ECANCELED;
	else if (parent != NULL && parent->srg_tag != tag)
		error = EINVAL;
	else if (parent != NULL && parent->srg_depth >=
	    SIX_RESOURCE_GRANT_MAX_DEPTH)
		error = ELOOP;
	else if (parent != NULL &&
	    (rights & ~parent->srg_rights) != 0)
		error = ENOTCAPABLE;
	else if (parent != NULL && !six_resource_grant_live_locked(parent))
		error = ECANCELED;
	else {
		grant->srg_parent = parent;
		if (parent != NULL) {
			six_resource_grant_hold(parent);
			grant->srg_depth = parent->srg_depth + 1;
		}
		TAILQ_INSERT_TAIL(&tag->srt_grants, grant, srg_link);
		grant->srg_registered = true;
		error = 0;
	}
	mtx_unlock(&tag->srt_lock);
	if (error != 0) {
		grant->srg_parent = NULL;
		six_resource_grant_drop(grant);
		return (error);
	}
	mtx_lock(&six_resource_grants_lock);
	LIST_INSERT_HEAD(&six_resource_grants, grant, srg_global_link);
	grant->srg_global_registered = true;
	mtx_unlock(&six_resource_grants_lock);
	*grantp = grant;
	return (0);
}

int
six_resource_grant_alloc(struct six_resource_tag *tag,
    struct six_resource_grant *parent, const struct ucred *target,
    uint64_t rights, struct six_resource_grant **grantp)
{
	struct six_domain *domain;
	int error;

	if (tag == NULL || target == NULL || rights == 0 || grantp == NULL)
		return (EINVAL);
	*grantp = NULL;
	error = mac_six_cred_domain(target, &domain);
	if (error != 0)
		return (error);
	error = six_resource_grant_alloc_impl(tag, parent, target, rights,
	    domain, grantp);
	if (domain != NULL)
		six_domain_drop(domain);
	return (error);
}

int
six_resource_grant_alloc_domain(struct six_resource_tag *tag,
    struct six_resource_grant *parent, const struct ucred *target,
    uint64_t rights, struct six_domain *domain,
    struct six_resource_grant **grantp)
{

	if (tag == NULL || target == NULL || rights == 0 || grantp == NULL)
		return (EINVAL);
	*grantp = NULL;
	if (domain == NULL)
		return (ENOTCAPABLE);
	return (six_resource_grant_alloc_impl(tag, parent, target, rights,
	    domain, grantp));
}

void
six_resource_grant_revoke_begin(struct six_resource_grant *grant)
{
	struct six_resource_tag *tag;

	tag = grant->srg_tag;
	mtx_lock(&tag->srt_lock);
	grant->srg_revoked = true;
	mtx_unlock(&tag->srt_lock);
	six_wait_notify(tag);
	six_wait_authority_notify();
}

void
six_resource_grant_retire(struct six_resource_grant *grant)
{
	struct six_resource_tag *tag;

	tag = grant->srg_tag;
	mtx_lock(&tag->srt_lock);
	grant->srg_revoked = true;
	six_wait_notify(tag);
	six_wait_authority_notify();
	while (grant->srg_active_effects != 0)
		cv_wait(&tag->srt_drain, &tag->srt_lock);
	mtx_unlock(&tag->srt_lock);
	six_wait_authority_notify();
}

void
six_resource_grant_revoke_drain(struct six_resource_grant *grant)
{

	six_resource_grant_retire(grant);
	six_resource_grant_revoke_mappings(grant);
}

void
six_resource_grant_revoke_descendants(struct six_resource_grant *ancestor)
{
	struct six_resource_grant *grant, *match, *parent;
	bool descends;

	if (ancestor == NULL)
		return;
	for (;;) {
		match = NULL;
		mtx_lock(&six_resource_grants_lock);
		LIST_FOREACH(grant, &six_resource_grants, srg_global_link) {
			if (grant == ancestor || grant->srg_tag != ancestor->srg_tag ||
			    grant->srg_ancestor_revoked)
				continue;
			descends = false;
			for (parent = grant->srg_parent; parent != NULL;
			    parent = parent->srg_parent) {
				if (parent == ancestor) {
					descends = true;
					break;
				}
			}
			if (!descends ||
			    !refcount_acquire_if_not_zero(&grant->srg_refs))
				continue;
			grant->srg_ancestor_revoked = true;
			match = grant;
			break;
		}
		mtx_unlock(&six_resource_grants_lock);
		if (match == NULL)
			break;
		six_resource_grant_revoke_begin(match);
		six_resource_grant_revoke_drain(match);
		six_resource_grant_drop(match);
	}
}

bool
six_resource_grant_descends(struct six_resource_grant *grant,
    struct six_resource_grant *ancestor)
{
	struct six_resource_tag *tag;
	bool found;

	if (grant == NULL || ancestor == NULL || grant->srg_tag !=
	    ancestor->srg_tag)
		return (false);
	tag = grant->srg_tag;
	mtx_lock(&tag->srt_lock);
	found = false;
	for (; grant != NULL; grant = grant->srg_parent) {
		if (grant == ancestor) {
			found = true;
			break;
		}
	}
	mtx_unlock(&tag->srt_lock);
	return (found);
}

void
six_resource_grant_set_revoke(struct six_grant_set *grant_set)
{
	struct six_resource_grant *grant, *match;

	if (grant_set == NULL)
		return;
	for (;;) {
		match = NULL;
		mtx_lock(&six_resource_grants_lock);
		LIST_FOREACH(grant, &six_resource_grants, srg_global_link) {
			if (grant->srg_grant_set != grant_set ||
			    grant->srg_domain_revoked ||
			    !refcount_acquire_if_not_zero(&grant->srg_refs))
				continue;
			grant->srg_domain_revoked = true;
			match = grant;
			break;
		}
		mtx_unlock(&six_resource_grants_lock);
		if (match == NULL)
			break;
		six_resource_grant_revoke_begin(match);
		six_resource_grant_revoke_drain(match);
		six_resource_grant_drop(match);
	}
}

int
six_resource_guard_enter(struct six_resource_tag *tag,
    struct six_resource_grant *grant, const struct ucred *subject,
    uint64_t rights, struct six_resource_guard *guard)
{
	struct mac_six_subject_token token;
	struct six_resource_grant *ancestor;
	struct six_grant_set *grant_set;
	int error;

	if (tag == NULL || grant == NULL || subject == NULL || rights == 0 ||
	    guard == NULL || grant->srg_tag != tag)
		return (EINVAL);
	memset(guard, 0, sizeof(*guard));
	error = mac_six_subject_acquire(subject, &token, &grant_set);
	if (error != 0)
		return (error);
	if (grant_set != grant->srg_grant_set ||
	    !six_resource_subject_equal(&token, &grant->srg_subject)) {
		mac_six_grant_set_drop(grant_set);
		return (EAUTH);
	}
	error = mac_six_effect_guard_enter(grant_set,
	    token.mst_domain_generation, token.mst_policy_epoch,
	    &guard->srg_domain_guard);
	mac_six_grant_set_drop(grant_set);
	if (error != 0)
		return (error);

	mtx_lock(&tag->srt_lock);
	if (tag->srt_state != SIX_RESOURCE_ACTIVE ||
	    !six_resource_grant_live_locked(grant))
		error = ECANCELED;
	else if ((rights & ~grant->srg_rights) != 0)
		error = ENOTCAPABLE;
	else if (tag->srt_active_effects == ~0U)
		error = EOVERFLOW;
	else {
		for (ancestor = grant; ancestor != NULL;
		    ancestor = ancestor->srg_parent) {
			if (ancestor->srg_active_effects == ~0U)
				break;
		}
		if (ancestor != NULL)
			error = EOVERFLOW;
		else {
			tag->srt_active_effects++;
			for (ancestor = grant; ancestor != NULL;
			    ancestor = ancestor->srg_parent)
				ancestor->srg_active_effects++;
			six_resource_tag_hold(tag);
			six_resource_grant_hold(grant);
			guard->srg_tag = tag;
			guard->srg_grant = grant;
			guard->srg_rights = rights;
			guard->srg_active = true;
			error = 0;
		}
	}
	mtx_unlock(&tag->srt_lock);
	if (error != 0)
		mac_six_effect_guard_exit(&guard->srg_domain_guard);
	return (error);
}

int
six_resource_grant_map_protection(struct six_resource_grant *grant,
    int *protp)
{
	uint64_t map, read, write, exec;
	int prot;

	if (grant == NULL || protp == NULL)
		return (EINVAL);
	prot = PROT_NONE;
	exec = 0;
	switch (grant->srg_tag->srt_key.srk_class) {
	case SIX_RESOURCE_FILE:
	case SIX_RESOURCE_STATE:
		map = SIX_RIGHT_FILE_MAP;
		read = SIX_RIGHT_FILE_READ;
		write = SIX_RIGHT_FILE_WRITE;
		if (grant->srg_tag->srt_key.srk_class == SIX_RESOURCE_FILE)
			exec = SIX_RIGHT_FILE_EXEC;
		break;
	case SIX_RESOURCE_IPC:
		map = MAC_SIX_RESOURCE_MAP;
		read = MAC_SIX_RESOURCE_READ;
		write = MAC_SIX_RESOURCE_WRITE;
		/* IPC has no separate EXEC right; existing MAP policy governs it. */
		exec = MAC_SIX_RESOURCE_MAP;
		break;
	case SIX_RESOURCE_DEVICE:
	case SIX_RESOURCE_DISPLAY:
		map = SIX_RIGHT_DEVICE_MAP;
		read = SIX_RIGHT_DEVICE_READ;
		write = SIX_RIGHT_DEVICE_WRITE;
		break;
	case SIX_RESOURCE_MEMORY:
		map = SIX_RIGHT_MEMORY_MAP;
		read = SIX_RIGHT_MEMORY_READ;
		write = SIX_RIGHT_MEMORY_WRITE;
		exec = SIX_RIGHT_MEMORY_EXEC;
		break;
	default:
		return (ENOTCAPABLE);
	}
	if ((grant->srg_rights & map) == 0)
		return (ENOTCAPABLE);
	if ((grant->srg_rights & read) != 0)
		prot |= PROT_READ;
	if ((grant->srg_rights & write) != 0)
		prot |= PROT_WRITE;
	if ((grant->srg_rights & exec) != 0)
		prot |= PROT_EXEC;
	*protp = prot;
	return (0);
}

int
six_resource_mapping_guard_enter(struct six_resource_grant *grant,
    const struct ucred *subject, struct six_resource_guard *guard)
{
	struct six_resource_tag *tag;
	uint64_t rights;

	if (grant == NULL || subject == NULL || guard == NULL)
		return (EINVAL);
	tag = grant->srg_tag;
	switch (tag->srt_key.srk_class) {
	case SIX_RESOURCE_FILE:
	case SIX_RESOURCE_STATE:
		rights = SIX_RIGHT_FILE_MAP;
		break;
	case SIX_RESOURCE_IPC:
		rights = MAC_SIX_RESOURCE_MAP;
		break;
	case SIX_RESOURCE_DEVICE:
	case SIX_RESOURCE_DISPLAY:
		rights = SIX_RIGHT_DEVICE_MAP;
		break;
	case SIX_RESOURCE_MEMORY:
		rights = SIX_RIGHT_MEMORY_MAP;
		break;
	default:
		return (ENOTCAPABLE);
	}
	return (six_resource_guard_enter(tag, grant, subject, rights, guard));
}

int
six_resource_guard_lookup(struct six_resource_tag *tag,
    const struct ucred *subject, uint64_t rights,
    struct six_resource_guard *guard)
{
	struct mac_six_subject_token token;
	struct six_resource_grant *grant, *match;
	struct six_grant_set *grant_set;
	int error;

	if (tag == NULL || subject == NULL || rights == 0 || guard == NULL)
		return (EINVAL);
	memset(guard, 0, sizeof(*guard));
	error = mac_six_subject_acquire(subject, &token, &grant_set);
	if (error != 0)
		return (error);
	match = NULL;
	mtx_lock(&tag->srt_lock);
	if (tag->srt_state != SIX_RESOURCE_ACTIVE)
		error = ECANCELED;
	else {
		TAILQ_FOREACH(grant, &tag->srt_grants, srg_link) {
			if (grant->srg_grant_set != grant_set ||
			    !six_resource_subject_equal(&grant->srg_subject,
			    &token) || (rights & ~grant->srg_rights) != 0 ||
			    !six_resource_grant_live_locked(grant))
				continue;
			six_resource_grant_hold(grant);
			match = grant;
			break;
		}
		error = match == NULL ? ENOTCAPABLE : 0;
	}
	mtx_unlock(&tag->srt_lock);
	mac_six_grant_set_drop(grant_set);
	if (error != 0)
		return (error);
	error = six_resource_guard_enter(tag, match, subject, rights, guard);
	six_resource_grant_drop(match);
	return (error);
}

void
six_resource_guard_exit(struct six_resource_guard *guard)
{
	struct six_resource_grant *ancestor, *grant;
	struct six_resource_tag *tag;

	if (guard == NULL || !guard->srg_active)
		return;
	tag = guard->srg_tag;
	grant = guard->srg_grant;
	mtx_lock(&tag->srt_lock);
	KASSERT(tag->srt_active_effects != 0,
	    ("SIX resource effect underflow"));
	tag->srt_active_effects--;
	for (ancestor = grant; ancestor != NULL;
	    ancestor = ancestor->srg_parent) {
		KASSERT(ancestor->srg_active_effects != 0,
		    ("SIX resource grant effect underflow"));
		ancestor->srg_active_effects--;
	}
	cv_broadcast(&tag->srt_drain);
	mtx_unlock(&tag->srt_lock);
	guard->srg_tag = NULL;
	guard->srg_grant = NULL;
	guard->srg_rights = 0;
	guard->srg_active = false;
	mac_six_effect_guard_exit(&guard->srg_domain_guard);
	six_resource_grant_drop(grant);
	six_resource_tag_drop(tag);
}
