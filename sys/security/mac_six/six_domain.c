/*-
 * SPDX-License-Identifier: MPL-2.0
 */

/*
 * MTS domain control record.
 *
 * The record replaces the opaque domain identity payload with the state the
 * kernel needs to decide every domain-scoped question: an immutable identity
 * and generation, an atomic policy epoch, a monotonic ACTIVE, REVOKING, DEAD
 * lifetime, the root grant set, the set of effect guards that are still
 * pre-linearization, and the task, memory, handle, IPC, and request charges.
 *
 * Only a controller reference can advance the policy epoch, change a budget,
 * begin teardown, or allocate a successor generation.  Applications and the
 * USH broker hold no controller reference, so they can request a policy
 * change but cannot perform one.
 */

#ifdef SIX_DOMAIN_HOST_HARNESS
#include "six-domain-harness.h"
#else
#include "opt_six.h"

#include <sys/param.h>
#include <sys/condvar.h>
#include <sys/errno.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/refcount.h>
#include <sys/systm.h>

#include <machine/atomic.h>

#include <security/mac_six/mac_six.h>
#include <six/six_channel.h>
#include <six/six_wait.h>
#endif

#include <security/mac_six/six_domain.h>

#ifndef SIX_DOMAIN_HOST_HARNESS
static MALLOC_DEFINE(M_SIX_DOMAIN, "six_domain", "SIX MTS domain control");
#endif

/*
 * The successor slot is single use.  It is reserved under the domain lock
 * before the successor record is allocated and is only closed once that
 * allocation has succeeded, so a failed attempt hands the slot back to a
 * later caller while a successful one closes it for good.
 */
enum six_domain_successor_state {
	SIX_DOMAIN_SUCCESSOR_FREE = 0,
	SIX_DOMAIN_SUCCESSOR_RESERVED,
	SIX_DOMAIN_SUCCESSOR_TAKEN
};

struct six_domain {
	u_int		sdm_refs;
	struct mtx	sdm_lock;
	struct cv	sdm_drain;
	uint64_t	sdm_id;
	uint64_t	sdm_generation;
	uint64_t	sdm_image_id;
	volatile uint64_t sdm_policy_epoch;
	uint64_t	sdm_controller_cookie;
	uint64_t	sdm_request_nonce;
	struct six_grant_set *sdm_grant_set;
	six_domain_release_fn *sdm_release;
	void		*sdm_release_arg;
	uint64_t	sdm_used[SIX_DOMAIN_CHARGE_COUNT];
	uint64_t	sdm_limit[SIX_DOMAIN_CHARGE_COUNT];
	u_int		sdm_active_effects;
	u_int		sdm_pending_requests;
	TAILQ_HEAD(, six_domain_request) sdm_requests;
	enum six_domain_state sdm_state;
	enum six_domain_successor_state sdm_successor;
	bool		sdm_controller_bound;
	bool		sdm_teardown_active;
	bool		sdm_epoch_retiring;
};

struct six_domain_charge {
	u_int		sdg_refs;
	struct six_domain *sdg_domain;
	uint64_t	sdg_amount;
	enum six_domain_charge_class sdg_class;
};

static void	six_domain_request_retire(struct six_domain *,
		    struct six_domain_request *);

/*
 * A successor may only be created while the record holds exactly the caller's
 * reference and the controller token's reference.
 */
#define	SIX_DOMAIN_SUCCESSOR_REFS	2

void
six_domain_limits_default(struct six_domain_limits *limits)
{

	memset(limits, 0, sizeof(*limits));
	limits->sdl_limit[SIX_DOMAIN_CHARGE_TASK] =
	    SIX_DOMAIN_TASK_LIMIT_DEFAULT;
	limits->sdl_limit[SIX_DOMAIN_CHARGE_MEMORY] =
	    SIX_DOMAIN_MEMORY_LIMIT_DEFAULT;
	limits->sdl_limit[SIX_DOMAIN_CHARGE_HANDLE] =
	    SIX_DOMAIN_HANDLE_LIMIT_DEFAULT;
	limits->sdl_limit[SIX_DOMAIN_CHARGE_IPC] =
	    SIX_DOMAIN_IPC_LIMIT_DEFAULT;
	limits->sdl_limit[SIX_DOMAIN_CHARGE_REQUEST] =
	    SIX_DOMAIN_REQUEST_LIMIT_DEFAULT;
}

struct six_domain *
six_domain_alloc(const struct six_domain_config *config)
{
	struct six_domain *domain;
	u_int class;

	if (config == NULL || config->sdc_id == 0 ||
	    config->sdc_generation == 0 || config->sdc_policy_epoch == 0 ||
	    config->sdc_image_id == 0 || config->sdc_grant_set == NULL)
		return (NULL);
	domain = malloc(sizeof(*domain), M_SIX_DOMAIN, M_WAITOK | M_ZERO);
	refcount_init(&domain->sdm_refs, 1);
	mtx_init(&domain->sdm_lock, "SIX domain", NULL, MTX_DEF);
	cv_init(&domain->sdm_drain, "SIX domain drain");
	domain->sdm_id = config->sdc_id;
	domain->sdm_generation = config->sdc_generation;
	domain->sdm_image_id = config->sdc_image_id;
	domain->sdm_policy_epoch = config->sdc_policy_epoch;
	domain->sdm_grant_set = config->sdc_grant_set;
	mac_six_grant_set_hold(domain->sdm_grant_set);
	domain->sdm_release = config->sdc_release;
	domain->sdm_release_arg = config->sdc_release_arg;
	for (class = 0; class < SIX_DOMAIN_CHARGE_COUNT; class++)
		domain->sdm_limit[class] = config->sdc_limits.sdl_limit[class];
	domain->sdm_state = SIX_DOMAIN_ACTIVE;
	TAILQ_INIT(&domain->sdm_requests);
	return (domain);
}

void
six_domain_hold(struct six_domain *domain)
{

	refcount_acquire(&domain->sdm_refs);
}

void
six_domain_drop(struct six_domain *domain)
{
	struct six_grant_set *grant_set;
	u_int class;

	if (!refcount_release(&domain->sdm_refs))
		return;
	for (class = 0; class < SIX_DOMAIN_CHARGE_COUNT; class++)
		KASSERT(domain->sdm_used[class] == 0,
		    ("SIX domain freed with an outstanding charge"));
	KASSERT(domain->sdm_active_effects == 0 &&
	    domain->sdm_pending_requests == 0,
	    ("SIX domain freed with in-flight work"));
	KASSERT(TAILQ_EMPTY(&domain->sdm_requests),
	    ("SIX domain freed with linked requests"));
	grant_set = domain->sdm_grant_set;
	domain->sdm_grant_set = NULL;
	cv_destroy(&domain->sdm_drain);
	mtx_destroy(&domain->sdm_lock);
	free(domain, M_SIX_DOMAIN);
	mac_six_grant_set_drop(grant_set);
}

uint64_t
six_domain_id(const struct six_domain *domain)
{

	return (domain->sdm_id);
}

uint64_t
six_domain_generation(const struct six_domain *domain)
{

	return (domain->sdm_generation);
}

uint64_t
six_domain_image_id(const struct six_domain *domain)
{

	return (domain->sdm_image_id);
}

uint64_t
six_domain_policy_epoch(struct six_domain *domain)
{

	return (atomic_load_acq_64(&domain->sdm_policy_epoch));
}

struct six_grant_set *
six_domain_grant_set(const struct six_domain *domain)
{

	return (domain->sdm_grant_set);
}

void
six_domain_snapshot(struct six_domain *domain,
    struct six_domain_status *status)
{
	u_int class;

	memset(status, 0, sizeof(*status));
	mtx_lock(&domain->sdm_lock);
	status->sds_id = domain->sdm_id;
	status->sds_generation = domain->sdm_generation;
	status->sds_policy_epoch = domain->sdm_policy_epoch;
	for (class = 0; class < SIX_DOMAIN_CHARGE_COUNT; class++) {
		status->sds_used[class] = domain->sdm_used[class];
		status->sds_limit[class] = domain->sdm_limit[class];
	}
	status->sds_state = (uint32_t)domain->sdm_state;
	status->sds_active_effects = domain->sdm_active_effects;
	status->sds_pending_requests = domain->sdm_pending_requests;
	status->sds_references = refcount_load(&domain->sdm_refs);
	status->sds_controller_bound = domain->sdm_controller_bound;
	status->sds_successor_taken =
	    domain->sdm_successor == SIX_DOMAIN_SUCCESSOR_TAKEN;
	mtx_unlock(&domain->sdm_lock);
}

/*
 * Bind the single controller reference.  The cookie is the proof that a
 * caller received the controller through authenticated bootstrap rather than
 * by forging the structure; a second bind attempt is refused so that a wrong
 * Atom instance cannot displace the first one.
 */
int
six_domain_controller_bind(struct six_domain *domain, uint64_t rights,
    struct six_domain_controller *controller)
{
	uint64_t cookie;

	if (controller == NULL || rights == 0 ||
	    (rights & ~SIX_DOMAIN_RIGHTS_CONTROLLER) != 0)
		return (EINVAL);
	cookie = mac_six_random_cookie();
	memset(controller, 0, sizeof(*controller));
	mtx_lock(&domain->sdm_lock);
	if (domain->sdm_controller_bound) {
		mtx_unlock(&domain->sdm_lock);
		return (EEXIST);
	}
	if (domain->sdm_state != SIX_DOMAIN_ACTIVE) {
		mtx_unlock(&domain->sdm_lock);
		return (ECANCELED);
	}
	domain->sdm_controller_bound = true;
	domain->sdm_controller_cookie = cookie;
	mtx_unlock(&domain->sdm_lock);
	/*
	 * The token owns a domain reference of its own, so sdc_domain stays
	 * valid for the whole life of the token no matter what happens to the
	 * structure that stores it.
	 */
	six_domain_hold(domain);
	controller->sdc_domain = domain;
	controller->sdc_cookie = cookie;
	controller->sdc_rights = rights;
	return (0);
}

void
six_domain_controller_release(struct six_domain_controller *controller)
{
	struct six_domain *domain;

	if (controller == NULL || controller->sdc_domain == NULL)
		return;
	domain = controller->sdc_domain;
	mtx_lock(&domain->sdm_lock);
	if (domain->sdm_controller_cookie == controller->sdc_cookie) {
		domain->sdm_controller_bound = false;
		domain->sdm_controller_cookie = 0;
	}
	mtx_unlock(&domain->sdm_lock);
	memset(controller, 0, sizeof(*controller));
	six_domain_drop(domain);
}

/*
 * Resolve a controller token to its domain exactly once.  Every controller
 * operation goes through this, so no operation reads sdc_domain a second time
 * after its authorization check.
 */
static int
six_domain_controller_resolve(const struct six_domain_controller *controller,
    uint64_t rights, struct six_domain **domainp)
{
	struct six_domain *domain;
	int error;

	if (controller == NULL || rights == 0 ||
	    (rights & ~SIX_DOMAIN_RIGHTS_CONTROLLER) != 0 ||
	    (rights & ~controller->sdc_rights) != 0 ||
	    controller->sdc_cookie == 0)
		return (EPERM);
	domain = controller->sdc_domain;
	if (domain == NULL)
		return (EPERM);
	mtx_lock(&domain->sdm_lock);
	error = domain->sdm_controller_bound &&
	    domain->sdm_controller_cookie == controller->sdc_cookie ? 0 : EPERM;
	mtx_unlock(&domain->sdm_lock);
	if (error != 0)
		return (error);
	*domainp = domain;
	return (0);
}

int
six_domain_controller_check(const struct six_domain_controller *controller,
    uint64_t rights)
{
	struct six_domain *domain;

	return (six_domain_controller_resolve(controller, rights, &domain));
}

int
six_domain_epoch_precheck(const struct six_domain_controller *controller,
    uint64_t policy_epoch)
{
	struct six_domain *domain;
	int error;

	error = six_domain_controller_resolve(controller,
	    SIX_DOMAIN_RIGHT_POLICY_EPOCH, &domain);
	if (error != 0)
		return (error);
	if (policy_epoch == 0)
		return (EINVAL);
	mtx_lock(&domain->sdm_lock);
	if (domain->sdm_state != SIX_DOMAIN_ACTIVE)
		error = ECANCELED;
	else if (policy_epoch <= domain->sdm_policy_epoch)
		error = ESTALE;
	else if (domain->sdm_active_effects != 0 || domain->sdm_epoch_retiring)
		error = EBUSY;
	else
		error = mac_six_grant_set_epoch_check(domain->sdm_grant_set,
		    policy_epoch);
	mtx_unlock(&domain->sdm_lock);
	return (error);
}

int
six_domain_advance_epoch(const struct six_domain_controller *controller,
    uint64_t policy_epoch)
{
	struct six_domain *domain;
	int error;

	error = six_domain_controller_resolve(controller,
	    SIX_DOMAIN_RIGHT_POLICY_EPOCH, &domain);
	if (error != 0)
		return (error);
	if (policy_epoch == 0)
		return (EINVAL);
	mtx_lock(&domain->sdm_lock);
	if (domain->sdm_state != SIX_DOMAIN_ACTIVE)
		error = ECANCELED;
	else if (domain->sdm_epoch_retiring)
		error = EBUSY;
	else if (policy_epoch == domain->sdm_policy_epoch)
		error = 0;
	else if (policy_epoch < domain->sdm_policy_epoch)
		error = ESTALE;
	else if (domain->sdm_active_effects != 0)
		error = EBUSY;
	else {
		error = mac_six_grant_set_advance_epoch(domain->sdm_grant_set,
		    policy_epoch);
		if (error == 0)
			atomic_store_rel_64(&domain->sdm_policy_epoch,
			    policy_epoch);
	}
	if (error == 0)
		domain->sdm_epoch_retiring = true;
	mtx_unlock(&domain->sdm_lock);
#ifndef SIX_DOMAIN_HOST_HARNESS
	if (error == 0)
		six_channel_retire(domain, policy_epoch);
#endif
	if (error == 0) {
		mtx_lock(&domain->sdm_lock);
		domain->sdm_epoch_retiring = false;
		cv_broadcast(&domain->sdm_drain);
		mtx_unlock(&domain->sdm_lock);
	}
	return (error);
}

int
six_domain_set_limit(const struct six_domain_controller *controller,
    enum six_domain_charge_class class, uint64_t limit)
{
	struct six_domain *domain;
	int error;

	error = six_domain_controller_resolve(controller,
	    SIX_DOMAIN_RIGHT_BUDGET, &domain);
	if (error != 0)
		return (error);
	if ((u_int)class >= SIX_DOMAIN_CHARGE_COUNT)
		return (EINVAL);
	mtx_lock(&domain->sdm_lock);
	if (domain->sdm_state != SIX_DOMAIN_ACTIVE)
		error = ECANCELED;
	else {
		domain->sdm_limit[class] = limit;
		error = 0;
	}
	mtx_unlock(&domain->sdm_lock);
	return (error);
}

/*
 * Teardown is idempotent and serialized through the record.  The waits for
 * in-flight effects, for the release callback, and for the root grant set all
 * happen without the global handle-authority lock, and the release callback
 * and grant-set revoke run with the domain lock dropped.
 */
int
six_domain_teardown(const struct six_domain_controller *controller)
{
	struct six_domain *domain;
	struct six_domain_request *request;
	six_domain_release_fn *release;
	void *release_arg;
	u_int canceled;
	int error;

	error = six_domain_controller_resolve(controller,
	    SIX_DOMAIN_RIGHT_TEARDOWN, &domain);
	if (error != 0)
		return (error);
	mtx_lock(&domain->sdm_lock);
	while (domain->sdm_teardown_active || domain->sdm_epoch_retiring)
		cv_wait(&domain->sdm_drain, &domain->sdm_lock);
	if (domain->sdm_state == SIX_DOMAIN_DEAD) {
		mtx_unlock(&domain->sdm_lock);
		return (0);
	}
	domain->sdm_state = SIX_DOMAIN_REVOKING;
	domain->sdm_teardown_active = true;
	while (domain->sdm_active_effects != 0)
		cv_wait(&domain->sdm_drain, &domain->sdm_lock);
	canceled = 0;
	while ((request = TAILQ_FIRST(&domain->sdm_requests)) != NULL) {
		KASSERT(atomic_load_acq_int(&request->sdr_state) ==
		    SIX_DOMAIN_REQUEST_PENDING,
		    ("SIX domain request list contains a non-pending request"));
		atomic_store_rel_int(&request->sdr_state,
		    SIX_DOMAIN_REQUEST_RETIRING);
		six_domain_request_retire(domain, request);
		canceled++;
	}
	release = domain->sdm_release;
	release_arg = domain->sdm_release_arg;
	mtx_unlock(&domain->sdm_lock);
	while (canceled != 0) {
		canceled--;
		six_domain_drop(domain);
	}

#ifndef SIX_DOMAIN_HOST_HARNESS
	six_channel_retire(domain, 0);
#endif
	error = release != NULL ? release(release_arg) : 0;
	if (error == 0)
		error = mac_six_grant_set_revoke(domain->sdm_grant_set);

	mtx_lock(&domain->sdm_lock);
	if (error == 0)
		domain->sdm_state = SIX_DOMAIN_DEAD;
	domain->sdm_teardown_active = false;
	cv_broadcast(&domain->sdm_drain);
	mtx_unlock(&domain->sdm_lock);
	return (error);
}

void
six_domain_quarantine(struct six_domain *domain)
{

	if (domain == NULL)
		return;
	mtx_lock(&domain->sdm_lock);
	if (domain->sdm_state == SIX_DOMAIN_ACTIVE)
		domain->sdm_state = SIX_DOMAIN_REVOKING;
#ifndef SIX_DOMAIN_HOST_HARNESS
	six_wait_notify(domain);
#endif
	cv_broadcast(&domain->sdm_drain);
	mtx_unlock(&domain->sdm_lock);
}

/*
 * A successor generation may only exist once the previous record is DEAD and
 * every charge, effect, request, and reference it handed out is gone.  IDs and
 * generations are never reused, so the successor must name a different ID and
 * a strictly higher generation.
 *
 * One DEAD record yields at most one successor.  The check and the claim are
 * a single critical section that leaves the slot RESERVED, so a racing caller
 * observes the claim rather than the pre-claim state and is refused.  The
 * slot is only closed after the successor record exists; a caller that fails
 * validation before claiming, or whose allocation is refused afterwards,
 * leaves the slot exactly as it found it, so a corrected retry can still win
 * it.  EEXIST therefore means the one successor was handed out and is final,
 * while EBUSY means the record is still in use or another caller holds the
 * claim, and is safe to retry.
 */
int
six_domain_successor(const struct six_domain_controller *controller,
    const struct six_domain_config *config, struct six_domain **successorp)
{
	struct six_domain *domain, *successor;
	u_int class;
	int error;

	error = six_domain_controller_resolve(controller,
	    SIX_DOMAIN_RIGHT_SUCCESSOR, &domain);
	if (error != 0)
		return (error);
	if (config == NULL || successorp == NULL)
		return (EINVAL);
	*successorp = NULL;
	if (config->sdc_id == domain->sdm_id ||
	    config->sdc_generation <= domain->sdm_generation)
		return (EINVAL);
	mtx_lock(&domain->sdm_lock);
	if (domain->sdm_successor == SIX_DOMAIN_SUCCESSOR_TAKEN)
		error = EEXIST;
	else if (domain->sdm_successor == SIX_DOMAIN_SUCCESSOR_RESERVED)
		error = EBUSY;
	else if (domain->sdm_state != SIX_DOMAIN_DEAD)
		error = EBUSY;
	else if (domain->sdm_active_effects != 0 ||
	    domain->sdm_pending_requests != 0)
		error = EBUSY;
	/*
	 * Only the caller's own reference and the controller token may remain.
	 * Any other holder is a mapping, descriptor, device context, task, or
	 * grant that still names this generation.
	 */
	else if (refcount_load(&domain->sdm_refs) !=
	    SIX_DOMAIN_SUCCESSOR_REFS)
		error = EBUSY;
	else
		error = 0;
	for (class = 0; error == 0 && class < SIX_DOMAIN_CHARGE_COUNT;
	    class++) {
		if (domain->sdm_used[class] != 0)
			error = EBUSY;
	}
	if (error == 0)
		domain->sdm_successor = SIX_DOMAIN_SUCCESSOR_RESERVED;
	mtx_unlock(&domain->sdm_lock);
	if (error != 0)
		return (error);

	successor = six_domain_alloc(config);

	mtx_lock(&domain->sdm_lock);
	KASSERT(domain->sdm_successor == SIX_DOMAIN_SUCCESSOR_RESERVED,
	    ("SIX domain successor claim was taken from under its owner"));
	domain->sdm_successor = successor != NULL ?
	    SIX_DOMAIN_SUCCESSOR_TAKEN : SIX_DOMAIN_SUCCESSOR_FREE;
	mtx_unlock(&domain->sdm_lock);
	if (successor == NULL)
		return (EINVAL);
	*successorp = successor;
	return (0);
}

static int
six_domain_charge_acquire_flags(struct six_domain *domain,
    enum six_domain_charge_class class, uint64_t amount, uint64_t generation,
    struct six_domain_charge **chargep, int flags)
{
	struct six_domain_charge *charge;
	int error;

	if (chargep == NULL || amount == 0 ||
	    (u_int)class >= SIX_DOMAIN_CHARGE_COUNT)
		return (EINVAL);
	*chargep = NULL;
	charge = malloc(sizeof(*charge), M_SIX_DOMAIN, flags | M_ZERO);
	if (charge == NULL)
		return (ENOMEM);
	mtx_lock(&domain->sdm_lock);
	if (domain->sdm_state != SIX_DOMAIN_ACTIVE)
		error = ECANCELED;
	else if (domain->sdm_generation != generation)
		error = ESTALE;
	else if (amount > UINT64_MAX - domain->sdm_used[class] ||
	    domain->sdm_used[class] + amount > domain->sdm_limit[class])
		error = EDQUOT;
	else {
		domain->sdm_used[class] += amount;
		error = 0;
	}
	mtx_unlock(&domain->sdm_lock);
	if (error != 0) {
		free(charge, M_SIX_DOMAIN);
		return (error);
	}
	refcount_init(&charge->sdg_refs, 1);
	six_domain_hold(domain);
	charge->sdg_domain = domain;
	charge->sdg_amount = amount;
	charge->sdg_class = class;
	*chargep = charge;
	return (0);
}

int
six_domain_charge_acquire(struct six_domain *domain,
    enum six_domain_charge_class class, uint64_t amount, uint64_t generation,
    struct six_domain_charge **chargep)
{

	return (six_domain_charge_acquire_flags(domain, class, amount,
	    generation, chargep, M_WAITOK));
}

int
six_domain_charge_try_acquire(struct six_domain *domain,
    enum six_domain_charge_class class, uint64_t amount, uint64_t generation,
    struct six_domain_charge **chargep)
{

	return (six_domain_charge_acquire_flags(domain, class, amount,
	    generation, chargep, M_NOWAIT));
}

void
six_domain_charge_ref(struct six_domain_charge *charge)
{

	refcount_acquire(&charge->sdg_refs);
}

void
six_domain_charge_release(struct six_domain_charge *charge)
{
	struct six_domain *domain;

	if (charge == NULL)
		return;
	if (!refcount_release(&charge->sdg_refs))
		return;
	domain = charge->sdg_domain;
	mtx_lock(&domain->sdm_lock);
	KASSERT(domain->sdm_used[charge->sdg_class] >= charge->sdg_amount,
	    ("SIX domain charge underflow"));
	domain->sdm_used[charge->sdg_class] -= charge->sdg_amount;
	cv_broadcast(&domain->sdm_drain);
	mtx_unlock(&domain->sdm_lock);
	free(charge, M_SIX_DOMAIN);
	six_domain_drop(domain);
}

uint64_t
six_domain_charge_amount(const struct six_domain_charge *charge)
{

	return (charge->sdg_amount);
}

enum six_domain_charge_class
six_domain_charge_class(const struct six_domain_charge *charge)
{

	return (charge->sdg_class);
}

int
six_domain_effect_enter(struct six_domain *domain, uint64_t generation,
    uint64_t policy_epoch, struct six_domain_effect *effect)
{
	int error;

	if (effect == NULL || generation == 0 || policy_epoch == 0)
		return (EINVAL);
	memset(effect, 0, sizeof(*effect));
	mtx_lock(&domain->sdm_lock);
	if (domain->sdm_state != SIX_DOMAIN_ACTIVE)
		error = ECANCELED;
	else if (domain->sdm_generation != generation ||
	    domain->sdm_policy_epoch != policy_epoch)
		error = ESTALE;
	else if (domain->sdm_active_effects == ~0U)
		error = EOVERFLOW;
	else {
		domain->sdm_active_effects++;
		effect->sde_domain = domain;
		effect->sde_generation = generation;
		effect->sde_policy_epoch = policy_epoch;
		effect->sde_active = true;
		error = 0;
	}
	mtx_unlock(&domain->sdm_lock);
	return (error);
}

void
six_domain_effect_exit(struct six_domain_effect *effect)
{
	struct six_domain *domain;

	if (effect == NULL || !effect->sde_active)
		return;
	domain = effect->sde_domain;
	mtx_lock(&domain->sdm_lock);
	KASSERT(domain->sdm_active_effects != 0,
	    ("SIX domain effect guard underflow"));
	domain->sdm_active_effects--;
	if (domain->sdm_active_effects == 0)
		cv_broadcast(&domain->sdm_drain);
	mtx_unlock(&domain->sdm_lock);
	memset(effect, 0, sizeof(*effect));
}

int
six_domain_request_begin(struct six_domain *domain, uint64_t generation,
    uint64_t policy_epoch, struct six_domain_request *request)
{
	int error;

	if (request == NULL || generation == 0 || policy_epoch == 0)
		return (EINVAL);
	memset(request, 0, sizeof(*request));
	mtx_lock(&domain->sdm_lock);
	if (domain->sdm_state != SIX_DOMAIN_ACTIVE)
		error = ECANCELED;
	else if (domain->sdm_generation != generation ||
	    domain->sdm_policy_epoch != policy_epoch)
		error = ESTALE;
	else if (domain->sdm_pending_requests == ~0U)
		error = EOVERFLOW;
	else if (domain->sdm_used[SIX_DOMAIN_CHARGE_REQUEST] >=
	    domain->sdm_limit[SIX_DOMAIN_CHARGE_REQUEST])
		error = EDQUOT;
	else {
		domain->sdm_used[SIX_DOMAIN_CHARGE_REQUEST]++;
		domain->sdm_pending_requests++;
		/* Publish the token reference only for an admitted request. */
		six_domain_hold(domain);
		request->sdr_domain = domain;
		request->sdr_generation = generation;
		request->sdr_policy_epoch = policy_epoch;
		request->sdr_nonce = ++domain->sdm_request_nonce;
		TAILQ_INSERT_TAIL(&domain->sdm_requests, request, sdr_link);
		atomic_store_rel_int(&request->sdr_state,
		    SIX_DOMAIN_REQUEST_PENDING);
		error = 0;
	}
	mtx_unlock(&domain->sdm_lock);
	return (error);
}

/*
 * Retire a pending token.  The caller holds the domain lock and drops the
 * token's domain reference after releasing it.
 */
static void
six_domain_request_retire(struct six_domain *domain,
    struct six_domain_request *request)
{

	mtx_assert(&domain->sdm_lock, MA_OWNED);
	KASSERT(domain->sdm_pending_requests != 0 &&
	    domain->sdm_used[SIX_DOMAIN_CHARGE_REQUEST] != 0,
	    ("SIX domain request underflow"));
	KASSERT(atomic_load_acq_int(&request->sdr_state) ==
	    SIX_DOMAIN_REQUEST_RETIRING,
	    ("retiring an unclaimed SIX domain request"));
	domain->sdm_pending_requests--;
	domain->sdm_used[SIX_DOMAIN_CHARGE_REQUEST]--;
	TAILQ_REMOVE(&domain->sdm_requests, request, sdr_link);
	request->sdr_domain = NULL;
	atomic_store_rel_int(&request->sdr_state,
	    SIX_DOMAIN_REQUEST_RETIRED);
	cv_broadcast(&domain->sdm_drain);
}

/*
 * Claim and retire use one domain-lock critical section.  EALREADY therefore
 * means no winner still accesses the token.
 */
static int
six_domain_request_claim(struct six_domain *domain,
    struct six_domain_request *request)
{
	u_int state;

	mtx_assert(&domain->sdm_lock, MA_OWNED);
	state = atomic_load_acq_int(&request->sdr_state);
	if (state != SIX_DOMAIN_REQUEST_PENDING)
		return (state == SIX_DOMAIN_REQUEST_RETIRING ||
		    state == SIX_DOMAIN_REQUEST_RETIRED ? EALREADY : EINVAL);
	if (request->sdr_domain != domain)
		return (EINVAL);
	atomic_store_rel_int(&request->sdr_state,
	    SIX_DOMAIN_REQUEST_RETIRING);
	return (0);
}

/*
 * A request completes only while its own domain generation and policy epoch
 * are still current.  A duplicate completion is refused, so a broker cannot
 * replay one approval into two effects.
 */
int
six_domain_request_complete(struct six_domain *domain,
    struct six_domain_request *request)
{
	int error;

	if (domain == NULL || request == NULL)
		return (EINVAL);
	mtx_lock(&domain->sdm_lock);
	error = six_domain_request_claim(domain, request);
	if (error != 0) {
		mtx_unlock(&domain->sdm_lock);
		return (error);
	}
	if (domain->sdm_state != SIX_DOMAIN_ACTIVE)
		error = ECANCELED;
	else if (domain->sdm_generation != request->sdr_generation ||
	    domain->sdm_policy_epoch != request->sdr_policy_epoch)
		error = ESTALE;
	else
		error = 0;
	six_domain_request_retire(domain, request);
	mtx_unlock(&domain->sdm_lock);
	six_domain_drop(domain);
	return (error);
}

int
six_domain_request_cancel(struct six_domain *domain,
    struct six_domain_request *request)
{
	int error;

	if (domain == NULL || request == NULL)
		return (EINVAL);
	mtx_lock(&domain->sdm_lock);
	error = six_domain_request_claim(domain, request);
	if (error != 0) {
		mtx_unlock(&domain->sdm_lock);
		return (error);
	}
	six_domain_request_retire(domain, request);
	mtx_unlock(&domain->sdm_lock);
	six_domain_drop(domain);
	return (0);
}

/*
 * A stored USH decision is input, never authority.  It is admitted only
 * against the signed image it was taken for, the live domain generation, and
 * the current policy epoch.
 */
int
six_domain_decision_admit(struct six_domain *domain,
    const struct six_domain_decision *decision)
{
	int error;

	if (decision == NULL)
		return (EINVAL);
	mtx_lock(&domain->sdm_lock);
	if (domain->sdm_state != SIX_DOMAIN_ACTIVE)
		error = ECANCELED;
	else if (decision->sdd_image_id != domain->sdm_image_id ||
	    decision->sdd_generation != domain->sdm_generation ||
	    decision->sdd_policy_epoch != domain->sdm_policy_epoch)
		error = ESTALE;
	else
		error = 0;
	mtx_unlock(&domain->sdm_lock);
	return (error);
}
