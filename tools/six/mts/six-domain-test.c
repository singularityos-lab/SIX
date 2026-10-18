/*-
 * SPDX-License-Identifier: MPL-2.0
 */

/*
 * Deterministic negative tests for the MTS domain control record.
 *
 * The tests execute sys/security/mac_six/six_domain.c unchanged, through the
 * userspace harness.  Every case asserts a refusal or a specific accounting
 * outcome; nothing here proves kernel integration, only the behaviour of the
 * record itself.
 */

#include "six-domain-harness.h"

#include <security/mac_six/six_domain.h>

#undef malloc
#undef free

static unsigned int six_test_checks;
static unsigned int six_test_failures;

#define	CHECK(expression)	six_test_check((expression), #expression, \
				    __LINE__)

static void
six_test_check(bool passed, const char *expression, int line)
{

	six_test_checks++;
	if (passed)
		return;
	six_test_failures++;
	(void)fprintf(stderr, "SIX_S2_CHECK_FAIL line=%d expression=%s\n",
	    line, expression);
}

static const uint64_t six_test_domain_id = UINT64_C(0x5344304d41494e31);
static const uint64_t six_test_image_id = UINT64_C(0x5349584d41474531);

static void
six_test_config(struct six_domain_config *config, uint64_t id,
    uint64_t generation, uint64_t policy_epoch, uint64_t task_limit)
{

	memset(config, 0, sizeof(*config));
	config->sdc_id = id;
	config->sdc_generation = generation;
	config->sdc_policy_epoch = policy_epoch;
	config->sdc_image_id = six_test_image_id;
	config->sdc_grant_set = mac_six_grant_set_alloc(generation,
	    policy_epoch);
	six_domain_limits_default(&config->sdc_limits);
	config->sdc_limits.sdl_limit[SIX_DOMAIN_CHARGE_TASK] = task_limit;
}

static struct six_domain *
six_test_domain(struct six_domain_config *config, uint64_t task_limit,
    struct six_domain_controller *controller)
{
	struct six_domain *domain;

	six_test_config(config, six_test_domain_id, 1, 1, task_limit);
	domain = six_domain_alloc(config);
	CHECK(domain != NULL);
	/* six_domain_alloc holds its own reference to the grant set. */
	mac_six_grant_set_drop(config->sdc_grant_set);
	if (domain != NULL && controller != NULL)
		CHECK(six_domain_controller_bind(domain,
		    SIX_DOMAIN_RIGHTS_CONTROLLER, controller) == 0);
	return (domain);
}

/*
 * Nothing outside an authenticated controller reference may drive domain
 * policy: not an application, not the USH broker, not a second Atom instance.
 */
static void
six_test_unauthorized_control(void)
{
	struct six_domain_controller controller, forged, narrow, second;
	struct six_domain_config config, successor_config;
	struct six_domain *domain, *successor;

	domain = six_test_domain(&config, 4, &controller);
	if (domain == NULL)
		return;

	memset(&forged, 0, sizeof(forged));
	CHECK(six_domain_advance_epoch(&forged, 2) == EPERM);
	CHECK(six_domain_teardown(&forged) == EPERM);
	CHECK(six_domain_set_limit(&forged, SIX_DOMAIN_CHARGE_TASK,
	    1000) == EPERM);
	CHECK(six_domain_successor(&forged, &config, &successor) == EPERM);
	CHECK(six_domain_controller_check(NULL,
	    SIX_DOMAIN_RIGHT_TEARDOWN) == EPERM);

	/* A structurally complete controller with a guessed cookie fails. */
	forged = controller;
	forged.sdc_cookie = controller.sdc_cookie + 1;
	CHECK(six_domain_advance_epoch(&forged, 2) == EPERM);
	CHECK(six_domain_teardown(&forged) == EPERM);

	/* Rights are checked per operation, not as one controller flag. */
	narrow = controller;
	narrow.sdc_rights = SIX_DOMAIN_RIGHT_TEARDOWN;
	CHECK(six_domain_advance_epoch(&narrow, 2) == EPERM);
	CHECK(six_domain_set_limit(&narrow, SIX_DOMAIN_CHARGE_TASK,
	    1000) == EPERM);
	CHECK(six_domain_successor(&narrow, &config, &successor) == EPERM);

	/* A second controller bind is refused, so the first keeps control. */
	CHECK(six_domain_controller_bind(domain,
	    SIX_DOMAIN_RIGHTS_CONTROLLER, &second) == EEXIST);
	CHECK(six_domain_advance_epoch(&controller, 2) == 0);

	/* Domain control rights are not public rights and cannot be faked. */
	CHECK((SIX_DOMAIN_RIGHTS_CONTROLLER & UINT64_C(0xffffffff)) == 0);
	CHECK(six_domain_controller_bind(domain, UINT64_C(1), &second) ==
	    EINVAL);
	CHECK(six_domain_controller_bind(domain,
	    SIX_DOMAIN_RIGHT_TEARDOWN | UINT64_C(1), &second) == EINVAL);
	CHECK(six_domain_controller_bind(domain, 0, &second) == EINVAL);

	six_test_config(&successor_config, six_test_domain_id + 1, 2, 1, 4);
	CHECK(six_domain_successor(&controller, &successor_config,
	    &successor) == EBUSY);
	mac_six_grant_set_drop(successor_config.sdc_grant_set);

	CHECK(six_domain_teardown(&controller) == 0);
	six_domain_controller_release(&controller);
	/* A released controller reference stops working immediately. */
	CHECK(six_domain_advance_epoch(&controller, 9) == EPERM);
	six_domain_drop(domain);
}

/*
 * Every charge, guard, request, and stored decision is bound to one domain
 * generation and one policy epoch.
 */
static void
six_test_stale_generation(void)
{
	struct six_domain_controller controller;
	struct six_domain_config config;
	struct six_domain_decision decision;
	struct six_domain_request request;
	struct six_domain_effect effect;
	struct six_domain_charge *charge;
	struct six_domain *domain;

	domain = six_test_domain(&config, 4, &controller);
	if (domain == NULL)
		return;

	charge = NULL;
	CHECK(six_domain_charge_acquire(domain, SIX_DOMAIN_CHARGE_TASK, 1, 2,
	    &charge) == ESTALE);
	CHECK(charge == NULL);
	CHECK(six_domain_effect_enter(domain, 2, 1, &effect) == ESTALE);
	CHECK(six_domain_effect_enter(domain, 1, 2, &effect) == ESTALE);
	CHECK(six_domain_effect_enter(domain, 0, 1, &effect) == EINVAL);
	CHECK(six_domain_request_begin(domain, 2, 1, &request) == ESTALE);
	CHECK(six_domain_request_begin(domain, 1, 7, &request) == ESTALE);

	/* A stored USH decision only admits under its exact provenance. */
	decision.sdd_image_id = six_test_image_id;
	decision.sdd_generation = 1;
	decision.sdd_policy_epoch = 1;
	CHECK(six_domain_decision_admit(domain, &decision) == 0);
	decision.sdd_image_id = six_test_image_id + 1;
	CHECK(six_domain_decision_admit(domain, &decision) == ESTALE);
	decision.sdd_image_id = six_test_image_id;
	decision.sdd_generation = 2;
	CHECK(six_domain_decision_admit(domain, &decision) == ESTALE);
	decision.sdd_generation = 1;
	decision.sdd_policy_epoch = 2;
	CHECK(six_domain_decision_admit(domain, &decision) == ESTALE);

	/* Advancing the epoch retires the decision taken under the old one. */
	CHECK(six_domain_advance_epoch(&controller, 2) == 0);
	CHECK(six_domain_policy_epoch(domain) == 2);
	decision.sdd_policy_epoch = 1;
	CHECK(six_domain_decision_admit(domain, &decision) == ESTALE);
	decision.sdd_policy_epoch = 2;
	CHECK(six_domain_decision_admit(domain, &decision) == 0);

	CHECK(six_domain_teardown(&controller) == 0);
	six_domain_controller_release(&controller);
	six_domain_drop(domain);
}

/*
 * A policy epoch advance is refused while an effect is pre-linearization, and
 * a request opened under the old epoch cannot complete afterwards.
 */
static void
six_test_epoch_precheck(void)
{
	struct six_domain_controller controller, forged, narrow;
	struct six_domain_config config;
	struct six_domain_effect effect;
	struct six_domain *domain;

	domain = six_test_domain(&config, 4, &controller);
	if (domain == NULL)
		return;

	CHECK(six_domain_epoch_precheck(&controller, 1) == ESTALE);
	CHECK(six_domain_epoch_precheck(&controller, 0) == EINVAL);
	CHECK(six_domain_epoch_precheck(&controller, 2) == 0);
	CHECK(six_domain_policy_epoch(domain) == 1);
	CHECK(mac_six_grant_set_policy_epoch(
	    six_domain_grant_set(domain)) == 1);

	CHECK(six_domain_effect_enter(domain, 1, 1, &effect) == 0);
	CHECK(six_domain_epoch_precheck(&controller, 2) == EBUSY);
	CHECK(six_domain_policy_epoch(domain) == 1);
	CHECK(mac_six_grant_set_policy_epoch(
	    six_domain_grant_set(domain)) == 1);
	six_domain_effect_exit(&effect);

	memset(&forged, 0, sizeof(forged));
	CHECK(six_domain_epoch_precheck(&forged, 2) == EPERM);
	narrow = controller;
	narrow.sdc_rights = SIX_DOMAIN_RIGHT_TEARDOWN;
	CHECK(six_domain_epoch_precheck(&narrow, 2) == EPERM);

	CHECK(six_domain_advance_epoch(&controller, 2) == 0);
	CHECK(six_domain_epoch_precheck(&controller, 3) == 0);
	CHECK(six_domain_policy_epoch(domain) == 2);
	CHECK(mac_six_grant_set_policy_epoch(
	    six_domain_grant_set(domain)) == 2);
	CHECK(six_domain_teardown(&controller) == 0);
	CHECK(six_domain_epoch_precheck(&controller, 3) == ECANCELED);
	six_domain_controller_release(&controller);
	six_domain_drop(domain);
}

static void
six_test_grant_epoch_prepare_check(struct six_grant_set *grant_set)
{

	CHECK(mac_six_grant_set_state(grant_set) == SIX_HARNESS_GRANT_SET_REVOKING);
	CHECK(mac_six_grant_set_policy_epoch(grant_set) == 1);
	CHECK(mac_six_grant_set_epoch_check(grant_set, 3) == ECANCELED);
}

static int
six_test_grant_epoch_prepare(void *arg)
{

	six_test_grant_epoch_prepare_check(arg);
	return (0);
}

static int
six_test_grant_epoch_failure(void *arg)
{

	six_test_grant_epoch_prepare_check(arg);
	return (EIO);
}

static int
six_test_grant_epoch_quarantine(void *arg)
{

	six_test_grant_epoch_prepare_check(arg);
	mac_six_grant_set_quarantine(arg);
	return (0);
}

static void
six_test_grant_epoch(void)
{
	struct six_grant_set *grant_set;

	grant_set = mac_six_grant_set_alloc(1, 1);
	CHECK(grant_set != NULL);
	if (grant_set == NULL)
		return;
	CHECK(mac_six_grant_set_advance_epoch(grant_set, 2,
	    six_test_grant_epoch_prepare, grant_set) == 0);
	CHECK(mac_six_grant_set_state(grant_set) == SIX_HARNESS_GRANT_SET_ACTIVE);
	CHECK(mac_six_grant_set_policy_epoch(grant_set) == 2);
	CHECK(mac_six_grant_set_revoke(grant_set) == 0);
	mac_six_grant_set_drop(grant_set);
	grant_set = mac_six_grant_set_alloc(1, 1);
	CHECK(grant_set != NULL);
	if (grant_set == NULL)
		return;
	CHECK(mac_six_grant_set_advance_epoch(grant_set, 2,
	    six_test_grant_epoch_failure, grant_set) == EIO);
	CHECK(mac_six_grant_set_state(grant_set) == SIX_HARNESS_GRANT_SET_REVOKING);
	CHECK(mac_six_grant_set_policy_epoch(grant_set) == 1);
	CHECK(mac_six_grant_set_advance_epoch(grant_set, 3, NULL, NULL) == ECANCELED);
	CHECK(mac_six_grant_set_revoke(grant_set) == 0);
	mac_six_grant_set_drop(grant_set);
	grant_set = mac_six_grant_set_alloc(1, 1);
	CHECK(grant_set != NULL);
	if (grant_set == NULL)
		return;
	CHECK(mac_six_grant_set_advance_epoch(grant_set, 2,
	    six_test_grant_epoch_quarantine, grant_set) == ECANCELED);
	CHECK(mac_six_grant_set_state(grant_set) == SIX_HARNESS_GRANT_SET_REVOKING);
	CHECK(mac_six_grant_set_policy_epoch(grant_set) == 1);
	CHECK(mac_six_grant_set_advance_epoch(grant_set, 3, NULL, NULL) == ECANCELED);
	CHECK(mac_six_grant_set_revoke(grant_set) == 0);
	mac_six_grant_set_quarantine(grant_set);
	CHECK(mac_six_grant_set_state(grant_set) == SIX_HARNESS_GRANT_SET_DEAD);
	mac_six_grant_set_drop(grant_set);
}

static void
six_test_quarantine(void)
{
	struct six_domain_controller controller;
	struct six_domain_config config;
	struct six_domain_effect effect, rejected;
	struct six_domain_status status;
	struct six_domain *domain;

	domain = six_test_domain(&config, 4, &controller);
	if (domain == NULL)
		return;
	memset(&effect, 0, sizeof(effect));
	CHECK(six_domain_effect_enter(domain, 1, 1, &effect) == 0);
	six_domain_quarantine(domain);
	six_domain_snapshot(domain, &status);
	CHECK(status.sds_state == SIX_DOMAIN_REVOKING);
	CHECK(status.sds_active_effects == 1);
	CHECK(mac_six_grant_set_state(six_domain_grant_set(domain)) ==
	    SIX_HARNESS_GRANT_SET_REVOKING);
	CHECK(six_domain_effect_enter(domain, 1, 1, &rejected) == ECANCELED);
	six_domain_effect_exit(&rejected);
	CHECK(six_domain_advance_epoch(&controller, 2) == ECANCELED);
	six_domain_effect_exit(&effect);
	CHECK(six_domain_teardown(&controller) == 0);
	six_domain_quarantine(domain);
	six_domain_snapshot(domain, &status);
	CHECK(status.sds_state == SIX_DOMAIN_DEAD);
	CHECK(mac_six_grant_set_state(six_domain_grant_set(domain)) ==
	    SIX_HARNESS_GRANT_SET_DEAD);
	six_domain_controller_release(&controller);
	six_domain_drop(domain);
}

static void
six_test_policy_epoch(void)
{
	struct six_domain_controller controller;
	struct six_domain_config config, other_config;
	struct six_domain_request request, replay;
	struct six_domain_effect effect;
	struct six_domain *domain, *other;

	domain = six_test_domain(&config, 4, &controller);
	if (domain == NULL)
		return;

	CHECK(six_domain_effect_enter(domain, 1, 1, &effect) == 0);
	CHECK(six_domain_advance_epoch(&controller, 2) == EBUSY);
	six_domain_effect_exit(&effect);

	CHECK(six_domain_request_begin(domain, 1, 1, &request) == 0);
	CHECK(six_domain_advance_epoch(&controller, 2) == 0);
	CHECK(six_domain_request_complete(domain, &request) == ESTALE);
	/* A duplicate completion is refused and holds no domain pointer. */
	CHECK(six_domain_request_complete(domain, &request) == EALREADY);
	CHECK(request.sdr_domain == NULL);
	CHECK(request.sdr_state == SIX_DOMAIN_REQUEST_RETIRED);
	/* Cancelling a retired token is a no-op, not a second release. */
	CHECK(six_domain_request_cancel(domain, &request) == EALREADY);
	CHECK(request.sdr_state == SIX_DOMAIN_REQUEST_RETIRED);

	CHECK(six_domain_request_begin(domain, 1, 2, &replay) == 0);
	CHECK(six_domain_request_complete(domain, &replay) == 0);
	CHECK(six_domain_request_complete(domain, &replay) == EALREADY);
	CHECK(replay.sdr_domain == NULL);

	/* A token that was never begun is rejected, not treated as retired. */
	memset(&replay, 0, sizeof(replay));
	CHECK(six_domain_request_complete(domain, &replay) == EINVAL);
	CHECK(six_domain_request_complete(domain, NULL) == EINVAL);
	CHECK(six_domain_request_complete(NULL, &replay) == EINVAL);
	CHECK(six_domain_request_cancel(domain, &replay) == EINVAL);
	CHECK(six_domain_request_cancel(domain, NULL) == EINVAL);
	CHECK(six_domain_request_cancel(NULL, &replay) == EINVAL);

	/* A different domain cannot claim or settle this domain's token. */
	six_test_config(&other_config, six_test_domain_id + 99, 1, 1, 4);
	other = six_domain_alloc(&other_config);
	CHECK(other != NULL);
	mac_six_grant_set_drop(other_config.sdc_grant_set);
	CHECK(six_domain_request_begin(domain, 1, 2, &replay) == 0);
	CHECK(six_domain_request_complete(other, &replay) == EINVAL);
	CHECK(replay.sdr_state == SIX_DOMAIN_REQUEST_PENDING &&
	    replay.sdr_domain == domain);
	CHECK(six_domain_request_cancel(domain, &replay) == 0);
	six_domain_drop(other);

	/* Idempotent forward, refused backward, refused at zero. */
	CHECK(six_domain_advance_epoch(&controller, 2) == 0);
	CHECK(six_domain_advance_epoch(&controller, 1) == ESTALE);
	CHECK(six_domain_advance_epoch(&controller, 0) == EINVAL);

	CHECK(six_domain_teardown(&controller) == 0);
	CHECK(six_domain_advance_epoch(&controller, 3) == ECANCELED);
	six_domain_controller_release(&controller);
	six_domain_drop(domain);
}

#define	SIX_TEST_REQUEST_RACE_ROUNDS	64
#define	SIX_TEST_REQUEST_RACERS		8

struct six_test_start {
	volatile u_int	sts_ready;
	volatile u_int	sts_generation;
};

static void
six_test_start_wait(struct six_test_start *start, u_int generation)
{

	(void)__atomic_add_fetch(&start->sts_ready, 1, __ATOMIC_ACQ_REL);
	while (__atomic_load_n(&start->sts_generation, __ATOMIC_ACQUIRE) ==
	    generation)
		;
}

static bool
six_test_start_release(struct six_test_start *start, u_int racers)
{
	u_int attempt;
	bool ready;

	ready = false;
	for (attempt = 0; attempt < 20000; attempt++) {
		if (__atomic_load_n(&start->sts_ready, __ATOMIC_ACQUIRE) ==
		    racers) {
			ready = true;
			break;
		}
		(void)usleep(50);
	}
	(void)__atomic_add_fetch(&start->sts_generation, 1, __ATOMIC_RELEASE);
	return (ready);
}

struct six_test_request_race {
	struct six_domain *srr_domain;
	struct six_domain_request *srr_request;
	struct six_test_start *srr_start;
	u_int		srr_generation;
	bool		srr_cancel;
	int		srr_error;
};

static void *
six_test_request_worker(void *argument)
{
	struct six_test_request_race *race;

	race = argument;
	six_test_start_wait(race->srr_start, race->srr_generation);
	if (race->srr_cancel)
		race->srr_error = six_domain_request_cancel(race->srr_domain,
		    race->srr_request);
	else
		race->srr_error = six_domain_request_complete(race->srr_domain,
		    race->srr_request);
	if (race->srr_error == EALREADY &&
	    (atomic_load_acq_int(&race->srr_request->sdr_state) !=
	    SIX_DOMAIN_REQUEST_RETIRED ||
	    race->srr_request->sdr_domain != NULL))
		race->srr_error = EBUSY;
	return (NULL);
}

/*
 * Concurrent completion and cancellation must claim one pending token once.
 * Every round must restore the request quota and the token's domain reference.
 */
static void
six_test_request_race(void)
{
	struct six_test_request_race race[SIX_TEST_REQUEST_RACERS];
	struct six_domain_controller controller;
	struct six_domain_config config;
	struct six_domain_status status;
	struct six_domain_request request;
	struct six_test_start start;
	struct six_domain *domain;
	pthread_t thread[SIX_TEST_REQUEST_RACERS];
	unsigned int index, round, winners;

	domain = six_test_domain(&config, 4, &controller);
	if (domain == NULL)
		return;
	for (round = 0; round < SIX_TEST_REQUEST_RACE_ROUNDS; round++) {
		CHECK(six_domain_request_begin(domain, 1, 1, &request) == 0);
		memset(&start, 0, sizeof(start));
		for (index = 0; index < SIX_TEST_REQUEST_RACERS; index++) {
			race[index].srr_domain = domain;
			race[index].srr_request = &request;
			race[index].srr_start = &start;
			race[index].srr_generation = 0;
			race[index].srr_cancel = false;
			race[index].srr_error = -1;
			CHECK(pthread_create(&thread[index], NULL,
			    six_test_request_worker, &race[index]) == 0);
		}
		CHECK(six_test_start_release(&start, SIX_TEST_REQUEST_RACERS));
		for (index = 0; index < SIX_TEST_REQUEST_RACERS; index++)
			CHECK(pthread_join(thread[index], NULL) == 0);
		winners = 0;
		for (index = 0; index < SIX_TEST_REQUEST_RACERS; index++) {
			if (race[index].srr_error == 0)
				winners++;
			else
				CHECK(race[index].srr_error == EALREADY);
		}
		CHECK(winners == 1);
		CHECK(atomic_load_acq_int(&request.sdr_state) ==
		    SIX_DOMAIN_REQUEST_RETIRED && request.sdr_domain == NULL);
		six_domain_snapshot(domain, &status);
		CHECK(status.sds_pending_requests == 0 &&
		    status.sds_used[SIX_DOMAIN_CHARGE_REQUEST] == 0 &&
		    status.sds_references == 2);

		CHECK(six_domain_request_begin(domain, 1, 1, &request) == 0);
		memset(&start, 0, sizeof(start));
		for (index = 0; index < SIX_TEST_REQUEST_RACERS; index++) {
			race[index].srr_domain = domain;
			race[index].srr_request = &request;
			race[index].srr_start = &start;
			race[index].srr_generation = 0;
			race[index].srr_cancel =
			    index >= SIX_TEST_REQUEST_RACERS / 2;
			race[index].srr_error = -1;
			CHECK(pthread_create(&thread[index], NULL,
			    six_test_request_worker, &race[index]) == 0);
		}
		CHECK(six_test_start_release(&start, SIX_TEST_REQUEST_RACERS));
		for (index = 0; index < SIX_TEST_REQUEST_RACERS; index++)
			CHECK(pthread_join(thread[index], NULL) == 0);
		winners = 0;
		for (index = 0; index < SIX_TEST_REQUEST_RACERS; index++) {
			if (race[index].srr_error == 0)
				winners++;
			else
				CHECK(race[index].srr_error == EALREADY);
		}
		CHECK(winners == 1);
		CHECK(atomic_load_acq_int(&request.sdr_state) ==
		    SIX_DOMAIN_REQUEST_RETIRED && request.sdr_domain == NULL);
		six_domain_snapshot(domain, &status);
		CHECK(status.sds_pending_requests == 0 &&
		    status.sds_used[SIX_DOMAIN_CHARGE_REQUEST] == 0 &&
		    status.sds_references == 2);
	}
	CHECK(six_domain_teardown(&controller) == 0);
	six_domain_controller_release(&controller);
	six_domain_drop(domain);
}

static void
six_test_charge_allocation(void)
{
	struct six_domain_controller controller;
	struct six_domain_config config;
	struct six_domain_charge *charge;
	struct six_domain_status status;
	struct six_domain *domain;
	size_t attempts, live;

	domain = six_test_domain(&config, 1, &controller);
	if (domain == NULL)
		return;
	CHECK(six_domain_set_limit(&controller, SIX_DOMAIN_CHARGE_MEMORY,
	    1) == 0);
	attempts = six_harness_allocations();
	live = six_harness_outstanding();
	six_harness_fail_next_nowait();

	charge = (void *)domain;
	CHECK(six_domain_charge_try_acquire(NULL, SIX_DOMAIN_CHARGE_MEMORY,
	    1, 1, &charge) == EINVAL);
	CHECK(charge == NULL);
	charge = (void *)domain;
	CHECK(six_domain_charge_try_acquire(domain, SIX_DOMAIN_CHARGE_MEMORY,
	    1, 2, &charge) == ESTALE);
	CHECK(charge == NULL);
	CHECK(six_domain_charge_try_acquire(domain, SIX_DOMAIN_CHARGE_MEMORY,
	    2, 1, &charge) == EDQUOT);
	CHECK(charge == NULL);
	CHECK(six_domain_charge_acquire(domain, SIX_DOMAIN_CHARGE_MEMORY,
	    2, 1, &charge) == EDQUOT);
	CHECK(six_harness_allocations() == attempts);

	CHECK(six_domain_charge_try_acquire(domain, SIX_DOMAIN_CHARGE_MEMORY,
	    1, 1, &charge) == ENOMEM);
	CHECK(charge == NULL);
	CHECK(six_harness_allocations() == attempts + 1);
	CHECK(six_harness_outstanding() == live);
	six_domain_snapshot(domain, &status);
	CHECK(status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] == 0);
	CHECK(six_domain_charge_try_acquire(domain, SIX_DOMAIN_CHARGE_MEMORY,
	    1, 1, &charge) == 0);
	if (charge != NULL) {
		six_domain_charge_ref(charge);
		six_domain_charge_release(charge);
		six_domain_snapshot(domain, &status);
		CHECK(status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] == 1);
		six_domain_charge_release(charge);
	}
	six_domain_snapshot(domain, &status);
	CHECK(status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] == 0);
	CHECK(six_harness_outstanding() == live);
	CHECK(six_domain_teardown(&controller) == 0);
	attempts = six_harness_allocations();
	CHECK(six_domain_charge_try_acquire(domain, SIX_DOMAIN_CHARGE_MEMORY,
	    1, 1, &charge) == ECANCELED);
	CHECK(charge == NULL);
	CHECK(six_harness_allocations() == attempts);
	six_domain_controller_release(&controller);
	six_domain_drop(domain);
}

struct six_test_charge_race {
	struct six_domain *scr_domain;
	struct six_domain_charge *scr_charge;
	pthread_barrier_t *scr_barrier;
	int		scr_error;
};

static void *
six_test_charge_worker(void *argument)
{
	struct six_test_charge_race *race;

	race = argument;
	(void)pthread_barrier_wait(race->scr_barrier);
	race->scr_error = six_domain_charge_acquire(race->scr_domain,
	    SIX_DOMAIN_CHARGE_TASK, 1, 1, &race->scr_charge);
	return (NULL);
}

/*
 * The budget is exact at its boundary, and two racing claims on the last
 * slot produce exactly one winner.
 */
static void
six_test_budget(void)
{
	struct six_test_charge_race race[2];
	struct six_domain_controller controller;
	struct six_domain_config config;
	struct six_domain_charge *charge[3], *overflow;
	struct six_domain_status status;
	pthread_barrier_t barrier;
	pthread_t thread[2];
	struct six_domain *domain;
	unsigned int index, winners;

	domain = six_test_domain(&config, 3, &controller);
	if (domain == NULL)
		return;

	for (index = 0; index < 3; index++)
		CHECK(six_domain_charge_acquire(domain,
		    SIX_DOMAIN_CHARGE_TASK, 1, 1, &charge[index]) == 0);
	overflow = NULL;
	CHECK(six_domain_charge_acquire(domain, SIX_DOMAIN_CHARGE_TASK, 1, 1,
	    &overflow) == EDQUOT);
	CHECK(overflow == NULL);
	CHECK(six_domain_charge_acquire(domain, SIX_DOMAIN_CHARGE_TASK, 0, 1,
	    &overflow) == EINVAL);
	CHECK(six_domain_charge_acquire(domain, SIX_DOMAIN_CHARGE_COUNT, 1, 1,
	    &overflow) == EINVAL);

	six_domain_snapshot(domain, &status);
	CHECK(status.sds_used[SIX_DOMAIN_CHARGE_TASK] == 3);
	CHECK(status.sds_limit[SIX_DOMAIN_CHARGE_TASK] == 3);

	/* Releasing one slot makes exactly one more claim succeed. */
	six_domain_charge_release(charge[2]);
	six_domain_snapshot(domain, &status);
	CHECK(status.sds_used[SIX_DOMAIN_CHARGE_TASK] == 2);

	(void)pthread_barrier_init(&barrier, NULL, 2);
	for (index = 0; index < 2; index++) {
		race[index].scr_domain = domain;
		race[index].scr_charge = NULL;
		race[index].scr_barrier = &barrier;
		race[index].scr_error = -1;
		CHECK(pthread_create(&thread[index], NULL,
		    six_test_charge_worker, &race[index]) == 0);
	}
	/*
	 * Both claims must be settled before any slot is returned, otherwise
	 * the loser could be re-admitted by the winner's release.
	 */
	for (index = 0; index < 2; index++)
		CHECK(pthread_join(thread[index], NULL) == 0);
	winners = 0;
	for (index = 0; index < 2; index++) {
		if (race[index].scr_error == 0) {
			winners++;
			six_domain_charge_release(race[index].scr_charge);
		} else {
			CHECK(race[index].scr_error == EDQUOT);
			CHECK(race[index].scr_charge == NULL);
		}
	}
	(void)pthread_barrier_destroy(&barrier);
	CHECK(winners == 1);

	/* A raised limit is a controller operation, never a task operation. */
	CHECK(six_domain_set_limit(&controller, SIX_DOMAIN_CHARGE_TASK,
	    4) == 0);
	CHECK(six_domain_set_limit(&controller, SIX_DOMAIN_CHARGE_COUNT,
	    4) == EINVAL);
	CHECK(six_domain_charge_acquire(domain, SIX_DOMAIN_CHARGE_TASK, 1, 1,
	    &charge[2]) == 0);

	/* A charge reference keeps the slot until the last holder lets go. */
	six_domain_charge_ref(charge[2]);
	six_domain_charge_release(charge[2]);
	six_domain_snapshot(domain, &status);
	CHECK(status.sds_used[SIX_DOMAIN_CHARGE_TASK] == 3);
	six_domain_charge_release(charge[2]);
	six_domain_snapshot(domain, &status);
	CHECK(status.sds_used[SIX_DOMAIN_CHARGE_TASK] == 2);

	/* An arithmetic overflow in the charge is refused, not wrapped. */
	CHECK(six_domain_set_limit(&controller, SIX_DOMAIN_CHARGE_MEMORY,
	    UINT64_MAX) == 0);
	CHECK(six_domain_charge_acquire(domain, SIX_DOMAIN_CHARGE_MEMORY, 8,
	    1, &overflow) == 0);
	CHECK(six_domain_charge_acquire(domain, SIX_DOMAIN_CHARGE_MEMORY,
	    UINT64_MAX, 1, &charge[2]) == EDQUOT);
	six_domain_charge_release(overflow);

	six_domain_charge_release(charge[0]);
	six_domain_charge_release(charge[1]);
	CHECK(six_domain_teardown(&controller) == 0);
	six_domain_controller_release(&controller);
	six_domain_drop(domain);
}

#define	SIX_TEST_RELEASE_RACERS	8

struct six_test_release_work {
	struct six_test_start *srw_start;
	struct six_domain_charge *srw_charge;
	struct six_domain_effect *srw_effect;
	u_int		srw_generation;
};

static void *
six_test_charge_release_worker(void *argument)
{
	struct six_test_release_work *work;

	work = argument;
	six_test_start_wait(work->srw_start, work->srw_generation);
	six_domain_charge_release(work->srw_charge);
	return (NULL);
}

static void *
six_test_effect_exit_worker(void *argument)
{
	struct six_test_release_work *work;

	work = argument;
	six_test_start_wait(work->srw_start, work->srw_generation);
	six_domain_effect_exit(work->srw_effect);
	return (NULL);
}

/* Shared counters remain exact when independent guards exit together. */
static void
six_test_release_races(void)
{
	struct six_domain_charge *charge[SIX_TEST_RELEASE_RACERS];
	struct six_domain_effect effect[SIX_TEST_RELEASE_RACERS];
	struct six_test_release_work work[SIX_TEST_RELEASE_RACERS];
	struct six_domain_controller controller;
	struct six_domain_config config;
	struct six_domain_status status;
	struct six_test_start start;
	struct six_domain *domain;
	pthread_t thread[SIX_TEST_RELEASE_RACERS];
	u_int index;

	domain = six_test_domain(&config, SIX_TEST_RELEASE_RACERS, &controller);
	if (domain == NULL)
		return;
	for (index = 0; index < SIX_TEST_RELEASE_RACERS; index++) {
		charge[index] = NULL;
		CHECK(six_domain_charge_acquire(domain,
		    SIX_DOMAIN_CHARGE_TASK, 1, 1, &charge[index]) == 0);
		CHECK(six_domain_effect_enter(domain, 1, 1, &effect[index]) == 0);
	}
	six_domain_snapshot(domain, &status);
	CHECK(status.sds_used[SIX_DOMAIN_CHARGE_TASK] ==
	    SIX_TEST_RELEASE_RACERS && status.sds_active_effects ==
	    SIX_TEST_RELEASE_RACERS);

	memset(&start, 0, sizeof(start));
	for (index = 0; index < SIX_TEST_RELEASE_RACERS; index++) {
		work[index].srw_start = &start;
		work[index].srw_generation = 0;
		work[index].srw_charge = charge[index];
		work[index].srw_effect = NULL;
		CHECK(pthread_create(&thread[index], NULL,
		    six_test_charge_release_worker, &work[index]) == 0);
	}
	CHECK(six_test_start_release(&start, SIX_TEST_RELEASE_RACERS));
	for (index = 0; index < SIX_TEST_RELEASE_RACERS; index++)
		CHECK(pthread_join(thread[index], NULL) == 0);
	six_domain_snapshot(domain, &status);
	CHECK(status.sds_used[SIX_DOMAIN_CHARGE_TASK] == 0 &&
	    status.sds_references == 2);

	memset(&start, 0, sizeof(start));
	for (index = 0; index < SIX_TEST_RELEASE_RACERS; index++) {
		work[index].srw_start = &start;
		work[index].srw_generation = 0;
		work[index].srw_charge = NULL;
		work[index].srw_effect = &effect[index];
		CHECK(pthread_create(&thread[index], NULL,
		    six_test_effect_exit_worker, &work[index]) == 0);
	}
	CHECK(six_test_start_release(&start, SIX_TEST_RELEASE_RACERS));
	for (index = 0; index < SIX_TEST_RELEASE_RACERS; index++)
		CHECK(pthread_join(thread[index], NULL) == 0);
	six_domain_snapshot(domain, &status);
	CHECK(status.sds_active_effects == 0);

	CHECK(six_domain_teardown(&controller) == 0);
	six_domain_controller_release(&controller);
	six_domain_drop(domain);
}

#define	SIX_TEST_CHURN_RACERS	8
#define	SIX_TEST_CHURN_ROUNDS	256

struct six_test_churn_work {
	struct six_domain *scw_domain;
	pthread_barrier_t *scw_barrier;
	u_int		scw_index;
	u_int		scw_failures;
};

static void *
six_test_churn_worker(void *argument)
{
	struct six_test_churn_work *work;
	struct six_domain_charge *charge;
	struct six_domain_effect effect;
	struct six_domain_request request;
	u_int round;
	int error;

	work = argument;
	(void)pthread_barrier_wait(work->scw_barrier);
	for (round = 0; round < SIX_TEST_CHURN_ROUNDS; round++) {
		charge = NULL;
		error = six_domain_charge_acquire(work->scw_domain,
		    SIX_DOMAIN_CHARGE_TASK, 1, 1, &charge);
		if (error != 0) {
			work->scw_failures++;
			continue;
		}
		error = six_domain_effect_enter(work->scw_domain, 1, 1,
		    &effect);
		if (error != 0) {
			work->scw_failures++;
			six_domain_charge_release(charge);
			continue;
		}
		error = six_domain_request_begin(work->scw_domain, 1, 1,
		    &request);
		if (error == 0) {
			if (((round + work->scw_index) & 1) == 0)
				error = six_domain_request_complete(work->scw_domain,
				    &request);
			else
				error = six_domain_request_cancel(work->scw_domain,
				    &request);
		}
		if (error != 0)
			work->scw_failures++;
		six_domain_effect_exit(&effect);
		six_domain_charge_release(charge);
	}
	return (NULL);
}

/* Acquisitions and releases churn together instead of running in phases. */
static void
six_test_bidirectional_churn(void)
{
	struct six_test_churn_work work[SIX_TEST_CHURN_RACERS];
	struct six_domain_controller controller;
	struct six_domain_config config;
	struct six_domain_status status;
	pthread_barrier_t barrier;
	pthread_t thread[SIX_TEST_CHURN_RACERS];
	struct six_domain *domain;
	u_int index;

	domain = six_test_domain(&config, SIX_TEST_CHURN_RACERS, &controller);
	if (domain == NULL)
		return;
	(void)pthread_barrier_init(&barrier, NULL, SIX_TEST_CHURN_RACERS);
	for (index = 0; index < SIX_TEST_CHURN_RACERS; index++) {
		work[index].scw_domain = domain;
		work[index].scw_barrier = &barrier;
		work[index].scw_index = index;
		work[index].scw_failures = 0;
		CHECK(pthread_create(&thread[index], NULL,
		    six_test_churn_worker, &work[index]) == 0);
	}
	for (index = 0; index < SIX_TEST_CHURN_RACERS; index++) {
		CHECK(pthread_join(thread[index], NULL) == 0);
		CHECK(work[index].scw_failures == 0);
	}
	(void)pthread_barrier_destroy(&barrier);
	six_domain_snapshot(domain, &status);
	CHECK(status.sds_used[SIX_DOMAIN_CHARGE_TASK] == 0 &&
	    status.sds_used[SIX_DOMAIN_CHARGE_REQUEST] == 0 &&
	    status.sds_active_effects == 0 &&
	    status.sds_pending_requests == 0 && status.sds_references == 2);
	CHECK(six_domain_teardown(&controller) == 0);
	six_domain_controller_release(&controller);
	six_domain_drop(domain);
}

struct six_test_teardown_work {
	struct six_domain_controller *stw_controller;
	int		stw_error;
	volatile int	stw_returned;
};

static void *
six_test_teardown_worker(void *argument)
{
	struct six_test_teardown_work *work;

	work = argument;
	work->stw_error = six_domain_teardown(work->stw_controller);
	__atomic_store_n(&work->stw_returned, 1, __ATOMIC_RELEASE);
	return (NULL);
}

static bool
six_test_wait_state(struct six_domain *domain, uint32_t state)
{
	struct six_domain_status status;
	int attempt;

	for (attempt = 0; attempt < 20000; attempt++) {
		six_domain_snapshot(domain, &status);
		if (status.sds_state == state)
			return (true);
		(void)usleep(200);
	}
	return (false);
}

/*
 * Teardown blocks on in-flight effects, is idempotent under concurrency, and
 * never reports success after a partial failure.
 */
static void
six_test_teardown(void)
{
	struct six_test_teardown_work work, concurrent[2];
	struct six_domain_controller controller;
	struct six_domain_config config;
	struct six_domain_effect effect;
	struct six_domain_charge *charge;
	struct six_domain_status status;
	struct six_domain_request pending, refused;
	struct six_domain *domain;
	pthread_t thread, threads[2];
	unsigned int index;

	domain = six_test_domain(&config, 4, &controller);
	if (domain == NULL)
		return;

	CHECK(six_domain_request_begin(domain, 1, 1, &pending) == 0);
	/* An effect guard holds teardown in REVOKING until it linearizes. */
	CHECK(six_domain_effect_enter(domain, 1, 1, &effect) == 0);
	work.stw_controller = &controller;
	work.stw_error = -1;
	__atomic_store_n(&work.stw_returned, 0, __ATOMIC_RELEASE);
	CHECK(pthread_create(&thread, NULL, six_test_teardown_worker,
	    &work) == 0);
	CHECK(six_test_wait_state(domain, (uint32_t)SIX_DOMAIN_REVOKING));
	CHECK(__atomic_load_n(&work.stw_returned, __ATOMIC_ACQUIRE) == 0);
	/* New work is refused the moment the state leaves ACTIVE. */
	charge = NULL;
	CHECK(six_domain_charge_acquire(domain, SIX_DOMAIN_CHARGE_TASK, 1, 1,
	    &charge) == ECANCELED);
	CHECK(charge == NULL);
	CHECK(six_domain_request_begin(domain, 1, 1, &refused) == ECANCELED);
	six_domain_effect_exit(&effect);
	CHECK(pthread_join(thread, NULL) == 0);
	CHECK(work.stw_error == 0);
	six_domain_snapshot(domain, &status);
	CHECK(status.sds_state == (uint32_t)SIX_DOMAIN_DEAD);
	CHECK(status.sds_active_effects == 0);
	CHECK(status.sds_pending_requests == 0);
	CHECK(pending.sdr_state == SIX_DOMAIN_REQUEST_RETIRED);
	CHECK(pending.sdr_domain == NULL);
	CHECK(six_domain_request_cancel(domain, &pending) == EALREADY);

	/* Everything stays refused after DEAD, including a repeat teardown. */
	CHECK(six_domain_effect_enter(domain, 1, 1, &effect) == ECANCELED);
	CHECK(six_domain_charge_acquire(domain, SIX_DOMAIN_CHARGE_TASK, 1, 1,
	    &charge) == ECANCELED);
	CHECK(six_domain_teardown(&controller) == 0);
	six_domain_controller_release(&controller);
	six_domain_drop(domain);

	/* Two concurrent teardown calls both report the single outcome. */
	domain = six_test_domain(&config, 4, &controller);
	if (domain == NULL)
		return;
	for (index = 0; index < 2; index++) {
		concurrent[index].stw_controller = &controller;
		concurrent[index].stw_error = -1;
		__atomic_store_n(&concurrent[index].stw_returned, 0,
		    __ATOMIC_RELEASE);
		CHECK(pthread_create(&threads[index], NULL,
		    six_test_teardown_worker, &concurrent[index]) == 0);
	}
	for (index = 0; index < 2; index++) {
		CHECK(pthread_join(threads[index], NULL) == 0);
		CHECK(concurrent[index].stw_error == 0);
	}
	six_domain_snapshot(domain, &status);
	CHECK(status.sds_state == (uint32_t)SIX_DOMAIN_DEAD);
	six_domain_controller_release(&controller);
	six_domain_drop(domain);
}

static int six_test_release_failures;

static int
six_test_release(void *argument)
{

	CHECK(argument == &six_test_release_failures);
	if (six_test_release_failures > 0) {
		six_test_release_failures--;
		return (EIO);
	}
	return (0);
}

/*
 * A teardown step that cannot complete leaves the domain in REVOKING.  It is
 * never reported as DEAD, and the generation is never released for reuse.
 */
static void
six_test_partial_teardown(void)
{
	struct six_domain_controller controller, successor_controller;
	struct six_domain_config config, successor_config;
	struct six_domain_status status;
	struct six_domain *domain, *successor;

	six_test_config(&config, six_test_domain_id, 1, 1, 4);
	config.sdc_release = six_test_release;
	config.sdc_release_arg = &six_test_release_failures;
	domain = six_domain_alloc(&config);
	CHECK(domain != NULL);
	mac_six_grant_set_drop(config.sdc_grant_set);
	if (domain == NULL)
		return;
	CHECK(six_domain_controller_bind(domain, SIX_DOMAIN_RIGHTS_CONTROLLER,
	    &controller) == 0);

	six_test_release_failures = 1;
	CHECK(six_domain_teardown(&controller) == EIO);
	six_domain_snapshot(domain, &status);
	CHECK(status.sds_state == (uint32_t)SIX_DOMAIN_REVOKING);
	CHECK(mac_six_grant_set_state(six_domain_grant_set(domain)) ==
	    SIX_HARNESS_GRANT_SET_REVOKING);

	/* A domain stuck in REVOKING cannot hand out a successor. */
	six_test_config(&successor_config, six_test_domain_id + 1, 2, 1, 4);
	CHECK(six_domain_successor(&controller, &successor_config,
	    &successor) == EBUSY);

	/* Rollback of a failed publication: nothing was bound or created. */
	CHECK(six_domain_controller_bind(domain, SIX_DOMAIN_RIGHTS_CONTROLLER,
	    &successor_controller) == EEXIST);

	CHECK(six_domain_teardown(&controller) == 0);
	six_domain_snapshot(domain, &status);
	CHECK(status.sds_state == (uint32_t)SIX_DOMAIN_DEAD);

	/* Identity and generation are never reused as authority. */
	successor_config.sdc_id = six_test_domain_id;
	CHECK(six_domain_successor(&controller, &successor_config,
	    &successor) == EINVAL);
	successor_config.sdc_id = six_test_domain_id + 1;
	successor_config.sdc_generation = 1;
	CHECK(six_domain_successor(&controller, &successor_config,
	    &successor) == EINVAL);
	successor_config.sdc_generation = 2;

	successor = NULL;
	CHECK(six_domain_successor(&controller, &successor_config,
	    &successor) == 0);
	CHECK(successor != NULL);
	if (successor != NULL) {
		CHECK(six_domain_generation(successor) == 2);
		CHECK(six_domain_id(successor) != six_domain_id(domain));
		six_domain_snapshot(successor, &status);
		CHECK(status.sds_state == (uint32_t)SIX_DOMAIN_ACTIVE);
		CHECK(!status.sds_controller_bound);
		six_domain_drop(successor);
	}
	mac_six_grant_set_drop(successor_config.sdc_grant_set);
	six_domain_controller_release(&controller);
	six_domain_drop(domain);
}

/*
 * A successor generation waits for every charge, effect, request, and
 * reference the previous record handed out.
 */
static void
six_test_generation_reuse(void)
{
	struct six_domain_controller controller;
	struct six_domain_config config, successor_config;
	struct six_domain_status status;
	struct six_domain_charge *charge;
	struct six_domain_request request;
	struct six_domain *domain, *successor;

	domain = six_test_domain(&config, 4, &controller);
	if (domain == NULL)
		return;
	six_test_config(&successor_config, six_test_domain_id + 1, 2, 1, 4);

	/* The caller and the controller token are the two expected holders. */
	six_domain_snapshot(domain, &status);
	CHECK(status.sds_references == 2);
	CHECK(status.sds_controller_bound);

	CHECK(six_domain_charge_acquire(domain, SIX_DOMAIN_CHARGE_TASK, 1, 1,
	    &charge) == 0);
	CHECK(six_domain_request_begin(domain, 1, 1, &request) == 0);
	/* A charge and a pending request each keep the record referenced. */
	six_domain_snapshot(domain, &status);
	CHECK(status.sds_references == 4);
	CHECK(six_domain_successor(&controller, &successor_config,
	    &successor) == EBUSY);
	CHECK(six_domain_teardown(&controller) == 0);

	/* A live task charge blocks reuse even once the domain is DEAD. */
	CHECK(six_domain_successor(&controller, &successor_config,
	    &successor) == EBUSY);
	six_domain_charge_release(charge);
	/* Teardown settled the abandoned request before reporting DEAD. */
	CHECK(six_domain_request_cancel(domain, &request) == EALREADY);
	six_domain_snapshot(domain, &status);
	CHECK(status.sds_references == 2);

	successor = NULL;
	CHECK(six_domain_successor(&controller, &successor_config,
	    &successor) == 0);
	CHECK(successor != NULL);
	if (successor != NULL) {
		CHECK(six_domain_generation(successor) >
		    six_domain_generation(domain));
		six_domain_drop(successor);
	}
	mac_six_grant_set_drop(successor_config.sdc_grant_set);
	six_domain_controller_release(&controller);
	six_domain_drop(domain);
}

/*
 * One DEAD record hands out exactly one successor.  A failure that never
 * closed the slot leaves it open for a corrected retry, and the one claim
 * that succeeds closes it for good.
 */
static void
six_test_successor_single_use(void)
{
	struct six_domain_controller controller;
	struct six_domain_config config, refused, first_config, second_config;
	struct six_domain_status status;
	struct six_domain *domain, *first, *second;

	domain = six_test_domain(&config, 4, &controller);
	if (domain == NULL)
		return;
	CHECK(six_domain_teardown(&controller) == 0);
	six_domain_snapshot(domain, &status);
	CHECK(!status.sds_successor_taken);

	/* A config refused before the claim leaves the slot untouched. */
	six_test_config(&refused, six_test_domain_id + 1, 1, 1, 4);
	first = NULL;
	CHECK(six_domain_successor(&controller, &refused, &first) == EINVAL);
	CHECK(first == NULL);
	mac_six_grant_set_drop(refused.sdc_grant_set);
	six_domain_snapshot(domain, &status);
	CHECK(!status.sds_successor_taken);

	/*
	 * A config that only the record allocator can refuse claims the slot
	 * first and must hand it back, otherwise one bad attempt would cost
	 * the domain its single successor.
	 */
	six_test_config(&refused, six_test_domain_id + 1, 2, 1, 4);
	mac_six_grant_set_drop(refused.sdc_grant_set);
	refused.sdc_grant_set = NULL;
	CHECK(six_domain_successor(&controller, &refused, &first) == EINVAL);
	CHECK(first == NULL);
	six_domain_snapshot(domain, &status);
	CHECK(!status.sds_successor_taken);

	/* The corrected retry still wins the slot. */
	six_test_config(&first_config, six_test_domain_id + 1, 2, 1, 4);
	CHECK(six_domain_successor(&controller, &first_config, &first) == 0);
	CHECK(first != NULL);
	six_domain_snapshot(domain, &status);
	CHECK(status.sds_successor_taken);

	/* A second successor is refused however it names itself. */
	six_test_config(&second_config, six_test_domain_id + 2, 3, 1, 4);
	second = NULL;
	CHECK(six_domain_successor(&controller, &second_config, &second) ==
	    EEXIST);
	CHECK(second == NULL);
	CHECK(six_domain_successor(&controller, &first_config, &second) ==
	    EEXIST);
	CHECK(second == NULL);
	/* The one successor that was handed out is untouched. */
	CHECK(first != NULL && six_domain_generation(first) == 2);
	six_domain_snapshot(domain, &status);
	CHECK(status.sds_successor_taken);

	mac_six_grant_set_drop(second_config.sdc_grant_set);
	if (first != NULL)
		six_domain_drop(first);
	mac_six_grant_set_drop(first_config.sdc_grant_set);
	six_domain_controller_release(&controller);
	six_domain_drop(domain);
}

#define	SIX_TEST_SUCCESSOR_RACERS	4

struct six_test_successor_race {
	struct six_domain_controller *ssr_controller;
	struct six_domain_config *ssr_config;
	struct six_domain *ssr_successor;
	pthread_barrier_t *ssr_barrier;
	int		ssr_error;
};

static void *
six_test_successor_worker(void *argument)
{
	struct six_test_successor_race *race;

	race = argument;
	(void)pthread_barrier_wait(race->ssr_barrier);
	race->ssr_error = six_domain_successor(race->ssr_controller,
	    race->ssr_config, &race->ssr_successor);
	return (NULL);
}

/*
 * Racing claims on one DEAD record produce exactly one winner.  Every loser
 * is refused without a record, and the slot settles closed rather than
 * falling back to unclaimed once the winner is done.
 */
static void
six_test_successor_race(void)
{
	struct six_test_successor_race race[SIX_TEST_SUCCESSOR_RACERS];
	struct six_domain_config racer[SIX_TEST_SUCCESSOR_RACERS];
	struct six_domain_controller controller;
	struct six_domain_config config;
	struct six_domain_status status;
	pthread_barrier_t barrier;
	pthread_t thread[SIX_TEST_SUCCESSOR_RACERS];
	struct six_domain *domain, *late;
	unsigned int index, winners;

	domain = six_test_domain(&config, 4, &controller);
	if (domain == NULL)
		return;
	CHECK(six_domain_teardown(&controller) == 0);

	(void)pthread_barrier_init(&barrier, NULL, SIX_TEST_SUCCESSOR_RACERS);
	for (index = 0; index < SIX_TEST_SUCCESSOR_RACERS; index++) {
		/* Distinct identities, so no racer loses on its own config. */
		six_test_config(&racer[index], six_test_domain_id + 1 + index,
		    2 + index, 1, 4);
		race[index].ssr_controller = &controller;
		race[index].ssr_config = &racer[index];
		race[index].ssr_successor = NULL;
		race[index].ssr_barrier = &barrier;
		race[index].ssr_error = -1;
		CHECK(pthread_create(&thread[index], NULL,
		    six_test_successor_worker, &race[index]) == 0);
	}
	for (index = 0; index < SIX_TEST_SUCCESSOR_RACERS; index++)
		CHECK(pthread_join(thread[index], NULL) == 0);
	(void)pthread_barrier_destroy(&barrier);

	winners = 0;
	for (index = 0; index < SIX_TEST_SUCCESSOR_RACERS; index++) {
		if (race[index].ssr_error == 0) {
			winners++;
			CHECK(race[index].ssr_successor != NULL);
			if (race[index].ssr_successor != NULL) {
				CHECK(six_domain_generation(
				    race[index].ssr_successor) ==
				    racer[index].sdc_generation);
				six_domain_drop(race[index].ssr_successor);
			}
		} else {
			/*
			 * A loser either found the slot closed or found the
			 * winner's claim in progress.  Neither is a record.
			 */
			CHECK(race[index].ssr_error == EEXIST ||
			    race[index].ssr_error == EBUSY);
			CHECK(race[index].ssr_successor == NULL);
		}
		mac_six_grant_set_drop(racer[index].sdc_grant_set);
	}
	CHECK(winners == 1);

	/* The slot stays closed, so a late caller is refused for good. */
	six_domain_snapshot(domain, &status);
	CHECK(status.sds_successor_taken);
	six_test_config(&config, six_test_domain_id + 9, 9, 1, 4);
	late = NULL;
	CHECK(six_domain_successor(&controller, &config, &late) == EEXIST);
	CHECK(late == NULL);
	mac_six_grant_set_drop(config.sdc_grant_set);

	six_domain_controller_release(&controller);
	six_domain_drop(domain);
}

int
main(void)
{
	size_t leaked;

	six_test_unauthorized_control();
	six_test_stale_generation();
	six_test_epoch_precheck();
	six_test_grant_epoch();
	six_test_quarantine();
	six_test_policy_epoch();
	six_test_request_race();
	six_test_charge_allocation();
	six_test_budget();
	six_test_release_races();
	six_test_bidirectional_churn();
	six_test_teardown();
	six_test_partial_teardown();
	six_test_generation_reuse();
	six_test_successor_single_use();
	six_test_successor_race();

	leaked = six_harness_outstanding();
	if (leaked != 0) {
		six_test_failures++;
		(void)fprintf(stderr, "SIX_S2_CHECK_FAIL leaked=%zu\n", leaked);
	}
	if (six_test_failures != 0) {
		(void)printf("SIX_S2_DOMAIN_FAIL checks=%u failures=%u\n",
		    six_test_checks, six_test_failures);
		return (1);
	}
	(void)printf("SIX_S2_DOMAIN_OK checks=%u control=1 stale=1 "
	    "epoch_precheck=1 epoch=1 "
	    "request_race=1 charge_allocation=1 budget=1 release_races=1 "
	    "bidirectional_churn=1 "
	    "teardown=1 rollback=1 "
	    "reuse=1 "
	    "successor_single_use=1 "
	    "successor_race=1 leaked=0\n", six_test_checks);
	return (0);
}
