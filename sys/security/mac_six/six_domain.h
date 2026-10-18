/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _SECURITY_MAC_SIX_SIX_DOMAIN_H_
#define	_SECURITY_MAC_SIX_SIX_DOMAIN_H_

#ifdef SIX_DOMAIN_HOST_HARNESS
#include "six-domain-harness.h"
#else
#include <sys/types.h>
#endif

#include <sys/queue.h>

/*
 * MTS domain control rights.
 *
 * These bits are kernel private.  They are never encoded in the native ABI,
 * never returned to userspace, and never installed in an application handle
 * table: they live in struct six_domain_controller, which is a different
 * namespace from the grant rights carried by struct six_handle_entry.  The
 * mask is kept disjoint from every currently defined public right so that a
 * confused-deputy conversion between the two namespaces is detectable.
 */
#define	SIX_DOMAIN_RIGHT_POLICY_EPOCH	0x0001000000000000ULL
#define	SIX_DOMAIN_RIGHT_TEARDOWN	0x0002000000000000ULL
#define	SIX_DOMAIN_RIGHT_BUDGET		0x0004000000000000ULL
#define	SIX_DOMAIN_RIGHT_SUCCESSOR	0x0008000000000000ULL
#define	SIX_DOMAIN_RIGHT_CREATE		0x0010000000000000ULL
#define	SIX_DOMAIN_RIGHTS_CONTROLLER	(SIX_DOMAIN_RIGHT_POLICY_EPOCH | \
					 SIX_DOMAIN_RIGHT_TEARDOWN | \
					 SIX_DOMAIN_RIGHT_BUDGET | \
					 SIX_DOMAIN_RIGHT_SUCCESSOR | \
					 SIX_DOMAIN_RIGHT_CREATE)

enum six_domain_state {
	SIX_DOMAIN_ACTIVE = 1,
	SIX_DOMAIN_REVOKING,
	SIX_DOMAIN_DEAD,
};

enum six_domain_charge_class {
	SIX_DOMAIN_CHARGE_TASK = 0,
	SIX_DOMAIN_CHARGE_MEMORY,
	SIX_DOMAIN_CHARGE_HANDLE,
	SIX_DOMAIN_CHARGE_IPC,
	SIX_DOMAIN_CHARGE_REQUEST,
	SIX_DOMAIN_CHARGE_COUNT
};

#define	SIX_DOMAIN_TASK_LIMIT_DEFAULT	64
#define	SIX_DOMAIN_MEMORY_LIMIT_DEFAULT	(1024ULL * 1024 * 1024)
#define	SIX_DOMAIN_HANDLE_LIMIT_DEFAULT	4096
#define	SIX_DOMAIN_IPC_LIMIT_DEFAULT	256
#define	SIX_DOMAIN_REQUEST_LIMIT_DEFAULT 64

struct six_domain;
struct six_domain_charge;
struct six_grant_set;

typedef int six_domain_release_fn(void *);

struct six_domain_limits {
	uint64_t	sdl_limit[SIX_DOMAIN_CHARGE_COUNT];
};

struct six_domain_config {
	uint64_t	sdc_id;
	uint64_t	sdc_generation;
	uint64_t	sdc_policy_epoch;
	uint64_t	sdc_image_id;
	struct six_grant_set *sdc_grant_set;
	struct six_domain_limits sdc_limits;
	six_domain_release_fn *sdc_release;
	void		*sdc_release_arg;
};

/*
 * A controller reference is the only way to drive domain policy.  It is
 * handed to the authenticated bootstrap task and is never reachable from an
 * application handle table.
 */
struct six_domain_controller {
	struct six_domain *sdc_domain;
	uint64_t	sdc_cookie;
	uint64_t	sdc_rights;
};

struct six_domain_effect {
	struct six_domain *sde_domain;
	uint64_t	sde_generation;
	uint64_t	sde_policy_epoch;
	bool		sde_active;
};

enum six_domain_request_state {
	SIX_DOMAIN_REQUEST_UNUSED = 0,
	SIX_DOMAIN_REQUEST_PENDING,
	SIX_DOMAIN_REQUEST_RETIRING,
	SIX_DOMAIN_REQUEST_RETIRED,
};

/*
 * A PENDING request holds one domain reference until exactly one completion
 * or cancellation retires it.  Callers pass a held domain reference and may
 * race those operations.  Exactly one retires the token under the domain lock;
 * EALREADY means it is settled, RETIRED, and no caller still accesses it.
 */
struct six_domain_request {
	TAILQ_ENTRY(six_domain_request) sdr_link;
	struct six_domain *sdr_domain;
	uint64_t	sdr_generation;
	uint64_t	sdr_policy_epoch;
	uint64_t	sdr_nonce;
	volatile u_int	sdr_state;
};

/*
 * A USH policy decision is only ever an input.  It has to name the signed
 * image, the domain generation, and the policy epoch it was taken under.
 */
struct six_domain_decision {
	uint64_t	sdd_image_id;
	uint64_t	sdd_generation;
	uint64_t	sdd_policy_epoch;
};

struct six_domain_status {
	uint64_t	sds_id;
	uint64_t	sds_generation;
	uint64_t	sds_policy_epoch;
	uint64_t	sds_used[SIX_DOMAIN_CHARGE_COUNT];
	uint64_t	sds_limit[SIX_DOMAIN_CHARGE_COUNT];
	uint32_t	sds_state;
	uint32_t	sds_active_effects;
	uint32_t	sds_pending_requests;
	uint32_t	sds_references;
	bool		sds_controller_bound;
	bool		sds_successor_taken;
	bool		sds_epoch_retiring;
};

void	six_domain_limits_default(struct six_domain_limits *);
struct six_domain *six_domain_alloc(const struct six_domain_config *);
/* The caller holds the domain; the returned supervisor reference is held. */
struct six_domain *six_domain_cache_owner_hold(struct six_domain *);
void	six_domain_hold(struct six_domain *);
void	six_domain_drop(struct six_domain *);

uint64_t six_domain_id(const struct six_domain *);
uint64_t six_domain_generation(const struct six_domain *);
uint64_t six_domain_image_id(const struct six_domain *);
uint64_t six_domain_policy_epoch(struct six_domain *);
struct six_grant_set *six_domain_grant_set(const struct six_domain *);
void	six_domain_snapshot(struct six_domain *, struct six_domain_status *);

int	six_domain_controller_bind(struct six_domain *, uint64_t,
	    struct six_domain_controller *);
void	six_domain_controller_release(struct six_domain_controller *);
int	six_domain_controller_check(const struct six_domain_controller *,
	    uint64_t);
int	six_domain_create(const struct six_domain_controller *,
	    const struct six_domain_config *, struct six_domain **,
	    struct six_domain_controller *);

int	six_domain_advance_epoch(const struct six_domain_controller *,
	    uint64_t);
int	six_domain_epoch_precheck(const struct six_domain_controller *,
	    uint64_t);
int	six_domain_set_limit(const struct six_domain_controller *,
	    enum six_domain_charge_class, uint64_t);
int	six_domain_teardown(const struct six_domain_controller *);
void	six_domain_quarantine(struct six_domain *);
int	six_domain_successor(const struct six_domain_controller *,
	    const struct six_domain_config *, struct six_domain **);
/* A prepared successor owns the reservation until commit, abort, or last drop. */
int	six_domain_successor_prepare(const struct six_domain_controller *,
	    const struct six_domain_config *, struct six_domain **);
int	six_domain_successor_commit(struct six_domain *);
int	six_domain_successor_abort(struct six_domain *);

int	six_domain_charge_acquire(struct six_domain *,
	    enum six_domain_charge_class, uint64_t, uint64_t,
	    struct six_domain_charge **);
int	six_domain_charge_try_acquire(struct six_domain *,
	    enum six_domain_charge_class, uint64_t, uint64_t,
	    struct six_domain_charge **);
void	six_domain_charge_ref(struct six_domain_charge *);
void	six_domain_charge_release(struct six_domain_charge *);
/* The caller must retain the charge while using this borrowed domain. */
struct six_domain *six_domain_charge_domain(const struct six_domain_charge *);
uint64_t six_domain_charge_amount(const struct six_domain_charge *);
enum six_domain_charge_class six_domain_charge_class(
	    const struct six_domain_charge *);

int	six_domain_effect_enter(struct six_domain *, uint64_t, uint64_t,
	    struct six_domain_effect *);
void	six_domain_effect_exit(struct six_domain_effect *);

int	six_domain_request_begin(struct six_domain *, uint64_t, uint64_t,
	    struct six_domain_request *);
int	six_domain_request_complete(struct six_domain *,
	    struct six_domain_request *);
int	six_domain_request_cancel(struct six_domain *,
	    struct six_domain_request *);

int	six_domain_decision_admit(struct six_domain *,
	    const struct six_domain_decision *);

#endif /* !_SECURITY_MAC_SIX_SIX_DOMAIN_H_ */
