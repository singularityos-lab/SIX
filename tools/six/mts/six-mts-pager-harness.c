/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <vm/six_mts_pager.h>

#undef malloc
#undef free

/* ------------------------------------------------------------------ */
/* Tracked allocator.                                                  */
/* ------------------------------------------------------------------ */
static _Atomic(size_t) six_mts_live;

void *
six_mts_malloc(size_t size, int flags)
{
	void *pointer;

	pointer = (flags & M_ZERO) != 0 ? calloc(1, size) : malloc(size);
	if (pointer == NULL) {
		(void)fprintf(stderr, "harness allocation failed\n");
		abort();
	}
	atomic_fetch_add(&six_mts_live, 1);
	return (pointer);
}

void
six_mts_free(void *pointer)
{

	if (pointer == NULL)
		return;
	atomic_fetch_sub(&six_mts_live, 1);
	free(pointer);
}

size_t
six_mts_outstanding(void)
{

	return (atomic_load(&six_mts_live));
}

/* ------------------------------------------------------------------ */
/* Real ownership assertion (R6).                                      */
/* ------------------------------------------------------------------ */
void
six_mts_mtx_assert(struct mtx *mp, int what, const char *file, int line)
{
	unsigned long owner, self;

	owner = atomic_load_explicit(&mp->mtx_owner, memory_order_relaxed);
	self = six_mts_self();
	if (what == MA_OWNED && owner != self) {
		(void)fprintf(stderr,
		    "SIX_MTS_CHECK_FAIL mtx_assert(MA_OWNED) at %s:%d: "
		    "held by %lu, caller %lu\n", file, line, owner, self);
		abort();
	}
	if (what == MA_NOTOWNED && owner == self) {
		(void)fprintf(stderr,
		    "SIX_MTS_CHECK_FAIL mtx_assert(MA_NOTOWNED) at %s:%d\n",
		    file, line);
		abort();
	}
}

/* ------------------------------------------------------------------ */
/* Modelled domainset (Phase 3).                                       */
/* ------------------------------------------------------------------ */
int vm_ndomains = 1;

static struct domainset six_mts_prefer[SIX_MTS_HARNESS_MAXDOM];

struct domainset *
domainset_create(const struct domainset *key)
{
	int prefer;

	prefer = key->ds_prefer;
	if (prefer < 0 || prefer >= SIX_MTS_HARNESS_MAXDOM)
		return (NULL);
	six_mts_prefer[prefer].ds_policy = key->ds_policy;
	six_mts_prefer[prefer].ds_prefer = prefer;
	six_mts_prefer[prefer].ds_mask = key->ds_mask;
	return (&six_mts_prefer[prefer]);
}

/* ------------------------------------------------------------------ */
/* Modelled six_domain charge API.                                     */
/*                                                                     */
/* The increment/decrement of sdm_used mirrors                         */
/* six_domain_charge_acquire/release (sys/security/mac_six/            */
/* six_domain.c:535-597) under the domain's own lock.  This models the */
/* charge sink so the pager's own lock (sm_lock) is what the suite     */
/* races; the domain lock has its own suite.                           */
/* ------------------------------------------------------------------ */
struct six_domain {
	pthread_mutex_t	sdm_lock;
	uint64_t	sdm_id;
	uint64_t	sdm_generation;
	int		sdm_state;	/* 1 == ACTIVE */
	uint64_t	sdm_used[SIX_DOMAIN_CHARGE_COUNT];
	uint64_t	sdm_limit[SIX_DOMAIN_CHARGE_COUNT];
};

struct six_domain_charge {
	struct six_domain *sdg_domain;
	uint64_t	sdg_amount;
	enum six_domain_charge_class sdg_class;
};

struct six_domain *
six_mts_domain_create(uint64_t id, uint64_t generation, uint64_t memory_limit)
{
	struct six_domain *domain;
	u_int class;

	domain = six_mts_malloc(sizeof(*domain), M_ZERO);
	(void)pthread_mutex_init(&domain->sdm_lock, NULL);
	domain->sdm_id = id;
	domain->sdm_generation = generation;
	domain->sdm_state = 1;
	for (class = 0; class < SIX_DOMAIN_CHARGE_COUNT; class++)
		domain->sdm_limit[class] = UINT64_MAX;
	domain->sdm_limit[SIX_DOMAIN_CHARGE_MEMORY] = memory_limit;
	return (domain);
}

void
six_mts_domain_destroy(struct six_domain *domain)
{

	(void)pthread_mutex_destroy(&domain->sdm_lock);
	six_mts_free(domain);
}

uint64_t
six_mts_domain_used_memory(struct six_domain *domain)
{
	uint64_t used;

	(void)pthread_mutex_lock(&domain->sdm_lock);
	used = domain->sdm_used[SIX_DOMAIN_CHARGE_MEMORY];
	(void)pthread_mutex_unlock(&domain->sdm_lock);
	return (used);
}

int
six_domain_charge_acquire(struct six_domain *domain,
    enum six_domain_charge_class class, uint64_t amount, uint64_t generation,
    struct six_domain_charge **chargep)
{
	struct six_domain_charge *charge;
	int error;

	if (chargep == NULL || amount == 0 ||
	    (u_int)class >= SIX_DOMAIN_CHARGE_COUNT)
		return (EINVAL);
	charge = six_mts_malloc(sizeof(*charge), M_ZERO);
	(void)pthread_mutex_lock(&domain->sdm_lock);
	if (domain->sdm_state != 1)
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
	(void)pthread_mutex_unlock(&domain->sdm_lock);
	if (error != 0) {
		six_mts_free(charge);
		return (error);
	}
	charge->sdg_domain = domain;
	charge->sdg_amount = amount;
	charge->sdg_class = class;
	*chargep = charge;
	return (0);
}

void
six_domain_charge_release(struct six_domain_charge *charge)
{
	struct six_domain *domain;

	if (charge == NULL)
		return;
	domain = charge->sdg_domain;
	(void)pthread_mutex_lock(&domain->sdm_lock);
	domain->sdm_used[charge->sdg_class] -= charge->sdg_amount;
	(void)pthread_mutex_unlock(&domain->sdm_lock);
	six_mts_free(charge);
}

void
six_domain_snapshot(struct six_domain *domain, struct six_domain_status *status)
{
	u_int class;

	memset(status, 0, sizeof(*status));
	(void)pthread_mutex_lock(&domain->sdm_lock);
	status->sds_id = domain->sdm_id;
	status->sds_generation = domain->sdm_generation;
	for (class = 0; class < SIX_DOMAIN_CHARGE_COUNT; class++) {
		status->sds_used[class] = domain->sdm_used[class];
		status->sds_limit[class] = domain->sdm_limit[class];
	}
	(void)pthread_mutex_unlock(&domain->sdm_lock);
}

uint64_t
six_domain_id(const struct six_domain *domain)
{

	return (domain->sdm_id);
}

/* ------------------------------------------------------------------ */
/* vm_object / vm_page factory.  six_mts_object_create() plays the     */
/* role the kernel's pgo_alloc plays: it binds the object to a domain, */
/* installs the softc and its lock, and marks OBJ_SIX_MTS.             */
/* ------------------------------------------------------------------ */
vm_object_t
six_mts_object_create(vm_pindex_t size, struct six_domain *domain,
    uint64_t generation)
{
	vm_object_t object;
	struct six_mts_softc *sc;

	object = six_mts_malloc(sizeof(*object), M_ZERO);
	object->size = size;
	object->backed = size > 0 ? six_mts_malloc((size_t)size, M_ZERO) : NULL;

	sc = six_mts_malloc(sizeof(*sc), M_ZERO);
	sc->sm_magic = SIX_MTS_SOFTC_MAGIC;
	sc->sm_object = object;
	sc->sm_size = size;
	sc->sm_domain = domain;
	sc->sm_generation = generation;
	sc->sm_tier = -1;
	mtx_init(&sc->sm_lock, "six mts", NULL, MTX_DEF);
	SLIST_INIT(&sc->sm_charges);
	object->un_pager.swp.swp_priv = sc;
	object->flags |= OBJ_SIX_MTS;
	return (object);
}

void
six_mts_object_destroy(vm_object_t object)
{
	struct six_mts_softc *sc;

	sc = object->un_pager.swp.swp_priv;
	if (sc != NULL) {
		six_mts_uncharge(sc, SIX_MTS_UNCHARGE_ALL);
		mtx_destroy(&sc->sm_lock);
		six_mts_free(sc);
	}
	six_mts_free(object->backed);
	six_mts_free(object);
}

void
six_mts_object_set_backed(vm_object_t object, vm_pindex_t pindex, int backed)
{

	if (object->backed != NULL && pindex < object->size)
		object->backed[pindex] = backed != 0 ? 1 : 0;
}

vm_page_t
six_mts_page_create(vm_pindex_t pindex)
{
	vm_page_t m;

	m = six_mts_malloc(sizeof(*m), M_ZERO);
	m->pindex = pindex;
	return (m);
}

void
six_mts_page_destroy(vm_page_t m)
{

	six_mts_free(m);
}
