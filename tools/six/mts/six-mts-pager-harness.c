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
static _Atomic(size_t) six_mts_fail_size;

void *
six_mts_malloc(size_t size, int flags)
{
	void *pointer;
	size_t expected;

	expected = size;
	if ((flags & M_NOWAIT) != 0 &&
	    atomic_compare_exchange_strong(&six_mts_fail_size, &expected, 0))
		return (NULL);
	pointer = (flags & M_ZERO) != 0 ? calloc(1, size) : malloc(size);
	if (pointer == NULL) {
		(void)fprintf(stderr, "harness allocation failed\n");
		abort();
	}
	atomic_fetch_add(&six_mts_live, 1);
	return (pointer);
}

void
six_mts_fail_next_nowait(size_t size)
{

	atomic_store(&six_mts_fail_size, size);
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
/* Size model only; no kernel trie allocation or SMR reclamation is modelled. */
size_t
pctrie_node_size(void)
{
	struct {
		uint64_t owner;
#ifdef __LP64__
		uint16_t popmap;
#else
		uint8_t popmap;
#endif
		uint8_t level;
		void *parent;
#ifdef __LP64__
		void *children[16];
#else
		void *children[8];
#endif
	} node;

	return (sizeof(node));
}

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
	uint64_t	sdm_policy_epoch;
	u_int		sdm_active_effects;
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
	domain->sdm_policy_epoch = 1;
	domain->sdm_state = 1;
	for (class = 0; class < SIX_DOMAIN_CHARGE_COUNT; class++)
		domain->sdm_limit[class] = UINT64_MAX;
	domain->sdm_limit[SIX_DOMAIN_CHARGE_MEMORY] = memory_limit;
	return (domain);
}

void
six_mts_domain_destroy(struct six_domain *domain)
{

	KASSERT(domain->sdm_active_effects == 0,
	    ("harness domain destroyed with active effects"));
	(void)pthread_mutex_destroy(&domain->sdm_lock);
	six_mts_free(domain);
}

void
six_mts_domain_set_state(struct six_domain *domain, int state)
{

	(void)pthread_mutex_lock(&domain->sdm_lock);
	domain->sdm_state = state;
	(void)pthread_mutex_unlock(&domain->sdm_lock);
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

u_int
six_mts_domain_active_effects(struct six_domain *domain)
{
	u_int active;

	(void)pthread_mutex_lock(&domain->sdm_lock);
	active = domain->sdm_active_effects;
	(void)pthread_mutex_unlock(&domain->sdm_lock);
	return (active);
}

/* Model the domain admission boundary, not MAC/device teardown callbacks. */
int
six_mts_domain_advance_epoch(struct six_domain *domain)
{
	int error;

	(void)pthread_mutex_lock(&domain->sdm_lock);
	if (domain->sdm_state != SIX_DOMAIN_ACTIVE)
		error = ECANCELED;
	else if (domain->sdm_active_effects != 0)
		error = EBUSY;
	else if (domain->sdm_policy_epoch == UINT64_MAX)
		error = EOVERFLOW;
	else {
		domain->sdm_policy_epoch++;
		error = 0;
	}
	(void)pthread_mutex_unlock(&domain->sdm_lock);
	return (error);
}

int
six_domain_effect_enter(struct six_domain *domain, uint64_t generation,
    uint64_t policy_epoch, struct six_domain_effect *effect)
{
	int error;

	memset(effect, 0, sizeof(*effect));
	(void)pthread_mutex_lock(&domain->sdm_lock);
	if (domain->sdm_state != SIX_DOMAIN_ACTIVE)
		error = ECANCELED;
	else if (generation != domain->sdm_generation ||
	    policy_epoch != domain->sdm_policy_epoch)
		error = ESTALE;
	else if (domain->sdm_active_effects == UINT_MAX)
		error = EOVERFLOW;
	else {
		domain->sdm_active_effects++;
		effect->sde_domain = domain;
		effect->sde_generation = generation;
		effect->sde_policy_epoch = policy_epoch;
		effect->sde_active = true;
		error = 0;
	}
	(void)pthread_mutex_unlock(&domain->sdm_lock);
	return (error);
}

void
six_domain_effect_exit(struct six_domain_effect *effect)
{
	struct six_domain *domain;

	if (!effect->sde_active)
		return;
	domain = effect->sde_domain;
	(void)pthread_mutex_lock(&domain->sdm_lock);
	KASSERT(domain->sdm_active_effects != 0,
	    ("harness domain effect underflow"));
	domain->sdm_active_effects--;
	(void)pthread_mutex_unlock(&domain->sdm_lock);
	memset(effect, 0, sizeof(*effect));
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
	*chargep = NULL;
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

int
six_domain_charge_try_acquire(struct six_domain *domain,
    enum six_domain_charge_class class, uint64_t amount, uint64_t generation,
    struct six_domain_charge **chargep)
{

	return (six_domain_charge_acquire(domain, class, amount, generation,
	    chargep));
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
	status->sds_policy_epoch = domain->sdm_policy_epoch;
	status->sds_active_effects = domain->sdm_active_effects;
	status->sds_state = domain->sdm_state;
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

uint64_t
six_domain_policy_epoch(struct six_domain *domain)
{
	uint64_t epoch;

	(void)pthread_mutex_lock(&domain->sdm_lock);
	epoch = domain->sdm_policy_epoch;
	(void)pthread_mutex_unlock(&domain->sdm_lock);
	return (epoch);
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
	sc->sm_flags = domain != NULL ? SIX_MTS_SOFTC_MANAGED : 0;
	sc->sm_generation = generation;
	sc->sm_tier = -1;
	mtx_init(&sc->sm_lock, "six mts", NULL, MTX_DEF);
	SLIST_INIT(&sc->sm_charges);
	SLIST_INIT(&sc->sm_pending);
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
		KASSERT(sc->sm_reserved == 0,
		    ("six mts harness: object destroyed with %u reservations",
		    sc->sm_reserved));
		six_mts_uncharge(sc, SIX_MTS_UNCHARGE_ALL);
		mtx_destroy(&sc->sm_lock);
		six_mts_free(sc);
	}
	if (object->radix != NULL) {
		vm_pindex_t i;

		for (i = 0; i < object->size; i++)
			six_mts_free(object->radix[i]);
		six_mts_free(object->radix);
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

/* ------------------------------------------------------------------ */
/* Phase 4 migration model.  The modelled vm_page primitives below are */
/* what six_mts_migrate.c (compiled under SIX_MTS_HOST_HARNESS) calls;  */
/* each enforces the ordering the real migration relies on and aborts  */
/* with SIX_MTS_CHECK_FAIL if a mutation broke it.                     */
/* ------------------------------------------------------------------ */
void
six_mts_obj_assert_wlocked(vm_object_t object, const char *file, int line)
{
	unsigned long owner, self;

	owner = atomic_load_explicit(&object->wowner, memory_order_relaxed);
	self = six_mts_self();
	if (owner != self) {
		(void)fprintf(stderr,
		    "SIX_MTS_CHECK_FAIL VM_OBJECT_ASSERT_WLOCKED at %s:%d: "
		    "held by %lu, caller %lu\n", file, line, owner, self);
		abort();
	}
}

void
six_mts_obj_wlock(vm_object_t object)
{

	atomic_store_explicit(&object->wowner, six_mts_self(),
	    memory_order_relaxed);
}

void
six_mts_obj_wunlock(vm_object_t object)
{

	atomic_store_explicit(&object->wowner, 0UL, memory_order_relaxed);
}

int
vm_page_tryxbusy(vm_page_t m)
{
	int expected = 0;

	return (atomic_compare_exchange_strong(&m->busy, &expected, 1) ? 1 : 0);
}

void
vm_page_xunbusy(vm_page_t m)
{

	atomic_store(&m->busy, 0);
}

int
vm_page_domain(vm_page_t m)
{

	return (m->domain);
}

vm_page_t
vm_page_alloc_noobj_domain(int domain, int req)
{
	vm_page_t m;

	(void)req;
	m = six_mts_malloc(sizeof(*m), M_ZERO);
	m->domain = domain;
	atomic_store(&m->busy, 1);	/* noobj pages come back exclusively busy */
	m->copied = 0;			/* contents undefined until pmap_copy_page */
	atomic_store(&m->content, 0u);
	return (m);
}

int
vm_page_try_remove_all(vm_page_t m)
{

	if (m->wired != 0)
		return (0);
	m->mappings = 0;
	return (1);
}

void
pmap_copy_page(vm_page_t src, vm_page_t dst)
{

	/* P4-N1: the source must be exclusively busied before it is read. */
	if (atomic_load(&src->busy) == 0) {
		(void)fprintf(stderr, "SIX_MTS_CHECK_FAIL pmap_copy_page: "
		    "source page not exclusively busied\n");
		abort();
	}
	/* P4-N2: every mapping must be dropped before the copy. */
	if (src->mappings != 0) {
		(void)fprintf(stderr, "SIX_MTS_CHECK_FAIL pmap_copy_page: "
		    "source page still has %d live mapping(s)\n", src->mappings);
		abort();
	}
	atomic_store(&dst->content, atomic_load(&src->content));
	dst->copied = 1;
}

void
vm_page_replace(vm_page_t mnew, vm_object_t object, vm_pindex_t pindex,
    vm_page_t mold)
{

	six_mts_obj_assert_wlocked(object, __FILE__, __LINE__);
	/* P4-N3: the destination must be copied before it is published. */
	if (mnew->copied == 0) {
		(void)fprintf(stderr, "SIX_MTS_CHECK_FAIL vm_page_replace: "
		    "new page published before its contents were copied\n");
		abort();
	}
	if (object->radix != NULL && pindex < object->size) {
		object->radix[pindex] = mnew;
		mnew->object = object;
		mnew->pindex = pindex;
	}
	if (mold != NULL)
		vm_page_free(mold);
}

void
vm_page_dequeue(vm_page_t m)
{

	(void)m;
}

void
vm_page_deactivate(vm_page_t m)
{

	(void)m;
}

void
vm_page_free(vm_page_t m)
{

	six_mts_free(m);
}

vm_page_t
vm_page_lookup(vm_object_t object, vm_pindex_t pindex)
{

	if (object->radix == NULL || pindex >= object->size)
		return (NULL);
	return (object->radix[pindex]);
}

vm_object_t
six_mts_migrate_object_create(vm_pindex_t size, struct six_domain *domain,
    uint64_t generation, u_int ref_count)
{
	vm_object_t object;
	struct six_mts_softc *sc;

	object = six_mts_malloc(sizeof(*object), M_ZERO);
	object->size = size;
	object->ref_count = ref_count;
	object->radix = size > 0 ?
	    six_mts_malloc((size_t)size * sizeof(*object->radix), M_ZERO) :
	    NULL;

	sc = six_mts_malloc(sizeof(*sc), M_ZERO);
	sc->sm_magic = SIX_MTS_SOFTC_MAGIC;
	sc->sm_object = object;
	sc->sm_size = size;
	sc->sm_domain = domain;
	sc->sm_flags = domain != NULL ? SIX_MTS_SOFTC_MANAGED : 0;
	sc->sm_generation = generation;
	sc->sm_tier = -1;
	mtx_init(&sc->sm_lock, "six mts", NULL, MTX_DEF);
	SLIST_INIT(&sc->sm_charges);
	object->un_pager.swp.swp_priv = sc;
	object->flags |= OBJ_SIX_MTS;
	return (object);
}

vm_page_t
six_mts_radix_insert(vm_object_t object, vm_pindex_t pindex, int domain,
    unsigned content, int mappings)
{
	vm_page_t m;

	m = six_mts_malloc(sizeof(*m), M_ZERO);
	m->pindex = pindex;
	m->object = object;
	m->domain = domain;
	atomic_store(&m->content, content);
	m->valid = 1;
	m->mappings = mappings;
	atomic_store(&m->busy, 0);
	m->copied = 1;		/* an existing resident frame holds valid data */
	if (object->radix != NULL && pindex < object->size)
		object->radix[pindex] = m;
	return (m);
}
