/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <sys/param.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/queue.h>
#include <sys/refcount.h>
#include <sys/six_abi.h>
#include <sys/systm.h>

#include <security/mac_six/six_domain.h>
#include <security/mac_six/mac_six.h>

#include <six/six_device.h>

MALLOC_DEFINE(M_SIX_DEVICE, "six_device", "SIX device gateways");

struct six_device_backend {
	LIST_ENTRY(six_device_backend) sdb_link;
	u_int		sdb_refs;
	struct mtx	sdb_lock;
	struct cdev	*sdb_device;
	struct six_device_backend_ops sdb_ops;
	void		*sdb_arg;
	uint64_t	sdb_domain_generation;
	uint64_t	sdb_instance;
	u_int		sdb_dma_contexts;
	uint32_t	sdb_class;
	uint32_t	sdb_flags;
	bool		sdb_registered;
	bool		sdb_revoking;
	bool		sdb_quarantined;
};

static struct mtx six_device_registry_lock;
static LIST_HEAD(, six_device_backend) six_device_registry =
    LIST_HEAD_INITIALIZER(six_device_registry);

static void
six_device_init(void *unused __unused)
{

	mtx_init(&six_device_registry_lock, "six device registry", NULL,
	    MTX_DEF);
}
SYSINIT(six_device, SI_SUB_DRIVERS, SI_ORDER_FIRST, six_device_init, NULL);

static bool
six_device_class_valid(uint32_t device_class)
{

	return (device_class >= SIX_DEVICE_CLASS_GPU_RENDER &&
	    device_class <= SIX_DEVICE_CLASS_MEDIATED);
}

int
six_device_backend_register(struct cdev *device, uint32_t device_class,
    uint32_t flags, const struct six_device_backend_ops *ops, void *arg,
    struct six_device_backend **backendp)
{
	struct six_device_backend *backend, *cursor;

	if (device == NULL || !six_device_class_valid(device_class) ||
	    (flags & ~SIX_DEVICE_BACKEND_FLAGS_ALL) != 0 || ops == NULL ||
	    backendp == NULL)
		return (EINVAL);
	if ((flags & SIX_DEVICE_BACKEND_IOMMU_ISOLATED) != 0 &&
	    (ops->sdbo_quiesce == NULL || ops->sdbo_unmap == NULL ||
	    ops->sdbo_reset == NULL))
		return (EOPNOTSUPP);
	*backendp = NULL;
	backend = malloc(sizeof(*backend), M_SIX_DEVICE, M_WAITOK | M_ZERO);
	refcount_init(&backend->sdb_refs, 2);
	mtx_init(&backend->sdb_lock, "six device backend", NULL, MTX_DEF);
	backend->sdb_device = device;
	backend->sdb_ops = *ops;
	backend->sdb_arg = arg;
	backend->sdb_instance = ((uint64_t)arc4random() << 32) | arc4random();
	if (backend->sdb_instance == 0)
		backend->sdb_instance = 1;
	backend->sdb_class = device_class;
	backend->sdb_flags = flags;
	backend->sdb_registered = true;
	mtx_lock(&six_device_registry_lock);
	LIST_FOREACH(cursor, &six_device_registry, sdb_link) {
		if (cursor->sdb_device == device) {
			mtx_unlock(&six_device_registry_lock);
			mtx_destroy(&backend->sdb_lock);
			free(backend, M_SIX_DEVICE);
			return (EEXIST);
		}
	}
	LIST_INSERT_HEAD(&six_device_registry, backend, sdb_link);
	mtx_unlock(&six_device_registry_lock);
	*backendp = backend;
	return (0);
}

int
six_device_backend_unregister(struct six_device_backend *backend)
{
	int error;

	if (backend == NULL)
		return (EINVAL);
	mtx_lock(&six_device_registry_lock);
	mtx_lock(&backend->sdb_lock);
	if (!backend->sdb_registered)
		error = EALREADY;
	else if (backend->sdb_dma_contexts != 0 || backend->sdb_revoking)
		error = EBUSY;
	else {
		backend->sdb_registered = false;
		LIST_REMOVE(backend, sdb_link);
		error = 0;
	}
	mtx_unlock(&backend->sdb_lock);
	mtx_unlock(&six_device_registry_lock);
	if (error == 0)
		six_device_backend_drop(backend);
	return (error);
}

int
six_device_backend_hold(struct cdev *device, uint32_t device_class,
    struct six_device_backend **backendp)
{
	struct six_device_backend *backend;
	int error;

	if (device == NULL || backendp == NULL)
		return (EINVAL);
	*backendp = NULL;
	error = ENXIO;
	mtx_lock(&six_device_registry_lock);
	LIST_FOREACH(backend, &six_device_registry, sdb_link) {
		if (backend->sdb_device != device)
			continue;
		mtx_lock(&backend->sdb_lock);
		if (backend->sdb_registered && !backend->sdb_quarantined &&
		    backend->sdb_class == device_class) {
			refcount_acquire(&backend->sdb_refs);
			*backendp = backend;
			error = 0;
		}
		mtx_unlock(&backend->sdb_lock);
		break;
	}
	mtx_unlock(&six_device_registry_lock);
	return (error);
}

void
six_device_backend_drop(struct six_device_backend *backend)
{

	if (backend == NULL || !refcount_release(&backend->sdb_refs))
		return;
	KASSERT(!backend->sdb_registered && backend->sdb_dma_contexts == 0,
	    ("destroying a live SIX device backend"));
	mtx_destroy(&backend->sdb_lock);
	free(backend, M_SIX_DEVICE);
}

int
six_device_dma_context_begin(struct six_device_backend *backend,
    struct six_domain *domain, uint64_t domain_generation)
{
	int error;

	if (backend == NULL || domain == NULL || domain_generation == 0)
		return (EINVAL);
	mtx_lock(&backend->sdb_lock);
	if (!backend->sdb_registered || backend->sdb_quarantined ||
	    backend->sdb_revoking)
		error = ENXIO;
	else if ((backend->sdb_flags & SIX_DEVICE_BACKEND_IOMMU_ISOLATED) == 0 ||
	    backend->sdb_ops.sdbo_quiesce == NULL ||
	    backend->sdb_ops.sdbo_unmap == NULL ||
	    backend->sdb_ops.sdbo_reset == NULL)
		error = EOPNOTSUPP;
	else if (six_domain_generation(domain) != domain_generation)
		error = ESTALE;
	else if (backend->sdb_dma_contexts != 0 &&
	    backend->sdb_domain_generation != domain_generation)
		error = EBUSY;
	else {
		backend->sdb_domain_generation = domain_generation;
		backend->sdb_dma_contexts++;
		error = 0;
	}
	mtx_unlock(&backend->sdb_lock);
	return (error);
}

void
six_device_dma_context_end(struct six_device_backend *backend)
{

	if (backend == NULL)
		return;
	mtx_lock(&backend->sdb_lock);
	KASSERT(backend->sdb_dma_contexts != 0,
	    ("SIX device DMA context underflow"));
	backend->sdb_dma_contexts--;
	if (backend->sdb_dma_contexts == 0)
		backend->sdb_domain_generation = 0;
	mtx_unlock(&backend->sdb_lock);
}

int
six_device_backend_revoke(struct six_device_backend *backend,
    struct six_domain *domain, uint64_t domain_generation)
{
	u_int contexts;
	int error, reset_error;

	if (backend == NULL || domain == NULL || domain_generation == 0)
		return (EINVAL);
	mtx_lock(&backend->sdb_lock);
	if (backend->sdb_quarantined) {
		mtx_unlock(&backend->sdb_lock);
		return (EIO);
	}
	if (backend->sdb_revoking) {
		mtx_unlock(&backend->sdb_lock);
		return (EBUSY);
	}
	backend->sdb_revoking = true;
	contexts = backend->sdb_dma_contexts;
	mtx_unlock(&backend->sdb_lock);

	error = contexts == 0 ? 0 : backend->sdb_ops.sdbo_quiesce(
	    backend->sdb_arg);
	if (error == 0 && contexts != 0)
		error = backend->sdb_ops.sdbo_unmap(backend->sdb_arg,
		    domain_generation, contexts);
	reset_error = 0;
	if (error != 0 && backend->sdb_ops.sdbo_reset != NULL)
		reset_error = backend->sdb_ops.sdbo_reset(backend->sdb_arg);

	mtx_lock(&backend->sdb_lock);
	if (error == 0) {
		backend->sdb_dma_contexts = 0;
		backend->sdb_domain_generation = 0;
	} else {
		backend->sdb_quarantined = true;
	}
	backend->sdb_revoking = false;
	mtx_unlock(&backend->sdb_lock);
	if (error != 0) {
		six_domain_quarantine(domain);
		return (reset_error != 0 ? reset_error : error);
	}
	return (0);
}

bool
six_device_backend_quarantined(struct six_device_backend *backend)
{
	bool quarantined;

	if (backend == NULL)
		return (true);
	mtx_lock(&backend->sdb_lock);
	quarantined = backend->sdb_quarantined;
	mtx_unlock(&backend->sdb_lock);
	return (quarantined);
}

#ifdef SIX_DEVELOPMENT_NATIVE
struct six_device_test_state {
	int sdt_quiesce_error;
	int sdt_unmap_error;
	int sdt_reset_error;
	u_int sdt_quiesce_calls;
	u_int sdt_unmap_calls;
	u_int sdt_reset_calls;
};

static int
six_device_test_quiesce(void *arg)
{
	struct six_device_test_state *state;

	state = arg;
	state->sdt_quiesce_calls++;
	return (state->sdt_quiesce_error);
}

static int
six_device_test_unmap(void *arg, uint64_t generation, uint64_t contexts)
{
	struct six_device_test_state *state;

	state = arg;
	state->sdt_unmap_calls++;
	if (generation == 0 || contexts == 0)
		return (EINVAL);
	return (state->sdt_unmap_error);
}

static int
six_device_test_reset(void *arg)
{
	struct six_device_test_state *state;

	state = arg;
	state->sdt_reset_calls++;
	return (state->sdt_reset_error);
}

static struct six_domain *
six_device_test_domain(uint64_t id, struct six_grant_set **grant_setp)
{
	struct six_domain_config config;

	memset(&config, 0, sizeof(config));
	*grant_setp = mac_six_grant_set_alloc(id, 1);
	config.sdc_id = id;
	config.sdc_generation = id;
	config.sdc_policy_epoch = 1;
	config.sdc_image_id = id + 1;
	config.sdc_grant_set = *grant_setp;
	config.sdc_limits.sdl_limit[SIX_DOMAIN_CHARGE_TASK] = 1;
	config.sdc_limits.sdl_limit[SIX_DOMAIN_CHARGE_MEMORY] = PAGE_SIZE;
	config.sdc_limits.sdl_limit[SIX_DOMAIN_CHARGE_HANDLE] = 4;
	config.sdc_limits.sdl_limit[SIX_DOMAIN_CHARGE_IPC] = 1;
	config.sdc_limits.sdl_limit[SIX_DOMAIN_CHARGE_REQUEST] = 1;
	return (six_domain_alloc(&config));
}

static void
six_device_selftest(void *unused __unused)
{
	struct six_device_backend_ops ops;
	struct six_device_backend *backend, *mediated;
	struct six_device_test_state state;
	struct six_domain_status status;
	struct six_grant_set *grant_set, *failed_grant_set;
	struct six_domain *domain, *failed_domain;
	struct cdev device, mediated_device;
	int error;

	memset(&ops, 0, sizeof(ops));
	ops.sdbo_quiesce = six_device_test_quiesce;
	ops.sdbo_unmap = six_device_test_unmap;
	ops.sdbo_reset = six_device_test_reset;
	memset(&state, 0, sizeof(state));
	memset(&device, 0, sizeof(device));
	memset(&mediated_device, 0, sizeof(mediated_device));
	domain = six_device_test_domain(0x901, &grant_set);
	failed_domain = six_device_test_domain(0x902, &failed_grant_set);
	backend = NULL;
	mediated = NULL;
	error = domain == NULL || failed_domain == NULL ? ENOMEM : 0;
	if (error == 0)
		error = six_device_backend_register(&mediated_device,
		    SIX_DEVICE_CLASS_GPU_RENDER,
		    SIX_DEVICE_BACKEND_MEDIATED_COPY, &ops, &state, &mediated);
	if (error == 0 && six_device_dma_context_begin(mediated, domain,
	    six_domain_generation(domain)) != EOPNOTSUPP)
		error = EIO;
	if (mediated != NULL) {
		if (six_device_backend_unregister(mediated) != 0)
			error = EIO;
		six_device_backend_drop(mediated);
	}
	if (error == 0)
		error = six_device_backend_register(&device,
		    SIX_DEVICE_CLASS_GPU_RENDER,
		    SIX_DEVICE_BACKEND_IOMMU_ISOLATED, &ops, &state, &backend);
	if (error == 0)
		error = six_device_dma_context_begin(backend, domain,
		    six_domain_generation(domain));
	if (error == 0)
		error = six_device_backend_revoke(backend, domain,
		    six_domain_generation(domain));
	if (error == 0 && (state.sdt_quiesce_calls != 1 ||
	    state.sdt_unmap_calls != 1 || state.sdt_reset_calls != 0 ||
	    six_device_backend_quarantined(backend)))
		error = EIO;
	if (backend != NULL) {
		if (six_device_backend_unregister(backend) != 0)
			error = EIO;
		six_device_backend_drop(backend);
		backend = NULL;
	}
	memset(&state, 0, sizeof(state));
	state.sdt_unmap_error = EIO;
	if (error == 0)
		error = six_device_backend_register(&device,
		    SIX_DEVICE_CLASS_GPU_RENDER,
		    SIX_DEVICE_BACKEND_IOMMU_ISOLATED, &ops, &state, &backend);
	if (error == 0)
		error = six_device_dma_context_begin(backend, failed_domain,
		    six_domain_generation(failed_domain));
	if (error == 0 && six_device_backend_revoke(backend, failed_domain,
	    six_domain_generation(failed_domain)) != EIO)
		error = EIO;
	six_domain_snapshot(failed_domain, &status);
	if (error == 0 && (!six_device_backend_quarantined(backend) ||
	    state.sdt_reset_calls != 1 || status.sds_state !=
	    SIX_DOMAIN_REVOKING))
		error = EIO;
	if (backend != NULL) {
		mtx_lock(&backend->sdb_lock);
		backend->sdb_dma_contexts = 0;
		backend->sdb_domain_generation = 0;
		mtx_unlock(&backend->sdb_lock);
		if (six_device_backend_unregister(backend) != 0)
			error = EIO;
		six_device_backend_drop(backend);
	}
	if (failed_domain != NULL)
		six_domain_drop(failed_domain);
	if (domain != NULL)
		six_domain_drop(domain);
	if (failed_grant_set != NULL)
		mac_six_grant_set_drop(failed_grant_set);
	if (grant_set != NULL)
		mac_six_grant_set_drop(grant_set);
	if (error == 0)
		printf("SIX_S7_DMA_OK iommu=required quiesce=1 unmap=1 "
		    "reset=1 quarantine=device,domain mediated=1\n");
	else
		printf("SIX_S7_DMA_FAIL error=%d\n", error);
}
SYSINIT(six_device_selftest, SI_SUB_KTHREAD_INIT, SI_ORDER_ANY,
    six_device_selftest, NULL);
#endif
