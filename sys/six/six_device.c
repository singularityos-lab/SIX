/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include "opt_six.h"

#include <sys/param.h>
#include <sys/conf.h>
#include <sys/condvar.h>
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

#include <vm/vm.h>
#include <vm/vm_object.h>

#include <six/six_device.h>

MALLOC_DEFINE(M_SIX_DEVICE, "six_device", "SIX device gateways");

struct six_device_backend {
	LIST_ENTRY(six_device_backend) sdb_link;
	u_int		sdb_refs;
	struct mtx	sdb_lock;
	struct cv	sdb_drain;
	struct cdev	*sdb_device;
	struct six_device_backend_ops sdb_ops;
	void		*sdb_arg;
	uint64_t	sdb_domain_generation;
	uint64_t	sdb_instance;
	u_int		sdb_dma_contexts;
	u_int		sdb_active_operations;
	uint32_t	sdb_class;
	uint32_t	sdb_flags;
	bool		sdb_registered;
	bool		sdb_revoking;
	bool		sdb_quarantined;
};

static struct mtx six_device_registry_lock;
static LIST_HEAD(, six_device_backend) six_device_registry =
    LIST_HEAD_INITIALIZER(six_device_registry);
static uint64_t six_device_instance_mask;
static uint64_t six_device_instance_sequence;

static void
six_device_init(void *unused __unused)
{

	mtx_init(&six_device_registry_lock, "six device registry", NULL,
	    MTX_DEF);
	do {
		arc4random_buf(&six_device_instance_mask,
		    sizeof(six_device_instance_mask));
	} while (six_device_instance_mask == 0);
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
	cv_init(&backend->sdb_drain, "six device drain");
	backend->sdb_device = device;
	backend->sdb_ops = *ops;
	backend->sdb_arg = arg;
	backend->sdb_class = device_class;
	backend->sdb_flags = flags;
	backend->sdb_registered = true;
	mtx_lock(&six_device_registry_lock);
	LIST_FOREACH(cursor, &six_device_registry, sdb_link) {
		if (cursor->sdb_device == device) {
			mtx_unlock(&six_device_registry_lock);
			cv_destroy(&backend->sdb_drain);
			mtx_destroy(&backend->sdb_lock);
			free(backend, M_SIX_DEVICE);
			return (EEXIST);
		}
	}
	if (six_device_instance_sequence == UINT64_MAX) {
		mtx_unlock(&six_device_registry_lock);
		cv_destroy(&backend->sdb_drain);
		mtx_destroy(&backend->sdb_lock);
		free(backend, M_SIX_DEVICE);
		return (EOVERFLOW);
	}
	six_device_instance_sequence++;
	backend->sdb_instance = six_device_instance_sequence ^
	    six_device_instance_mask;
	if (backend->sdb_instance == 0) {
		if (six_device_instance_sequence == UINT64_MAX) {
			mtx_unlock(&six_device_registry_lock);
			cv_destroy(&backend->sdb_drain);
			mtx_destroy(&backend->sdb_lock);
			free(backend, M_SIX_DEVICE);
			return (EOVERFLOW);
		}
		six_device_instance_sequence++;
		backend->sdb_instance = six_device_instance_sequence ^
		    six_device_instance_mask;
	}
	LIST_INSERT_HEAD(&six_device_registry, backend, sdb_link);
	mtx_unlock(&six_device_registry_lock);
	*backendp = backend;
	return (0);
}

int
six_device_backend_identity(struct six_device_backend *backend,
    uint64_t *instancep, uint32_t *classp)
{
	int error;

	if (backend == NULL || instancep == NULL || classp == NULL)
		return (EINVAL);
	mtx_lock(&backend->sdb_lock);
	if (!backend->sdb_registered || backend->sdb_quarantined ||
	    backend->sdb_revoking)
		error = ENXIO;
	else {
		*instancep = backend->sdb_instance;
		*classp = backend->sdb_class;
		error = 0;
	}
	mtx_unlock(&backend->sdb_lock);
	return (error);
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
	else if (backend->sdb_dma_contexts != 0 ||
	    backend->sdb_active_operations != 0 || backend->sdb_revoking)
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
	KASSERT(!backend->sdb_registered && backend->sdb_dma_contexts == 0 &&
	    backend->sdb_active_operations == 0,
	    ("destroying a live SIX device backend"));
	cv_destroy(&backend->sdb_drain);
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
	else if (backend->sdb_dma_contexts != 0)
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
	while (backend->sdb_active_operations != 0)
		cv_wait(&backend->sdb_drain, &backend->sdb_lock);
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

static int
six_device_operation_enter(struct six_device_backend *backend)
{
	int error;

	if (backend == NULL)
		return (ENXIO);
	mtx_lock(&backend->sdb_lock);
	if (!backend->sdb_registered || backend->sdb_quarantined ||
	    backend->sdb_revoking)
		error = ENXIO;
	else {
		backend->sdb_active_operations++;
		error = 0;
	}
	mtx_unlock(&backend->sdb_lock);
	return (error);
}

static void
six_device_operation_exit(struct six_device_backend *backend)
{

	mtx_lock(&backend->sdb_lock);
	KASSERT(backend->sdb_active_operations != 0,
	    ("SIX device operation underflow"));
	backend->sdb_active_operations--;
	if (backend->sdb_active_operations == 0)
		cv_broadcast(&backend->sdb_drain);
	mtx_unlock(&backend->sdb_lock);
}

int
six_device_backend_read(struct six_device_backend *backend, uint64_t offset,
    void *buffer, size_t length, size_t *actual)
{
	int error;

	if (buffer == NULL || actual == NULL || length > SIX_DEVICE_IO_SIZE_MAX)
		return (EINVAL);
	*actual = 0;
	error = six_device_operation_enter(backend);
	if (error != 0)
		return (error);
	if (backend->sdb_ops.sdbo_read == NULL)
		error = EOPNOTSUPP;
	else
		error = backend->sdb_ops.sdbo_read(backend->sdb_arg, offset,
		    buffer, length, actual);
	if (*actual > length) {
		*actual = 0;
		error = EIO;
	}
	six_device_operation_exit(backend);
	return (error);
}

int
six_device_backend_write(struct six_device_backend *backend, uint64_t offset,
    const void *buffer, size_t length, size_t *actual)
{
	int error;

	if (buffer == NULL || actual == NULL || length > SIX_DEVICE_IO_SIZE_MAX)
		return (EINVAL);
	*actual = 0;
	error = six_device_operation_enter(backend);
	if (error != 0)
		return (error);
	if (backend->sdb_ops.sdbo_write == NULL)
		error = EOPNOTSUPP;
	else
		error = backend->sdb_ops.sdbo_write(backend->sdb_arg, offset,
		    buffer, length, actual);
	if (*actual > length) {
		*actual = 0;
		error = EIO;
	}
	six_device_operation_exit(backend);
	return (error);
}

int
six_device_backend_control(struct six_device_backend *backend,
    uint64_t command, const void *input, size_t input_size, void *output,
    size_t *output_size)
{
	size_t capacity;
	int error;

	if (output_size == NULL || input_size > SIX_DEVICE_CONTROL_SIZE_MAX ||
	    *output_size > SIX_DEVICE_CONTROL_SIZE_MAX ||
	    (input_size != 0 && input == NULL) ||
	    (*output_size != 0 && output == NULL))
		return (EINVAL);
	capacity = *output_size;
	*output_size = 0;
	error = six_device_operation_enter(backend);
	if (error != 0)
		return (error);
	if (backend->sdb_ops.sdbo_control == NULL)
		error = EOPNOTSUPP;
	else {
		*output_size = capacity;
		error = backend->sdb_ops.sdbo_control(backend->sdb_arg, command,
		    input, input_size, output, output_size);
	}
	if (*output_size > capacity) {
		*output_size = 0;
		error = EIO;
	}
	six_device_operation_exit(backend);
	return (error);
}

int
six_device_backend_poll(struct six_device_backend *backend, int events,
    int *revents)
{
	int error;

	if (events == 0 || revents == NULL)
		return (EINVAL);
	*revents = 0;
	error = six_device_operation_enter(backend);
	if (error != 0)
		return (error);
	if (backend->sdb_ops.sdbo_poll == NULL)
		error = EOPNOTSUPP;
	else
		error = backend->sdb_ops.sdbo_poll(backend->sdb_arg, events,
		    revents);
	if ((*revents & ~events) != 0) {
		*revents = 0;
		error = EIO;
	}
	six_device_operation_exit(backend);
	return (error);
}

int
six_device_backend_map(struct six_device_backend *backend, uint64_t offset,
    uint64_t length, uint32_t protection, struct vm_object **objectp,
    uint64_t *object_offsetp)
{
	int error;

	if (length == 0 || objectp == NULL || object_offsetp == NULL)
		return (EINVAL);
	*objectp = NULL;
	*object_offsetp = 0;
	error = six_device_operation_enter(backend);
	if (error != 0)
		return (error);
	if (backend->sdb_ops.sdbo_map == NULL)
		error = EOPNOTSUPP;
	else
		error = backend->sdb_ops.sdbo_map(backend->sdb_arg, offset,
		    length, protection, objectp, object_offsetp);
	if (error == 0 && *objectp == NULL)
		error = EIO;
	if (error != 0) {
		if (*objectp != NULL)
			vm_object_deallocate(*objectp);
		*objectp = NULL;
		*object_offsetp = 0;
	}
	six_device_operation_exit(backend);
	return (error);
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
