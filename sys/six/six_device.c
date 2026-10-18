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
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/refcount.h>
#include <sys/six_abi.h>
#include <sys/systm.h>
#include <sys/ucred.h>

#include <security/mac_six/six_domain.h>
#include <security/mac_six/mac_six.h>
#include <security/mac_six/six_resource.h>

#include <vm/vm.h>
#include <vm/vm_object.h>

#include <six/six_device.h>

MALLOC_DEFINE(M_SIX_DEVICE, "six_device", "SIX device gateways");

struct six_device_binding {
	LIST_ENTRY(six_device_binding) sdbi_link;
	u_int		sdbi_refs;
	struct six_device_backend *sdbi_backend;
	struct six_resource_grant *sdbi_grant;
	struct six_domain_charge *sdbi_memory;
	uint64_t	sdbi_generation;
	uint64_t	sdbi_rights;
	bool		sdbi_registered;
	bool		sdbi_revoking;
};

struct six_device_mapping {
	LIST_ENTRY(six_device_mapping) sdm_link;
	struct vm_object *sdm_object;
	struct six_domain_charge *sdm_memory;
};

struct six_device_backend {
	LIST_ENTRY(six_device_backend) sdb_link;
	LIST_HEAD(, six_device_binding) sdb_bindings;
	LIST_HEAD(, six_device_mapping) sdb_mappings;
	u_int		sdb_refs;
	struct mtx	sdb_lock;
	struct cv	sdb_drain;
	struct cdev	*sdb_device;
	struct six_device_backend_ops sdb_ops;
	void		*sdb_arg;
	struct six_domain *sdb_domain;
	struct six_resource_grant *sdb_resource_grant;
	uint64_t	sdb_domain_generation;
	uint64_t	sdb_context;
	uint64_t	sdb_context_sequence;
	uint64_t	sdb_instance;
	uint64_t	sdb_sequence;
	u_int		sdb_dma_contexts;
	u_int		sdb_active_operations;
	u_int		sdb_map_bindings;
	uint32_t	sdb_class;
	uint32_t	sdb_flags;
	bool		sdb_registered;
	bool		sdb_revoking;
	bool		sdb_quarantined;
	bool		sdb_device_held;
	bool		sdb_detaching;
	bool		sdb_detach_active;
};

static struct mtx six_device_registry_lock;
static LIST_HEAD(, six_device_backend) six_device_registry =
    LIST_HEAD_INITIALIZER(six_device_registry);
static uint64_t six_device_instance_mask;
static uint64_t six_device_instance_sequence;

static int six_device_assignment_revoke(struct six_device_backend *,
    struct six_domain *, uint64_t, uint64_t);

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

static int
six_device_backend_register_impl(struct cdev *device, uint32_t device_class,
    uint32_t flags, const struct six_device_backend_ops *ops, void *arg,
    struct six_device_backend **backendp, bool hold_device)
{
	struct six_device_backend *backend, *cursor;
	int error;

	if (device == NULL || !six_device_class_valid(device_class) ||
	    (flags & ~SIX_DEVICE_BACKEND_FLAGS_ALL) != 0 || ops == NULL ||
	    backendp == NULL)
		return (EINVAL);
	if ((flags & SIX_DEVICE_BACKEND_IOMMU_ISOLATED) != 0 &&
	    (ops->sdbo_assign == NULL || ops->sdbo_quiesce == NULL ||
	    ops->sdbo_unmap == NULL ||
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
	LIST_INIT(&backend->sdb_bindings);
	LIST_INIT(&backend->sdb_mappings);
	backend->sdb_device_held = hold_device;
	if (hold_device)
		dev_ref(device);
	mtx_lock(&six_device_registry_lock);
	LIST_FOREACH(cursor, &six_device_registry, sdb_link) {
		if (cursor->sdb_device == device) {
			mtx_unlock(&six_device_registry_lock);
			error = EEXIST;
			goto fail;
		}
	}
	if (six_device_instance_sequence == UINT64_MAX) {
		mtx_unlock(&six_device_registry_lock);
		error = EOVERFLOW;
		goto fail;
	}
	six_device_instance_sequence++;
	backend->sdb_instance = six_device_instance_sequence ^
	    six_device_instance_mask;
	if (backend->sdb_instance == 0) {
		if (six_device_instance_sequence == UINT64_MAX) {
			mtx_unlock(&six_device_registry_lock);
			error = EOVERFLOW;
			goto fail;
		}
		six_device_instance_sequence++;
		backend->sdb_instance = six_device_instance_sequence ^
		    six_device_instance_mask;
	}
	backend->sdb_sequence = six_device_instance_sequence;
	LIST_INSERT_HEAD(&six_device_registry, backend, sdb_link);
	mtx_unlock(&six_device_registry_lock);
	*backendp = backend;
	return (0);
fail:
	cv_destroy(&backend->sdb_drain);
	mtx_destroy(&backend->sdb_lock);
	free(backend, M_SIX_DEVICE);
	if (hold_device)
		dev_rel(device);
	return (error);
}

int
six_device_backend_register(struct cdev *device, uint32_t device_class,
    uint32_t flags, const struct six_device_backend_ops *ops, void *arg,
    struct six_device_backend **backendp)
{

	return (six_device_backend_register_impl(device, device_class, flags,
	    ops, arg, backendp, true));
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
	    backend->sdb_revoking || backend->sdb_detaching)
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
	    backend->sdb_active_operations != 0 || backend->sdb_revoking ||
	    backend->sdb_detach_active || !LIST_EMPTY(&backend->sdb_bindings) ||
	    !LIST_EMPTY(&backend->sdb_mappings))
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

void
six_device_binding_drop(struct six_device_binding *binding)
{
	struct six_device_backend *backend;
	struct six_resource_grant *grant;
	struct six_domain_charge *memory;

	if (binding == NULL || !refcount_release(&binding->sdbi_refs))
		return;
	KASSERT(!binding->sdbi_registered && !binding->sdbi_revoking,
	    ("destroying a registered SIX device binding"));
	backend = binding->sdbi_backend;
	grant = binding->sdbi_grant;
	memory = binding->sdbi_memory;
	free(binding, M_SIX_DEVICE);
	six_resource_grant_drop(grant);
	six_domain_charge_release(memory);
	six_device_backend_drop(backend);
}

int
six_device_binding_alloc(struct six_device_backend *backend,
    struct six_domain *domain, uint64_t generation,
    const struct six_resource_guard *guard, struct six_device_binding **bindingp)
{
	struct six_device_binding *binding, *cursor;
	struct six_domain_charge *memory;
	struct six_domain_effect effect;
	struct six_resource_key key;
	uint64_t rights;
	int error;

	if (bindingp == NULL)
		return (EINVAL);
	*bindingp = NULL;
	if (backend == NULL || domain == NULL || generation == 0 ||
	    guard == NULL || !guard->srg_active || guard->srg_tag == NULL ||
	    guard->srg_grant == NULL || !guard->srg_domain_guard.meg_active ||
	    guard->srg_domain_guard.meg_grant_set != six_domain_grant_set(domain) ||
	    (guard->srg_rights & SIX_RIGHT_DEVICE_DMA) != 0)
		return (ENOTCAPABLE);
	rights = guard->srg_rights & SIX_RIGHTS_DEVICE_OPERATIONS;
	if (rights == 0)
		return (ENOTCAPABLE);
	error = six_resource_tag_key(guard->srg_tag, &key);
	if (error != 0)
		return (error);
	if ((key.srk_class != SIX_RESOURCE_DEVICE &&
	    key.srk_class != SIX_RESOURCE_DISPLAY) ||
	    key.srk_scope != backend->sdb_class ||
	    key.srk_object != (uint64_t)(uintptr_t)backend->sdb_device ||
	    !six_resource_grant_has_tag(guard->srg_grant, guard->srg_tag))
		return (ENOTCAPABLE);
	error = six_domain_effect_enter(domain, generation,
	    six_domain_policy_epoch(domain), &effect);
	if (error != 0)
		return (error);
	error = six_domain_charge_try_acquire(domain, SIX_DOMAIN_CHARGE_MEMORY,
	    sizeof(*binding), generation, &memory);
	if (error != 0)
		goto out_effect;
	binding = malloc(sizeof(*binding), M_SIX_DEVICE, M_NOWAIT | M_ZERO);
	if (binding == NULL) {
		six_domain_charge_release(memory);
		error = ENOMEM;
		goto out_effect;
	}
	refcount_init(&binding->sdbi_refs, 1);
	binding->sdbi_backend = backend;
	refcount_acquire(&backend->sdb_refs);
	binding->sdbi_grant = guard->srg_grant;
	six_resource_grant_hold(binding->sdbi_grant);
	binding->sdbi_memory = memory;
	binding->sdbi_generation = generation;
	binding->sdbi_rights = rights;
	mtx_lock(&backend->sdb_lock);
	if (!backend->sdb_registered || backend->sdb_quarantined ||
	    backend->sdb_revoking || backend->sdb_detaching)
		error = ENXIO;
	else if (backend->sdb_resource_grant == binding->sdbi_grant)
		error = EALREADY;
	else if ((rights & SIX_RIGHT_DEVICE_MAP) != 0 &&
	    backend->sdb_dma_contexts != 0)
		error = EBUSY;
	else if ((rights & SIX_RIGHT_DEVICE_MAP) != 0 &&
	    backend->sdb_map_bindings == ~0U)
		error = EOVERFLOW;
	else {
		LIST_FOREACH(cursor, &backend->sdb_bindings, sdbi_link) {
			if (cursor->sdbi_grant == binding->sdbi_grant)
				break;
		}
		if (cursor != NULL)
			error = EALREADY;
		else {
			binding->sdbi_registered = true;
			refcount_acquire(&binding->sdbi_refs);
			LIST_INSERT_HEAD(&backend->sdb_bindings, binding, sdbi_link);
			if ((rights & SIX_RIGHT_DEVICE_MAP) != 0)
				backend->sdb_map_bindings++;
			*bindingp = binding;
			error = 0;
		}
	}
	mtx_unlock(&backend->sdb_lock);
	if (error != 0)
		six_device_binding_drop(binding);
out_effect:
	six_domain_effect_exit(&effect);
	return (error);
}

void
six_device_binding_revoke(struct six_device_binding *binding)
{
	struct six_device_backend *backend;

	if (binding == NULL)
		return;
	backend = binding->sdbi_backend;
	mtx_lock(&backend->sdb_lock);
	while (binding->sdbi_revoking)
		cv_wait(&backend->sdb_drain, &backend->sdb_lock);
	if (!binding->sdbi_registered) {
		mtx_unlock(&backend->sdb_lock);
		return;
	}
	binding->sdbi_revoking = true;
	mtx_unlock(&backend->sdb_lock);
	six_resource_grant_retire(binding->sdbi_grant);
	six_resource_grant_revoke_drain(binding->sdbi_grant);
	mtx_lock(&backend->sdb_lock);
	LIST_REMOVE(binding, sdbi_link);
	if ((binding->sdbi_rights & SIX_RIGHT_DEVICE_MAP) != 0) {
		KASSERT(backend->sdb_map_bindings != 0,
		    ("SIX device map binding underflow"));
		backend->sdb_map_bindings--;
	}
	binding->sdbi_registered = false;
	binding->sdbi_revoking = false;
	cv_broadcast(&backend->sdb_drain);
	mtx_unlock(&backend->sdb_lock);
	six_device_binding_drop(binding);
}

static bool
six_device_binding_domain_match(struct six_device_backend *backend,
    struct six_domain *domain, uint64_t generation)
{
	struct six_device_binding *binding;

	mtx_assert(&backend->sdb_lock, MA_OWNED);
	LIST_FOREACH(binding, &backend->sdb_bindings, sdbi_link) {
		if (six_domain_charge_domain(binding->sdbi_memory) == domain &&
		    binding->sdbi_generation == generation)
			return (true);
	}
	return (false);
}

static void
six_device_bindings_revoke(struct six_device_backend *backend,
    struct six_domain *domain, uint64_t generation)
{
	struct six_device_binding *binding;

	for (;;) {
		mtx_lock(&backend->sdb_lock);
		LIST_FOREACH(binding, &backend->sdb_bindings, sdbi_link) {
			if (domain == NULL ||
			    (six_domain_charge_domain(binding->sdbi_memory) == domain &&
			    binding->sdbi_generation == generation))
				break;
		}
		if (binding != NULL)
			refcount_acquire(&binding->sdbi_refs);
		mtx_unlock(&backend->sdb_lock);
		if (binding == NULL)
			break;
		six_device_binding_revoke(binding);
		six_device_binding_drop(binding);
	}
}

int
six_device_backend_detach(struct six_device_backend *backend)
{
	struct six_domain *domain;
	uint64_t generation, context;
	int error;

	if (backend == NULL)
		return (EINVAL);
	mtx_lock(&backend->sdb_lock);
	while (backend->sdb_detach_active)
		cv_wait(&backend->sdb_drain, &backend->sdb_lock);
	if (!backend->sdb_registered) {
		mtx_unlock(&backend->sdb_lock);
		return (EALREADY);
	}
	backend->sdb_detaching = true;
	backend->sdb_detach_active = true;
	while (backend->sdb_active_operations != 0 || backend->sdb_revoking)
		cv_wait(&backend->sdb_drain, &backend->sdb_lock);
	domain = backend->sdb_domain;
	generation = backend->sdb_domain_generation;
	context = backend->sdb_context;
	if (domain != NULL)
		six_domain_hold(domain);
	mtx_unlock(&backend->sdb_lock);

	six_device_bindings_revoke(backend, NULL, 0);
	error = domain == NULL ? 0 : six_device_backend_revoke(backend, domain,
	    generation, context);
	if (error == ESTALE)
		error = 0;
	mtx_lock(&six_device_registry_lock);
	mtx_lock(&backend->sdb_lock);
	if (error == 0 && (backend->sdb_dma_contexts != 0 ||
	    backend->sdb_domain != NULL || backend->sdb_resource_grant != NULL ||
	    backend->sdb_revoking || backend->sdb_active_operations != 0 ||
	    !LIST_EMPTY(&backend->sdb_bindings) ||
	    !LIST_EMPTY(&backend->sdb_mappings)))
		error = EBUSY;
	if (error == 0) {
		backend->sdb_registered = false;
		LIST_REMOVE(backend, sdb_link);
	}
	backend->sdb_detach_active = false;
	cv_broadcast(&backend->sdb_drain);
	mtx_unlock(&backend->sdb_lock);
	mtx_unlock(&six_device_registry_lock);
	if (domain != NULL)
		six_domain_drop(domain);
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
		    !backend->sdb_detaching && !backend->sdb_revoking &&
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
	struct cdev *device;
	bool held;

	if (backend == NULL || !refcount_release(&backend->sdb_refs))
		return;
	KASSERT(!backend->sdb_registered && backend->sdb_dma_contexts == 0 &&
	    backend->sdb_domain == NULL && backend->sdb_context == 0 &&
	    backend->sdb_resource_grant == NULL &&
	    LIST_EMPTY(&backend->sdb_bindings) && backend->sdb_map_bindings == 0 &&
	    LIST_EMPTY(&backend->sdb_mappings) &&
	    backend->sdb_active_operations == 0 && !backend->sdb_detach_active &&
	    !backend->sdb_revoking,
	    ("destroying a live SIX device backend"));
	cv_destroy(&backend->sdb_drain);
	mtx_destroy(&backend->sdb_lock);
	device = backend->sdb_device;
	held = backend->sdb_device_held;
	free(backend, M_SIX_DEVICE);
	if (held)
		dev_rel(device);
}

int
six_device_dma_context_begin(struct six_device_backend *backend,
    struct six_domain *domain, uint64_t domain_generation, uint64_t *contextp)
{
	struct six_domain_effect effect;
	uint64_t context;
	int error, cleanup_error;

	if (contextp == NULL)
		return (EINVAL);
	*contextp = 0;
	if (backend == NULL || domain == NULL || domain_generation == 0)
		return (EINVAL);
	error = six_domain_effect_enter(domain, domain_generation,
	    six_domain_policy_epoch(domain), &effect);
	if (error != 0)
		return (error);
	mtx_lock(&backend->sdb_lock);
	if (!backend->sdb_registered || backend->sdb_quarantined ||
	    backend->sdb_revoking || backend->sdb_detaching)
		error = ENXIO;
	else if ((backend->sdb_flags & SIX_DEVICE_BACKEND_IOMMU_ISOLATED) == 0 ||
	    backend->sdb_ops.sdbo_assign == NULL ||
	    backend->sdb_ops.sdbo_quiesce == NULL ||
	    backend->sdb_ops.sdbo_unmap == NULL ||
	    backend->sdb_ops.sdbo_reset == NULL)
		error = EOPNOTSUPP;
	else if (six_domain_generation(domain) != domain_generation)
		error = ESTALE;
	else if (backend->sdb_dma_contexts != 0 ||
	    backend->sdb_active_operations != 0 || backend->sdb_map_bindings != 0 ||
	    !LIST_EMPTY(&backend->sdb_mappings))
		error = EBUSY;
	else if (backend->sdb_context_sequence == UINT64_MAX)
		error = EOVERFLOW;
	else {
		six_domain_hold(domain);
		backend->sdb_domain = domain;
		backend->sdb_domain_generation = domain_generation;
		backend->sdb_context = ++backend->sdb_context_sequence;
		backend->sdb_dma_contexts++;
		context = backend->sdb_context;
		backend->sdb_revoking = true;
		error = 0;
	}
	mtx_unlock(&backend->sdb_lock);
	if (error != 0)
		goto out_effect;
	/* No gateway callback or binding can see a partially installed context. */
	error = backend->sdb_ops.sdbo_assign(backend->sdb_arg,
	    six_domain_id(domain), domain_generation, context);
	if (error != 0) {
		cleanup_error = six_device_assignment_revoke(backend, domain,
		    domain_generation, context);
		if (cleanup_error != 0)
			error = cleanup_error;
	} else {
		mtx_lock(&backend->sdb_lock);
		backend->sdb_revoking = false;
		cv_broadcast(&backend->sdb_drain);
		mtx_unlock(&backend->sdb_lock);
		*contextp = context;
	}
out_effect:
	six_domain_effect_exit(&effect);
	return (error);
}

int
six_device_dma_context_bind(struct six_device_backend *backend,
    struct six_domain *domain, uint64_t generation, uint64_t context,
    const struct six_resource_guard *guard)
{
	struct six_device_binding *binding;
	struct six_domain_effect effect;
	struct six_resource_key key;
	int error;

	if (backend == NULL || domain == NULL || generation == 0 || context == 0 ||
	    guard == NULL || !guard->srg_active ||
	    !guard->srg_domain_guard.meg_active ||
	    (guard->srg_rights & SIX_RIGHT_DEVICE_DMA) == 0 ||
	    guard->srg_domain_guard.meg_grant_set != six_domain_grant_set(domain))
		return (ENOTCAPABLE);
	error = six_resource_tag_key(guard->srg_tag, &key);
	if (error != 0)
		return (error);
	if ((key.srk_class != SIX_RESOURCE_DEVICE &&
	    key.srk_class != SIX_RESOURCE_DISPLAY) ||
	    key.srk_scope != backend->sdb_class ||
	    key.srk_object != (uint64_t)(uintptr_t)backend->sdb_device ||
	    !six_resource_grant_has_tag(guard->srg_grant, guard->srg_tag))
		return (ENOTCAPABLE);
	error = six_domain_effect_enter(domain, generation,
	    six_domain_policy_epoch(domain), &effect);
	if (error != 0)
		return (error);
	mtx_lock(&backend->sdb_lock);
	if (backend->sdb_domain != domain ||
	    backend->sdb_domain_generation != generation ||
	    backend->sdb_context != context)
		error = ESTALE;
	else if (!backend->sdb_registered || backend->sdb_quarantined ||
	    backend->sdb_revoking || backend->sdb_detaching)
		error = ENXIO;
	else if (backend->sdb_resource_grant != NULL)
		error = EALREADY;
	else {
		LIST_FOREACH(binding, &backend->sdb_bindings, sdbi_link) {
			if (binding->sdbi_grant == guard->srg_grant)
				break;
		}
		if (binding != NULL)
			error = EALREADY;
		else {
			six_resource_grant_hold(guard->srg_grant);
			backend->sdb_resource_grant = guard->srg_grant;
			error = 0;
		}
	}
	mtx_unlock(&backend->sdb_lock);
	six_domain_effect_exit(&effect);
	return (error);
}

static void
six_device_mapping_drop(struct six_device_mapping *mapping)
{
	struct six_domain_charge *memory;

	if (mapping == NULL)
		return;
	if (mapping->sdm_object != NULL)
		vm_object_deallocate(mapping->sdm_object);
	memory = mapping->sdm_memory;
	free(mapping, M_SIX_DEVICE);
	six_domain_charge_release(memory);
}

static void
six_device_mappings_release(struct six_device_backend *backend)
{
	struct six_device_mapping *mapping;

	mtx_lock(&backend->sdb_lock);
	KASSERT(backend->sdb_active_operations == 0,
	    ("releasing SIX device mappings with active callbacks"));
	while ((mapping = LIST_FIRST(&backend->sdb_mappings)) != NULL) {
		LIST_REMOVE(mapping, sdm_link);
		mtx_unlock(&backend->sdb_lock);
		six_device_mapping_drop(mapping);
		mtx_lock(&backend->sdb_lock);
	}
	mtx_unlock(&backend->sdb_lock);
}

static int
six_device_assignment_revoke(struct six_device_backend *backend,
    struct six_domain *domain, uint64_t domain_generation, uint64_t context)
{
	struct six_domain *owner;
	struct six_resource_grant *resource_grant;
	u_int contexts;
	int error, reset_error;

	mtx_lock(&backend->sdb_lock);
	KASSERT(backend->sdb_revoking && backend->sdb_active_operations == 0 &&
	    backend->sdb_domain == domain &&
	    backend->sdb_domain_generation == domain_generation &&
	    backend->sdb_context == context,
	    ("SIX assignment teardown without exclusive ownership"));
	contexts = backend->sdb_dma_contexts;
	resource_grant = backend->sdb_resource_grant;
	mtx_unlock(&backend->sdb_lock);

	if (resource_grant != NULL)
		six_resource_grant_retire(resource_grant);
	error = contexts == 0 ? 0 : backend->sdb_ops.sdbo_quiesce(
	    backend->sdb_arg);
	if (error == 0 && contexts != 0)
		error = backend->sdb_ops.sdbo_unmap(backend->sdb_arg,
		    six_domain_id(domain), domain_generation, context);
	reset_error = 0;
	if (error != 0 && backend->sdb_ops.sdbo_reset != NULL)
		reset_error = backend->sdb_ops.sdbo_reset(backend->sdb_arg);
	/* CPU authority can close even when hardware teardown fails. */
	if (resource_grant != NULL)
		six_resource_grant_revoke_drain(resource_grant);
	if (error == 0)
		six_device_mappings_release(backend);

	owner = NULL;
	mtx_lock(&backend->sdb_lock);
	if (error == 0) {
		owner = backend->sdb_domain;
		backend->sdb_domain = NULL;
		backend->sdb_dma_contexts = 0;
		backend->sdb_domain_generation = 0;
		backend->sdb_context = 0;
		backend->sdb_resource_grant = NULL;
	} else {
		backend->sdb_quarantined = true;
	}
	backend->sdb_revoking = false;
	cv_broadcast(&backend->sdb_drain);
	mtx_unlock(&backend->sdb_lock);
	if (error == 0 && resource_grant != NULL)
		six_resource_grant_drop(resource_grant);
	if (owner != NULL)
		six_domain_drop(owner);
	if (error != 0) {
		six_domain_quarantine(domain);
		return (reset_error != 0 ? reset_error : error);
	}
	return (0);
}

int
six_device_backend_revoke(struct six_device_backend *backend,
    struct six_domain *domain, uint64_t domain_generation, uint64_t context)
{

	if (backend == NULL || domain == NULL || domain_generation == 0 ||
	    context == 0)
		return (EINVAL);
	mtx_lock(&backend->sdb_lock);
	if (backend->sdb_domain != domain ||
	    backend->sdb_domain_generation != domain_generation ||
	    backend->sdb_context != context) {
		mtx_unlock(&backend->sdb_lock);
		return (ESTALE);
	}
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
	mtx_unlock(&backend->sdb_lock);
	return (six_device_assignment_revoke(backend, domain, domain_generation,
	    context));
}

int
six_device_domain_revoke(struct six_domain *domain, uint64_t generation)
{
	struct six_device_backend *backend, *match;
	struct six_domain_status status;
	enum mac_six_grant_set_state grant_state;
	uint64_t ceiling, context;
	u_int active_effects;
	int error, result;

	if (domain == NULL || generation == 0)
		return (EINVAL);
	six_domain_snapshot(domain, &status);
	if (status.sds_generation != generation)
		return (ESTALE);
	if ((status.sds_state != SIX_DOMAIN_REVOKING &&
	    (status.sds_state != SIX_DOMAIN_ACTIVE || !status.sds_epoch_retiring)) ||
	    status.sds_active_effects != 0)
		return (EBUSY);
	mac_six_grant_set_snapshot(six_domain_grant_set(domain), &grant_state,
	    &active_effects);
	if (grant_state == MAC_SIX_GRANT_SET_ACTIVE || active_effects != 0)
		return (EBUSY);
	mtx_lock(&six_device_registry_lock);
	ceiling = six_device_instance_sequence;
	mtx_unlock(&six_device_registry_lock);
	result = 0;
	while (ceiling != 0) {
		match = NULL;
		context = 0;
		mtx_lock(&six_device_registry_lock);
		/* Registration inserts in descending sequence order. */
		LIST_FOREACH(backend, &six_device_registry, sdb_link) {
			if (backend->sdb_sequence > ceiling)
				continue;
			mtx_lock(&backend->sdb_lock);
			if ((backend->sdb_domain == domain &&
			    backend->sdb_domain_generation == generation &&
			    backend->sdb_dma_contexts != 0) ||
			    six_device_binding_domain_match(backend, domain,
			    generation)) {
				refcount_acquire(&backend->sdb_refs);
				context = backend->sdb_domain == domain &&
				    backend->sdb_domain_generation == generation ?
				    backend->sdb_context : 0;
				ceiling = backend->sdb_sequence - 1;
				match = backend;
			}
			mtx_unlock(&backend->sdb_lock);
			if (match != NULL)
				break;
		}
		mtx_unlock(&six_device_registry_lock);
		if (match == NULL)
			break;
		six_device_bindings_revoke(match, domain, generation);
		error = context == 0 ? 0 : six_device_backend_revoke(match, domain,
		    generation, context);
		six_device_backend_drop(match);
		if (error != 0 && error != ESTALE && result == 0)
			result = error;
	}
	return (result);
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

static int
six_device_operation_enter(struct six_device_backend *backend,
    struct six_device_binding *binding, const struct six_resource_guard *guard,
    uint64_t context, uint64_t rights)
{
	struct six_resource_grant *root;
	struct six_resource_key key;
	int error;

	if (backend == NULL)
		return (ENXIO);
	if (guard == NULL || !guard->srg_active ||
	    !guard->srg_domain_guard.meg_active || guard->srg_tag == NULL ||
	    guard->srg_grant == NULL || (rights & ~guard->srg_rights) != 0 ||
	    (context == 0 && (binding == NULL ||
	    binding->sdbi_backend != backend)) ||
	    (context != 0 && binding != NULL))
		return (ENOTCAPABLE);
	error = six_resource_tag_key(guard->srg_tag, &key);
	if (error != 0)
		return (error);
	if ((key.srk_class != SIX_RESOURCE_DEVICE &&
	    key.srk_class != SIX_RESOURCE_DISPLAY) ||
	    key.srk_scope != backend->sdb_class ||
	    key.srk_object != (uint64_t)(uintptr_t)backend->sdb_device ||
	    !six_resource_grant_has_tag(guard->srg_grant, guard->srg_tag))
		return (ENOTCAPABLE);
	root = NULL;
	mtx_lock(&backend->sdb_lock);
	if (!backend->sdb_registered || backend->sdb_quarantined ||
	    backend->sdb_revoking || backend->sdb_detaching)
		error = ENXIO;
	else if (context != 0 && (backend->sdb_context != context ||
	    backend->sdb_domain == NULL || backend->sdb_resource_grant == NULL))
		error = ESTALE;
	else if (context != 0 &&
	    (guard->srg_domain_guard.meg_grant_set !=
	    six_domain_grant_set(backend->sdb_domain) ||
	    backend->sdb_domain_generation !=
	    six_domain_generation(backend->sdb_domain)))
		error = ENOTCAPABLE;
	else if (context == 0 && backend->sdb_dma_contexts != 0 &&
	    ((backend->sdb_flags & SIX_DEVICE_BACKEND_MEDIATED_COPY) == 0 ||
	    (rights & SIX_RIGHT_DEVICE_MAP) != 0))
		error = ENOTCAPABLE;
	else if (context == 0 && (!binding->sdbi_registered ||
	    binding->sdbi_revoking || (rights & ~binding->sdbi_rights) != 0 ||
	    guard->srg_domain_guard.meg_grant_set != six_domain_grant_set(
	    six_domain_charge_domain(binding->sdbi_memory))))
		error = ENOTCAPABLE;
	else if (backend->sdb_active_operations == ~0U)
		error = EOVERFLOW;
	else {
		backend->sdb_active_operations++;
		root = context != 0 ? backend->sdb_resource_grant :
		    binding->sdbi_grant;
		six_resource_grant_hold(root);
		error = 0;
	}
	mtx_unlock(&backend->sdb_lock);
	if (root != NULL) {
		/* The operation pin keeps assignment stable outside the tag lock. */
		if (!six_resource_grant_descends(guard->srg_grant, root)) {
			six_device_operation_exit(backend);
			error = ENOTCAPABLE;
		}
		six_resource_grant_drop(root);
	}
	return (error);
}

int
six_device_backend_read(struct six_device_backend *backend,
    struct six_device_binding *binding, const struct six_resource_guard *guard,
    uint64_t context, uint64_t offset, void *buffer, size_t length,
    size_t *actual)
{
	int error;

	if (buffer == NULL || actual == NULL || length > SIX_DEVICE_IO_SIZE_MAX)
		return (EINVAL);
	*actual = 0;
	error = six_device_operation_enter(backend, binding, guard, context,
	    SIX_RIGHT_DEVICE_READ);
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
six_device_backend_write(struct six_device_backend *backend,
    struct six_device_binding *binding, const struct six_resource_guard *guard,
    uint64_t context, uint64_t offset, const void *buffer, size_t length,
    size_t *actual)
{
	int error;

	if (buffer == NULL || actual == NULL || length > SIX_DEVICE_IO_SIZE_MAX)
		return (EINVAL);
	*actual = 0;
	error = six_device_operation_enter(backend, binding, guard, context,
	    SIX_RIGHT_DEVICE_WRITE);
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
    struct six_device_binding *binding, const struct six_resource_guard *guard,
    uint64_t context, uint64_t command, const void *input, size_t input_size,
    void *output, size_t *output_size)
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
	error = six_device_operation_enter(backend, binding, guard, context,
	    SIX_RIGHT_DEVICE_IOCTL);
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
six_device_backend_poll(struct six_device_backend *backend,
    struct six_device_binding *binding, const struct six_resource_guard *guard,
    uint64_t context, int events, int *revents)
{
	int error;

	if (events == 0 || revents == NULL)
		return (EINVAL);
	*revents = 0;
	error = six_device_operation_enter(backend, binding, guard, context,
	    SIX_RIGHT_DEVICE_POLL);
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
six_device_backend_map(struct six_device_backend *backend,
    struct six_device_binding *binding, const struct six_resource_guard *guard,
    uint64_t context, uint64_t offset, uint64_t length, uint32_t protection,
    struct vm_object **objectp,
    uint64_t *object_offsetp)
{
	struct six_device_mapping *mapping;
	struct six_domain_charge *memory;
	struct six_domain *domain;
	uint64_t rights, generation;
	int error;

	if (length == 0 || objectp == NULL || object_offsetp == NULL ||
	    (protection & ~SIX_MEMORY_PROT_ALL) != 0 ||
	    (protection & SIX_MEMORY_PROT_EXEC) != 0)
		return (EINVAL);
	*objectp = NULL;
	*object_offsetp = 0;
	rights = SIX_RIGHT_DEVICE_MAP;
	if ((protection & SIX_MEMORY_PROT_READ) != 0)
		rights |= SIX_RIGHT_DEVICE_READ;
	if ((protection & SIX_MEMORY_PROT_WRITE) != 0)
		rights |= SIX_RIGHT_DEVICE_WRITE;
	error = six_device_operation_enter(backend, binding, guard, context,
	    rights);
	if (error != 0)
		return (error);
	mapping = NULL;
	if (backend->sdb_ops.sdbo_map == NULL) {
		error = EOPNOTSUPP;
		goto out;
	}
	if (context != 0) {
		mtx_lock(&backend->sdb_lock);
		domain = backend->sdb_domain;
		generation = backend->sdb_domain_generation;
		mtx_unlock(&backend->sdb_lock);
		error = six_domain_charge_try_acquire(domain,
		    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*mapping), generation, &memory);
		if (error != 0)
			goto out;
		mapping = malloc(sizeof(*mapping), M_SIX_DEVICE, M_NOWAIT | M_ZERO);
		if (mapping == NULL) {
			six_domain_charge_release(memory);
			error = ENOMEM;
			goto out;
		}
		mapping->sdm_memory = memory;
	}
	error = backend->sdb_ops.sdbo_map(backend->sdb_arg, offset,
	    length, protection, objectp, object_offsetp);
	if (mapping != NULL && *objectp != NULL) {
		/* Retain even an error result before dropping the callback pin. */
		vm_object_reference(*objectp);
		mapping->sdm_object = *objectp;
		mtx_lock(&backend->sdb_lock);
		KASSERT(backend->sdb_context == context,
		    ("SIX device assignment changed during map"));
		LIST_INSERT_HEAD(&backend->sdb_mappings, mapping, sdm_link);
		mtx_unlock(&backend->sdb_lock);
		mapping = NULL;
	}
	if (error == 0 && *objectp == NULL)
		error = EIO;
out:
	six_device_mapping_drop(mapping);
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
static int
six_device_test_register(struct cdev *device, uint32_t device_class,
    uint32_t flags, const struct six_device_backend_ops *ops, void *arg,
    struct six_device_backend **backendp)
{

	/* Mock cdev records are stack-owned, not devfs allocations. */
	return (six_device_backend_register_impl(device, device_class, flags,
	    ops, arg, backendp, false));
}

struct six_device_test_state {
	struct six_domain *sdt_epoch_domain;
	struct six_device_backend *sdt_detach_backend;
	struct six_device_backend *sdt_assign_backend;
	uint64_t *sdt_assign_output;
	uint64_t sdt_epoch;
	uint64_t sdt_domain_id;
	uint64_t sdt_generation;
	uint64_t sdt_context;
	int sdt_assign_error;
	int sdt_quiesce_error;
	int sdt_unmap_error;
	int sdt_reset_error;
	u_int sdt_quiesce_calls;
	u_int sdt_unmap_calls;
	u_int sdt_reset_calls;
	u_int sdt_epoch_checks;
	u_int sdt_read_calls;
	u_int sdt_assign_calls;
	u_int sdt_assign_checks;
};

static int
six_device_test_assign(void *arg, uint64_t id, uint64_t generation,
    uint64_t context)
{
	struct six_device_test_state *state;
	struct six_device_backend *held;
	uint64_t instance;
	uint32_t device_class;
	int error;

	state = arg;
	state->sdt_assign_calls++;
	if (id == 0 || generation == 0 || context == 0)
		return (EINVAL);
	if (state->sdt_assign_backend != NULL) {
		held = NULL;
		error = six_device_backend_hold(
		    state->sdt_assign_backend->sdb_device,
		    state->sdt_assign_backend->sdb_class, &held);
		if (held != NULL)
			six_device_backend_drop(held);
		if (error != ENXIO || held != NULL ||
		    six_device_backend_identity(state->sdt_assign_backend,
		    &instance, &device_class) != ENXIO ||
		    state->sdt_assign_output == NULL || *state->sdt_assign_output != 0)
			return (EIO);
		state->sdt_assign_checks++;
	}
	state->sdt_domain_id = id;
	state->sdt_generation = generation;
	state->sdt_context = context;
	return (state->sdt_assign_error);
}

static int
six_device_test_read(void *arg, uint64_t offset __unused, void *buffer,
    size_t length, size_t *actual)
{
	struct six_device_test_state *state;

	state = arg;
	state->sdt_read_calls++;
	memset(buffer, 'S', length);
	*actual = length;
	return (0);
}

static int
six_device_test_quiesce(void *arg)
{
	struct six_device_test_state *state;
	struct six_device_backend *held;
	struct six_domain_status status;
	struct six_domain_effect effect;
	struct mac_six_effect_guard guard;
	enum mac_six_grant_set_state grant_state;
	uint64_t instance;
	uint32_t device_class;
	int error;

	state = arg;
	state->sdt_quiesce_calls++;
	if (state->sdt_detach_backend != NULL) {
		held = NULL;
		error = six_device_backend_hold(
		    state->sdt_detach_backend->sdb_device,
		    SIX_DEVICE_CLASS_GPU_RENDER, &held);
		if (held != NULL)
			six_device_backend_drop(held);
		if (error != ENXIO || held != NULL ||
		    six_device_backend_identity(state->sdt_detach_backend,
		    &instance, &device_class) != ENXIO)
			return (EIO);
	}
	if (state->sdt_epoch_domain != NULL) {
		six_domain_snapshot(state->sdt_epoch_domain, &status);
		mac_six_grant_set_snapshot(six_domain_grant_set(
		    state->sdt_epoch_domain), &grant_state, NULL);
		if (!status.sds_epoch_retiring ||
		    status.sds_policy_epoch != state->sdt_epoch ||
		    grant_state != MAC_SIX_GRANT_SET_REVOKING ||
		    mac_six_grant_set_policy_epoch(six_domain_grant_set(
		    state->sdt_epoch_domain)) != state->sdt_epoch)
			return (EIO);
		error = six_domain_effect_enter(state->sdt_epoch_domain,
		    status.sds_generation, state->sdt_epoch, &effect);
		six_domain_effect_exit(&effect);
		if (error != EAGAIN)
			return (EIO);
		error = mac_six_effect_guard_enter(six_domain_grant_set(
		    state->sdt_epoch_domain), status.sds_generation,
		    state->sdt_epoch, &guard);
		mac_six_effect_guard_exit(&guard);
		if (error != ECANCELED)
			return (EIO);
		state->sdt_epoch_checks++;
	}
	return (state->sdt_quiesce_error);
}

static int
six_device_test_unmap(void *arg, uint64_t id, uint64_t generation,
    uint64_t context)
{
	struct six_device_test_state *state;

	state = arg;
	state->sdt_unmap_calls++;
	if (id != state->sdt_domain_id || generation != state->sdt_generation ||
	    context == 0 || context != state->sdt_context)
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
six_device_test_release(struct six_device_backend *backend)
{
	struct six_domain *owner;
	struct six_resource_grant *resource_grant;

	if (backend == NULL)
		return;
	/* These backends have no hardware or asynchronous callbacks. */
	six_device_bindings_revoke(backend, NULL, 0);
	mtx_lock(&backend->sdb_lock);
	owner = backend->sdb_domain;
	resource_grant = backend->sdb_resource_grant;
	backend->sdb_domain = NULL;
	backend->sdb_resource_grant = NULL;
	backend->sdb_dma_contexts = 0;
	backend->sdb_domain_generation = 0;
	backend->sdb_context = 0;
	mtx_unlock(&backend->sdb_lock);
	if (resource_grant != NULL)
		six_resource_grant_revoke_drain(resource_grant);
	six_device_mappings_release(backend);
	if (resource_grant != NULL)
		six_resource_grant_drop(resource_grant);
	if (owner != NULL)
		six_domain_drop(owner);
	if (six_device_backend_unregister(backend) != 0)
		panic("SIX device test backend cleanup failed");
	six_device_backend_drop(backend);
}

static int
six_device_identity_selftest(struct six_device_backend *backend,
    struct six_domain *domain, struct six_domain *other,
    struct six_device_test_state *state)
{
	struct six_domain_status initial, other_initial, status;
	uint64_t first, second, third, probe, sequence, generation;
	int error;

	generation = six_domain_generation(domain);
	six_domain_snapshot(domain, &initial);
	six_domain_snapshot(other, &other_initial);
	probe = 1;
	if (six_device_dma_context_begin(backend, domain, generation + 1,
	    &probe) != ESTALE || probe != 0)
		return (EIO);
	error = six_device_dma_context_begin(backend, domain, generation, &first);
	if (error != 0)
		return (error);
	six_domain_snapshot(domain, &status);
	if (first == 0 || status.sds_references != initial.sds_references + 1)
		return (EIO);
	probe = 1;
	if (six_device_dma_context_begin(backend, domain, generation, &probe) !=
	    EBUSY || probe != 0 || six_device_backend_unregister(backend) != EBUSY)
		return (EIO);
	if (six_device_backend_revoke(backend, other, generation, first) !=
	    ESTALE || six_device_backend_revoke(backend, domain, generation + 1,
	    first) != ESTALE || six_device_backend_revoke(backend, domain,
	    generation, first + 1) != ESTALE)
		return (EIO);
	if (state->sdt_quiesce_calls != 0 || state->sdt_unmap_calls != 0 ||
	    state->sdt_reset_calls != 0)
		return (EIO);
	error = six_device_backend_revoke(backend, domain, generation, first);
	if (error != 0)
		return (error);
	six_domain_snapshot(domain, &status);
	if (status.sds_references != initial.sds_references ||
	    six_device_backend_revoke(backend, domain, generation, first) != ESTALE)
		return (EIO);
	error = six_device_dma_context_begin(backend, domain, generation, &second);
	if (error != 0)
		return (error);
	if (second <= first || six_device_backend_revoke(backend, domain,
	    generation, first) != ESTALE || state->sdt_quiesce_calls != 1 ||
	    state->sdt_unmap_calls != 1)
		return (EIO);
	error = six_device_backend_revoke(backend, domain, generation, second);
	if (error != 0)
		return (error);
	error = six_device_dma_context_begin(backend, other,
	    six_domain_generation(other), &third);
	if (error != 0)
		return (error);
	if (third <= second || six_device_backend_revoke(backend, domain,
	    six_domain_generation(other), third) != ESTALE ||
	    state->sdt_quiesce_calls != 2 || state->sdt_unmap_calls != 2)
		return (EIO);
	error = six_device_backend_revoke(backend, other,
	    six_domain_generation(other), third);
	if (error != 0)
		return (error);
	six_domain_snapshot(other, &status);
	if (status.sds_references != other_initial.sds_references ||
	    status.sds_state != SIX_DOMAIN_ACTIVE)
		return (EIO);
	mtx_lock(&backend->sdb_lock);
	sequence = backend->sdb_context_sequence;
	backend->sdb_context_sequence = UINT64_MAX;
	mtx_unlock(&backend->sdb_lock);
	probe = 1;
	error = six_device_dma_context_begin(backend, domain, generation, &probe);
	mtx_lock(&backend->sdb_lock);
	backend->sdb_context_sequence = sequence;
	mtx_unlock(&backend->sdb_lock);
	six_domain_snapshot(domain, &status);
	if (error != EOVERFLOW || probe != 0 ||
	    status.sds_references != initial.sds_references ||
	    state->sdt_quiesce_calls != 3 || state->sdt_unmap_calls != 3 ||
	    state->sdt_reset_calls != 0 || six_device_backend_quarantined(backend))
		return (EIO);
	return (0);
}

static void
six_device_test_ops(struct six_device_backend_ops *ops)
{

	memset(ops, 0, sizeof(*ops));
	ops->sdbo_assign = six_device_test_assign;
	ops->sdbo_quiesce = six_device_test_quiesce;
	ops->sdbo_unmap = six_device_test_unmap;
	ops->sdbo_reset = six_device_test_reset;
}

static int
six_device_assignment_selftest(void)
{
	struct six_device_backend_ops ops;
	struct six_device_backend *backend;
	struct six_device_test_state state;
	struct six_grant_set *grant_set, *failed_set;
	struct six_domain *domain, *failed_domain;
	struct six_domain_status initial, status;
	struct cdev device;
	uint64_t context, failed_context, generation, probe;
	int error;

	six_device_test_ops(&ops);
	memset(&state, 0, sizeof(state));
	memset(&device, 0, sizeof(device));
	backend = NULL;
	domain = six_device_test_domain(0x907, &grant_set);
	failed_domain = six_device_test_domain(0x908, &failed_set);
	if (domain == NULL || failed_domain == NULL) {
		error = ENOMEM;
		goto out;
	}
	generation = six_domain_generation(domain);
	ops.sdbo_assign = NULL;
	if (six_device_test_register(&device, SIX_DEVICE_CLASS_GPU_RENDER,
	    SIX_DEVICE_BACKEND_IOMMU_ISOLATED, &ops, &state, &backend) !=
	    EOPNOTSUPP || backend != NULL) {
		error = EIO;
		goto out;
	}
	ops.sdbo_assign = six_device_test_assign;
	error = six_device_test_register(&device, SIX_DEVICE_CLASS_GPU_RENDER,
	    SIX_DEVICE_BACKEND_IOMMU_ISOLATED, &ops, &state, &backend);
	if (error != 0)
		goto out;
	state.sdt_assign_backend = backend;
	state.sdt_assign_output = &context;
	state.sdt_assign_error = EOPNOTSUPP;
	six_domain_snapshot(domain, &initial);
	context = 1;
	if (six_device_dma_context_begin(backend, domain, generation, &context) !=
	    EOPNOTSUPP || context != 0) {
		error = EIO;
		goto out;
	}
	failed_context = state.sdt_context;
	six_domain_snapshot(domain, &status);
	if (state.sdt_assign_checks != 1 || state.sdt_unmap_calls != 1 ||
	    state.sdt_quiesce_calls != 1 || state.sdt_reset_calls != 0 ||
	    status.sds_state != SIX_DOMAIN_ACTIVE ||
	    status.sds_references != initial.sds_references ||
	    six_device_backend_quarantined(backend)) {
		error = EIO;
		goto out;
	}
	state.sdt_assign_error = 0;
	error = six_device_dma_context_begin(backend, domain, generation, &context);
	if (error != 0)
		goto out;
	if (context <= failed_context || state.sdt_context != context ||
	    state.sdt_assign_checks != 2) {
		error = EIO;
		goto out;
	}
	error = six_device_backend_revoke(backend, domain, generation, context);
	if (error != 0)
		goto out;
	state.sdt_assign_error = EIO;
	state.sdt_unmap_error = EIO;
	six_domain_snapshot(failed_domain, &initial);
	if (six_device_dma_context_begin(backend, failed_domain,
	    six_domain_generation(failed_domain), &context) != EIO || context != 0) {
		error = EIO;
		goto out;
	}
	six_domain_snapshot(failed_domain, &status);
	probe = 1;
	if (state.sdt_assign_checks != 3 || state.sdt_unmap_calls != 3 ||
	    state.sdt_quiesce_calls != 3 || state.sdt_reset_calls != 1 ||
	    !six_device_backend_quarantined(backend) ||
	    status.sds_state != SIX_DOMAIN_REVOKING ||
	    status.sds_references != initial.sds_references + 1 ||
	    six_device_backend_unregister(backend) != EBUSY ||
	    six_device_dma_context_begin(backend, failed_domain,
	    six_domain_generation(failed_domain), &probe) == 0 || probe != 0)
		error = EIO;
out:
	six_device_test_release(backend);
	if (failed_domain != NULL)
		six_domain_drop(failed_domain);
	if (domain != NULL)
		six_domain_drop(domain);
	mac_six_grant_set_drop(failed_set);
	mac_six_grant_set_drop(grant_set);
	return (error);
}

static int
six_device_subject_selftest(void)
{
	struct six_device_backend_ops ops;
	struct six_device_backend *backend;
	struct six_device_binding *binding;
	struct six_device_test_state state;
	struct six_resource_guard guard;
	struct six_resource_grant *root, *child, *sibling, *foreign, *wrong;
	struct six_resource_tag *tag, *wrong_tag;
	struct six_resource_key key;
	struct six_grant_set *grant_set, *other_set;
	struct six_domain_status initial, status;
	enum mac_six_grant_set_state grant_state;
	struct six_domain *domain, *other;
	struct ucred *owner, *peer, *cross;
	struct cdev device, wrong_device;
	struct vm_object *object;
	uint64_t context, successor, generation, rights, probe, object_offset;
	size_t actual;
	u_int active_effects;
	char buffer;
	int error, rv;

	backend = NULL;
	binding = NULL;
	root = child = sibling = foreign = wrong = NULL;
	tag = wrong_tag = NULL;
	owner = peer = cross = NULL;
	memset(&guard, 0, sizeof(guard));
	memset(&state, 0, sizeof(state));
	memset(&device, 0, sizeof(device));
	memset(&wrong_device, 0, sizeof(wrong_device));
	six_device_test_ops(&ops);
	ops.sdbo_read = six_device_test_read;
	domain = six_device_test_domain(0x905, &grant_set);
	other = six_device_test_domain(0x906, &other_set);
	if (domain == NULL || other == NULL) {
		error = ENOMEM;
		goto out;
	}
	generation = six_domain_generation(domain);
	owner = crdup(curthread->td_ucred);
	peer = crdup(curthread->td_ucred);
	cross = crdup(curthread->td_ucred);
	owner->cr_flags |= CRED_FLAG_SIX_SHADOW;
	peer->cr_flags |= CRED_FLAG_SIX_SHADOW;
	cross->cr_flags |= CRED_FLAG_SIX_SHADOW;
	error = mac_six_cred_bind_domain(owner, domain, 0x915, generation, 1,
	    SIX_PERSONALITY_NATIVE, MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_NATIVE, NULL);
	if (error == 0)
		error = mac_six_cred_bind_domain(peer, domain, 0x916, generation, 1,
		    SIX_PERSONALITY_NATIVE, MAC_SIX_CONTEXT_MANAGED |
		    MAC_SIX_CONTEXT_NATIVE, NULL);
	if (error == 0)
		error = mac_six_cred_bind_domain(cross, other, 0x917,
		    six_domain_generation(other), 1, SIX_PERSONALITY_NATIVE,
		    MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE, NULL);
	if (error != 0)
		goto out;
	six_domain_snapshot(domain, &initial);
	error = six_device_test_register(&device, SIX_DEVICE_CLASS_GPU_RENDER,
	    SIX_DEVICE_BACKEND_IOMMU_ISOLATED | SIX_DEVICE_BACKEND_MEDIATED_COPY,
	    &ops, &state, &backend);
	memset(&key, 0, sizeof(key));
	key.srk_scope = SIX_DEVICE_CLASS_GPU_RENDER;
	key.srk_object = (uint64_t)(uintptr_t)&device;
	key.srk_generation = 1;
	key.srk_class = SIX_RESOURCE_DEVICE;
	rights = SIX_RIGHT_DEVICE_DMA | SIX_RIGHT_DEVICE_READ |
	    SIX_RIGHT_DEVICE_WRITE | SIX_RIGHT_DEVICE_IOCTL |
	    SIX_RIGHT_DEVICE_POLL | SIX_RIGHT_DEVICE_MAP;
	if (error == 0)
		error = six_resource_tag_alloc_domain(&key, domain, generation, &tag);
	if (error == 0)
		error = six_resource_grant_alloc_domain(tag, NULL, owner, rights,
		    domain, &root);
	if (error == 0)
		error = six_resource_grant_alloc_domain(tag, root, peer,
		    SIX_RIGHT_DEVICE_READ | SIX_RIGHT_DEVICE_MAP, domain, &child);
	if (error == 0)
		error = six_resource_grant_alloc_domain(tag, NULL, owner, rights,
		    domain, &sibling);
	if (error == 0)
		error = six_resource_grant_alloc_domain(tag, NULL, cross, rights,
		    other, &foreign);
	key.srk_object = (uint64_t)(uintptr_t)&wrong_device;
	if (error == 0)
		error = six_resource_tag_alloc_domain(&key, domain, generation,
		    &wrong_tag);
	if (error == 0)
		error = six_resource_grant_alloc_domain(wrong_tag, NULL, owner,
		    SIX_RIGHT_DEVICE_READ, domain, &wrong);
	if (error != 0)
		goto out;
	error = six_resource_guard_enter(tag, foreign, cross,
	    SIX_RIGHT_DEVICE_READ, &guard);
	if (error == 0)
		error = six_device_binding_alloc(backend, other,
		    six_domain_generation(other), &guard, &binding);
	if (error == 0)
		error = six_device_operation_enter(backend, binding, &guard, 0,
		    SIX_RIGHT_DEVICE_READ);
	if (error == 0) {
		probe = 1;
		rv = six_device_dma_context_begin(backend, domain, generation, &probe);
		six_device_operation_exit(backend);
		if (rv != EBUSY || probe != 0)
			error = EIO;
	}
	six_resource_guard_exit(&guard);
	if (error == 0)
		error = six_device_dma_context_begin(backend, domain, generation,
		    &context);
	if (error == 0)
		error = six_resource_guard_enter(tag, root, owner,
		    SIX_RIGHT_DEVICE_READ, &guard);
	if (error == 0 && (six_device_backend_read(backend, NULL, &guard, context,
	    0, &buffer, 1, &actual) != ESTALE || actual != 0))
		error = EIO;
	six_resource_guard_exit(&guard);
	if (error == 0)
		error = six_resource_guard_enter(tag, root, owner,
		    SIX_RIGHT_DEVICE_DMA, &guard);
	if (error == 0)
		error = six_device_dma_context_bind(backend, domain, generation,
		    context, &guard);
	if (error == 0 && six_device_dma_context_bind(backend, domain,
	    generation, context, &guard) != EALREADY)
		error = EIO;
	six_resource_guard_exit(&guard);
	if (error == 0)
		error = six_resource_guard_enter(tag, child, peer,
		    SIX_RIGHT_DEVICE_READ, &guard);
	if (error == 0)
		error = six_device_backend_read(backend, NULL, &guard, context, 0,
		    &buffer, 1, &actual);
	if (error == 0 && (actual != 1 || buffer != 'S' ||
	    six_device_backend_write(backend, NULL, &guard, context, 0, &buffer, 1,
	    &actual) != ENOTCAPABLE || actual != 0 ||
	    six_device_backend_read(backend, NULL, &guard, context + 1, 0,
	    &buffer, 1, &actual) != ESTALE || actual != 0))
		error = EIO;
	six_resource_guard_exit(&guard);
	if (error == 0)
		error = six_resource_guard_enter(tag, sibling, owner,
		    SIX_RIGHT_DEVICE_READ, &guard);
	if (error == 0 && (six_device_backend_read(backend, NULL, &guard, context,
	    0, &buffer, 1, &actual) != ENOTCAPABLE || actual != 0))
		error = EIO;
	six_resource_guard_exit(&guard);
	if (error == 0)
		error = six_resource_guard_enter(wrong_tag, wrong, owner,
		    SIX_RIGHT_DEVICE_READ, &guard);
	if (error == 0 && six_device_backend_read(backend, NULL, &guard, context, 0,
	    &buffer, 1, &actual) != ENOTCAPABLE)
		error = EIO;
	six_resource_guard_exit(&guard);
	if (error == 0)
		error = six_resource_guard_enter(tag, foreign, cross,
		    SIX_RIGHT_DEVICE_READ | SIX_RIGHT_DEVICE_MAP, &guard);
	if (error == 0 && six_device_backend_read(backend, NULL, &guard, context, 0,
	    &buffer, 1, &actual) != ENOTCAPABLE)
		error = EIO;
	if (error == 0)
		error = six_device_backend_read(backend, binding, &guard, 0, 0,
		    &buffer, 1, &actual);
	object = NULL;
	object_offset = 0;
	if (error == 0 && (actual != 1 || buffer != 'S' ||
	    six_device_backend_map(backend, binding, &guard, 0, 0, PAGE_SIZE,
	    SIX_MEMORY_PROT_READ, &object, &object_offset) != ENOTCAPABLE ||
	    object != NULL || object_offset != 0))
		error = EIO;
	if (object != NULL)
		vm_object_deallocate(object);
	if (error == 0) {
		mtx_lock(&backend->sdb_lock);
		backend->sdb_flags &= ~SIX_DEVICE_BACKEND_MEDIATED_COPY;
		mtx_unlock(&backend->sdb_lock);
		rv = six_device_backend_read(backend, binding, &guard, 0, 0,
		    &buffer, 1, &actual);
		mtx_lock(&backend->sdb_lock);
		backend->sdb_flags |= SIX_DEVICE_BACKEND_MEDIATED_COPY;
		mtx_unlock(&backend->sdb_lock);
		if (rv != ENOTCAPABLE || actual != 0)
			error = EIO;
	}
	six_resource_guard_exit(&guard);
	if (error == 0)
		error = six_resource_guard_enter(tag, root, owner,
		    SIX_RIGHT_DEVICE_READ, &guard);
	if (error == 0) {
		mtx_lock(&backend->sdb_lock);
		backend->sdb_active_operations = ~0U;
		mtx_unlock(&backend->sdb_lock);
		rv = six_device_backend_read(backend, NULL, &guard, context, 0, &buffer,
		    1, &actual);
		mtx_lock(&backend->sdb_lock);
		backend->sdb_active_operations = 0;
		mtx_unlock(&backend->sdb_lock);
		if (rv != EOVERFLOW || actual != 0)
			error = EIO;
	}
	six_resource_guard_exit(&guard);
	if (error == 0 && (state.sdt_read_calls != 2 ||
	    backend->sdb_active_operations != 0 ||
	    six_device_backend_read(backend, NULL, &guard, context, 0, &buffer, 1,
	    &actual) != ENOTCAPABLE || actual != 0))
		error = EIO;
	if (error == 0)
		error = six_device_backend_revoke(backend, domain, generation, context);
	if (error == 0 && (state.sdt_quiesce_calls != 1 ||
	    state.sdt_unmap_calls != 1 || state.sdt_reset_calls != 0 ||
	    six_resource_guard_enter(tag, child, peer, SIX_RIGHT_DEVICE_READ,
	    &guard) != ECANCELED))
		error = EIO;
	six_resource_guard_exit(&guard);
	if (error == 0)
		error = six_device_dma_context_begin(backend, domain, generation,
		    &successor);
	if (error == 0)
		error = six_resource_guard_enter(tag, sibling, owner,
		    SIX_RIGHT_DEVICE_DMA | SIX_RIGHT_DEVICE_READ, &guard);
	if (error == 0)
		error = six_device_dma_context_bind(backend, domain, generation,
		    successor, &guard);
	if (error == 0 && (successor <= context ||
	    six_device_backend_read(backend, NULL, &guard, context, 0, &buffer, 1,
	    &actual) != ESTALE || actual != 0))
		error = EIO;
	if (error == 0)
		error = six_device_backend_read(backend, NULL, &guard, successor, 0,
		    &buffer, 1, &actual);
	if (error == 0 && (actual != 1 || buffer != 'S' ||
	    state.sdt_read_calls != 3))
		error = EIO;
	six_resource_guard_exit(&guard);
	if (error == 0)
		error = six_device_backend_revoke(backend, domain, generation,
		    successor);
out:
	six_resource_guard_exit(&guard);
	six_device_binding_revoke(binding);
	six_device_binding_drop(binding);
	six_device_test_release(backend);
	six_resource_grant_drop(wrong);
	six_resource_grant_drop(foreign);
	six_resource_grant_drop(sibling);
	six_resource_grant_drop(child);
	six_resource_grant_drop(root);
	six_resource_tag_drop(wrong_tag);
	six_resource_tag_drop(tag);
	if (error == 0) {
		six_domain_snapshot(domain, &status);
		if (status.sds_references != initial.sds_references ||
		    status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] !=
		    initial.sds_used[SIX_DOMAIN_CHARGE_MEMORY])
			error = EIO;
		mac_six_grant_set_snapshot(grant_set, &grant_state, &active_effects);
		if (grant_state != MAC_SIX_GRANT_SET_ACTIVE || active_effects != 0)
			error = EIO;
		mac_six_grant_set_snapshot(other_set, &grant_state, &active_effects);
		if (grant_state != MAC_SIX_GRANT_SET_ACTIVE || active_effects != 0)
			error = EIO;
	}
	if (cross != NULL)
		crfree(cross);
	if (peer != NULL)
		crfree(peer);
	if (owner != NULL)
		crfree(owner);
	if (other != NULL)
		six_domain_drop(other);
	if (domain != NULL)
		six_domain_drop(domain);
	mac_six_grant_set_drop(other_set);
	mac_six_grant_set_drop(grant_set);
	return (error);
}

static int
six_device_detach_selftest(void)
{
	struct six_device_backend_ops ops;
	struct six_device_backend *backend, *held;
	struct six_device_test_state state;
	struct six_domain_status initial, status;
	struct six_grant_set *grant_set;
	struct six_domain *domain;
	struct cdev device;
	uint64_t context, probe, generation;
	int error;

	six_device_test_ops(&ops);
	memset(&state, 0, sizeof(state));
	memset(&device, 0, sizeof(device));
	backend = NULL;
	domain = six_device_test_domain(0x904, &grant_set);
	if (domain == NULL) {
		mac_six_grant_set_drop(grant_set);
		return (ENOMEM);
	}
	generation = six_domain_generation(domain);
	six_domain_snapshot(domain, &initial);
	error = six_device_test_register(&device, SIX_DEVICE_CLASS_GPU_RENDER,
	    SIX_DEVICE_BACKEND_IOMMU_ISOLATED, &ops, &state, &backend);
	if (error == 0)
		error = six_device_dma_context_begin(backend, domain, generation,
		    &context);
	state.sdt_detach_backend = backend;
	if (error == 0)
		error = six_device_backend_detach(backend);
	if (error != 0)
		goto out;
	six_domain_snapshot(domain, &status);
	probe = 1;
	if (state.sdt_quiesce_calls != 1 || state.sdt_unmap_calls != 1 ||
	    state.sdt_reset_calls != 0 ||
	    status.sds_references != initial.sds_references ||
	    six_device_dma_context_begin(backend, domain, generation, &probe) !=
	    ENXIO || probe != 0 ||
	    six_device_backend_detach(backend) != EALREADY)
		error = EIO;
	six_device_backend_drop(backend);
	backend = NULL;
	if (error != 0)
		goto out;
	memset(&state, 0, sizeof(state));
	state.sdt_unmap_error = EIO;
	error = six_device_test_register(&device, SIX_DEVICE_CLASS_GPU_RENDER,
	    SIX_DEVICE_BACKEND_IOMMU_ISOLATED, &ops, &state, &backend);
	if (error == 0)
		error = six_device_dma_context_begin(backend, domain, generation,
		    &context);
	state.sdt_detach_backend = backend;
	if (error != 0)
		goto out;
	if (six_device_backend_detach(backend) != EIO)
		error = EIO;
	six_domain_snapshot(domain, &status);
	held = NULL;
	if (status.sds_state != SIX_DOMAIN_REVOKING ||
	    status.sds_references != initial.sds_references + 1 ||
	    !backend->sdb_registered || !backend->sdb_detaching ||
	    backend->sdb_detach_active ||
	    six_device_backend_hold(&device, SIX_DEVICE_CLASS_GPU_RENDER,
	    &held) != ENXIO ||
	    six_device_backend_unregister(backend) != EBUSY ||
	    six_device_backend_detach(backend) != EIO ||
	    state.sdt_quiesce_calls != 1 || state.sdt_unmap_calls != 1 ||
	    state.sdt_reset_calls != 1)
		error = EIO;
	if (held != NULL) {
		error = EIO;
		six_device_backend_drop(held);
	}
out:
	six_device_test_release(backend);
	six_domain_drop(domain);
	mac_six_grant_set_drop(grant_set);
	return (error);
}

static int
six_device_epoch_selftest(void)
{
	struct six_device_backend_ops ops;
	struct six_device_backend *backend;
	struct six_device_test_state state;
	struct six_domain_controller controller;
	struct six_domain_status initial, status;
	struct mac_six_effect_guard guard;
	enum mac_six_grant_set_state grant_state;
	struct six_grant_set *grant_set;
	struct six_domain *domain;
	struct cdev device;
	uint64_t context, next, probe, generation;
	int error;

	six_device_test_ops(&ops);
	memset(&state, 0, sizeof(state));
	memset(&controller, 0, sizeof(controller));
	memset(&device, 0, sizeof(device));
	backend = NULL;
	domain = six_device_test_domain(0x903, &grant_set);
	if (domain == NULL) {
		if (grant_set != NULL)
			mac_six_grant_set_drop(grant_set);
		return (ENOMEM);
	}
	generation = six_domain_generation(domain);
	error = six_domain_controller_bind(domain,
	    SIX_DOMAIN_RIGHT_POLICY_EPOCH | SIX_DOMAIN_RIGHT_TEARDOWN, &controller);
	if (error != 0)
		goto out;
	six_domain_snapshot(domain, &initial);
	error = six_device_test_register(&device,
	    SIX_DEVICE_CLASS_GPU_RENDER, SIX_DEVICE_BACKEND_IOMMU_ISOLATED,
	    &ops, &state, &backend);
	if (error == 0)
		error = six_device_dma_context_begin(backend, domain, generation,
		    &context);
	state.sdt_epoch_domain = domain;
	state.sdt_epoch = 1;
	if (error == 0)
		error = six_domain_advance_epoch(&controller, 2);
	if (error != 0)
		goto out;
	six_domain_snapshot(domain, &status);
	mac_six_grant_set_snapshot(grant_set, &grant_state, NULL);
	if (status.sds_state != SIX_DOMAIN_ACTIVE || status.sds_epoch_retiring ||
	    status.sds_policy_epoch != 2 ||
	    status.sds_references != initial.sds_references ||
	    grant_state != MAC_SIX_GRANT_SET_ACTIVE ||
	    mac_six_grant_set_policy_epoch(grant_set) != 2 ||
	    state.sdt_epoch_checks != 1 || state.sdt_quiesce_calls != 1 ||
	    state.sdt_unmap_calls != 1 || state.sdt_reset_calls != 0 ||
	    six_device_backend_revoke(backend, domain, generation, context) !=
	    ESTALE) {
		error = EIO;
		goto out;
	}
	memset(&guard, 0, sizeof(guard));
	error = mac_six_effect_guard_enter(grant_set, generation, 1, &guard);
	mac_six_effect_guard_exit(&guard);
	if (error != ESTALE) {
		error = EIO;
		goto out;
	}
	error = mac_six_effect_guard_enter(grant_set, generation, 2, &guard);
	mac_six_effect_guard_exit(&guard);
	if (error != 0)
		goto out;
	error = six_device_dma_context_begin(backend, domain, generation, &next);
	if (error != 0)
		goto out;
	if (next <= context) {
		error = EIO;
		goto out;
	}
	state.sdt_epoch = 2;
	state.sdt_unmap_error = EIO;
	if (six_domain_advance_epoch(&controller, 3) != EIO) {
		error = EIO;
		goto out;
	}
	six_domain_snapshot(domain, &status);
	mac_six_grant_set_snapshot(grant_set, &grant_state, NULL);
	probe = 1;
	if (status.sds_state != SIX_DOMAIN_REVOKING || status.sds_epoch_retiring ||
	    status.sds_policy_epoch != 2 ||
	    status.sds_references != initial.sds_references + 1 ||
	    grant_state != MAC_SIX_GRANT_SET_REVOKING ||
	    mac_six_grant_set_policy_epoch(grant_set) != 2 ||
	    state.sdt_epoch_checks != 2 || state.sdt_quiesce_calls != 2 ||
	    state.sdt_unmap_calls != 2 || state.sdt_reset_calls != 1 ||
	    !six_device_backend_quarantined(backend) ||
	    six_device_dma_context_begin(backend, domain, generation, &probe) !=
	    ECANCELED || probe != 0 ||
	    six_domain_advance_epoch(&controller, 3) != ECANCELED ||
	    six_domain_teardown(&controller) != EIO ||
	    state.sdt_quiesce_calls != 2 || state.sdt_unmap_calls != 2 ||
	    state.sdt_reset_calls != 1)
		error = EIO;
out:
	six_device_test_release(backend);
	six_domain_controller_release(&controller);
	six_domain_drop(domain);
	mac_six_grant_set_drop(grant_set);
	return (error);
}

static int
six_device_domain_selftest(struct six_device_backend *backend,
    struct six_domain *domain, struct six_domain *other,
    struct six_device_test_state *state)
{
	struct six_device_backend_ops ops;
	struct six_device_backend *extra, *unrelated;
	struct six_device_test_state extra_state, unrelated_state;
	struct six_domain_controller controller;
	struct six_domain_status initial, status;
	struct cdev extra_device, unrelated_device;
	uint64_t context, extra_context, unrelated_context, probe, generation;
	u_int quiesce, unmap;
	int error;

	six_device_test_ops(&ops);
	memset(&extra_state, 0, sizeof(extra_state));
	memset(&unrelated_state, 0, sizeof(unrelated_state));
	memset(&extra_device, 0, sizeof(extra_device));
	memset(&unrelated_device, 0, sizeof(unrelated_device));
	memset(&controller, 0, sizeof(controller));
	extra = NULL;
	unrelated = NULL;
	generation = six_domain_generation(domain);
	quiesce = state->sdt_quiesce_calls;
	unmap = state->sdt_unmap_calls;
	error = six_domain_controller_bind(domain, SIX_DOMAIN_RIGHT_TEARDOWN,
	    &controller);
	if (error != 0)
		return (error);
	six_domain_snapshot(domain, &initial);
	if (six_device_domain_revoke(domain, generation) != EBUSY) {
		error = EIO;
		goto out;
	}
	error = six_device_test_register(&extra_device,
	    SIX_DEVICE_CLASS_GPU_RENDER, SIX_DEVICE_BACKEND_IOMMU_ISOLATED,
	    &ops, &extra_state, &extra);
	if (error == 0)
		error = six_device_test_register(&unrelated_device,
		    SIX_DEVICE_CLASS_GPU_RENDER, SIX_DEVICE_BACKEND_IOMMU_ISOLATED,
		    &ops, &unrelated_state, &unrelated);
	if (error == 0)
		error = six_device_dma_context_begin(backend, domain, generation,
		    &context);
	if (error == 0)
		error = six_device_dma_context_begin(extra, domain, generation,
		    &extra_context);
	if (error == 0)
		error = six_device_dma_context_begin(unrelated, other,
		    six_domain_generation(other), &unrelated_context);
	if (error == 0)
		error = six_domain_teardown(&controller);
	if (error != 0)
		goto out;
	six_domain_snapshot(domain, &status);
	if (status.sds_state != SIX_DOMAIN_DEAD ||
	    status.sds_references != initial.sds_references ||
	    state->sdt_quiesce_calls != quiesce + 1 ||
	    state->sdt_unmap_calls != unmap + 1 ||
	    extra_state.sdt_quiesce_calls != 1 || extra_state.sdt_unmap_calls != 1 ||
	    unrelated_state.sdt_quiesce_calls != 0 ||
	    unrelated_state.sdt_unmap_calls != 0 ||
	    six_device_backend_revoke(backend, domain, generation, context) !=
	    ESTALE || six_device_backend_revoke(extra, domain, generation,
	    extra_context) != ESTALE) {
		error = EIO;
		goto out;
	}
	probe = 1;
	if (six_device_dma_context_begin(backend, domain, generation, &probe) !=
	    ECANCELED || probe != 0 || six_domain_teardown(&controller) != 0) {
		error = EIO;
		goto out;
	}
	error = six_device_backend_revoke(unrelated, other,
	    six_domain_generation(other), unrelated_context);
out:
	six_device_test_release(unrelated);
	six_device_test_release(extra);
	six_domain_controller_release(&controller);
	return (error);
}

static void
six_device_selftest(void *unused __unused)
{
	struct six_device_backend_ops ops;
	struct six_device_backend *backend, *mediated;
	struct six_device_test_state state;
	struct six_domain_controller failed_controller;
	struct six_domain_status status;
	struct mac_six_effect_guard guard;
	enum mac_six_grant_set_state grant_state;
	struct six_grant_set *grant_set, *failed_grant_set;
	struct six_domain *domain, *failed_domain;
	struct cdev device, mediated_device;
	uint64_t context, probe;
	u_int references;
	int error;

	six_device_test_ops(&ops);
	memset(&state, 0, sizeof(state));
	memset(&guard, 0, sizeof(guard));
	memset(&failed_controller, 0, sizeof(failed_controller));
	memset(&device, 0, sizeof(device));
	memset(&mediated_device, 0, sizeof(mediated_device));
	domain = six_device_test_domain(0x901, &grant_set);
	failed_domain = six_device_test_domain(0x902, &failed_grant_set);
	backend = NULL;
	mediated = NULL;
	error = domain == NULL || failed_domain == NULL ? ENOMEM : 0;
	if (error == 0)
		error = six_device_epoch_selftest();
	if (error == 0)
		error = six_device_detach_selftest();
	if (error == 0)
		error = six_device_subject_selftest();
	if (error == 0)
		error = six_device_assignment_selftest();
	if (error == 0)
		error = six_device_test_register(&mediated_device,
		    SIX_DEVICE_CLASS_GPU_RENDER,
		    SIX_DEVICE_BACKEND_MEDIATED_COPY, &ops, &state, &mediated);
	if (error == 0 && six_device_dma_context_begin(mediated, domain,
	    six_domain_generation(domain), &context) != EOPNOTSUPP)
		error = EIO;
	six_device_test_release(mediated);
	if (error == 0)
		error = six_device_test_register(&device,
		    SIX_DEVICE_CLASS_GPU_RENDER,
		    SIX_DEVICE_BACKEND_IOMMU_ISOLATED, &ops, &state, &backend);
	if (error == 0)
		error = six_device_identity_selftest(backend, domain, failed_domain,
		    &state);
	memset(&state, 0, sizeof(state));
	if (error == 0)
		error = six_device_dma_context_begin(backend, domain,
		    six_domain_generation(domain), &context);
	if (error == 0)
		error = six_device_backend_revoke(backend, domain,
		    six_domain_generation(domain), context);
	if (error == 0 && (state.sdt_quiesce_calls != 1 ||
	    state.sdt_unmap_calls != 1 || state.sdt_reset_calls != 0 ||
	    six_device_backend_quarantined(backend)))
		error = EIO;
	if (error == 0)
		error = six_device_domain_selftest(backend, domain, failed_domain,
		    &state);
	six_device_test_release(backend);
	backend = NULL;
	memset(&state, 0, sizeof(state));
	state.sdt_unmap_error = EIO;
	if (error == 0)
		error = six_device_test_register(&device,
		    SIX_DEVICE_CLASS_GPU_RENDER,
		    SIX_DEVICE_BACKEND_IOMMU_ISOLATED, &ops, &state, &backend);
	if (error == 0)
		error = six_domain_controller_bind(failed_domain,
		    SIX_DOMAIN_RIGHT_TEARDOWN, &failed_controller);
	references = 0;
	if (failed_domain != NULL) {
		six_domain_snapshot(failed_domain, &status);
		references = status.sds_references;
	}
	if (error == 0)
		error = six_device_dma_context_begin(backend, failed_domain,
		    six_domain_generation(failed_domain), &context);
	if (error == 0 && six_domain_teardown(&failed_controller) != EIO)
		error = EIO;
	if (failed_domain != NULL)
		six_domain_snapshot(failed_domain, &status);
	if (error == 0 && (!six_device_backend_quarantined(backend) ||
	    state.sdt_reset_calls != 1 || status.sds_references != references + 1 ||
	    status.sds_state != SIX_DOMAIN_REVOKING))
		error = EIO;
	if (error == 0) {
		mac_six_grant_set_snapshot(six_domain_grant_set(failed_domain),
		    &grant_state, NULL);
		probe = 1;
		if (grant_state != MAC_SIX_GRANT_SET_REVOKING ||
		    mac_six_effect_guard_enter(six_domain_grant_set(failed_domain),
		    six_domain_generation(failed_domain), 1, &guard) != ECANCELED ||
		    six_device_dma_context_begin(backend, failed_domain,
		    six_domain_generation(failed_domain), &probe) != ECANCELED ||
		    probe != 0 || six_domain_teardown(&failed_controller) != EIO ||
		    state.sdt_quiesce_calls != 1 || state.sdt_unmap_calls != 1 ||
		    state.sdt_reset_calls != 1)
			error = EIO;
		mac_six_effect_guard_exit(&guard);
	}
	six_device_test_release(backend);
	six_domain_controller_release(&failed_controller);
	if (failed_domain != NULL)
		six_domain_drop(failed_domain);
	if (domain != NULL)
		six_domain_drop(domain);
	if (failed_grant_set != NULL)
		mac_six_grant_set_drop(failed_grant_set);
	if (grant_set != NULL)
		mac_six_grant_set_drop(grant_set);
	if (error == 0) {
		printf("SIX_S7_DMA_OK iommu=required quiesce=1 unmap=1 "
		    "reset=1 quarantine=device,domain mediated=1\n");
		printf("SIX_S7_DMA_IDENTITY_OK domain=1 generation=1 context=1 "
		    "stale_cleanup=1 overflow=1 refs=1\n");
		printf("SIX_S7_DMA_DOMAIN_OK backends=2 unrelated=1 "
		    "admission=closed failure=retained\n");
		printf("SIX_S7_DMA_EPOCH_OK drain=1 admission=closed "
		    "publish=after_drain failure=retained\n");
		printf("SIX_S7_DETACH_OK lookup=closed dma=drained "
		    "failure=retained repeat=denied\n");
		printf("SIX_S7_SUBJECT_OK guard=live context=bound lineage=checked "
		    "mediated_map=denied refs=returned\n");
		printf("SIX_S7_ASSIGN_OK activation=before_publish identity=exact "
		    "failure=drained quarantine=retained\n");
	} else
		printf("SIX_S7_DMA_FAIL error=%d\n", error);
}
SYSINIT(six_device_selftest, SI_SUB_KTHREAD_INIT, SI_ORDER_ANY,
    six_device_selftest, NULL);
#endif
