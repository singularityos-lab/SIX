/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _SIX_SIX_DEVICE_H_
#define	_SIX_SIX_DEVICE_H_

#include <sys/types.h>

struct cdev;
struct six_device_backend;
struct six_device_binding;
struct six_domain;
struct six_resource_guard;
struct vm_object;

#define	SIX_DEVICE_BACKEND_IOMMU_ISOLATED	0x00000001
#define	SIX_DEVICE_BACKEND_MEDIATED_COPY	0x00000002
#define	SIX_DEVICE_BACKEND_FLAGS_ALL		0x00000003

struct six_device_backend_ops {
	int (*sdbo_read)(void *, uint64_t, void *, size_t, size_t *);
	int (*sdbo_write)(void *, uint64_t, const void *, size_t, size_t *);
	int (*sdbo_control)(void *, uint64_t, const void *, size_t, void *,
	    size_t *);
	int (*sdbo_poll)(void *, int, int *);
	/* A non-NULL map result owns a VM reference even on error. */
	int (*sdbo_map)(void *, uint64_t, uint64_t, uint32_t,
	    struct vm_object **, uint64_t *);
	/* Install isolation for domain ID, generation and assignment identity. */
	int (*sdbo_assign)(void *, uint64_t, uint64_t, uint64_t);
	int (*sdbo_quiesce)(void *);
	int (*sdbo_unmap)(void *, uint64_t, uint64_t, uint64_t);
	int (*sdbo_reset)(void *);
};

/* The driver owns a live cdev and keeps callbacks/arg alive until removal. */
int	six_device_backend_register(struct cdev *, uint32_t, uint32_t,
	    const struct six_device_backend_ops *, void *,
	    struct six_device_backend **);
int	six_device_backend_unregister(struct six_device_backend *);
/*
 * Driver teardown only, outside gateway callbacks, with a held backend.
 * Drain callbacks and DMA before removal; failure keeps admissions closed.
 */
int	six_device_backend_detach(struct six_device_backend *);
int	six_device_backend_hold(struct cdev *, uint32_t,
	    struct six_device_backend **);
int	six_device_backend_identity(struct six_device_backend *, uint64_t *,
	    uint32_t *);
void	six_device_backend_drop(struct six_device_backend *);
/* Non-DMA authority is registered before native object publication. */
int	six_device_binding_alloc(struct six_device_backend *,
	    struct six_domain *, uint64_t, const struct six_resource_guard *,
	    struct six_device_binding **);
void	six_device_binding_revoke(struct six_device_binding *);
void	six_device_binding_drop(struct six_device_binding *);
int	six_device_dma_context_begin(struct six_device_backend *,
	    struct six_domain *, uint64_t, uint64_t *);
/* Bind the admitted DMA grant before publishing a native device object. */
int	six_device_dma_context_bind(struct six_device_backend *,
	    struct six_domain *, uint64_t, uint64_t,
	    const struct six_resource_guard *);
int	six_device_backend_revoke(struct six_device_backend *,
	    struct six_domain *, uint64_t, uint64_t);
int	six_device_domain_revoke(struct six_domain *, uint64_t);
bool	six_device_backend_quarantined(struct six_device_backend *);
/* The caller holds a typed guard through the callback and map publication. */
int	six_device_backend_read(struct six_device_backend *,
	    struct six_device_binding *, const struct six_resource_guard *,
	    uint64_t, uint64_t, void *,
	    size_t, size_t *);
int	six_device_backend_write(struct six_device_backend *,
	    struct six_device_binding *, const struct six_resource_guard *,
	    uint64_t, uint64_t,
	    const void *, size_t, size_t *);
int	six_device_backend_control(struct six_device_backend *,
	    struct six_device_binding *, const struct six_resource_guard *,
	    uint64_t, uint64_t,
	    const void *, size_t, void *, size_t *);
int	six_device_backend_poll(struct six_device_backend *,
	    struct six_device_binding *, const struct six_resource_guard *,
	    uint64_t, int, int *);
int	six_device_backend_map(struct six_device_backend *,
	    struct six_device_binding *, const struct six_resource_guard *,
	    uint64_t, uint64_t, uint64_t,
	    uint32_t, struct vm_object **, uint64_t *);

#endif /* !_SIX_SIX_DEVICE_H_ */
