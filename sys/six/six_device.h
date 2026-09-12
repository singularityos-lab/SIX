/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _SIX_SIX_DEVICE_H_
#define	_SIX_SIX_DEVICE_H_

#include <sys/types.h>

struct cdev;
struct six_device_backend;
struct six_domain;

#define	SIX_DEVICE_BACKEND_IOMMU_ISOLATED	0x00000001
#define	SIX_DEVICE_BACKEND_MEDIATED_COPY	0x00000002
#define	SIX_DEVICE_BACKEND_FLAGS_ALL		0x00000003

struct six_device_backend_ops {
	int (*sdbo_quiesce)(void *);
	int (*sdbo_unmap)(void *, uint64_t, uint64_t);
	int (*sdbo_reset)(void *);
};

int	six_device_backend_register(struct cdev *, uint32_t, uint32_t,
	    const struct six_device_backend_ops *, void *,
	    struct six_device_backend **);
int	six_device_backend_unregister(struct six_device_backend *);
int	six_device_backend_hold(struct cdev *, uint32_t,
	    struct six_device_backend **);
void	six_device_backend_drop(struct six_device_backend *);
int	six_device_dma_context_begin(struct six_device_backend *,
	    struct six_domain *, uint64_t);
void	six_device_dma_context_end(struct six_device_backend *);
int	six_device_backend_revoke(struct six_device_backend *,
	    struct six_domain *, uint64_t);
bool	six_device_backend_quarantined(struct six_device_backend *);

#endif /* !_SIX_SIX_DEVICE_H_ */
