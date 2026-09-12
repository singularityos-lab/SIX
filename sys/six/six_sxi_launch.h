/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _SIX_SIX_SXI_LAUNCH_H_
#define	_SIX_SIX_SXI_LAUNCH_H_

#include <sys/types.h>

struct image_params;
struct six_sxi_admit_desc;
struct thread;
struct vattr;
struct vnode;

int	six_sxi_launch_policy_check(struct image_params *);
int	six_sxi_admit_desc_check(const struct six_sxi_admit_desc *, uint64_t);
int	six_sxi_admit_file_check(struct thread *, struct vnode *, int,
	    const uint8_t *, off_t, bool, struct vattr *, uint8_t *);
bool	six_sxi_trust_epoch_valid(uint64_t);

#endif /* !_SIX_SIX_SXI_LAUNCH_H_ */
