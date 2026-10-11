/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _SIX_SIX_BOOT_H_
#define	_SIX_SIX_BOOT_H_

struct mac_six_effect_guard;

int	six_boot_linux_mounts(uint64_t, uint64_t, uint64_t, uint64_t,
	    const struct mac_six_effect_guard *);

#endif /* !_SIX_SIX_BOOT_H_ */
