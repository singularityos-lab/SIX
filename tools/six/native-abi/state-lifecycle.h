/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _SIX_STATE_LIFECYCLE_H_
#define	_SIX_STATE_LIFECYCLE_H_

#define	SIX_STATE_TEST_CONTEXT	0x5349585354415445ULL

uint32_t six_state_lifecycle_parent(const struct six_handle *);
uint32_t six_state_lifecycle_child(void);

#endif
