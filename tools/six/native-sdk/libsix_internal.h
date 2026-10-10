/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _LIBSIX_INTERNAL_H_
#define	_LIBSIX_INTERNAL_H_

six_status_t	__six_syscall4(uint64_t, uint64_t, uint64_t, uint64_t,
		    uint64_t, uint64_t *);
six_status_t	__six_syscall5(uint64_t, uint64_t, uint64_t, uint64_t,
		    uint64_t, uint64_t, uint64_t *);

#endif /* !_LIBSIX_INTERNAL_H_ */
