/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _SIX_SIX_H_
#define	_SIX_SIX_H_

#if defined(__amd64__) && !defined(__aarch64__)
#define	SIX_SDK_ARCH_AMD64	1
#elif defined(__aarch64__) && !defined(__amd64__)
#define	SIX_SDK_ARCH_ARM64	1
#else
#error unsupported SIX native SDK architecture
#endif

#include <sys/six_abi.h>

#define	SIX_SDK_VERSION_MAJOR	1
#define	SIX_SDK_VERSION_MINOR	2
#define	SIX_STATUS_OK		0

typedef uint32_t six_status_t;

static __inline int
six_status_is_ok(six_status_t status)
{

	return (status == SIX_STATUS_OK);
}

static __inline int
six_status_is_error(six_status_t status)
{

	return (status != SIX_STATUS_OK);
}

six_status_t	six_abi_query(struct six_abi_info *);
__attribute__((noreturn)) void six_task_exit(int);
six_status_t	six_event_create(uint64_t, uint64_t, struct six_handle *);
six_status_t	six_handle_query(const struct six_handle *,
		    struct six_handle_info *);
six_status_t	six_handle_derive(const struct six_handle *, uint64_t,
		    struct six_handle *);
six_status_t	six_handle_restrict(const struct six_handle *, uint64_t);
six_status_t	six_handle_revoke(const struct six_handle *);
six_status_t	six_event_signal(const struct six_handle *, uint64_t);
six_status_t	six_event_take(const struct six_handle *, uint64_t);
six_status_t	six_handle_close(const struct six_handle *);
six_status_t	six_image_seal(const struct six_handle *,
		    struct six_handle *);
six_status_t	six_seal_consume(const struct six_handle *,
		    struct six_seal_info *);
six_status_t	six_task_query(struct six_task_info *);
six_status_t	six_task_replace(const struct six_handle *,
		    const struct six_task_replace_desc *);
six_status_t	six_system_poweroff(const struct six_handle *);
six_status_t	six_task_clone(const struct six_task_clone_desc *,
		    struct six_handle *, uint64_t *);
six_status_t	six_task_wait(const struct six_handle *,
		    struct six_task_wait_info *);
six_status_t	six_compat_image_admit(const char *, struct six_handle *);
six_status_t	six_compat_ticket_create(const struct six_handle *,
		    const struct six_compat_ticket_desc *, struct six_handle *);
six_status_t	six_compat_launch(const struct six_handle *);

#endif /* !_SIX_SIX_H_ */
