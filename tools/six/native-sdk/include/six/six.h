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
#define	SIX_SDK_VERSION_MINOR	28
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
six_status_t	six_domain_query(struct six_domain_info *);
six_status_t	six_domain_budget(uint32_t, uint64_t);
six_status_t	six_domain_create(const struct six_domain_create_desc *,
		    struct six_domain_token *);
six_status_t	six_domain_successor(const struct six_domain_token *,
		    const struct six_domain_create_desc *, struct six_domain_token *);
six_status_t	six_domain_launch(const struct six_domain_launch_desc *,
		    struct six_handle *, struct six_handle *, uint64_t *);
six_status_t	six_domain_control(const struct six_domain_control_desc *,
		    struct six_domain_info *);
six_status_t	six_antirollback_commit(
		    const struct six_antirollback_commit_desc *);
six_status_t	six_memory_create(const struct six_memory_create_desc *,
		    struct six_handle *);
six_status_t	six_memory_map(const struct six_memory_map_desc *, uint64_t *);
six_status_t	six_memory_protect(const struct six_memory_range_desc *);
six_status_t	six_memory_unmap(const struct six_memory_range_desc *);
six_status_t	six_thread_create(const struct six_thread_create_desc *,
		    struct six_handle *);
six_status_t	six_thread_join(const struct six_handle *,
		    struct six_thread_info *);
__attribute__((noreturn)) void six_thread_exit(uint64_t);
six_status_t	six_device_read(const struct six_handle *,
		    struct six_device_io_desc *);
six_status_t	six_device_write(const struct six_handle *,
		    struct six_device_io_desc *);
six_status_t	six_device_control(const struct six_handle *,
		    struct six_device_control_desc *);
six_status_t	six_device_poll(const struct six_handle *,
		    struct six_device_poll_info *);
six_status_t	six_device_map(const struct six_handle *,
		    const struct six_device_map_desc *, uint64_t *);
six_status_t	six_broker_device_scope(const struct six_handle *, int,
		    struct six_device_scope_info *);
six_status_t	six_broker_network_scope(const struct six_handle *, int,
		    uint32_t, struct six_network_scope_info *);
six_status_t	six_broker_device_import(const struct six_device_import_desc *,
		    struct six_handle *);
six_status_t	six_broker_network_import(const struct six_network_import_desc *,
		    struct six_handle *);
six_status_t	six_broker_resolution_import(
		    const struct six_resolution_import_desc *,
		    struct six_resolution_info *);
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
six_status_t	six_boot_linux_prepare(const struct six_boot_linux_desc *);
six_status_t	six_developer_image_admit(const char *, struct six_handle *);
six_status_t	six_developer_ticket_create(const struct six_handle *,
		    const struct six_developer_ticket_desc *,
		    struct six_developer_ticket_info *);
six_status_t	six_developer_spawn(const struct six_developer_spawn_desc *,
		    struct six_handle *);
six_status_t	six_sxi_image_admit(const char *, struct six_handle *);
six_status_t	six_file_from_seal(const struct six_handle *, uint64_t,
		    struct six_handle *);
six_status_t	six_file_read(const struct six_handle *, uint64_t, void *,
		    uint64_t, uint64_t *);
six_status_t	six_state_admit(const char *, uint64_t, struct six_handle *);
six_status_t	six_state_freeze(const struct six_handle *,
		    const struct six_state_freeze_desc *,
		    struct six_state_receipt *);
six_status_t	six_state_activate(const struct six_handle *,
		    const struct six_state_activate_desc *,
		    struct six_state_receipt *);
six_status_t	six_state_grant(const struct six_handle *,
		    const struct six_state_grant_desc *, struct six_handle *);
six_status_t	six_file_write(const struct six_handle *, uint64_t,
		    const void *, uint64_t, uint64_t *);
six_status_t	six_file_stat(const struct six_handle *, struct six_file_info *);
six_status_t	six_connection_send(const struct six_handle *, const void *,
		    uint64_t, uint64_t *);
six_status_t	six_connection_receive(const struct six_handle *, void *,
		    uint64_t, uint64_t *);
six_status_t	six_network_endpoint_query(const struct six_handle *,
		    struct six_endpoint_policy *);
six_status_t	six_listener_accept(const struct six_handle *,
		    struct six_handle *);
six_status_t	six_portal_request_create(
		    const struct six_portal_request_desc *, struct six_handle *);
six_status_t	six_portal_response_take(const struct six_handle *,
		    struct six_portal_response_info *);
six_status_t	six_portal_response_collect(const struct six_handle *,
		    struct six_handle *);
six_status_t	six_portal_broker_register(const struct six_handle *, uint64_t,
		    uint64_t);
six_status_t	six_portal_session_update(uint64_t, uint32_t);
six_status_t	six_portal_request_route(const struct six_handle *,
		    const struct six_handle *, const struct six_handle *);
six_status_t	six_portal_prompt_read(const struct six_handle *,
		    const struct six_handle *, struct six_portal_prompt_info *);
six_status_t	six_portal_prompt_resolve(const struct six_handle *,
		    const struct six_handle *, const struct six_portal_decision_desc *);
six_status_t	six_handle_send(const struct six_handle *,
		    const struct six_handle_message_desc *);
six_status_t	six_handle_receive(struct six_handle_message_info *);
six_status_t	six_clock_create(uint32_t, uint64_t, struct six_handle *);
six_status_t	six_clock_read(const struct six_handle *, struct six_clock_info *);
six_status_t	six_random_create(uint64_t, struct six_handle *);
six_status_t	six_random_read(const struct six_handle *, void *, uint32_t);
six_status_t	six_timer_create(const struct six_handle *, uint64_t,
		    struct six_handle *);
six_status_t	six_timer_arm(const struct six_handle *,
		    const struct six_timer_arm_desc *);
six_status_t	six_timer_take(const struct six_handle *, struct six_timer_info *);
six_status_t	six_wait_many(const struct six_wait_entry *, uint32_t,
		    const struct six_handle *, struct six_wait_result *);
six_status_t	six_channel_create(const struct six_channel_desc *,
		    struct six_channel_pair *);
six_status_t	six_channel_send(const struct six_handle *, const void *,
		    uint32_t, uint64_t);
six_status_t	six_channel_receive(const struct six_handle *, void *, uint32_t,
		    struct six_channel_info *);
six_status_t	six_channel_send_handle(const struct six_handle *,
		    const struct six_channel_handle_desc *, const void *, uint32_t);
six_status_t	six_channel_receive_handle(const struct six_handle *, void *,
		    uint32_t, struct six_channel_handle_info *);

#endif /* !_SIX_SIX_H_ */
