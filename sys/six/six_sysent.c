/*
 * System call switch table.
 *
 * DO NOT EDIT-- this file is automatically @generated.
 */

#include <sys/param.h>
#include <sys/sysent.h>
#include <six/six_sysproto.h>
#include <sys/six_abi.h>

#define AS(name) (sizeof(struct name) / sizeof(syscallarg_t))

/* The casts are bogus but will do for now. */
struct sysent six_sysent[] = {
	{ .sy_narg = 0, .sy_call = (sy_call_t *)nosys, .sy_auevent = AUE_NULL, .sy_flags = 0, .sy_thrcnt = SY_THR_ABSENT },	/* 0 = reserved */
	{ .sy_narg = AS(six_abi_query_args), .sy_call = (sy_call_t *)sys_six_abi_query, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 1 = six_abi_query */
	{ .sy_narg = AS(six_task_exit_args), .sy_call = (sy_call_t *)sys_six_task_exit, .sy_auevent = AUE_EXIT, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 2 = six_task_exit */
	{ .sy_narg = AS(six_event_create_args), .sy_call = (sy_call_t *)sys_six_event_create, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 3 = six_event_create */
	{ .sy_narg = AS(six_handle_query_args), .sy_call = (sy_call_t *)sys_six_handle_query, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 4 = six_handle_query */
	{ .sy_narg = AS(six_handle_derive_args), .sy_call = (sy_call_t *)sys_six_handle_derive, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 5 = six_handle_derive */
	{ .sy_narg = AS(six_handle_restrict_args), .sy_call = (sy_call_t *)sys_six_handle_restrict, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 6 = six_handle_restrict */
	{ .sy_narg = AS(six_handle_revoke_args), .sy_call = (sy_call_t *)sys_six_handle_revoke, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 7 = six_handle_revoke */
	{ .sy_narg = AS(six_event_signal_args), .sy_call = (sy_call_t *)sys_six_event_signal, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 8 = six_event_signal */
	{ .sy_narg = AS(six_event_take_args), .sy_call = (sy_call_t *)sys_six_event_take, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 9 = six_event_take */
	{ .sy_narg = AS(six_handle_close_args), .sy_call = (sy_call_t *)sys_six_handle_close, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 10 = six_handle_close */
	{ .sy_narg = AS(six_task_query_args), .sy_call = (sy_call_t *)sys_six_task_query, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 11 = six_task_query */
	{ .sy_narg = AS(six_task_replace_args), .sy_call = (sy_call_t *)sys_six_task_replace, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 12 = six_task_replace */
	{ .sy_narg = AS(six_system_poweroff_args), .sy_call = (sy_call_t *)sys_six_system_poweroff, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 13 = six_system_poweroff */
	{ .sy_narg = AS(six_task_clone_args), .sy_call = (sy_call_t *)sys_six_task_clone, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 14 = six_task_clone */
	{ .sy_narg = AS(six_task_wait_args), .sy_call = (sy_call_t *)sys_six_task_wait, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 15 = six_task_wait */
	{ .sy_narg = AS(six_image_seal_args), .sy_call = (sy_call_t *)sys_six_image_seal, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 16 = six_image_seal */
	{ .sy_narg = AS(six_seal_consume_args), .sy_call = (sy_call_t *)sys_six_seal_consume, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 17 = six_seal_consume */
	{ .sy_narg = AS(six_compat_image_admit_args), .sy_call = (sy_call_t *)sys_six_compat_image_admit, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 18 = six_compat_image_admit */
	{ .sy_narg = AS(six_compat_ticket_create_args), .sy_call = (sy_call_t *)sys_six_compat_ticket_create, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 19 = six_compat_ticket_create */
	{ .sy_narg = AS(six_compat_launch_args), .sy_call = (sy_call_t *)sys_six_compat_launch, .sy_auevent = AUE_EXECVE, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 20 = six_compat_launch */
	{ .sy_narg = AS(six_sxi_image_admit_args), .sy_call = (sy_call_t *)sys_six_sxi_image_admit, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 21 = six_sxi_image_admit */
	{ .sy_narg = AS(six_file_from_seal_args), .sy_call = (sy_call_t *)sys_six_file_from_seal, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 22 = six_file_from_seal */
	{ .sy_narg = AS(six_file_read_args), .sy_call = (sy_call_t *)sys_six_file_read, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 23 = six_file_read */
	{ .sy_narg = AS(six_state_admit_args), .sy_call = (sy_call_t *)sys_six_state_admit, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 24 = six_state_admit */
	{ .sy_narg = AS(six_file_write_args), .sy_call = (sy_call_t *)sys_six_file_write, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 25 = six_file_write */
	{ .sy_narg = AS(six_file_stat_args), .sy_call = (sy_call_t *)sys_six_file_stat, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 26 = six_file_stat */
	{ .sy_narg = AS(six_connection_send_args), .sy_call = (sy_call_t *)sys_six_connection_send, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 27 = six_connection_send */
	{ .sy_narg = AS(six_connection_receive_args), .sy_call = (sy_call_t *)sys_six_connection_receive, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 28 = six_connection_receive */
	{ .sy_narg = AS(six_network_endpoint_query_args), .sy_call = (sy_call_t *)sys_six_network_endpoint_query, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 29 = six_network_endpoint_query */
	{ .sy_narg = AS(six_listener_accept_args), .sy_call = (sy_call_t *)sys_six_listener_accept, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 30 = six_listener_accept */
	{ .sy_narg = AS(six_portal_request_create_args), .sy_call = (sy_call_t *)sys_six_portal_request_create, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 31 = six_portal_request_create */
	{ .sy_narg = AS(six_portal_response_take_args), .sy_call = (sy_call_t *)sys_six_portal_response_take, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 32 = six_portal_response_take */
	{ .sy_narg = AS(six_portal_response_collect_args), .sy_call = (sy_call_t *)sys_six_portal_response_collect, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 33 = six_portal_response_collect */
	{ .sy_narg = AS(six_portal_broker_register_args), .sy_call = (sy_call_t *)sys_six_portal_broker_register, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 34 = six_portal_broker_register */
	{ .sy_narg = AS(six_portal_session_update_args), .sy_call = (sy_call_t *)sys_six_portal_session_update, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 35 = six_portal_session_update */
	{ .sy_narg = AS(six_portal_request_route_args), .sy_call = (sy_call_t *)sys_six_portal_request_route, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 36 = six_portal_request_route */
	{ .sy_narg = AS(six_portal_prompt_read_args), .sy_call = (sy_call_t *)sys_six_portal_prompt_read, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 37 = six_portal_prompt_read */
	{ .sy_narg = AS(six_portal_prompt_resolve_args), .sy_call = (sy_call_t *)sys_six_portal_prompt_resolve, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 38 = six_portal_prompt_resolve */
	{ .sy_narg = AS(six_handle_send_args), .sy_call = (sy_call_t *)sys_six_handle_send, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 39 = six_handle_send */
	{ .sy_narg = AS(six_handle_receive_args), .sy_call = (sy_call_t *)sys_six_handle_receive, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 40 = six_handle_receive */
	{ .sy_narg = AS(six_clock_create_args), .sy_call = (sy_call_t *)sys_six_clock_create, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 41 = six_clock_create */
	{ .sy_narg = AS(six_clock_read_args), .sy_call = (sy_call_t *)sys_six_clock_read, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 42 = six_clock_read */
	{ .sy_narg = AS(six_random_create_args), .sy_call = (sy_call_t *)sys_six_random_create, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 43 = six_random_create */
	{ .sy_narg = AS(six_random_read_args), .sy_call = (sy_call_t *)sys_six_random_read, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 44 = six_random_read */
	{ .sy_narg = AS(six_timer_create_args), .sy_call = (sy_call_t *)sys_six_timer_create, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 45 = six_timer_create */
	{ .sy_narg = AS(six_timer_arm_args), .sy_call = (sy_call_t *)sys_six_timer_arm, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 46 = six_timer_arm */
	{ .sy_narg = AS(six_timer_take_args), .sy_call = (sy_call_t *)sys_six_timer_take, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 47 = six_timer_take */
	{ .sy_narg = AS(six_wait_many_args), .sy_call = (sy_call_t *)sys_six_wait_many, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 48 = six_wait_many */
	{ .sy_narg = AS(six_channel_create_args), .sy_call = (sy_call_t *)sys_six_channel_create, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 49 = six_channel_create */
	{ .sy_narg = AS(six_channel_send_args), .sy_call = (sy_call_t *)sys_six_channel_send, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 50 = six_channel_send */
	{ .sy_narg = AS(six_channel_receive_args), .sy_call = (sy_call_t *)sys_six_channel_receive, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 51 = six_channel_receive */
	{ .sy_narg = AS(six_channel_send_handle_args), .sy_call = (sy_call_t *)sys_six_channel_send_handle, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 52 = six_channel_send_handle */
	{ .sy_narg = AS(six_channel_receive_handle_args), .sy_call = (sy_call_t *)sys_six_channel_receive_handle, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 53 = six_channel_receive_handle */
	{ .sy_narg = AS(six_domain_query_args), .sy_call = (sy_call_t *)sys_six_domain_query, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 54 = six_domain_query */
	{ .sy_narg = AS(six_domain_budget_args), .sy_call = (sy_call_t *)sys_six_domain_budget, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 55 = six_domain_budget */
	{ .sy_narg = AS(six_domain_create_args), .sy_call = (sy_call_t *)sys_six_domain_create, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 56 = six_domain_create */
	{ .sy_narg = AS(six_domain_launch_args), .sy_call = (sy_call_t *)sys_six_domain_launch, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 57 = six_domain_launch */
	{ .sy_narg = AS(six_domain_control_args), .sy_call = (sy_call_t *)sys_six_domain_control, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 58 = six_domain_control */
	{ .sy_narg = AS(six_domain_successor_args), .sy_call = (sy_call_t *)sys_six_domain_successor, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 59 = six_domain_successor */
	{ .sy_narg = AS(six_memory_create_args), .sy_call = (sy_call_t *)sys_six_memory_create, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 60 = six_memory_create */
	{ .sy_narg = AS(six_memory_map_args), .sy_call = (sy_call_t *)sys_six_memory_map, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 61 = six_memory_map */
	{ .sy_narg = AS(six_memory_protect_args), .sy_call = (sy_call_t *)sys_six_memory_protect, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 62 = six_memory_protect */
	{ .sy_narg = AS(six_memory_unmap_args), .sy_call = (sy_call_t *)sys_six_memory_unmap, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 63 = six_memory_unmap */
	{ .sy_narg = AS(six_thread_create_args), .sy_call = (sy_call_t *)sys_six_thread_create, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 64 = six_thread_create */
	{ .sy_narg = AS(six_thread_join_args), .sy_call = (sy_call_t *)sys_six_thread_join, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 65 = six_thread_join */
	{ .sy_narg = AS(six_thread_exit_args), .sy_call = (sy_call_t *)sys_six_thread_exit, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 66 = six_thread_exit */
	{ .sy_narg = AS(six_device_read_args), .sy_call = (sy_call_t *)sys_six_device_read, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 67 = six_device_read */
	{ .sy_narg = AS(six_device_write_args), .sy_call = (sy_call_t *)sys_six_device_write, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 68 = six_device_write */
	{ .sy_narg = AS(six_device_control_args), .sy_call = (sy_call_t *)sys_six_device_control, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 69 = six_device_control */
	{ .sy_narg = AS(six_device_poll_args), .sy_call = (sy_call_t *)sys_six_device_poll, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 70 = six_device_poll */
	{ .sy_narg = AS(six_device_map_args), .sy_call = (sy_call_t *)sys_six_device_map, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 71 = six_device_map */
	{ .sy_narg = AS(six_broker_device_scope_args), .sy_call = (sy_call_t *)sys_six_broker_device_scope, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 72 = six_broker_device_scope */
	{ .sy_narg = AS(six_broker_network_scope_args), .sy_call = (sy_call_t *)sys_six_broker_network_scope, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 73 = six_broker_network_scope */
	{ .sy_narg = AS(six_broker_device_import_args), .sy_call = (sy_call_t *)sys_six_broker_device_import, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 74 = six_broker_device_import */
	{ .sy_narg = AS(six_broker_network_import_args), .sy_call = (sy_call_t *)sys_six_broker_network_import, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 75 = six_broker_network_import */
	{ .sy_narg = AS(six_broker_resolution_import_args), .sy_call = (sy_call_t *)sys_six_broker_resolution_import, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 76 = six_broker_resolution_import */
	{ .sy_narg = AS(six_state_freeze_args), .sy_call = (sy_call_t *)sys_six_state_freeze, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 77 = six_state_freeze */
	{ .sy_narg = AS(six_state_activate_args), .sy_call = (sy_call_t *)sys_six_state_activate, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 78 = six_state_activate */
	{ .sy_narg = AS(six_state_grant_args), .sy_call = (sy_call_t *)sys_six_state_grant, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 79 = six_state_grant */
	{ .sy_narg = AS(six_antirollback_commit_args), .sy_call = (sy_call_t *)sys_six_antirollback_commit, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 80 = six_antirollback_commit */
	{ .sy_narg = AS(six_developer_image_admit_args), .sy_call = (sy_call_t *)sys_six_developer_image_admit, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 81 = six_developer_image_admit */
	{ .sy_narg = AS(six_developer_ticket_create_args), .sy_call = (sy_call_t *)sys_six_developer_ticket_create, .sy_auevent = AUE_NULL, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 82 = six_developer_ticket_create */
	{ .sy_narg = AS(six_developer_spawn_args), .sy_call = (sy_call_t *)sys_six_developer_spawn, .sy_auevent = AUE_EXECVE, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 83 = six_developer_spawn */
	{ .sy_narg = AS(six_boot_linux_prepare_args), .sy_call = (sy_call_t *)sys_six_boot_linux_prepare, .sy_auevent = AUE_MOUNT, .sy_flags = SYF_CAPENABLED, .sy_thrcnt = SY_THR_STATIC },	/* 84 = six_boot_linux_prepare */
};
