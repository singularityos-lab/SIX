/*
 * System call prototypes.
 *
 * DO NOT EDIT-- this file is automatically @generated.
 */

#ifndef _SIX_SYSPROTO_H_
#define	_SIX_SYSPROTO_H_

#include <sys/types.h>
#include <sys/signal.h>
#include <sys/cpuset.h>
#include <sys/domainset.h>
#include <sys/_ffcounter.h>
#include <sys/_semaphore.h>
#include <sys/ucontext.h>
#include <sys/wait.h>

#include <bsm/audit_kevents.h>

struct proc;

struct thread;

#define	PAD_(t)	(sizeof(syscallarg_t) <= sizeof(t) ? \
		0 : sizeof(syscallarg_t) - sizeof(t))

#if BYTE_ORDER == LITTLE_ENDIAN
#define	PADL_(t)	0
#define	PADR_(t)	PAD_(t)
#else
#define	PADL_(t)	PAD_(t)
#define	PADR_(t)	0
#endif

struct six_abi_query_args {
	char info_l_[PADL_(struct six_abi_info *)]; struct six_abi_info * info; char info_r_[PADR_(struct six_abi_info *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_task_exit_args {
	char status_l_[PADL_(int)]; int status; char status_r_[PADR_(int)];
};
struct six_event_create_args {
	char initial_l_[PADL_(uint64_t)]; uint64_t initial; char initial_r_[PADR_(uint64_t)];
	char rights_l_[PADL_(uint64_t)]; uint64_t rights; char rights_r_[PADR_(uint64_t)];
	char handle_l_[PADL_(struct six_handle *)]; struct six_handle * handle; char handle_r_[PADR_(struct six_handle *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_handle_query_args {
	char handle_l_[PADL_(const struct six_handle *)]; const struct six_handle * handle; char handle_r_[PADR_(const struct six_handle *)];
	char info_l_[PADL_(struct six_handle_info *)]; struct six_handle_info * info; char info_r_[PADR_(struct six_handle_info *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_handle_derive_args {
	char handle_l_[PADL_(const struct six_handle *)]; const struct six_handle * handle; char handle_r_[PADR_(const struct six_handle *)];
	char rights_l_[PADL_(uint64_t)]; uint64_t rights; char rights_r_[PADR_(uint64_t)];
	char derived_l_[PADL_(struct six_handle *)]; struct six_handle * derived; char derived_r_[PADR_(struct six_handle *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_handle_restrict_args {
	char handle_l_[PADL_(const struct six_handle *)]; const struct six_handle * handle; char handle_r_[PADR_(const struct six_handle *)];
	char rights_l_[PADL_(uint64_t)]; uint64_t rights; char rights_r_[PADR_(uint64_t)];
};
struct six_handle_revoke_args {
	char handle_l_[PADL_(const struct six_handle *)]; const struct six_handle * handle; char handle_r_[PADR_(const struct six_handle *)];
};
struct six_event_signal_args {
	char handle_l_[PADL_(const struct six_handle *)]; const struct six_handle * handle; char handle_r_[PADR_(const struct six_handle *)];
	char value_l_[PADL_(uint64_t)]; uint64_t value; char value_r_[PADR_(uint64_t)];
};
struct six_event_take_args {
	char handle_l_[PADL_(const struct six_handle *)]; const struct six_handle * handle; char handle_r_[PADR_(const struct six_handle *)];
	char value_l_[PADL_(uint64_t)]; uint64_t value; char value_r_[PADR_(uint64_t)];
};
struct six_handle_close_args {
	char handle_l_[PADL_(const struct six_handle *)]; const struct six_handle * handle; char handle_r_[PADR_(const struct six_handle *)];
};
struct six_task_query_args {
	char info_l_[PADL_(struct six_task_info *)]; struct six_task_info * info; char info_r_[PADR_(struct six_task_info *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_task_replace_args {
	char image_l_[PADL_(const struct six_handle *)]; const struct six_handle * image; char image_r_[PADR_(const struct six_handle *)];
	char desc_l_[PADL_(const struct six_task_replace_desc *)]; const struct six_task_replace_desc * desc; char desc_r_[PADR_(const struct six_task_replace_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_system_poweroff_args {
	char power_l_[PADL_(const struct six_handle *)]; const struct six_handle * power; char power_r_[PADR_(const struct six_handle *)];
};
struct six_task_clone_args {
	char desc_l_[PADL_(const struct six_task_clone_desc *)]; const struct six_task_clone_desc * desc; char desc_r_[PADR_(const struct six_task_clone_desc *)];
	char task_l_[PADL_(struct six_handle *)]; struct six_handle * task; char task_r_[PADR_(struct six_handle *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_task_wait_args {
	char task_l_[PADL_(const struct six_handle *)]; const struct six_handle * task; char task_r_[PADR_(const struct six_handle *)];
	char info_l_[PADL_(struct six_task_wait_info *)]; struct six_task_wait_info * info; char info_r_[PADR_(struct six_task_wait_info *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_image_seal_args {
	char image_l_[PADL_(const struct six_handle *)]; const struct six_handle * image; char image_r_[PADR_(const struct six_handle *)];
	char seal_l_[PADL_(struct six_handle *)]; struct six_handle * seal; char seal_r_[PADR_(struct six_handle *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_seal_consume_args {
	char seal_l_[PADL_(const struct six_handle *)]; const struct six_handle * seal; char seal_r_[PADR_(const struct six_handle *)];
	char info_l_[PADL_(struct six_seal_info *)]; struct six_seal_info * info; char info_r_[PADR_(struct six_seal_info *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_compat_image_admit_args {
	char path_l_[PADL_(const char *)]; const char * path; char path_r_[PADR_(const char *)];
	char image_l_[PADL_(struct six_handle *)]; struct six_handle * image; char image_r_[PADR_(struct six_handle *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_compat_ticket_create_args {
	char image_l_[PADL_(const struct six_handle *)]; const struct six_handle * image; char image_r_[PADR_(const struct six_handle *)];
	char desc_l_[PADL_(const struct six_compat_ticket_desc *)]; const struct six_compat_ticket_desc * desc; char desc_r_[PADR_(const struct six_compat_ticket_desc *)];
	char ticket_l_[PADL_(struct six_handle *)]; struct six_handle * ticket; char ticket_r_[PADR_(struct six_handle *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_compat_launch_args {
	char ticket_l_[PADL_(const struct six_handle *)]; const struct six_handle * ticket; char ticket_r_[PADR_(const struct six_handle *)];
};
struct six_sxi_image_admit_args {
	char admission_path_l_[PADL_(const char *)]; const char * admission_path; char admission_path_r_[PADR_(const char *)];
	char image_l_[PADL_(struct six_handle *)]; struct six_handle * image; char image_r_[PADR_(struct six_handle *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_file_from_seal_args {
	char seal_l_[PADL_(const struct six_handle *)]; const struct six_handle * seal; char seal_r_[PADR_(const struct six_handle *)];
	char rights_l_[PADL_(uint64_t)]; uint64_t rights; char rights_r_[PADR_(uint64_t)];
	char file_l_[PADL_(struct six_handle *)]; struct six_handle * file; char file_r_[PADR_(struct six_handle *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_file_read_args {
	char file_l_[PADL_(const struct six_handle *)]; const struct six_handle * file; char file_r_[PADR_(const struct six_handle *)];
	char io_l_[PADL_(struct six_file_io_desc *)]; struct six_file_io_desc * io; char io_r_[PADR_(struct six_file_io_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_state_admit_args {
	char path_l_[PADL_(const char *)]; const char * path; char path_r_[PADR_(const char *)];
	char rights_l_[PADL_(uint64_t)]; uint64_t rights; char rights_r_[PADR_(uint64_t)];
	char state_l_[PADL_(struct six_handle *)]; struct six_handle * state; char state_r_[PADR_(struct six_handle *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_file_write_args {
	char state_l_[PADL_(const struct six_handle *)]; const struct six_handle * state; char state_r_[PADR_(const struct six_handle *)];
	char io_l_[PADL_(struct six_file_io_desc *)]; struct six_file_io_desc * io; char io_r_[PADR_(struct six_file_io_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_file_stat_args {
	char file_l_[PADL_(const struct six_handle *)]; const struct six_handle * file; char file_r_[PADR_(const struct six_handle *)];
	char info_l_[PADL_(struct six_file_info *)]; struct six_file_info * info; char info_r_[PADR_(struct six_file_info *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_connection_send_args {
	char connection_l_[PADL_(const struct six_handle *)]; const struct six_handle * connection; char connection_r_[PADR_(const struct six_handle *)];
	char io_l_[PADL_(struct six_network_io_desc *)]; struct six_network_io_desc * io; char io_r_[PADR_(struct six_network_io_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_connection_receive_args {
	char connection_l_[PADL_(const struct six_handle *)]; const struct six_handle * connection; char connection_r_[PADR_(const struct six_handle *)];
	char io_l_[PADL_(struct six_network_io_desc *)]; struct six_network_io_desc * io; char io_r_[PADR_(struct six_network_io_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_network_endpoint_query_args {
	char network_l_[PADL_(const struct six_handle *)]; const struct six_handle * network; char network_r_[PADR_(const struct six_handle *)];
	char endpoint_l_[PADL_(struct six_endpoint_policy *)]; struct six_endpoint_policy * endpoint; char endpoint_r_[PADR_(struct six_endpoint_policy *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_listener_accept_args {
	char listener_l_[PADL_(const struct six_handle *)]; const struct six_handle * listener; char listener_r_[PADR_(const struct six_handle *)];
	char connection_l_[PADL_(struct six_handle *)]; struct six_handle * connection; char connection_r_[PADR_(struct six_handle *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_portal_request_create_args {
	char desc_l_[PADL_(const struct six_portal_request_desc *)]; const struct six_portal_request_desc * desc; char desc_r_[PADR_(const struct six_portal_request_desc *)];
	char request_l_[PADL_(struct six_handle *)]; struct six_handle * request; char request_r_[PADR_(struct six_handle *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_portal_response_take_args {
	char response_l_[PADL_(const struct six_handle *)]; const struct six_handle * response; char response_r_[PADR_(const struct six_handle *)];
	char info_l_[PADL_(struct six_portal_response_info *)]; struct six_portal_response_info * info; char info_r_[PADR_(struct six_portal_response_info *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_portal_response_collect_args {
	char request_l_[PADL_(const struct six_handle *)]; const struct six_handle * request; char request_r_[PADR_(const struct six_handle *)];
	char response_l_[PADL_(struct six_handle *)]; struct six_handle * response; char response_r_[PADR_(struct six_handle *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_portal_broker_register_args {
	char task_l_[PADL_(const struct six_handle *)]; const struct six_handle * task; char task_r_[PADR_(const struct six_handle *)];
	char seat_l_[PADL_(uint64_t)]; uint64_t seat; char seat_r_[PADR_(uint64_t)];
	char session_l_[PADL_(uint64_t)]; uint64_t session; char session_r_[PADR_(uint64_t)];
};
struct six_portal_session_update_args {
	char focus_l_[PADL_(uint64_t)]; uint64_t focus; char focus_r_[PADR_(uint64_t)];
	char flags_l_[PADL_(uint32_t)]; uint32_t flags; char flags_r_[PADR_(uint32_t)];
};
struct six_portal_request_route_args {
	char task_l_[PADL_(const struct six_handle *)]; const struct six_handle * task; char task_r_[PADR_(const struct six_handle *)];
	char request_l_[PADL_(const struct six_handle *)]; const struct six_handle * request; char request_r_[PADR_(const struct six_handle *)];
	char broker_l_[PADL_(const struct six_handle *)]; const struct six_handle * broker; char broker_r_[PADR_(const struct six_handle *)];
};
struct six_portal_prompt_read_args {
	char task_l_[PADL_(const struct six_handle *)]; const struct six_handle * task; char task_r_[PADR_(const struct six_handle *)];
	char request_l_[PADL_(const struct six_handle *)]; const struct six_handle * request; char request_r_[PADR_(const struct six_handle *)];
	char info_l_[PADL_(struct six_portal_prompt_info *)]; struct six_portal_prompt_info * info; char info_r_[PADR_(struct six_portal_prompt_info *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_portal_prompt_resolve_args {
	char task_l_[PADL_(const struct six_handle *)]; const struct six_handle * task; char task_r_[PADR_(const struct six_handle *)];
	char request_l_[PADL_(const struct six_handle *)]; const struct six_handle * request; char request_r_[PADR_(const struct six_handle *)];
	char decision_l_[PADL_(const struct six_portal_decision_desc *)]; const struct six_portal_decision_desc * decision; char decision_r_[PADR_(const struct six_portal_decision_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_handle_send_args {
	char task_l_[PADL_(const struct six_handle *)]; const struct six_handle * task; char task_r_[PADR_(const struct six_handle *)];
	char message_l_[PADL_(const struct six_handle_message_desc *)]; const struct six_handle_message_desc * message; char message_r_[PADR_(const struct six_handle_message_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_handle_receive_args {
	char message_l_[PADL_(struct six_handle_message_info *)]; struct six_handle_message_info * message; char message_r_[PADR_(struct six_handle_message_info *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_clock_create_args {
	char kind_l_[PADL_(uint32_t)]; uint32_t kind; char kind_r_[PADR_(uint32_t)];
	char rights_l_[PADL_(uint64_t)]; uint64_t rights; char rights_r_[PADR_(uint64_t)];
	char clock_l_[PADL_(struct six_handle *)]; struct six_handle * clock; char clock_r_[PADR_(struct six_handle *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_clock_read_args {
	char clock_l_[PADL_(const struct six_handle *)]; const struct six_handle * clock; char clock_r_[PADR_(const struct six_handle *)];
	char info_l_[PADL_(struct six_clock_info *)]; struct six_clock_info * info; char info_r_[PADR_(struct six_clock_info *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_random_create_args {
	char rights_l_[PADL_(uint64_t)]; uint64_t rights; char rights_r_[PADR_(uint64_t)];
	char random_l_[PADL_(struct six_handle *)]; struct six_handle * random; char random_r_[PADR_(struct six_handle *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_random_read_args {
	char random_l_[PADL_(const struct six_handle *)]; const struct six_handle * random; char random_r_[PADR_(const struct six_handle *)];
	char buffer_l_[PADL_(void *)]; void * buffer; char buffer_r_[PADR_(void *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_timer_create_args {
	char clock_l_[PADL_(const struct six_handle *)]; const struct six_handle * clock; char clock_r_[PADR_(const struct six_handle *)];
	char rights_l_[PADL_(uint64_t)]; uint64_t rights; char rights_r_[PADR_(uint64_t)];
	char timer_l_[PADL_(struct six_handle *)]; struct six_handle * timer; char timer_r_[PADR_(struct six_handle *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_timer_arm_args {
	char timer_l_[PADL_(const struct six_handle *)]; const struct six_handle * timer; char timer_r_[PADR_(const struct six_handle *)];
	char desc_l_[PADL_(const struct six_timer_arm_desc *)]; const struct six_timer_arm_desc * desc; char desc_r_[PADR_(const struct six_timer_arm_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_timer_take_args {
	char timer_l_[PADL_(const struct six_handle *)]; const struct six_handle * timer; char timer_r_[PADR_(const struct six_handle *)];
	char info_l_[PADL_(struct six_timer_info *)]; struct six_timer_info * info; char info_r_[PADR_(struct six_timer_info *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_wait_many_args {
	char entries_l_[PADL_(const struct six_wait_entry *)]; const struct six_wait_entry * entries; char entries_r_[PADR_(const struct six_wait_entry *)];
	char count_l_[PADL_(uint32_t)]; uint32_t count; char count_r_[PADR_(uint32_t)];
	char cancel_l_[PADL_(const struct six_handle *)]; const struct six_handle * cancel; char cancel_r_[PADR_(const struct six_handle *)];
	char result_l_[PADL_(struct six_wait_result *)]; struct six_wait_result * result; char result_r_[PADR_(struct six_wait_result *)];
};
struct six_channel_create_args {
	char desc_l_[PADL_(const struct six_channel_desc *)]; const struct six_channel_desc * desc; char desc_r_[PADR_(const struct six_channel_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
	char pair_l_[PADL_(struct six_channel_pair *)]; struct six_channel_pair * pair; char pair_r_[PADR_(struct six_channel_pair *)];
};
struct six_channel_send_args {
	char endpoint_l_[PADL_(const struct six_handle *)]; const struct six_handle * endpoint; char endpoint_r_[PADR_(const struct six_handle *)];
	char buffer_l_[PADL_(const void *)]; const void * buffer; char buffer_r_[PADR_(const void *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
	char tag_l_[PADL_(uint64_t)]; uint64_t tag; char tag_r_[PADR_(uint64_t)];
};
struct six_channel_receive_args {
	char endpoint_l_[PADL_(const struct six_handle *)]; const struct six_handle * endpoint; char endpoint_r_[PADR_(const struct six_handle *)];
	char buffer_l_[PADL_(void *)]; void * buffer; char buffer_r_[PADR_(void *)];
	char capacity_l_[PADL_(uint32_t)]; uint32_t capacity; char capacity_r_[PADR_(uint32_t)];
	char info_l_[PADL_(struct six_channel_info *)]; struct six_channel_info * info; char info_r_[PADR_(struct six_channel_info *)];
};
struct six_channel_send_handle_args {
	char endpoint_l_[PADL_(const struct six_handle *)]; const struct six_handle * endpoint; char endpoint_r_[PADR_(const struct six_handle *)];
	char desc_l_[PADL_(const struct six_channel_handle_desc *)]; const struct six_channel_handle_desc * desc; char desc_r_[PADR_(const struct six_channel_handle_desc *)];
	char buffer_l_[PADL_(const void *)]; const void * buffer; char buffer_r_[PADR_(const void *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_channel_receive_handle_args {
	char endpoint_l_[PADL_(const struct six_handle *)]; const struct six_handle * endpoint; char endpoint_r_[PADR_(const struct six_handle *)];
	char buffer_l_[PADL_(void *)]; void * buffer; char buffer_r_[PADR_(void *)];
	char capacity_l_[PADL_(uint32_t)]; uint32_t capacity; char capacity_r_[PADR_(uint32_t)];
	char info_l_[PADL_(struct six_channel_handle_info *)]; struct six_channel_handle_info * info; char info_r_[PADR_(struct six_channel_handle_info *)];
};
struct six_domain_query_args {
	char info_l_[PADL_(struct six_domain_info *)]; struct six_domain_info * info; char info_r_[PADR_(struct six_domain_info *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_domain_budget_args {
	char resource_l_[PADL_(uint32_t)]; uint32_t resource; char resource_r_[PADR_(uint32_t)];
	char limit_l_[PADL_(uint64_t)]; uint64_t limit; char limit_r_[PADR_(uint64_t)];
};
struct six_domain_create_args {
	char desc_l_[PADL_(const struct six_domain_create_desc *)]; const struct six_domain_create_desc * desc; char desc_r_[PADR_(const struct six_domain_create_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
	char domain_l_[PADL_(struct six_domain_token *)]; struct six_domain_token * domain; char domain_r_[PADR_(struct six_domain_token *)];
};
struct six_domain_launch_args {
	char desc_l_[PADL_(const struct six_domain_launch_desc *)]; const struct six_domain_launch_desc * desc; char desc_r_[PADR_(const struct six_domain_launch_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
	char task_l_[PADL_(struct six_handle *)]; struct six_handle * task; char task_r_[PADR_(struct six_handle *)];
	char image_l_[PADL_(struct six_handle *)]; struct six_handle * image; char image_r_[PADR_(struct six_handle *)];
};
struct six_domain_control_args {
	char desc_l_[PADL_(const struct six_domain_control_desc *)]; const struct six_domain_control_desc * desc; char desc_r_[PADR_(const struct six_domain_control_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
	char info_l_[PADL_(struct six_domain_info *)]; struct six_domain_info * info; char info_r_[PADR_(struct six_domain_info *)];
};
struct six_domain_successor_args {
	char predecessor_l_[PADL_(const struct six_domain_token *)]; const struct six_domain_token * predecessor; char predecessor_r_[PADR_(const struct six_domain_token *)];
	char desc_l_[PADL_(const struct six_domain_create_desc *)]; const struct six_domain_create_desc * desc; char desc_r_[PADR_(const struct six_domain_create_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
	char domain_l_[PADL_(struct six_domain_token *)]; struct six_domain_token * domain; char domain_r_[PADR_(struct six_domain_token *)];
};
struct six_memory_create_args {
	char desc_l_[PADL_(const struct six_memory_create_desc *)]; const struct six_memory_create_desc * desc; char desc_r_[PADR_(const struct six_memory_create_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
	char memory_l_[PADL_(struct six_handle *)]; struct six_handle * memory; char memory_r_[PADR_(struct six_handle *)];
};
struct six_memory_map_args {
	char desc_l_[PADL_(const struct six_memory_map_desc *)]; const struct six_memory_map_desc * desc; char desc_r_[PADR_(const struct six_memory_map_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
	char address_l_[PADL_(uint64_t *)]; uint64_t * address; char address_r_[PADR_(uint64_t *)];
};
struct six_memory_protect_args {
	char desc_l_[PADL_(const struct six_memory_range_desc *)]; const struct six_memory_range_desc * desc; char desc_r_[PADR_(const struct six_memory_range_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_memory_unmap_args {
	char desc_l_[PADL_(const struct six_memory_range_desc *)]; const struct six_memory_range_desc * desc; char desc_r_[PADR_(const struct six_memory_range_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_thread_create_args {
	char desc_l_[PADL_(const struct six_thread_create_desc *)]; const struct six_thread_create_desc * desc; char desc_r_[PADR_(const struct six_thread_create_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
	char thread_l_[PADL_(struct six_handle *)]; struct six_handle * thread; char thread_r_[PADR_(struct six_handle *)];
};
struct six_thread_join_args {
	char thread_l_[PADL_(const struct six_handle *)]; const struct six_handle * thread; char thread_r_[PADR_(const struct six_handle *)];
	char info_l_[PADL_(struct six_thread_info *)]; struct six_thread_info * info; char info_r_[PADR_(struct six_thread_info *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_thread_exit_args {
	char value_l_[PADL_(uint64_t)]; uint64_t value; char value_r_[PADR_(uint64_t)];
};
struct six_device_read_args {
	char device_l_[PADL_(const struct six_handle *)]; const struct six_handle * device; char device_r_[PADR_(const struct six_handle *)];
	char io_l_[PADL_(struct six_device_io_desc *)]; struct six_device_io_desc * io; char io_r_[PADR_(struct six_device_io_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_device_write_args {
	char device_l_[PADL_(const struct six_handle *)]; const struct six_handle * device; char device_r_[PADR_(const struct six_handle *)];
	char io_l_[PADL_(struct six_device_io_desc *)]; struct six_device_io_desc * io; char io_r_[PADR_(struct six_device_io_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_device_control_args {
	char device_l_[PADL_(const struct six_handle *)]; const struct six_handle * device; char device_r_[PADR_(const struct six_handle *)];
	char control_l_[PADL_(struct six_device_control_desc *)]; struct six_device_control_desc * control; char control_r_[PADR_(struct six_device_control_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_device_poll_args {
	char device_l_[PADL_(const struct six_handle *)]; const struct six_handle * device; char device_r_[PADR_(const struct six_handle *)];
	char info_l_[PADL_(struct six_device_poll_info *)]; struct six_device_poll_info * info; char info_r_[PADR_(struct six_device_poll_info *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_device_map_args {
	char device_l_[PADL_(const struct six_handle *)]; const struct six_handle * device; char device_r_[PADR_(const struct six_handle *)];
	char desc_l_[PADL_(const struct six_device_map_desc *)]; const struct six_device_map_desc * desc; char desc_r_[PADR_(const struct six_device_map_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
	char address_l_[PADL_(uint64_t *)]; uint64_t * address; char address_r_[PADR_(uint64_t *)];
};
struct six_broker_device_scope_args {
	char source_l_[PADL_(const struct six_handle *)]; const struct six_handle * source; char source_r_[PADR_(const struct six_handle *)];
	char fd_l_[PADL_(int)]; int fd; char fd_r_[PADR_(int)];
	char info_l_[PADL_(struct six_device_scope_info *)]; struct six_device_scope_info * info; char info_r_[PADR_(struct six_device_scope_info *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_broker_network_scope_args {
	char source_l_[PADL_(const struct six_handle *)]; const struct six_handle * source; char source_r_[PADR_(const struct six_handle *)];
	char fd_l_[PADL_(int)]; int fd; char fd_r_[PADR_(int)];
	char listener_l_[PADL_(uint32_t)]; uint32_t listener; char listener_r_[PADR_(uint32_t)];
	char info_l_[PADL_(struct six_network_scope_info *)]; struct six_network_scope_info * info; char info_r_[PADR_(struct six_network_scope_info *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_broker_device_import_args {
	char desc_l_[PADL_(const struct six_device_import_desc *)]; const struct six_device_import_desc * desc; char desc_r_[PADR_(const struct six_device_import_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
	char handle_l_[PADL_(struct six_handle *)]; struct six_handle * handle; char handle_r_[PADR_(struct six_handle *)];
};
struct six_broker_network_import_args {
	char desc_l_[PADL_(const struct six_network_import_desc *)]; const struct six_network_import_desc * desc; char desc_r_[PADR_(const struct six_network_import_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
	char handle_l_[PADL_(struct six_handle *)]; struct six_handle * handle; char handle_r_[PADR_(struct six_handle *)];
};
struct six_broker_resolution_import_args {
	char desc_l_[PADL_(const struct six_resolution_import_desc *)]; const struct six_resolution_import_desc * desc; char desc_r_[PADR_(const struct six_resolution_import_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
	char info_l_[PADL_(struct six_resolution_info *)]; struct six_resolution_info * info; char info_r_[PADR_(struct six_resolution_info *)];
	char info_size_l_[PADL_(uint32_t)]; uint32_t info_size; char info_size_r_[PADR_(uint32_t)];
};
struct six_state_freeze_args {
	char state_l_[PADL_(const struct six_handle *)]; const struct six_handle * state; char state_r_[PADR_(const struct six_handle *)];
	char desc_l_[PADL_(const struct six_state_freeze_desc *)]; const struct six_state_freeze_desc * desc; char desc_r_[PADR_(const struct six_state_freeze_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
	char receipt_l_[PADL_(struct six_state_receipt *)]; struct six_state_receipt * receipt; char receipt_r_[PADR_(struct six_state_receipt *)];
	char receipt_size_l_[PADL_(uint32_t)]; uint32_t receipt_size; char receipt_size_r_[PADR_(uint32_t)];
};
struct six_state_activate_args {
	char state_l_[PADL_(const struct six_handle *)]; const struct six_handle * state; char state_r_[PADR_(const struct six_handle *)];
	char desc_l_[PADL_(const struct six_state_activate_desc *)]; const struct six_state_activate_desc * desc; char desc_r_[PADR_(const struct six_state_activate_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
	char receipt_l_[PADL_(struct six_state_receipt *)]; struct six_state_receipt * receipt; char receipt_r_[PADR_(struct six_state_receipt *)];
	char receipt_size_l_[PADL_(uint32_t)]; uint32_t receipt_size; char receipt_size_r_[PADR_(uint32_t)];
};
struct six_state_grant_args {
	char state_l_[PADL_(const struct six_handle *)]; const struct six_handle * state; char state_r_[PADR_(const struct six_handle *)];
	char desc_l_[PADL_(const struct six_state_grant_desc *)]; const struct six_state_grant_desc * desc; char desc_r_[PADR_(const struct six_state_grant_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
	char handle_l_[PADL_(struct six_handle *)]; struct six_handle * handle; char handle_r_[PADR_(struct six_handle *)];
};
struct six_antirollback_commit_args {
	char desc_l_[PADL_(const struct six_antirollback_commit_desc *)]; const struct six_antirollback_commit_desc * desc; char desc_r_[PADR_(const struct six_antirollback_commit_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_developer_image_admit_args {
	char path_l_[PADL_(const char *)]; const char * path; char path_r_[PADR_(const char *)];
	char image_l_[PADL_(struct six_handle *)]; struct six_handle * image; char image_r_[PADR_(struct six_handle *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_developer_ticket_create_args {
	char image_l_[PADL_(const struct six_handle *)]; const struct six_handle * image; char image_r_[PADR_(const struct six_handle *)];
	char desc_l_[PADL_(const struct six_developer_ticket_desc *)]; const struct six_developer_ticket_desc * desc; char desc_r_[PADR_(const struct six_developer_ticket_desc *)];
	char info_l_[PADL_(struct six_developer_ticket_info *)]; struct six_developer_ticket_info * info; char info_r_[PADR_(struct six_developer_ticket_info *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
struct six_developer_spawn_args {
	char desc_l_[PADL_(const struct six_developer_spawn_desc *)]; const struct six_developer_spawn_desc * desc; char desc_r_[PADR_(const struct six_developer_spawn_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
	char task_l_[PADL_(struct six_handle *)]; struct six_handle * task; char task_r_[PADR_(struct six_handle *)];
};
struct six_boot_linux_prepare_args {
	char desc_l_[PADL_(const struct six_boot_linux_desc *)]; const struct six_boot_linux_desc * desc; char desc_r_[PADR_(const struct six_boot_linux_desc *)];
	char size_l_[PADL_(uint32_t)]; uint32_t size; char size_r_[PADR_(uint32_t)];
};
int	sys_six_abi_query(struct thread *, struct six_abi_query_args *);
int	sys_six_task_exit(struct thread *, struct six_task_exit_args *);
int	sys_six_event_create(struct thread *, struct six_event_create_args *);
int	sys_six_handle_query(struct thread *, struct six_handle_query_args *);
int	sys_six_handle_derive(struct thread *, struct six_handle_derive_args *);
int	sys_six_handle_restrict(struct thread *, struct six_handle_restrict_args *);
int	sys_six_handle_revoke(struct thread *, struct six_handle_revoke_args *);
int	sys_six_event_signal(struct thread *, struct six_event_signal_args *);
int	sys_six_event_take(struct thread *, struct six_event_take_args *);
int	sys_six_handle_close(struct thread *, struct six_handle_close_args *);
int	sys_six_task_query(struct thread *, struct six_task_query_args *);
int	sys_six_task_replace(struct thread *, struct six_task_replace_args *);
int	sys_six_system_poweroff(struct thread *, struct six_system_poweroff_args *);
int	sys_six_task_clone(struct thread *, struct six_task_clone_args *);
int	sys_six_task_wait(struct thread *, struct six_task_wait_args *);
int	sys_six_image_seal(struct thread *, struct six_image_seal_args *);
int	sys_six_seal_consume(struct thread *, struct six_seal_consume_args *);
int	sys_six_compat_image_admit(struct thread *, struct six_compat_image_admit_args *);
int	sys_six_compat_ticket_create(struct thread *, struct six_compat_ticket_create_args *);
int	sys_six_compat_launch(struct thread *, struct six_compat_launch_args *);
int	sys_six_sxi_image_admit(struct thread *, struct six_sxi_image_admit_args *);
int	sys_six_file_from_seal(struct thread *, struct six_file_from_seal_args *);
int	sys_six_file_read(struct thread *, struct six_file_read_args *);
int	sys_six_state_admit(struct thread *, struct six_state_admit_args *);
int	sys_six_file_write(struct thread *, struct six_file_write_args *);
int	sys_six_file_stat(struct thread *, struct six_file_stat_args *);
int	sys_six_connection_send(struct thread *, struct six_connection_send_args *);
int	sys_six_connection_receive(struct thread *, struct six_connection_receive_args *);
int	sys_six_network_endpoint_query(struct thread *, struct six_network_endpoint_query_args *);
int	sys_six_listener_accept(struct thread *, struct six_listener_accept_args *);
int	sys_six_portal_request_create(struct thread *, struct six_portal_request_create_args *);
int	sys_six_portal_response_take(struct thread *, struct six_portal_response_take_args *);
int	sys_six_portal_response_collect(struct thread *, struct six_portal_response_collect_args *);
int	sys_six_portal_broker_register(struct thread *, struct six_portal_broker_register_args *);
int	sys_six_portal_session_update(struct thread *, struct six_portal_session_update_args *);
int	sys_six_portal_request_route(struct thread *, struct six_portal_request_route_args *);
int	sys_six_portal_prompt_read(struct thread *, struct six_portal_prompt_read_args *);
int	sys_six_portal_prompt_resolve(struct thread *, struct six_portal_prompt_resolve_args *);
int	sys_six_handle_send(struct thread *, struct six_handle_send_args *);
int	sys_six_handle_receive(struct thread *, struct six_handle_receive_args *);
int	sys_six_clock_create(struct thread *, struct six_clock_create_args *);
int	sys_six_clock_read(struct thread *, struct six_clock_read_args *);
int	sys_six_random_create(struct thread *, struct six_random_create_args *);
int	sys_six_random_read(struct thread *, struct six_random_read_args *);
int	sys_six_timer_create(struct thread *, struct six_timer_create_args *);
int	sys_six_timer_arm(struct thread *, struct six_timer_arm_args *);
int	sys_six_timer_take(struct thread *, struct six_timer_take_args *);
int	sys_six_wait_many(struct thread *, struct six_wait_many_args *);
int	sys_six_channel_create(struct thread *, struct six_channel_create_args *);
int	sys_six_channel_send(struct thread *, struct six_channel_send_args *);
int	sys_six_channel_receive(struct thread *, struct six_channel_receive_args *);
int	sys_six_channel_send_handle(struct thread *, struct six_channel_send_handle_args *);
int	sys_six_channel_receive_handle(struct thread *, struct six_channel_receive_handle_args *);
int	sys_six_domain_query(struct thread *, struct six_domain_query_args *);
int	sys_six_domain_budget(struct thread *, struct six_domain_budget_args *);
int	sys_six_domain_create(struct thread *, struct six_domain_create_args *);
int	sys_six_domain_launch(struct thread *, struct six_domain_launch_args *);
int	sys_six_domain_control(struct thread *, struct six_domain_control_args *);
int	sys_six_domain_successor(struct thread *, struct six_domain_successor_args *);
int	sys_six_memory_create(struct thread *, struct six_memory_create_args *);
int	sys_six_memory_map(struct thread *, struct six_memory_map_args *);
int	sys_six_memory_protect(struct thread *, struct six_memory_protect_args *);
int	sys_six_memory_unmap(struct thread *, struct six_memory_unmap_args *);
int	sys_six_thread_create(struct thread *, struct six_thread_create_args *);
int	sys_six_thread_join(struct thread *, struct six_thread_join_args *);
int	sys_six_thread_exit(struct thread *, struct six_thread_exit_args *);
int	sys_six_device_read(struct thread *, struct six_device_read_args *);
int	sys_six_device_write(struct thread *, struct six_device_write_args *);
int	sys_six_device_control(struct thread *, struct six_device_control_args *);
int	sys_six_device_poll(struct thread *, struct six_device_poll_args *);
int	sys_six_device_map(struct thread *, struct six_device_map_args *);
int	sys_six_broker_device_scope(struct thread *, struct six_broker_device_scope_args *);
int	sys_six_broker_network_scope(struct thread *, struct six_broker_network_scope_args *);
int	sys_six_broker_device_import(struct thread *, struct six_broker_device_import_args *);
int	sys_six_broker_network_import(struct thread *, struct six_broker_network_import_args *);
int	sys_six_broker_resolution_import(struct thread *, struct six_broker_resolution_import_args *);
int	sys_six_state_freeze(struct thread *, struct six_state_freeze_args *);
int	sys_six_state_activate(struct thread *, struct six_state_activate_args *);
int	sys_six_state_grant(struct thread *, struct six_state_grant_args *);
int	sys_six_antirollback_commit(struct thread *, struct six_antirollback_commit_args *);
int	sys_six_developer_image_admit(struct thread *, struct six_developer_image_admit_args *);
int	sys_six_developer_ticket_create(struct thread *, struct six_developer_ticket_create_args *);
int	sys_six_developer_spawn(struct thread *, struct six_developer_spawn_args *);
int	sys_six_boot_linux_prepare(struct thread *, struct six_boot_linux_prepare_args *);
#define	SIX_SYS_AUE_six_abi_query	AUE_NULL
#define	SIX_SYS_AUE_six_task_exit	AUE_EXIT
#define	SIX_SYS_AUE_six_event_create	AUE_NULL
#define	SIX_SYS_AUE_six_handle_query	AUE_NULL
#define	SIX_SYS_AUE_six_handle_derive	AUE_NULL
#define	SIX_SYS_AUE_six_handle_restrict	AUE_NULL
#define	SIX_SYS_AUE_six_handle_revoke	AUE_NULL
#define	SIX_SYS_AUE_six_event_signal	AUE_NULL
#define	SIX_SYS_AUE_six_event_take	AUE_NULL
#define	SIX_SYS_AUE_six_handle_close	AUE_NULL
#define	SIX_SYS_AUE_six_task_query	AUE_NULL
#define	SIX_SYS_AUE_six_task_replace	AUE_NULL
#define	SIX_SYS_AUE_six_system_poweroff	AUE_NULL
#define	SIX_SYS_AUE_six_task_clone	AUE_NULL
#define	SIX_SYS_AUE_six_task_wait	AUE_NULL
#define	SIX_SYS_AUE_six_image_seal	AUE_NULL
#define	SIX_SYS_AUE_six_seal_consume	AUE_NULL
#define	SIX_SYS_AUE_six_compat_image_admit	AUE_NULL
#define	SIX_SYS_AUE_six_compat_ticket_create	AUE_NULL
#define	SIX_SYS_AUE_six_compat_launch	AUE_EXECVE
#define	SIX_SYS_AUE_six_sxi_image_admit	AUE_NULL
#define	SIX_SYS_AUE_six_file_from_seal	AUE_NULL
#define	SIX_SYS_AUE_six_file_read	AUE_NULL
#define	SIX_SYS_AUE_six_state_admit	AUE_NULL
#define	SIX_SYS_AUE_six_file_write	AUE_NULL
#define	SIX_SYS_AUE_six_file_stat	AUE_NULL
#define	SIX_SYS_AUE_six_connection_send	AUE_NULL
#define	SIX_SYS_AUE_six_connection_receive	AUE_NULL
#define	SIX_SYS_AUE_six_network_endpoint_query	AUE_NULL
#define	SIX_SYS_AUE_six_listener_accept	AUE_NULL
#define	SIX_SYS_AUE_six_portal_request_create	AUE_NULL
#define	SIX_SYS_AUE_six_portal_response_take	AUE_NULL
#define	SIX_SYS_AUE_six_portal_response_collect	AUE_NULL
#define	SIX_SYS_AUE_six_portal_broker_register	AUE_NULL
#define	SIX_SYS_AUE_six_portal_session_update	AUE_NULL
#define	SIX_SYS_AUE_six_portal_request_route	AUE_NULL
#define	SIX_SYS_AUE_six_portal_prompt_read	AUE_NULL
#define	SIX_SYS_AUE_six_portal_prompt_resolve	AUE_NULL
#define	SIX_SYS_AUE_six_handle_send	AUE_NULL
#define	SIX_SYS_AUE_six_handle_receive	AUE_NULL
#define	SIX_SYS_AUE_six_clock_create	AUE_NULL
#define	SIX_SYS_AUE_six_clock_read	AUE_NULL
#define	SIX_SYS_AUE_six_random_create	AUE_NULL
#define	SIX_SYS_AUE_six_random_read	AUE_NULL
#define	SIX_SYS_AUE_six_timer_create	AUE_NULL
#define	SIX_SYS_AUE_six_timer_arm	AUE_NULL
#define	SIX_SYS_AUE_six_timer_take	AUE_NULL
#define	SIX_SYS_AUE_six_wait_many	AUE_NULL
#define	SIX_SYS_AUE_six_channel_create	AUE_NULL
#define	SIX_SYS_AUE_six_channel_send	AUE_NULL
#define	SIX_SYS_AUE_six_channel_receive	AUE_NULL
#define	SIX_SYS_AUE_six_channel_send_handle	AUE_NULL
#define	SIX_SYS_AUE_six_channel_receive_handle	AUE_NULL
#define	SIX_SYS_AUE_six_domain_query	AUE_NULL
#define	SIX_SYS_AUE_six_domain_budget	AUE_NULL
#define	SIX_SYS_AUE_six_domain_create	AUE_NULL
#define	SIX_SYS_AUE_six_domain_launch	AUE_NULL
#define	SIX_SYS_AUE_six_domain_control	AUE_NULL
#define	SIX_SYS_AUE_six_domain_successor	AUE_NULL
#define	SIX_SYS_AUE_six_memory_create	AUE_NULL
#define	SIX_SYS_AUE_six_memory_map	AUE_NULL
#define	SIX_SYS_AUE_six_memory_protect	AUE_NULL
#define	SIX_SYS_AUE_six_memory_unmap	AUE_NULL
#define	SIX_SYS_AUE_six_thread_create	AUE_NULL
#define	SIX_SYS_AUE_six_thread_join	AUE_NULL
#define	SIX_SYS_AUE_six_thread_exit	AUE_NULL
#define	SIX_SYS_AUE_six_device_read	AUE_NULL
#define	SIX_SYS_AUE_six_device_write	AUE_NULL
#define	SIX_SYS_AUE_six_device_control	AUE_NULL
#define	SIX_SYS_AUE_six_device_poll	AUE_NULL
#define	SIX_SYS_AUE_six_device_map	AUE_NULL
#define	SIX_SYS_AUE_six_broker_device_scope	AUE_NULL
#define	SIX_SYS_AUE_six_broker_network_scope	AUE_NULL
#define	SIX_SYS_AUE_six_broker_device_import	AUE_NULL
#define	SIX_SYS_AUE_six_broker_network_import	AUE_NULL
#define	SIX_SYS_AUE_six_broker_resolution_import	AUE_NULL
#define	SIX_SYS_AUE_six_state_freeze	AUE_NULL
#define	SIX_SYS_AUE_six_state_activate	AUE_NULL
#define	SIX_SYS_AUE_six_state_grant	AUE_NULL
#define	SIX_SYS_AUE_six_antirollback_commit	AUE_NULL
#define	SIX_SYS_AUE_six_developer_image_admit	AUE_NULL
#define	SIX_SYS_AUE_six_developer_ticket_create	AUE_NULL
#define	SIX_SYS_AUE_six_developer_spawn	AUE_EXECVE
#define	SIX_SYS_AUE_six_boot_linux_prepare	AUE_MOUNT

#undef PAD_
#undef PADL_
#undef PADR_

#endif /* !_SIX_SYSPROTO_H_ */
