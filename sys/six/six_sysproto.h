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

#undef PAD_
#undef PADL_
#undef PADR_

#endif /* !_SIX_SYSPROTO_H_ */
