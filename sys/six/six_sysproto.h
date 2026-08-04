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

#undef PAD_
#undef PADL_
#undef PADR_

#endif /* !_SIX_SYSPROTO_H_ */
