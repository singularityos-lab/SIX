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
};
