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
int	sys_six_abi_query(struct thread *, struct six_abi_query_args *);
int	sys_six_task_exit(struct thread *, struct six_task_exit_args *);
#define	SIX_SYS_AUE_six_abi_query	AUE_NULL
#define	SIX_SYS_AUE_six_task_exit	AUE_EXIT

#undef PAD_
#undef PADL_
#undef PADR_

#endif /* !_SIX_SYSPROTO_H_ */
