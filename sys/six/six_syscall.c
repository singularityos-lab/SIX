/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <sys/param.h>
#include <sys/proc.h>
#include <sys/six_abi.h>
#include <sys/sysent.h>
#include <sys/sysproto.h>
#include <sys/systm.h>

#include <six/six_handle.h>
#include <six/six_sysproto.h>

void
six_set_syscall_retval(struct thread *td, int error)
{

	if (error == 0 || error == ERESTART || error == EJUSTRETURN) {
		cpu_set_syscall_retval(td, error);
		return;
	}
	switch (error) {
	case EINVAL:
		error = SIX_STATUS_INVALID_ARGUMENT;
		break;
	case EFAULT:
		error = SIX_STATUS_BAD_ADDRESS;
		break;
	case ENOSYS:
		error = SIX_STATUS_NOT_SUPPORTED;
		break;
	case ENOMEM:
	case EMFILE:
	case ENFILE:
	case EDQUOT:
		error = SIX_STATUS_RESOURCE_EXHAUSTED;
		break;
	case EBADF:
		error = SIX_STATUS_BAD_HANDLE;
		break;
	case ESTALE:
	case ECHILD:
	case ESRCH:
		error = SIX_STATUS_STALE_HANDLE;
		break;
	case EACCES:
	case EAUTH:
	case EPERM:
	case ENOTCAPABLE:
		error = SIX_STATUS_RIGHTS_DENIED;
		break;
	case ECANCELED:
		error = SIX_STATUS_REVOKED;
		break;
	case ENOTTY:
		error = SIX_STATUS_WRONG_OBJECT;
		break;
	case EAGAIN:
	case EBUSY:
		error = SIX_STATUS_WOULD_BLOCK;
		break;
	case EOVERFLOW:
		error = SIX_STATUS_OVERFLOW;
		break;
	case EINTR:
		error = SIX_STATUS_INTERRUPTED;
		break;
	case EPROTONOSUPPORT:
		error = SIX_STATUS_WRONG_PERSONALITY;
		break;
	case ELOOP:
		error = SIX_STATUS_LIMIT;
		break;
	case EALREADY:
		error = SIX_STATUS_TICKET_USED;
		break;
	case EMSGSIZE:
		error = SIX_STATUS_BUFFER_TOO_SMALL;
		break;
	case EPIPE:
		error = SIX_STATUS_PEER_CLOSED;
		break;
	default:
		error = SIX_STATUS_INTERNAL;
		break;
	}
	cpu_set_syscall_retval(td, error);
}

int
sys_six_abi_query(struct thread *td __unused, struct six_abi_query_args *uap)
{
	struct six_abi_info info;

	if (uap->size != sizeof(info))
		return (EINVAL);
	memset(&info, 0, sizeof(info));
	info.sai_size = sizeof(info);
	info.sai_epoch = SIX_ABI_EPOCH;
	info.sai_features = SIX_ABI_SUPPORTED_FEATURES;
	info.sai_kernel_build_id = SIX_ABI_KERNEL_BUILD_ID;
	info.sai_personality = SIX_PERSONALITY_NATIVE;
	return (copyout(&info, uap->info, sizeof(info)));
}

int
sys_six_task_exit(struct thread *td, struct six_task_exit_args *uap)
{
	struct _exit_args args;

	args.rval = uap->status;
	return (sys__exit(td, &args));
}
