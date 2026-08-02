/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <sys/param.h>
#include <sys/proc.h>
#include <sys/six_abi.h>
#include <sys/sysent.h>
#include <sys/sysproto.h>
#include <sys/systm.h>

#include <six/six_sysproto.h>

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
