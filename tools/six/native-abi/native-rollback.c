/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <six/six.h>

#include "rollback-auth.h"

static struct six_task_info task;
static struct six_antirollback_commit_desc desc = {
	.sac_size = SIX_ANTIROLLBACK_COMMIT_DESC_SIZE,
};

__attribute__((noreturn)) void
_start(void)
{
	six_status_t status;
	struct six_task_clone_desc clone = {
		.stc_size = SIX_TASK_CLONE_DESC_SIZE,
	};
	struct six_task_wait_info wait;
	struct six_handle child;
	uint64_t role;

	if (six_task_query(&task) != 0 || task.sti_generation != 1)
		six_task_exit(101);
	desc.sac_flags = 1;
	if (six_antirollback_commit(&desc) != SIX_STATUS_INVALID_ARGUMENT)
		six_task_exit(102);
	desc.sac_flags = 0;
	desc.sac_sequence = SIX_TEST_SEQUENCE + 1;
	if (six_antirollback_commit(&desc) != SIX_STATUS_RIGHTS_DENIED)
		six_task_exit(103);
	desc.sac_sequence = SIX_TEST_SEQUENCE;
	if (six_task_clone(&clone, &child, &role) != 0)
		six_task_exit(110);
	if (role == SIX_TASK_CLONE_CHILD)
		six_task_exit(six_antirollback_commit(&desc) ==
		    SIX_STATUS_RIGHTS_DENIED ? 0 : 111);
	if (role != SIX_TASK_CLONE_PARENT || six_task_wait(&child, &wait) != 0 ||
	    wait.swi_reason != SIX_TASK_WAIT_EXITED || wait.swi_status != 0 ||
	    six_handle_close(&child) != 0)
		six_task_exit(112);
	status = six_antirollback_commit(&desc);
	if (status == 0) {
		/* A second boot exercises the persisted floor and monotonic no-op. */
		(void)six_system_poweroff(&task.sti_power);
		six_task_exit(104);
	}
	if (status != SIX_STATUS_INVALID_ARGUMENT)
		six_task_exit(105);
	desc.sac_authentication = (uint64_t)(uintptr_t)six_rollback_damaged;
	desc.sac_authentication_size = sizeof(six_rollback_damaged);
	status = six_antirollback_commit(&desc);
	if (status != SIX_STATUS_RIGHTS_DENIED)
		six_task_exit(106);
	desc.sac_authentication = (uint64_t)(uintptr_t)six_rollback_valid;
	desc.sac_authentication_size = sizeof(six_rollback_valid);
	if (six_antirollback_commit(&desc) != 0)
		six_task_exit(107);
	desc.sac_authentication = 0;
	desc.sac_authentication_size = 0;
	if (six_antirollback_commit(&desc) != 0)
		six_task_exit(108);
	(void)six_system_poweroff(&task.sti_power);
	six_task_exit(109);
}
