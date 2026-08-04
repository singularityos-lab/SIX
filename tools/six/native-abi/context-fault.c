/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <sys/signal.h>

#include <six/six.h>

#define	SIX_CONTEXT_FAULT_REQUEST_MAGIC	0x5349585330464c54ULL
#define	SIX_CONTEXT_FAULT_MODE_COUNT	3

static struct six_task_info task_info;
static struct six_handle_info handle_info;
static struct six_task_replace_desc replace_desc;
static struct six_task_clone_desc clone_desc;
static struct six_task_wait_info wait_info;
static struct six_handle task_handle;

static __attribute__((noreturn)) void
six_exit(uint32_t status)
{

	six_task_exit((int)status);
}

static uint32_t
six_identity_query(uint64_t *principal_id, uint64_t *domain_id)
{
	uint32_t status;

	status = six_handle_query(&task_info.sti_principal, &handle_info);
	if (status != 0 || handle_info.shi_type != SIX_OBJECT_PRINCIPAL ||
	    handle_info.shi_rights != SIX_RIGHTS_PRINCIPAL_SELF ||
	    handle_info.shi_object_id == 0)
		return (1);
	*principal_id = handle_info.shi_object_id;
	status = six_handle_query(&task_info.sti_domain, &handle_info);
	if (status != 0 || handle_info.shi_type != SIX_OBJECT_DOMAIN ||
	    handle_info.shi_rights != SIX_RIGHTS_DOMAIN_SELF ||
	    handle_info.shi_object_id == 0)
		return (2);
	*domain_id = handle_info.shi_object_id;
	return (0);
}

static __attribute__((noreturn)) void
six_fault_child(uint64_t mode, uint64_t principal_id, uint64_t domain_id)
{
	uint64_t current_domain, current_principal;
	uint32_t status;

	if (six_task_query(&task_info) != 0 || task_info.sti_generation != 1 ||
	    task_info.sti_context[0] != SIX_CONTEXT_FAULT_REQUEST_MAGIC ||
	    task_info.sti_context[1] != mode ||
	    task_info.sti_context[2] != principal_id ||
	    task_info.sti_context[3] != domain_id ||
	    task_info.sti_context[4] != 1 ||
	    six_identity_query(&current_principal, &current_domain) != 0 ||
	    current_principal != principal_id || current_domain != domain_id)
		six_exit(120 + (uint32_t)mode);
	replace_desc.str_size = SIX_TASK_REPLACE_DESC_SIZE;
	replace_desc.str_expected_generation = 1;
	replace_desc.str_context[0] = SIX_CONTEXT_FAULT_REQUEST_MAGIC;
	replace_desc.str_context[1] = mode;
	replace_desc.str_context[2] = principal_id;
	replace_desc.str_context[3] = domain_id;
	replace_desc.str_context[4] = 1;
	status = six_task_replace(&task_info.sti_image, &replace_desc);
	six_exit(status == 0 ? 124 : 124 + status);
}

static __attribute__((noreturn)) void
six_fault_parent(void)
{
	uint64_t current_domain, current_principal, domain_id, mode;
	uint64_t principal_id, role;

	if (task_info.sti_context[0] != SIX_CONTEXT_FAULT_REQUEST_MAGIC ||
	    task_info.sti_context[1] != 0 ||
	    task_info.sti_context[4] != 1 ||
	    six_identity_query(&principal_id, &domain_id) != 0 ||
	    task_info.sti_context[2] != principal_id ||
	    task_info.sti_context[3] != domain_id)
		six_exit(130);
	for (mode = 1; mode <= SIX_CONTEXT_FAULT_MODE_COUNT; mode++) {
		clone_desc.stc_size = SIX_TASK_CLONE_DESC_SIZE;
		clone_desc.stc_context[0] = SIX_CONTEXT_FAULT_REQUEST_MAGIC;
		clone_desc.stc_context[1] = mode;
		clone_desc.stc_context[2] = principal_id;
		clone_desc.stc_context[3] = domain_id;
		clone_desc.stc_context[4] = 1;
		role = (uint64_t)-1;
		if (six_task_clone(&clone_desc, &task_handle, &role) != 0)
			six_exit(131);
		if (role == SIX_TASK_CLONE_CHILD)
			six_fault_child(mode, principal_id, domain_id);
		if (role != SIX_TASK_CLONE_PARENT ||
		    six_task_wait(&task_handle, &wait_info) != 0 ||
		    wait_info.swi_size != SIX_TASK_WAIT_INFO_SIZE ||
		    wait_info.swi_reason != SIX_TASK_WAIT_SIGNALED ||
		    wait_info.swi_status != SIGABRT ||
		    wait_info.swi_reserved[0] != 0 ||
		    wait_info.swi_reserved[1] != 0 ||
		    six_handle_close(&task_handle) != 0 ||
		    six_task_query(&task_info) != 0 ||
		    task_info.sti_generation != 2 ||
		    six_identity_query(&current_principal,
		    &current_domain) != 0 ||
		    current_principal != principal_id ||
		    current_domain != domain_id)
			six_exit(132 + (uint32_t)mode);
	}
	if (six_system_poweroff(&task_info.sti_power) != 0)
		six_exit(136);
	six_exit(137);
}

__attribute__((noreturn)) void
_start(void)
{
	uint64_t domain_id, principal_id;
	uint32_t status;

	if (six_task_query(&task_info) != 0 ||
	    task_info.sti_size != SIX_TASK_INFO_SIZE)
		six_exit(140);
	if (task_info.sti_generation == 1) {
		if (six_identity_query(&principal_id, &domain_id) != 0)
			six_exit(141);
		replace_desc.str_size = SIX_TASK_REPLACE_DESC_SIZE;
		replace_desc.str_expected_generation = 1;
		replace_desc.str_context[0] = SIX_CONTEXT_FAULT_REQUEST_MAGIC;
		replace_desc.str_context[2] = principal_id;
		replace_desc.str_context[3] = domain_id;
		replace_desc.str_context[4] = 1;
		status = six_task_replace(&task_info.sti_image, &replace_desc);
		six_exit(status == 0 ? 142 : 142 + status);
	}
	if (task_info.sti_generation == 2)
		six_fault_parent();
	six_exit(143);
}
