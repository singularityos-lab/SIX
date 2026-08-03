/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <sys/six_abi.h>
#include <sys/six_syscall.h>

static struct six_task_info task_info;
static struct six_handle_info handle_info;
static struct six_task_replace_desc replace_desc;
static struct six_task_clone_desc clone_desc;
static struct six_task_wait_info wait_info;
static struct six_handle task_handle;
static struct six_handle derived_task_handle;

#if defined(__amd64__)
static uint32_t
six_call4(uint64_t number, uint64_t arg0, uint64_t arg1, uint64_t arg2,
    uint64_t arg3, uint64_t *result)
{
	register uint64_t rax __asm("rax") = number;
	register uint64_t r10 __asm("r10") = arg3;
	unsigned char carry;

	__asm volatile("syscall\n\tsetc %1"
	    : "+a" (rax), "=qm" (carry)
	    : "D" (arg0), "S" (arg1), "d" (arg2), "r" (r10)
	    : "rcx", "r11", "memory", "cc");
	if (carry != 0)
		return ((uint32_t)rax);
	if (result != 0)
		*result = rax;
	return (0);
}
#elif defined(__aarch64__)
static uint32_t
six_call4(uint64_t number, uint64_t arg0, uint64_t arg1, uint64_t arg2,
    uint64_t arg3, uint64_t *result)
{
	register uint64_t x0 __asm("x0") = arg0;
	register uint64_t x1 __asm("x1") = arg1;
	register uint64_t x2 __asm("x2") = arg2;
	register uint64_t x3 __asm("x3") = arg3;
	register uint64_t x8 __asm("x8") = number;
	uint32_t carry;

	__asm volatile("svc #0\n\tcset %w1, cs"
	    : "+r" (x0), "=r" (carry)
	    : "r" (x1), "r" (x2), "r" (x3), "r" (x8)
	    : "memory", "cc");
	if (carry != 0)
		return ((uint32_t)x0);
	if (result != 0)
		*result = x0;
	return (0);
}
#else
#error unsupported SIX native Atom architecture
#endif

static __attribute__((noreturn)) void
six_exit(uint32_t status)
{

	(void)six_call4(SIX_SYS_six_task_exit, status, 0, 0, 0, 0);
	for (;;)
		__asm volatile("");
}

static uint32_t
six_task_query(void)
{

	return (six_call4(SIX_SYS_six_task_query,
	    (uint64_t)(uintptr_t)&task_info, SIX_TASK_INFO_SIZE, 0, 0, 0));
}

static uint32_t
six_handle_query(const struct six_handle *handle)
{

	return (six_call4(SIX_SYS_six_handle_query,
	    (uint64_t)(uintptr_t)handle, (uint64_t)(uintptr_t)&handle_info,
	    SIX_HANDLE_INFO_SIZE, 0, 0));
}

static uint32_t
six_handle_close(const struct six_handle *handle)
{

	return (six_call4(SIX_SYS_six_handle_close,
	    (uint64_t)(uintptr_t)handle, 0, 0, 0, 0));
}

static uint32_t
six_handle_derive(const struct six_handle *handle, uint64_t rights,
    struct six_handle *derived)
{

	return (six_call4(SIX_SYS_six_handle_derive,
	    (uint64_t)(uintptr_t)handle, rights, (uint64_t)(uintptr_t)derived,
	    SIX_HANDLE_SIZE, 0));
}

static uint32_t
six_handle_restrict(const struct six_handle *handle, uint64_t rights)
{

	return (six_call4(SIX_SYS_six_handle_restrict,
	    (uint64_t)(uintptr_t)handle, rights, 0, 0, 0));
}

static uint32_t
six_handle_revoke(const struct six_handle *handle)
{

	return (six_call4(SIX_SYS_six_handle_revoke,
	    (uint64_t)(uintptr_t)handle, 0, 0, 0, 0));
}

static uint32_t
six_task_replace(void)
{

	return (six_call4(SIX_SYS_six_task_replace,
	    (uint64_t)(uintptr_t)&task_info.sti_image,
	    (uint64_t)(uintptr_t)&replace_desc, SIX_TASK_REPLACE_DESC_SIZE, 0,
	    0));
}

static uint32_t
six_task_clone(uint64_t *role)
{

	return (six_call4(SIX_SYS_six_task_clone,
	    (uint64_t)(uintptr_t)&clone_desc,
	    (uint64_t)(uintptr_t)&task_handle, SIX_TASK_CLONE_DESC_SIZE, 0,
	    role));
}

static uint32_t
six_task_wait(const struct six_handle *handle, uint32_t size)
{

	return (six_call4(SIX_SYS_six_task_wait,
	    (uint64_t)(uintptr_t)handle,
	    (uint64_t)(uintptr_t)&wait_info, size, 0, 0));
}

static uint32_t
six_system_poweroff(void)
{

	return (six_call4(SIX_SYS_six_system_poweroff,
	    (uint64_t)(uintptr_t)&task_info.sti_power, 0, 0, 0, 0));
}

static __attribute__((noreturn)) void
six_atom_worker(uint64_t attempt, uint64_t image_id, uint64_t principal_id,
    uint64_t domain_id)
{
	uint64_t role;

	if (six_task_query() != 0 || task_info.sti_generation != 1 ||
	    task_info.sti_context[0] != SIX_TASK_CONTEXT_ATOM_WORKER ||
	    task_info.sti_context[1] != attempt ||
	    task_info.sti_power.sh_table != 0 ||
	    task_info.sti_power.sh_slot != 0 ||
	    task_info.sti_power.sh_generation != 0)
		six_exit(101);
	if (six_handle_query(&task_info.sti_image) != 0 ||
	    handle_info.shi_type != SIX_OBJECT_IMAGE ||
	    handle_info.shi_rights != SIX_RIGHTS_IMAGE_ALL ||
	    handle_info.shi_object_id != image_id ||
	    six_handle_query(&task_info.sti_principal) != 0 ||
	    handle_info.shi_type != SIX_OBJECT_PRINCIPAL ||
	    handle_info.shi_rights != SIX_RIGHTS_PRINCIPAL_SELF ||
	    handle_info.shi_object_id != principal_id ||
	    six_handle_query(&task_info.sti_domain) != 0 ||
	    handle_info.shi_type != SIX_OBJECT_DOMAIN ||
	    handle_info.shi_rights != SIX_RIGHTS_DOMAIN_SELF ||
	    handle_info.shi_object_id != domain_id ||
	    six_handle_query(&task_info.sti_power) != SIX_STATUS_BAD_HANDLE ||
	    six_handle_query(&task_handle) != SIX_STATUS_BAD_HANDLE)
		six_exit(102);
	clone_desc.stc_size = SIX_TASK_CLONE_DESC_SIZE;
	if (six_task_clone(&role) != SIX_STATUS_RIGHTS_DENIED)
		six_exit(103);
	six_exit(attempt == 1 ? 42 : 0);
}

static __attribute__((noreturn)) void
six_atom_parent(void)
{
	uint64_t attempt, domain_id, image_id, principal_id, role;
	uint32_t status;

	if (task_info.sti_context[0] != SIX_TASK_CONTEXT_ATOM_MAGIC ||
	    task_info.sti_context[1] != SIX_TASK_CONTEXT_ATOM_SERVICES ||
	    task_info.sti_context[2] != SIX_TASK_CONTEXT_ATOM_RESTARTS)
		six_exit(104);
	if (six_handle_query(&task_info.sti_image) != 0 ||
	    handle_info.shi_type != SIX_OBJECT_IMAGE ||
	    handle_info.shi_rights != SIX_RIGHTS_IMAGE_ALL)
		six_exit(104);
	image_id = handle_info.shi_object_id;
	if (six_handle_query(&task_info.sti_principal) != 0 ||
	    handle_info.shi_type != SIX_OBJECT_PRINCIPAL ||
	    handle_info.shi_rights != SIX_RIGHTS_PRINCIPAL_SELF)
		six_exit(104);
	principal_id = handle_info.shi_object_id;
	if (six_handle_query(&task_info.sti_domain) != 0 ||
	    handle_info.shi_type != SIX_OBJECT_DOMAIN ||
	    handle_info.shi_rights != SIX_RIGHTS_DOMAIN_SELF)
		six_exit(104);
	domain_id = handle_info.shi_object_id;
	if (six_handle_query(&task_info.sti_power) != 0 ||
	    handle_info.shi_type != SIX_OBJECT_POWER ||
	    handle_info.shi_rights != SIX_RIGHTS_POWER_ALL)
		six_exit(104);

	for (attempt = 1; attempt <= 2; attempt++) {
		clone_desc.stc_size = SIX_TASK_CLONE_DESC_SIZE;
		clone_desc.stc_context[0] = SIX_TASK_CONTEXT_ATOM_WORKER;
		clone_desc.stc_context[1] = attempt;
		status = six_task_clone(&role);
		if (status != 0)
			six_exit(105);
		if (role == SIX_TASK_CLONE_CHILD)
			six_atom_worker(attempt, image_id, principal_id, domain_id);
		if (role != SIX_TASK_CLONE_PARENT ||
		    six_handle_query(&task_handle) != 0 ||
		    handle_info.shi_type != SIX_OBJECT_TASK ||
		    handle_info.shi_rights != SIX_RIGHTS_TASK_ALL)
			six_exit(106);
		if (six_handle_derive(&task_handle, SIX_RIGHT_QUERY |
		    SIX_RIGHT_REVOKE | SIX_RIGHT_TASK_WAIT,
		    &derived_task_handle) != 0 ||
		    six_handle_restrict(&derived_task_handle,
		    SIX_RIGHT_REVOKE | SIX_RIGHT_TASK_WAIT) != 0 ||
		    six_handle_query(&derived_task_handle) !=
		    SIX_STATUS_RIGHTS_DENIED ||
		    six_handle_revoke(&derived_task_handle) != 0 ||
		    six_task_wait(&derived_task_handle,
		    SIX_TASK_WAIT_INFO_SIZE) != SIX_STATUS_REVOKED ||
		    six_handle_close(&derived_task_handle) != 0)
			six_exit(107);
		if (six_task_wait(&task_handle, SIX_TASK_WAIT_INFO_SIZE - 1) !=
		    SIX_STATUS_INVALID_ARGUMENT ||
		    six_task_wait(&task_handle, SIX_TASK_WAIT_INFO_SIZE) != 0 ||
		    wait_info.swi_size != SIX_TASK_WAIT_INFO_SIZE ||
		    wait_info.swi_flags != 0 ||
		    wait_info.swi_reason != SIX_TASK_WAIT_EXITED ||
		    wait_info.swi_status != (attempt == 1 ? 42 : 0) ||
		    wait_info.swi_reserved[0] != 0 ||
		    wait_info.swi_reserved[1] != 0 ||
		    six_task_wait(&task_handle, SIX_TASK_WAIT_INFO_SIZE) !=
		    SIX_STATUS_STALE_HANDLE ||
		    six_handle_close(&task_handle) != 0)
			six_exit(108);
	}
	if (six_system_poweroff() != 0)
		six_exit(109);
	six_exit(110);
}

__attribute__((noreturn)) void
_start(void)
{

	if (six_task_query() != 0 || task_info.sti_size != SIX_TASK_INFO_SIZE)
		six_exit(111);
	if (task_info.sti_generation == 1) {
		replace_desc.str_size = SIX_TASK_REPLACE_DESC_SIZE;
		replace_desc.str_expected_generation = 1;
		replace_desc.str_context[0] = SIX_TASK_CONTEXT_ATOM_MAGIC;
		replace_desc.str_context[1] = SIX_TASK_CONTEXT_ATOM_SERVICES;
		replace_desc.str_context[2] = SIX_TASK_CONTEXT_ATOM_RESTARTS;
		if (six_task_replace() != 0)
			six_exit(112);
		six_exit(113);
	}
	if (task_info.sti_generation == 2)
		six_atom_parent();
	six_exit(114);
}
