/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <sys/six_abi.h>
#include <sys/six_syscall.h>

#ifdef SIX_STATE_RUNTIME_TEST
#include "state-lifecycle.h"
#endif

static struct six_task_info task_info;
static struct six_handle_info handle_info;
static struct six_task_replace_desc replace_desc;
static struct six_task_clone_desc clone_desc;
static struct six_task_wait_info wait_info;
static struct six_seal_info seal_info;
static struct six_handle task_handle;
static struct six_handle derived_task_handle;
static struct six_handle restricted_image_handle;
static struct six_handle revocable_image_handle;
#ifdef SIX_SXI_RUNTIME_TEST
static struct six_handle sxi_image_handle;
#endif
static struct six_handle seal_handle;
static struct six_handle derived_seal_handle;
static struct six_handle replacement_seal_handle;
static struct six_handle file_handle;
static struct six_handle derived_file_handle;
static struct six_handle state_handle;
static struct six_handle derived_state_handle;
static struct six_file_io_desc file_io;
static struct six_file_info file_info;
static uint8_t file_buffer[16];
static uint8_t state_buffer[16];

#if defined(__amd64__)
static uint32_t
six_call4(uint64_t number, uint64_t arg0, uint64_t arg1, uint64_t arg2,
    uint64_t arg3, uint64_t *result)
{
	register uint64_t rax __asm("rax") = number;
	register uint64_t r10 __asm("r10") = arg3;
	unsigned char carry;

	__asm volatile("syscall\n\tsetc %1"
	    : "+a" (rax), "=qm" (carry), "+r" (r10)
	    : "D" (arg0), "S" (arg1), "d" (arg2)
	    : "rcx", "r8", "r9", "r11", "memory", "cc");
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
six_task_replace(const struct six_handle *image)
{

	return (six_call4(SIX_SYS_six_task_replace,
	    (uint64_t)(uintptr_t)image,
	    (uint64_t)(uintptr_t)&replace_desc, SIX_TASK_REPLACE_DESC_SIZE, 0,
	    0));
}

#ifdef SIX_SXI_RUNTIME_TEST
static uint32_t
six_sxi_image_admit(const char *path, struct six_handle *image)
{

	return (six_call4(SIX_SYS_six_sxi_image_admit,
	    (uint64_t)(uintptr_t)path, (uint64_t)(uintptr_t)image,
	    SIX_HANDLE_SIZE, 0, 0));
}
#endif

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
six_image_seal(const struct six_handle *image, struct six_handle *seal,
    uint32_t size)
{

	return (six_call4(SIX_SYS_six_image_seal,
	    (uint64_t)(uintptr_t)image, (uint64_t)(uintptr_t)seal, size, 0,
	    0));
}

static uint32_t
six_seal_consume(const struct six_handle *seal, uint32_t size)
{

	return (six_call4(SIX_SYS_six_seal_consume,
	    (uint64_t)(uintptr_t)seal, (uint64_t)(uintptr_t)&seal_info, size,
	    0, 0));
}

static uint32_t
six_file_from_seal(const struct six_handle *seal, uint64_t rights,
    struct six_handle *file, uint32_t size)
{

	return (six_call4(SIX_SYS_six_file_from_seal,
	    (uint64_t)(uintptr_t)seal, rights, (uint64_t)(uintptr_t)file,
	    size, 0));
}

static uint32_t
six_file_read(const struct six_handle *file, uint32_t size)
{

	return (six_call4(SIX_SYS_six_file_read,
	    (uint64_t)(uintptr_t)file, (uint64_t)(uintptr_t)&file_io, size,
	    0, 0));
}

static uint32_t
six_state_admit(const char *path, uint64_t rights, struct six_handle *state,
    uint32_t size)
{

	return (six_call4(SIX_SYS_six_state_admit,
	    (uint64_t)(uintptr_t)path, rights, (uint64_t)(uintptr_t)state,
	    size, 0));
}

static uint32_t
six_file_write(const struct six_handle *state, uint32_t size)
{

	return (six_call4(SIX_SYS_six_file_write,
	    (uint64_t)(uintptr_t)state, (uint64_t)(uintptr_t)&file_io, size,
	    0, 0));
}

static uint32_t
six_file_stat(const struct six_handle *file, uint32_t size)
{

	return (six_call4(SIX_SYS_six_file_stat,
	    (uint64_t)(uintptr_t)file, (uint64_t)(uintptr_t)&file_info, size,
	    0, 0));
}

static uint32_t
six_system_poweroff(void)
{

	return (six_call4(SIX_SYS_six_system_poweroff,
	    (uint64_t)(uintptr_t)&task_info.sti_power, 0, 0, 0, 0));
}

static void
six_atom_seal_test(uint64_t principal_id, uint64_t domain_id)
{
	struct six_handle stale_seal;
	uint32_t i;

	if (six_image_seal(&task_info.sti_image, &seal_handle,
	    SIX_HANDLE_SIZE - 1) != SIX_STATUS_INVALID_ARGUMENT ||
	    six_image_seal(&task_info.sti_principal, &seal_handle,
	    SIX_HANDLE_SIZE) != SIX_STATUS_WRONG_OBJECT ||
	    six_handle_derive(&task_info.sti_image, SIX_RIGHT_QUERY,
	    &restricted_image_handle) != 0 ||
	    six_image_seal(&restricted_image_handle, &seal_handle,
	    SIX_HANDLE_SIZE) != SIX_STATUS_RIGHTS_DENIED ||
	    six_handle_close(&restricted_image_handle) != 0 ||
	    six_handle_derive(&task_info.sti_image, SIX_RIGHT_TASK_REPLACE,
	    &restricted_image_handle) != 0 ||
	    six_image_seal(&restricted_image_handle, &seal_handle,
	    SIX_HANDLE_SIZE) != SIX_STATUS_RIGHTS_DENIED ||
	    six_handle_close(&restricted_image_handle) != 0 ||
	    six_image_seal(&task_info.sti_image, &seal_handle,
	    SIX_HANDLE_SIZE) != 0 ||
	    six_handle_query(&seal_handle) != 0 ||
	    handle_info.shi_type != SIX_OBJECT_SEAL ||
	    handle_info.shi_rights != SIX_RIGHTS_SEAL_ALL)
		six_exit(115);
	if (six_seal_consume(&task_info.sti_image, SIX_SEAL_INFO_SIZE) !=
	    SIX_STATUS_WRONG_OBJECT ||
	    six_seal_consume(&seal_handle, SIX_SEAL_INFO_SIZE - 1) !=
	    SIX_STATUS_INVALID_ARGUMENT ||
	    six_seal_consume(&seal_handle, SIX_SEAL_INFO_SIZE) != 0)
		six_exit(116);
	if (seal_info.si_size != SIX_SEAL_INFO_SIZE ||
	    seal_info.si_flags != SIX_SEAL_INFO_VERIEXEC ||
	    seal_info.si_file_size == 0 ||
	    seal_info.si_principal_id != principal_id ||
	    seal_info.si_domain_id != domain_id ||
	    seal_info.si_domain_generation == 0 ||
	    seal_info.si_policy_epoch == 0 ||
	    seal_info.si_digest_size != 32 ||
	    seal_info.si_digest_type[0] != 's' ||
	    seal_info.si_digest_type[1] != 'h' ||
	    seal_info.si_digest_type[2] != 'a' ||
	    seal_info.si_digest_type[3] != '2' ||
	    seal_info.si_digest_type[4] != '5' ||
	    seal_info.si_digest_type[5] != '6' ||
	    seal_info.si_digest_type[6] != '\0' ||
	    seal_info.si_reserved0 != 0 || seal_info.si_reserved[0] != 0 ||
	    seal_info.si_reserved[1] != 0)
		six_exit(117);
	for (i = seal_info.si_digest_size; i < SIX_SEAL_DIGEST_SIZE; i++) {
		if (seal_info.si_digest[i] != 0)
			six_exit(118);
	}
	if (six_handle_derive(&seal_handle, SIX_RIGHT_SEAL_CONSUME,
	    &derived_seal_handle) != 0 ||
	    six_handle_query(&derived_seal_handle) !=
	    SIX_STATUS_RIGHTS_DENIED ||
	    six_handle_derive(&derived_seal_handle, SIX_RIGHT_SEAL_CONSUME,
	    &replacement_seal_handle) != SIX_STATUS_RIGHTS_DENIED ||
	    six_handle_revoke(&derived_seal_handle) !=
	    SIX_STATUS_RIGHTS_DENIED ||
	    six_seal_consume(&derived_seal_handle, SIX_SEAL_INFO_SIZE) != 0 ||
	    six_handle_revoke(&seal_handle) != 0 ||
	    six_seal_consume(&derived_seal_handle, SIX_SEAL_INFO_SIZE) !=
	    SIX_STATUS_REVOKED)
		six_exit(119);
	if (six_handle_close(&derived_seal_handle) != 0 ||
	    six_handle_close(&seal_handle) != 0)
		six_exit(120);
	if (six_handle_derive(&task_info.sti_image, SIX_RIGHT_IMAGE_SEAL |
	    SIX_RIGHT_REVOKE, &revocable_image_handle) != 0 ||
	    six_image_seal(&revocable_image_handle, &seal_handle,
	    SIX_HANDLE_SIZE) != 0 ||
	    six_handle_revoke(&revocable_image_handle) != 0 ||
	    six_seal_consume(&seal_handle, SIX_SEAL_INFO_SIZE) !=
	    SIX_STATUS_REVOKED ||
	    six_handle_close(&seal_handle) != 0 ||
	    six_handle_close(&revocable_image_handle) != 0)
		six_exit(121);
	if (six_image_seal(&task_info.sti_image, &seal_handle,
	    SIX_HANDLE_SIZE) != 0)
		six_exit(122);
	stale_seal = seal_handle;
	if (six_handle_close(&seal_handle) != 0 ||
	    six_image_seal(&task_info.sti_image, &replacement_seal_handle,
	    SIX_HANDLE_SIZE) != 0 ||
	    replacement_seal_handle.sh_slot != stale_seal.sh_slot ||
	    replacement_seal_handle.sh_generation == stale_seal.sh_generation ||
	    six_seal_consume(&stale_seal, SIX_SEAL_INFO_SIZE) !=
	    SIX_STATUS_STALE_HANDLE ||
	    six_seal_consume(&replacement_seal_handle,
	    SIX_SEAL_INFO_SIZE) != 0 ||
	    six_handle_close(&replacement_seal_handle) != 0)
		six_exit(123);
	if (six_image_seal(&task_info.sti_image, &seal_handle,
	    SIX_HANDLE_SIZE) != 0 ||
	    six_file_from_seal(&task_info.sti_image, SIX_RIGHTS_FILE_SEALED,
	    &file_handle, SIX_HANDLE_SIZE) != SIX_STATUS_WRONG_OBJECT ||
	    six_file_from_seal(&seal_handle, SIX_RIGHT_FILE_WRITE,
	    &file_handle, SIX_HANDLE_SIZE) != SIX_STATUS_INVALID_ARGUMENT ||
	    six_file_from_seal(&seal_handle, SIX_RIGHTS_FILE_SEALED,
	    &file_handle, SIX_HANDLE_SIZE - 1) !=
	    SIX_STATUS_INVALID_ARGUMENT ||
	    six_file_from_seal(&seal_handle, SIX_RIGHTS_FILE_SEALED,
	    &file_handle, SIX_HANDLE_SIZE) != 0 ||
	    six_handle_query(&file_handle) != 0 ||
	    handle_info.shi_type != SIX_OBJECT_FILE ||
	    handle_info.shi_rights != SIX_RIGHTS_FILE_SEALED)
		six_exit(124);
	file_io.sfi_size = SIX_FILE_IO_DESC_SIZE;
	file_io.sfi_buffer = (uint64_t)(uintptr_t)file_buffer;
	file_io.sfi_length = sizeof(file_buffer);
	if (six_file_read(&file_handle, SIX_FILE_IO_DESC_SIZE - 1) !=
	    SIX_STATUS_INVALID_ARGUMENT ||
	    six_file_read(&file_handle, SIX_FILE_IO_DESC_SIZE) != 0 ||
	    file_io.sfi_actual != sizeof(file_buffer) ||
	    file_buffer[0] != 0x7f || file_buffer[1] != 'E' ||
	    file_buffer[2] != 'L' || file_buffer[3] != 'F')
		six_exit(125);
	if (six_handle_derive(&file_handle, SIX_RIGHT_FILE_READ,
	    &derived_file_handle) != 0 ||
	    six_handle_query(&derived_file_handle) != SIX_STATUS_RIGHTS_DENIED ||
	    six_handle_revoke(&file_handle) != 0)
		six_exit(126);
	file_io.sfi_actual = 0;
	if (six_file_read(&derived_file_handle, SIX_FILE_IO_DESC_SIZE) !=
	    SIX_STATUS_REVOKED ||
	    six_handle_close(&derived_file_handle) != 0 ||
	    six_handle_close(&file_handle) != 0 ||
	    six_handle_close(&seal_handle) != 0)
		six_exit(127);
}

static void
six_atom_state_test(void)
{
	static const char path[] = "/var/db/six-state-test";
	uint32_t i, status;

	if (six_state_admit(path, SIX_RIGHT_FILE_EXEC, &state_handle,
	    SIX_HANDLE_SIZE) != SIX_STATUS_INVALID_ARGUMENT ||
	    six_state_admit(path, SIX_RIGHTS_FILE_STATE, &state_handle,
	    SIX_HANDLE_SIZE - 1) != SIX_STATUS_INVALID_ARGUMENT)
		six_exit(128);
	status = six_state_admit(path, SIX_RIGHTS_FILE_STATE, &state_handle,
	    SIX_HANDLE_SIZE);
	if (status != 0)
		six_exit(status);
	if (six_handle_query(&state_handle) != 0 ||
	    handle_info.shi_type != SIX_OBJECT_STATE ||
	    handle_info.shi_rights != SIX_RIGHTS_FILE_STATE)
		six_exit(135);
	if (six_file_stat(&state_handle, SIX_FILE_INFO_SIZE - 1) !=
	    SIX_STATUS_INVALID_ARGUMENT ||
	    six_file_stat(&state_handle, SIX_FILE_INFO_SIZE) != 0 ||
	    file_info.sfi_size != SIX_FILE_INFO_SIZE ||
	    file_info.sfi_flags != SIX_FILE_INFO_STATE ||
	    file_info.sfi_class != SIX_FILE_CLASS_STATE ||
	    file_info.sfi_policy_epoch == 0 || file_info.sfi_reserved0 != 0 ||
	    file_info.sfi_reserved != 0)
		six_exit(129);
	for (i = 0; i < sizeof(state_buffer); i++)
		state_buffer[i] = (uint8_t)(0xa0 + i);
	file_io.sfi_size = SIX_FILE_IO_DESC_SIZE;
	file_io.sfi_offset = 0;
	file_io.sfi_buffer = (uint64_t)(uintptr_t)state_buffer;
	file_io.sfi_length = sizeof(state_buffer);
	file_io.sfi_actual = 0;
	if (six_file_write(&task_info.sti_image, SIX_FILE_IO_DESC_SIZE) !=
	    SIX_STATUS_WRONG_OBJECT ||
	    six_file_write(&state_handle, SIX_FILE_IO_DESC_SIZE) != 0 ||
	    file_io.sfi_actual != sizeof(state_buffer))
		six_exit(130);
	for (i = 0; i < sizeof(state_buffer); i++)
		state_buffer[i] = 0;
	file_io.sfi_actual = 0;
	if (six_file_read(&state_handle, SIX_FILE_IO_DESC_SIZE) != 0 ||
	    file_io.sfi_actual != sizeof(state_buffer))
		six_exit(131);
	for (i = 0; i < sizeof(state_buffer); i++) {
		if (state_buffer[i] != (uint8_t)(0xa0 + i))
			six_exit(132);
	}
	if (six_handle_derive(&state_handle, SIX_RIGHT_FILE_READ |
	    SIX_RIGHT_FILE_STAT, &derived_state_handle) != 0 ||
	    six_handle_revoke(&state_handle) != 0)
		six_exit(133);
	file_io.sfi_actual = 0;
	if (six_file_read(&derived_state_handle, SIX_FILE_IO_DESC_SIZE) !=
	    SIX_STATUS_REVOKED || six_file_stat(&derived_state_handle,
	    SIX_FILE_INFO_SIZE) != SIX_STATUS_REVOKED ||
	    six_handle_close(&derived_state_handle) != 0 ||
	    six_handle_close(&state_handle) != 0)
		six_exit(134);
}

static __attribute__((noreturn)) void
six_atom_worker(uint64_t attempt, uint64_t image_id, uint64_t principal_id,
    uint64_t domain_id)
{
	uint64_t role;
#ifdef SIX_SXI_RUNTIME_TEST
	uint32_t status;
#endif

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
#ifdef SIX_SXI_RUNTIME_TEST
	if (attempt == 2) {
		status = six_sxi_image_admit(
		    "/usr/local/share/six-sxi/Manifest.cose",
		    &sxi_image_handle);
		if (status != SIX_STATUS_RIGHTS_DENIED)
			six_exit(150);
		status = six_sxi_image_admit(
		    "/usr/local/libexec/six-sxi-admission", &sxi_image_handle);
		if (status != 0)
			six_exit(status);
		status = six_handle_query(&sxi_image_handle);
		if (status != 0)
			six_exit(154);
		if (handle_info.shi_type != SIX_OBJECT_SXI_IMAGE)
			six_exit(151);
		if (handle_info.shi_rights != SIX_RIGHTS_SXI_IMAGE)
			six_exit(152);
		status = six_handle_derive(&sxi_image_handle, SIX_RIGHT_QUERY,
		    &restricted_image_handle);
		if (status != 0)
			six_exit(155);
		replace_desc.str_size = SIX_TASK_REPLACE_DESC_SIZE;
		replace_desc.str_expected_generation = 1;
		status = six_task_replace(&restricted_image_handle);
		if (status != SIX_STATUS_RIGHTS_DENIED ||
		    six_handle_close(&restricted_image_handle) != 0)
			six_exit(125);
		replace_desc.str_context[0] = 0x5349585358493031ULL;
		replace_desc.str_context[1] = principal_id;
		replace_desc.str_context[2] = domain_id;
		replace_desc.str_context[3] = image_id;
#ifdef SIX_STATE_RUNTIME_TEST
		replace_desc.str_context[4] = SIX_STATE_TEST_CONTEXT;
#endif
		status = six_task_replace(&sxi_image_handle);
		six_exit(status == 0 ? 126 : 127);
	}
#endif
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
#ifndef SIX_SXI_RUNTIME_TEST
	six_atom_seal_test(principal_id, domain_id);
	six_atom_state_test();
#else
	(void)six_atom_seal_test;
	(void)six_atom_state_test;
#endif

	for (attempt = 1; attempt <= 2; attempt++) {
		clone_desc.stc_size = SIX_TASK_CLONE_DESC_SIZE;
		clone_desc.stc_context[0] = SIX_TASK_CONTEXT_ATOM_WORKER;
		clone_desc.stc_context[1] = attempt;
		role = (uint64_t)-1;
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
		    SIX_STATUS_INVALID_ARGUMENT)
			six_exit(140);
#ifdef SIX_STATE_RUNTIME_TEST
		if (attempt == 2) {
			status = six_state_lifecycle_parent(&task_handle);
			if (status != 0)
				six_exit(status);
		}
#endif
		if (six_task_wait(&task_handle, SIX_TASK_WAIT_INFO_SIZE) != 0)
			six_exit(141);
		if (wait_info.swi_size != SIX_TASK_WAIT_INFO_SIZE)
			six_exit(142);
		if (wait_info.swi_flags != 0)
			six_exit(143);
		if (wait_info.swi_reason != SIX_TASK_WAIT_EXITED)
			six_exit(144);
		if (wait_info.swi_status != (attempt == 1 ? 42 : 0))
			six_exit(attempt == 1 ? 145 : wait_info.swi_status);
		if (wait_info.swi_reserved[0] != 0 ||
		    wait_info.swi_reserved[1] != 0)
			six_exit(147);
		if (six_task_wait(&task_handle, SIX_TASK_WAIT_INFO_SIZE) !=
		    SIX_STATUS_STALE_HANDLE)
			six_exit(148);
		if (six_handle_close(&task_handle) != 0)
			six_exit(149);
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
		if (six_task_replace(&task_info.sti_image) != 0)
			six_exit(112);
		six_exit(113);
	}
	if (task_info.sti_generation == 2)
		six_atom_parent();
	six_exit(114);
}
