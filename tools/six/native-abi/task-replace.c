/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <sys/six_abi.h>
#include <sys/six_syscall.h>

static struct six_task_info task_info;
static struct six_handle_info handle_info;
static struct six_task_replace_desc replace_desc;
static struct six_handle event_handle;
static struct six_handle restricted_image;
static struct six_handle restricted_power;
static struct six_handle forged_power;

#ifdef SIX_NATIVE_ROOT_TEST
uint32_t six_authority_run(void);
#endif

#if defined(__amd64__)
static uint32_t
six_call4(uint64_t number, uint64_t arg0, uint64_t arg1, uint64_t arg2,
    uint64_t arg3)
{
	register uint64_t rax __asm("rax") = number;
	register uint64_t r10 __asm("r10") = arg3;
	unsigned char carry;

	__asm volatile("syscall\n\tsetc %1"
	    : "+a" (rax), "=qm" (carry), "+r" (r10)
	    : "D" (arg0), "S" (arg1), "d" (arg2)
	    : "rcx", "r8", "r9", "r11", "memory", "cc");
	return (carry != 0 ? (uint32_t)rax : 0);
}
#elif defined(__aarch64__)
static uint32_t
six_call4(uint64_t number, uint64_t arg0, uint64_t arg1, uint64_t arg2,
    uint64_t arg3)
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
	return (carry != 0 ? (uint32_t)x0 : 0);
}
#else
#error unsupported SIX native test architecture
#endif

static __attribute__((noreturn)) void
six_exit(uint32_t status)
{

	(void)six_call4(SIX_SYS_six_task_exit, status, 0, 0, 0);
	for (;;)
		__asm volatile("");
}

static uint32_t
six_task_query(uint32_t size)
{

	return (six_call4(SIX_SYS_six_task_query,
	    (uint64_t)(uintptr_t)&task_info, size, 0, 0));
}

static uint32_t
six_task_replace(const struct six_handle *image,
    const struct six_task_replace_desc *desc, uint32_t size)
{

	return (six_call4(SIX_SYS_six_task_replace,
	    (uint64_t)(uintptr_t)image, (uint64_t)(uintptr_t)desc, size, 0));
}

static uint32_t
six_handle_query(const struct six_handle *handle)
{

	return (six_call4(SIX_SYS_six_handle_query,
	    (uint64_t)(uintptr_t)handle, (uint64_t)(uintptr_t)&handle_info,
	    SIX_HANDLE_INFO_SIZE, 0));
}

static uint32_t
six_handle_derive(const struct six_handle *handle, uint64_t rights,
    struct six_handle *derived)
{

	return (six_call4(SIX_SYS_six_handle_derive,
	    (uint64_t)(uintptr_t)handle, rights, (uint64_t)(uintptr_t)derived,
	    SIX_HANDLE_SIZE));
}

static uint32_t
six_event_create(struct six_handle *handle)
{

	return (six_call4(SIX_SYS_six_event_create, 0, SIX_RIGHTS_EVENT_ALL,
	    (uint64_t)(uintptr_t)handle, SIX_HANDLE_SIZE));
}

static uint32_t
six_handle_close(const struct six_handle *handle)
{

	return (six_call4(SIX_SYS_six_handle_close,
	    (uint64_t)(uintptr_t)handle, 0, 0, 0));
}

static uint32_t
six_handle_restrict(const struct six_handle *handle, uint64_t rights)
{

	return (six_call4(SIX_SYS_six_handle_restrict,
	    (uint64_t)(uintptr_t)handle, rights, 0, 0));
}

#ifdef SIX_NATIVE_ROOT_POWER_REVOKE
static uint32_t
six_handle_revoke(const struct six_handle *handle)
{

	return (six_call4(SIX_SYS_six_handle_revoke,
	    (uint64_t)(uintptr_t)handle, 0, 0, 0));
}
#endif

static uint32_t
six_system_poweroff(const struct six_handle *power)
{

	return (six_call4(SIX_SYS_six_system_poweroff,
	    (uint64_t)(uintptr_t)power, 0, 0, 0));
}

static uint64_t
six_handle_word(const struct six_handle *handle)
{

	return (((uint64_t)handle->sh_generation << 32) | handle->sh_slot);
}

static struct six_handle
six_handle_from_words(uint64_t table, uint64_t slot_generation)
{
	struct six_handle handle;

	handle.sh_table = table;
	handle.sh_slot = (uint32_t)slot_generation;
	handle.sh_generation = (uint32_t)(slot_generation >> 32);
	return (handle);
}

static __attribute__((noreturn)) void
six_replace_first_generation(void)
{
	struct six_handle image;
	uint64_t domain_id, power_id, principal_id;
	uint32_t status;

	image = task_info.sti_image;
	if (task_info.sti_flags !=
	    SIX_TASK_FLAG_SHADOW_NO_LEGACY_PRIVILEGE ||
	    task_info.sti_context[0] != 0 || task_info.sti_context[1] != 0 ||
	    task_info.sti_context[2] != 0 || task_info.sti_context[3] != 0 ||
	    task_info.sti_context[4] != 0)
		six_exit(61);
	status = six_handle_query(&image);
	if (status != 0 || handle_info.shi_type != SIX_OBJECT_IMAGE ||
	    handle_info.shi_rights != SIX_RIGHTS_IMAGE_ALL)
		six_exit(62);
	if (six_event_create(&event_handle) != 0)
		six_exit(63);
	status = six_handle_query(&task_info.sti_principal);
	if (status != 0 || handle_info.shi_type != SIX_OBJECT_PRINCIPAL ||
	    handle_info.shi_rights != SIX_RIGHTS_PRINCIPAL_SELF ||
	    handle_info.shi_object_id == 0)
		six_exit(78);
	principal_id = handle_info.shi_object_id;
	status = six_handle_query(&task_info.sti_domain);
	if (status != 0 || handle_info.shi_type != SIX_OBJECT_DOMAIN ||
	    handle_info.shi_rights != SIX_RIGHTS_DOMAIN_SELF ||
	    handle_info.shi_object_id == 0)
		six_exit(79);
	domain_id = handle_info.shi_object_id;
	status = six_handle_query(&task_info.sti_power);
	if (status != 0 || handle_info.shi_type != SIX_OBJECT_POWER ||
	    handle_info.shi_rights != SIX_RIGHTS_POWER_ALL ||
	    handle_info.shi_object_id == 0)
		six_exit(84);
	power_id = handle_info.shi_object_id;
	if (task_info.sti_principal.sh_table != image.sh_table ||
	    task_info.sti_domain.sh_table != image.sh_table ||
	    task_info.sti_power.sh_table != image.sh_table)
		six_exit(80);
	forged_power = task_info.sti_power;
	forged_power.sh_generation++;
	if (six_system_poweroff(&forged_power) != SIX_STATUS_STALE_HANDLE ||
	    six_system_poweroff(&image) != SIX_STATUS_WRONG_OBJECT ||
	    six_handle_derive(&task_info.sti_power,
	    SIX_RIGHT_QUERY | SIX_RIGHT_DERIVE, &restricted_power) != 0 ||
	    six_handle_restrict(&restricted_power, SIX_RIGHT_QUERY) != 0 ||
	    six_system_poweroff(&restricted_power) != SIX_STATUS_RIGHTS_DENIED ||
	    six_handle_close(&restricted_power) != 0 ||
	    six_system_poweroff(&restricted_power) != SIX_STATUS_STALE_HANDLE)
		six_exit(85);

	replace_desc.str_size = SIX_TASK_REPLACE_DESC_SIZE;
	replace_desc.str_expected_generation = 1;
	if (six_task_replace(&image, &replace_desc,
	    SIX_TASK_REPLACE_DESC_SIZE - 1) != SIX_STATUS_INVALID_ARGUMENT)
		six_exit(64);
	replace_desc.str_size--;
	if (six_task_replace(&image, &replace_desc,
	    SIX_TASK_REPLACE_DESC_SIZE) != SIX_STATUS_INVALID_ARGUMENT)
		six_exit(65);
	replace_desc.str_size++;
	/* bit 0 is now the valid SXI_LAUNCH flag; an unknown bit must be rejected */
	replace_desc.str_flags = 2;
	if (six_task_replace(&image, &replace_desc,
	    SIX_TASK_REPLACE_DESC_SIZE) != SIX_STATUS_INVALID_ARGUMENT)
		six_exit(66);
	replace_desc.str_flags = 0;
	replace_desc.str_reserved[0] = 1;
	if (six_task_replace(&image, &replace_desc,
	    SIX_TASK_REPLACE_DESC_SIZE) != SIX_STATUS_INVALID_ARGUMENT)
		six_exit(67);
	replace_desc.str_reserved[0] = 0;
	replace_desc.str_expected_generation = 2;
	if (six_task_replace(&image, &replace_desc,
	    SIX_TASK_REPLACE_DESC_SIZE) != SIX_STATUS_STALE_HANDLE)
		six_exit(68);
	replace_desc.str_expected_generation = 1;
	if (six_task_replace(&event_handle, &replace_desc,
	    SIX_TASK_REPLACE_DESC_SIZE) != SIX_STATUS_WRONG_OBJECT)
		six_exit(69);
	if (six_handle_derive(&image, SIX_RIGHT_QUERY, &restricted_image) != 0 ||
	    six_task_replace(&restricted_image, &replace_desc,
	    SIX_TASK_REPLACE_DESC_SIZE) != SIX_STATUS_RIGHTS_DENIED)
		six_exit(70);

#if defined(SIX_NATIVE_ROOT_POWER_RESTRICT)
	if (six_handle_restrict(&task_info.sti_power, SIX_RIGHT_QUERY) != 0)
		six_exit(89);
#elif defined(SIX_NATIVE_ROOT_POWER_REVOKE)
	if (six_handle_revoke(&task_info.sti_power) != 0)
		six_exit(90);
#elif defined(SIX_NATIVE_ROOT_POWER_CLOSE)
	if (six_handle_close(&task_info.sti_power) != 0)
		six_exit(91);
#endif

	replace_desc.str_context[0] = event_handle.sh_table;
	replace_desc.str_context[1] = six_handle_word(&event_handle);
	replace_desc.str_context[2] = principal_id;
	replace_desc.str_context[3] = domain_id;
	replace_desc.str_context[4] = power_id;
	status = six_task_replace(&image, &replace_desc,
	    SIX_TASK_REPLACE_DESC_SIZE);
	six_exit(status == 0 ? 71 : 72);
}

static __attribute__((noreturn)) void
six_verify_second_generation(void)
{
	struct six_handle old_event;
	uint64_t old_table;

	old_event = six_handle_from_words(task_info.sti_context[0],
	    task_info.sti_context[1]);
	old_table = old_event.sh_table;
	if (old_table == 0 || old_event.sh_generation == 0)
		six_exit(73);
	if (six_handle_query(&old_event) != SIX_STATUS_BAD_HANDLE)
		six_exit(74);
	if (task_info.sti_flags !=
	    SIX_TASK_FLAG_SHADOW_NO_LEGACY_PRIVILEGE ||
	    task_info.sti_image.sh_table == old_table ||
	    task_info.sti_image.sh_generation == 0 ||
	    six_handle_query(&task_info.sti_image) != 0 ||
	    handle_info.shi_type != SIX_OBJECT_IMAGE ||
	    handle_info.shi_rights != SIX_RIGHTS_IMAGE_ALL)
		six_exit(75);
	if (six_handle_query(&task_info.sti_principal) != 0 ||
	    handle_info.shi_type != SIX_OBJECT_PRINCIPAL ||
	    handle_info.shi_rights != SIX_RIGHTS_PRINCIPAL_SELF ||
	    handle_info.shi_object_id != task_info.sti_context[2])
		six_exit(81);
	if (six_handle_query(&task_info.sti_domain) != 0 ||
	    handle_info.shi_type != SIX_OBJECT_DOMAIN ||
	    handle_info.shi_rights != SIX_RIGHTS_DOMAIN_SELF ||
	    handle_info.shi_object_id != task_info.sti_context[3])
		six_exit(82);
	if (task_info.sti_principal.sh_table != task_info.sti_image.sh_table ||
	    task_info.sti_domain.sh_table != task_info.sti_image.sh_table)
		six_exit(83);
#if defined(SIX_NATIVE_ROOT_POWER_RESTRICT)
	if (six_handle_query(&task_info.sti_power) != 0 ||
	    handle_info.shi_type != SIX_OBJECT_POWER ||
	    handle_info.shi_rights != SIX_RIGHT_QUERY ||
	    handle_info.shi_object_id != task_info.sti_context[4] ||
	    task_info.sti_power.sh_table != task_info.sti_image.sh_table ||
	    six_system_poweroff(&task_info.sti_power) !=
	    SIX_STATUS_RIGHTS_DENIED)
		six_exit(92);
	six_exit(89);
#elif defined(SIX_NATIVE_ROOT_POWER_REVOKE)
	if (task_info.sti_power.sh_table != task_info.sti_image.sh_table ||
	    six_handle_query(&task_info.sti_power) != SIX_STATUS_REVOKED ||
	    six_system_poweroff(&task_info.sti_power) != SIX_STATUS_REVOKED)
		six_exit(93);
	six_exit(90);
#elif defined(SIX_NATIVE_ROOT_POWER_CLOSE)
	if (task_info.sti_power.sh_table != 0 ||
	    task_info.sti_power.sh_slot != 0 ||
	    task_info.sti_power.sh_generation != 0 ||
	    six_system_poweroff(&task_info.sti_power) != SIX_STATUS_BAD_HANDLE)
		six_exit(94);
	six_exit(91);
#else
	if (six_handle_query(&task_info.sti_power) != 0 ||
	    handle_info.shi_type != SIX_OBJECT_POWER ||
	    handle_info.shi_rights != SIX_RIGHTS_POWER_ALL ||
	    handle_info.shi_object_id != task_info.sti_context[4])
		six_exit(86);
	if (task_info.sti_power.sh_table != task_info.sti_image.sh_table)
		six_exit(83);
	if (six_system_poweroff(&task_info.sti_power) != 0)
		six_exit(87);
	six_exit(88);
#endif
}

__attribute__((noreturn)) void
_start(void)
{

	if (six_task_query(SIX_TASK_INFO_SIZE - 1) !=
	    SIX_STATUS_INVALID_ARGUMENT)
		six_exit(60);
	if (six_task_query(SIX_TASK_INFO_SIZE) != 0 ||
	    task_info.sti_size != SIX_TASK_INFO_SIZE)
		six_exit(76);
	if (task_info.sti_generation == 1) {
#ifdef SIX_NATIVE_ROOT_TEST
		uint32_t status;

		status = six_authority_run();
		if (status != 0)
			six_exit(status);
#endif
		six_replace_first_generation();
	}
	if (task_info.sti_generation == 2)
		six_verify_second_generation();
	six_exit(77);
}
