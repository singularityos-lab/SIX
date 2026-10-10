/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <sys/six_abi.h>
#include <sys/six_syscall.h>

static const char compat_path[] = "/usr/local/libexec/six-compat-target";
static const char native_path[] = "/usr/local/libexec/six-native-root";
static struct six_task_info task_info;
static struct six_handle_info handle_info;
static struct six_compat_ticket_desc ticket_desc;
static struct six_handle compat_image;
static struct six_handle compat_ticket;

#if defined(__amd64__)
static uint32_t
six_call4(uint64_t number, uint64_t arg0, uint64_t arg1, uint64_t arg2,
    uint64_t arg3)
{
	register uint64_t rax __asm("rax") = number;
	register uint64_t r10 __asm("r10") = arg3;
	unsigned char carry;

	__asm volatile("syscall\n\tsetc %1"
	    : "+a" (rax), "=qm" (carry)
	    : "D" (arg0), "S" (arg1), "d" (arg2), "r" (r10)
	    : "rcx", "r11", "memory", "cc");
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
#error unsupported SIX compatibility launch architecture
#endif

static __attribute__((noreturn)) void
six_exit(uint32_t status)
{

	(void)six_call4(SIX_SYS_six_task_exit, status, 0, 0, 0);
	for (;;)
		__asm volatile("");
}

static uint32_t
six_task_query(void)
{

	return (six_call4(SIX_SYS_six_task_query,
	    (uint64_t)(uintptr_t)&task_info, SIX_TASK_INFO_SIZE, 0, 0));
}

static uint32_t
six_compat_image_admit(const char *path, struct six_handle *image,
    uint32_t size)
{

	return (six_call4(SIX_SYS_six_compat_image_admit,
	    (uint64_t)(uintptr_t)path, (uint64_t)(uintptr_t)image, size, 0));
}

static uint32_t
six_handle_query(const struct six_handle *handle)
{

	return (six_call4(SIX_SYS_six_handle_query,
	    (uint64_t)(uintptr_t)handle, (uint64_t)(uintptr_t)&handle_info,
	    SIX_HANDLE_INFO_SIZE, 0));
}

static uint32_t
six_compat_ticket_create(void)
{

	return (six_call4(SIX_SYS_six_compat_ticket_create,
	    (uint64_t)(uintptr_t)&compat_image,
	    (uint64_t)(uintptr_t)&ticket_desc,
	    (uint64_t)(uintptr_t)&compat_ticket,
	    SIX_COMPAT_TICKET_DESC_SIZE));
}

static uint32_t
six_compat_launch(void)
{

	return (six_call4(SIX_SYS_six_compat_launch,
	    (uint64_t)(uintptr_t)&compat_ticket, 0, 0, 0));
}

__attribute__((noreturn)) void
_start(void)
{
	uint32_t status;

	if (six_task_query() != 0 || task_info.sti_generation != 1)
		six_exit(121);
	if (six_compat_image_admit(compat_path, &compat_image,
	    SIX_HANDLE_SIZE - 1) != SIX_STATUS_INVALID_ARGUMENT)
		six_exit(122);
	if (six_compat_image_admit(native_path, &compat_image,
	    SIX_HANDLE_SIZE) != SIX_STATUS_RIGHTS_DENIED)
		six_exit(123);
	if (six_compat_image_admit(compat_path, &compat_image,
	    SIX_HANDLE_SIZE) != 0)
		six_exit(124);
	if (six_handle_query(&compat_image) != 0 ||
	    handle_info.shi_type != SIX_OBJECT_IMAGE ||
	    handle_info.shi_rights != SIX_RIGHTS_COMPAT_IMAGE)
		six_exit(125);
	ticket_desc.sct_size = SIX_COMPAT_TICKET_DESC_SIZE;
	ticket_desc.sct_expected_generation = task_info.sti_generation;
#ifdef SIX_LINUX_COMPAT_TEST
	ticket_desc.sct_personality = SIX_PERSONALITY_LINUX;
#else
	ticket_desc.sct_personality = SIX_PERSONALITY_BSD;
#endif
	ticket_desc.sct_authority_profile =
	    SIX_COMPAT_AUTHORITY_PROFILE_MANAGED;
	ticket_desc.sct_confinement_flags = SIX_COMPAT_CONFINEMENT_MANAGED;
	if (six_compat_ticket_create() != 0)
		six_exit(126);
	if (six_handle_query(&compat_ticket) != 0 ||
	    handle_info.shi_type != SIX_OBJECT_COMPAT_TICKET ||
	    handle_info.shi_rights != SIX_RIGHTS_COMPAT_TICKET_ALL)
		six_exit(127);
	status = six_compat_launch();
	six_exit(status == 0 ? 128 : status);
}
