/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * Confined launcher for the Linux-personality deny-set probes.
 *
 * Mirrors tools/six/native-abi/compat-launch.c, but admits a Linux ELF probe
 * and creates a compat ticket bound to SIX_PERSONALITY_LINUX.  When
 * six_compat_launch() replaces this task with the probe image, the probe runs
 * under a SIX shadow credential -- the confined Linux personality -- so its
 * exit code reports whether the deny-set refused the system call under test.
 * The probe path is fixed at build time (PROBE_PATH); build-probes.sh compiles
 * one launcher per probe, exactly as the native compat launcher is built.
 */

#include <sys/six_abi.h>
#include <sys/six_syscall.h>

#ifndef PROBE_PATH
#error "define PROBE_PATH (the Linux probe binary to launch confined)"
#endif

static const char probe_path[] = PROBE_PATH;
static struct six_task_info task_info;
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

__attribute__((noreturn)) void
_start(void)
{
	uint32_t status;

	if (six_call4(SIX_SYS_six_task_query,
	    (uint64_t)(uintptr_t)&task_info, SIX_TASK_INFO_SIZE, 0, 0) != 0)
		six_exit(121);
	if (six_call4(SIX_SYS_six_compat_image_admit,
	    (uint64_t)(uintptr_t)probe_path,
	    (uint64_t)(uintptr_t)&compat_image, SIX_HANDLE_SIZE, 0) != 0)
		six_exit(122);
	ticket_desc.sct_size = SIX_COMPAT_TICKET_DESC_SIZE;
	ticket_desc.sct_expected_generation = task_info.sti_generation;
	ticket_desc.sct_personality = SIX_PERSONALITY_LINUX;
	ticket_desc.sct_authority_profile = SIX_COMPAT_AUTHORITY_PROFILE_MANAGED;
	ticket_desc.sct_confinement_flags = SIX_COMPAT_CONFINEMENT_MANAGED;
	if (six_call4(SIX_SYS_six_compat_ticket_create,
	    (uint64_t)(uintptr_t)&compat_image,
	    (uint64_t)(uintptr_t)&ticket_desc,
	    (uint64_t)(uintptr_t)&compat_ticket,
	    SIX_COMPAT_TICKET_DESC_SIZE) != 0)
		six_exit(123);
	status = six_call4(SIX_SYS_six_compat_launch,
	    (uint64_t)(uintptr_t)&compat_ticket, 0, 0, 0);
	six_exit(status == 0 ? 124 : status);
}
