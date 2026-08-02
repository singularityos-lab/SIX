/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <sys/six_abi.h>
#include <sys/six_syscall.h>

static struct six_handle root_handle;
static struct six_handle child_handle;
static struct six_handle grandchild_handle;
static struct six_handle reused_handle;
static struct six_handle forged_handle;
static struct six_handle wrong_table_handle;
static struct six_handle overflow_handle;
static struct six_handle_info handle_info;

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
#error unsupported SIX native test architecture
#endif

#ifdef SIX_AUTHORITY_LIBRARY
#define	six_exit(status)	return (status)
#else
static __attribute__((noreturn)) void
six_exit(uint32_t status)
{

	(void)six_call4(SIX_SYS_six_task_exit, status, 0, 0, 0);
	for (;;)
		__asm volatile("");
}
#endif

static uint32_t
six_event_create(uint64_t initial, uint64_t rights,
    struct six_handle *handle)
{

	return (six_call4(SIX_SYS_six_event_create, initial, rights,
	    (uint64_t)(uintptr_t)handle, SIX_HANDLE_SIZE));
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
six_handle_restrict(const struct six_handle *handle, uint64_t rights)
{

	return (six_call4(SIX_SYS_six_handle_restrict,
	    (uint64_t)(uintptr_t)handle, rights, 0, 0));
}

static uint32_t
six_handle_revoke(const struct six_handle *handle)
{

	return (six_call4(SIX_SYS_six_handle_revoke,
	    (uint64_t)(uintptr_t)handle, 0, 0, 0));
}

static uint32_t
six_event_signal(const struct six_handle *handle, uint64_t value)
{

	return (six_call4(SIX_SYS_six_event_signal,
	    (uint64_t)(uintptr_t)handle, value, 0, 0));
}

static uint32_t
six_event_take(const struct six_handle *handle, uint64_t value)
{

	return (six_call4(SIX_SYS_six_event_take,
	    (uint64_t)(uintptr_t)handle, value, 0, 0));
}

static uint32_t
six_handle_close(const struct six_handle *handle)
{

	return (six_call4(SIX_SYS_six_handle_close,
	    (uint64_t)(uintptr_t)handle, 0, 0, 0));
}

#ifdef SIX_AUTHORITY_LIBRARY
uint32_t
six_authority_run(void)
#else
__attribute__((noreturn)) void
_start(void)
#endif
{
	const uint64_t child_rights = SIX_RIGHT_QUERY | SIX_RIGHT_REVOKE |
	    SIX_RIGHT_DERIVE | SIX_RIGHT_EVENT_SIGNAL;
	const uint64_t grandchild_rights = SIX_RIGHT_QUERY |
	    SIX_RIGHT_EVENT_SIGNAL;
	const uint64_t restricted_rights = SIX_RIGHT_QUERY | SIX_RIGHT_DERIVE |
	    SIX_RIGHT_REVOKE | SIX_RIGHT_EVENT_WAIT;
	uint64_t child_grant_id, root_grant_id, root_object_id;
	uint32_t status;

	status = six_event_create(0, SIX_RIGHTS_EVENT_ALL, &root_handle);
	if (status != 0)
		six_exit(30);
	if (root_handle.sh_table == 0 || root_handle.sh_generation == 0)
		six_exit(31);
	status = six_handle_query(&root_handle);
	if (status != 0 || handle_info.shi_size != SIX_HANDLE_INFO_SIZE ||
	    handle_info.shi_type != SIX_OBJECT_EVENT ||
	    handle_info.shi_object_id == 0 || handle_info.shi_grant_id == 0 ||
	    handle_info.shi_rights != SIX_RIGHTS_EVENT_ALL ||
	    handle_info.shi_grant_generation != 1 ||
	    handle_info.shi_reserved != 0)
		six_exit(32);
	root_object_id = handle_info.shi_object_id;
	root_grant_id = handle_info.shi_grant_id;

	forged_handle = root_handle;
	forged_handle.sh_generation++;
	if (six_handle_query(&forged_handle) != SIX_STATUS_STALE_HANDLE)
		six_exit(33);
	wrong_table_handle = root_handle;
	wrong_table_handle.sh_table ^= 1;
	if (six_handle_query(&wrong_table_handle) != SIX_STATUS_BAD_HANDLE)
		six_exit(34);
	status = six_handle_derive(&root_handle,
	    SIX_RIGHTS_EVENT_ALL | 0x0000000000000400, &child_handle);
	if (status != SIX_STATUS_RIGHTS_DENIED)
		six_exit(35);
	status = six_handle_derive(&root_handle, child_rights, &child_handle);
	if (status != 0)
		six_exit(36);
	status = six_handle_query(&child_handle);
	if (status != 0 || handle_info.shi_object_id != root_object_id ||
	    handle_info.shi_grant_id == root_grant_id ||
	    handle_info.shi_rights != child_rights ||
	    handle_info.shi_grant_generation != 1)
		six_exit(37);
	child_grant_id = handle_info.shi_grant_id;
	status = six_handle_derive(&child_handle, grandchild_rights,
	    &grandchild_handle);
	if (status != 0)
		six_exit(38);
	status = six_handle_query(&grandchild_handle);
	if (status != 0 || handle_info.shi_object_id != root_object_id ||
	    handle_info.shi_grant_id == root_grant_id ||
	    handle_info.shi_grant_id == child_grant_id ||
	    handle_info.shi_rights != grandchild_rights ||
	    handle_info.shi_grant_generation != 1)
		six_exit(39);
	if (six_event_signal(&child_handle, 1) != 0 ||
	    six_event_signal(&grandchild_handle, 1) != 0 ||
	    six_event_take(&root_handle, 2) != 0 ||
	    six_event_take(&root_handle, 1) != SIX_STATUS_WOULD_BLOCK)
		six_exit(40);
	if (six_handle_revoke(&child_handle) != 0)
		six_exit(41);
	if (six_event_signal(&child_handle, 1) != SIX_STATUS_REVOKED ||
	    six_handle_query(&child_handle) != SIX_STATUS_REVOKED ||
	    six_event_signal(&grandchild_handle, 1) != SIX_STATUS_REVOKED ||
	    six_handle_query(&grandchild_handle) != SIX_STATUS_REVOKED)
		six_exit(42);
	if (six_event_signal(&root_handle, 1) != 0 ||
	    six_event_take(&root_handle, 1) != 0)
		six_exit(43);

	if (six_handle_close(&child_handle) != 0 ||
	    six_handle_close(&grandchild_handle) != 0)
		six_exit(44);
	if (six_event_create(0, SIX_RIGHT_QUERY, &reused_handle) != 0)
		six_exit(45);
	if (reused_handle.sh_slot != child_handle.sh_slot ||
	    reused_handle.sh_generation == child_handle.sh_generation ||
	    six_handle_query(&child_handle) != SIX_STATUS_STALE_HANDLE)
		six_exit(46);
	if (six_handle_restrict(&root_handle, restricted_rights) != 0 ||
	    six_event_signal(&root_handle, 1) != SIX_STATUS_RIGHTS_DENIED ||
	    six_handle_restrict(&root_handle, SIX_RIGHTS_EVENT_ALL) !=
	    SIX_STATUS_RIGHTS_DENIED)
		six_exit(47);

	if (six_event_create((uint64_t)-1, SIX_RIGHT_EVENT_SIGNAL,
	    &overflow_handle) != 0 ||
	    six_event_signal(&overflow_handle, 1) != SIX_STATUS_OVERFLOW)
		six_exit(48);
	if (six_handle_close(&overflow_handle) != 0 ||
	    six_handle_close(&reused_handle) != 0 ||
	    six_handle_close(&root_handle) != 0)
		six_exit(49);
	six_exit(0);
}
