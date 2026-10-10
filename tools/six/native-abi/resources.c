/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <stdbool.h>

#include <six/six.h>
#include <sys/six_syscall.h>

#include "../native-sdk/libsix_internal.h"

static struct six_task_info task;

static uint32_t
five_arg_wrappers(void)
{
	struct six_handle invalid = { 0 };
	struct six_state_freeze_desc freeze = { 0 };
	struct six_state_activate_desc activate = { 0 };
	struct six_state_receipt receipt;
	struct six_network_scope_info scope;
	struct six_abi_info abi;
	uint64_t result;

	result = (uint64_t)-1;
	if (__six_syscall5(SIX_SYS_six_abi_query, (uint64_t)(uintptr_t)&abi,
	    sizeof(abi), 0, 0, 11, &result) != 0 || result != 0 ||
	    abi.sai_size != SIX_ABI_INFO_SIZE || abi.sai_epoch != SIX_ABI_EPOCH)
		return (151);
	/* BAD_HANDLE proves each fifth size argument passed the entry gate. */
	if (six_broker_network_scope(&invalid, 0, 0, &scope) !=
	    SIX_STATUS_BAD_HANDLE || six_state_freeze(&invalid, &freeze,
	    &receipt) != SIX_STATUS_BAD_HANDLE ||
	    six_state_activate(&invalid, &activate, &receipt) !=
	    SIX_STATUS_BAD_HANDLE)
		return (152);
	return (0);
}

static uint32_t
clock_timer_random(void)
{
	struct six_handle clock, random, timer, restricted, cancel;
	struct six_clock_info first, last;
	struct six_timer_arm_desc arm = { .sta_size = SIX_TIMER_ARM_DESC_SIZE };
	struct six_timer_info timer_info;
	struct six_wait_entry entries[2] = { 0 };
	struct six_wait_result result;
	uint8_t bytes[32], other[32];
	uint32_t i;
	bool different;

	if (six_clock_create(0, SIX_RIGHTS_CLOCK, &clock) !=
	    SIX_STATUS_INVALID_ARGUMENT ||
	    six_clock_create(SIX_CLOCK_MONOTONIC, SIX_RIGHTS_CLOCK, &clock) != 0 ||
	    six_clock_read(&clock, &first) != 0 ||
	    first.sci_size != SIX_CLOCK_INFO_SIZE ||
	    first.sci_kind != SIX_CLOCK_MONOTONIC ||
	    first.sci_seconds < 0 || first.sci_nanoseconds >= 1000000000 ||
	    first.sci_reserved != 0)
		return (101);
	if (six_handle_derive(&clock, SIX_RIGHT_QUERY, &restricted) != 0 ||
	    six_clock_read(&restricted, &last) != SIX_STATUS_RIGHTS_DENIED ||
	    six_handle_close(&restricted) != 0)
		return (102);
	if (six_random_create(SIX_RIGHTS_RANDOM, &random) != 0 ||
	    six_random_read(&random, bytes, 0) != SIX_STATUS_INVALID_ARGUMENT ||
	    six_random_read(&random, bytes, SIX_RANDOM_SIZE_MAX + 1) !=
	    SIX_STATUS_INVALID_ARGUMENT ||
	    six_random_read(&random, bytes, sizeof(bytes)) != 0 ||
	    six_random_read(&random, other, sizeof(other)) != 0)
		return (103);
	different = false;
	for (i = 0; i < sizeof(bytes); i++)
		different |= bytes[i] != other[i];
	if (!different ||
	    six_handle_derive(&random, SIX_RIGHT_QUERY, &restricted) != 0 ||
	    six_random_read(&restricted, bytes, sizeof(bytes)) !=
	    SIX_STATUS_RIGHTS_DENIED || six_handle_close(&restricted) != 0)
		return (104);
	if (six_timer_create(&clock, SIX_RIGHTS_TIMER, &timer) != 0 ||
	    six_timer_take(&timer, &timer_info) != SIX_STATUS_WOULD_BLOCK)
		return (105);
	arm.sta_reserved = 1;
	if (six_timer_arm(&timer, &arm) != SIX_STATUS_INVALID_ARGUMENT)
		return (106);
	arm.sta_reserved = 0;
	arm.sta_deadline_ns = 5000000;
	if (six_timer_arm(&timer, &arm) != 0)
		return (107);
	entries[0].swe_handle = timer;
	entries[0].swe_tag = 17;
	if (six_wait_many(entries, 1, 0, &result) != 0 ||
	    result.swr_index != 0 || result.swr_tag != 17 ||
	    result.swr_value != 1 || result.swr_reserved != 0 ||
	    six_timer_take(&timer, &timer_info) != 0 ||
	    timer_info.sti_size != SIX_TIMER_INFO_SIZE ||
	    timer_info.sti_expirations != 1 ||
	    timer_info.sti_flags != SIX_TIMER_INFO_DISARMED ||
	    six_timer_take(&timer, &timer_info) != SIX_STATUS_WOULD_BLOCK)
		return (108);
	arm.sta_flags = SIX_TIMER_ABSOLUTE;
	arm.sta_deadline_ns = 0;
	if (six_timer_arm(&timer, &arm) != 0 ||
	    six_wait_many(entries, 1, 0, &result) != 0 ||
	    result.swr_value != 1 || six_timer_take(&timer, &timer_info) != 0)
		return (109);
	if (six_event_create(1, SIX_RIGHTS_EVENT_ALL, &cancel) != 0 ||
	    six_wait_many(entries, 1, &cancel, &result) != SIX_STATUS_INTERRUPTED ||
	    six_wait_many(entries, 0, 0, &result) != SIX_STATUS_INVALID_ARGUMENT ||
	    six_handle_close(&cancel) != 0)
		return (110);
	if (six_clock_read(&clock, &last) != 0 ||
	    last.sci_seconds < first.sci_seconds ||
	    (last.sci_seconds == first.sci_seconds &&
	    last.sci_nanoseconds < first.sci_nanoseconds) ||
	    six_handle_revoke(&clock) != 0 ||
	    six_timer_arm(&timer, &arm) != SIX_STATUS_REVOKED ||
	    six_clock_read(&clock, &last) != SIX_STATUS_REVOKED ||
	    six_handle_close(&timer) != 0 || six_handle_close(&clock) != 0 ||
	    six_handle_close(&random) != 0)
		return (111);
	return (0);
}

static uint32_t
channels(void)
{
	struct six_channel_desc desc = {
		.scd_size = SIX_CHANNEL_DESC_SIZE,
		.scd_messages = 1,
		.scd_bytes = 16,
	};
	struct six_channel_pair pair;
	struct six_channel_info info;
	struct six_channel_handle_desc attached = {
		.sch_size = SIX_CHANNEL_HANDLE_DESC_SIZE,
		.sch_rights = SIX_RIGHT_QUERY | SIX_RIGHT_EVENT_WAIT,
		.sch_tag = 23,
	};
	struct six_channel_handle_info received;
	struct six_handle event;
	struct six_handle_info original, imported;
	struct six_wait_entry entry = { 0 };
	struct six_wait_result result;
	uint8_t bytes[16];

	if (six_channel_create(&desc, &pair) != 0 ||
	    six_channel_receive(&pair.scp_receive, bytes, sizeof(bytes),
	    &info) != SIX_STATUS_WOULD_BLOCK ||
	    six_channel_send(&pair.scp_send, "abc", 3, 19) != 0 ||
	    six_channel_send(&pair.scp_send, "def", 3, 20) !=
	    SIX_STATUS_WOULD_BLOCK)
		return (121);
	entry.swe_handle = pair.scp_receive;
	entry.swe_tag = 29;
	if (six_wait_many(&entry, 1, 0, &result) != 0 ||
	    result.swr_index != 0 || result.swr_value == 0 ||
	    result.swr_tag != 29 ||
	    six_channel_receive(&pair.scp_receive, bytes, sizeof(bytes), &info) != 0 ||
	    info.sci_size != SIX_CHANNEL_INFO_SIZE || info.sci_data_size != 3 ||
	    info.sci_tag != 19 || bytes[0] != 'a' || bytes[1] != 'b' ||
	    bytes[2] != 'c')
		return (122);
	if (six_event_create(1, SIX_RIGHTS_EVENT_ALL, &event) != 0 ||
	    six_handle_query(&event, &original) != 0)
		return (123);
	attached.sch_handle = event;
	if (six_channel_send_handle(&pair.scp_send, &attached, "x", 1) != 0 ||
	    six_channel_receive_handle(&pair.scp_receive, bytes, sizeof(bytes),
	    &received) != 0 || received.sch_size != SIX_CHANNEL_HANDLE_INFO_SIZE ||
	    received.sch_flags != SIX_CHANNEL_INFO_HANDLE ||
	    received.sch_data_size != 1 || received.sch_tag != 23 ||
	    received.sch_reserved != 0 || bytes[0] != 'x' ||
	    six_handle_query(&received.sch_handle, &imported) != 0 ||
	    imported.shi_object_id != original.shi_object_id ||
	    imported.shi_rights != attached.sch_rights ||
	    six_event_signal(&received.sch_handle, 1) != SIX_STATUS_RIGHTS_DENIED ||
	    six_event_take(&received.sch_handle, 1) != 0)
		return (124);
	if (six_handle_revoke(&event) != 0 ||
	    six_event_take(&received.sch_handle, 1) != SIX_STATUS_REVOKED ||
	    six_handle_close(&received.sch_handle) != 0 ||
	    six_handle_close(&event) != 0 ||
	    six_handle_revoke(&pair.scp_send) != 0 ||
	    six_channel_send(&pair.scp_send, bytes, 1, 0) != SIX_STATUS_REVOKED ||
	    six_handle_close(&pair.scp_send) != 0 ||
	    six_handle_close(&pair.scp_receive) != 0)
		return (125);
	return (0);
}

static __attribute__((noreturn)) void
thread_entry(void *arg)
{

	six_thread_exit((uint64_t)(uintptr_t)arg);
}

static uint32_t
memory_threads(void)
{
	struct six_memory_create_desc create = {
		.smc_size = SIX_MEMORY_CREATE_DESC_SIZE,
		.smc_length = 16384,
		.smc_rights = SIX_RIGHTS_MEMORY,
	};
	struct six_memory_map_desc map = {
		.smm_size = SIX_MEMORY_MAP_DESC_SIZE,
		.smm_length = 16384,
		.smm_protection = SIX_MEMORY_PROT_READ | SIX_MEMORY_PROT_WRITE,
	};
	struct six_memory_range_desc range = {
		.smr_size = SIX_MEMORY_RANGE_DESC_SIZE,
		.smr_length = 16384,
	};
	struct six_thread_create_desc start = {
		.stc_size = SIX_THREAD_CREATE_DESC_SIZE,
		.stc_entry = (uint64_t)(uintptr_t)thread_entry,
		.stc_argument = 37,
		.stc_stack_length = 16384,
		.stc_tcb_length = 4096,
	};
	struct six_handle memory, tcb, thread, restricted;
	struct six_thread_info info;
	uint64_t address, tcb_address, rejected;
	volatile uint8_t *bytes;

	create.smc_reserved = 1;
	if (six_memory_create(&create, &memory) != SIX_STATUS_INVALID_ARGUMENT)
		return (131);
	create.smc_reserved = 0;
	if (six_memory_create(&create, &memory) != 0)
		return (132);
	map.smm_memory = memory;
	map.smm_protection = SIX_MEMORY_PROT_WRITE | SIX_MEMORY_PROT_EXEC;
	if (six_memory_map(&map, &rejected) != SIX_STATUS_RIGHTS_DENIED)
		return (133);
	map.smm_protection = SIX_MEMORY_PROT_READ | SIX_MEMORY_PROT_WRITE;
	if (six_memory_map(&map, &address) != 0 || (address & 4095) != 0)
		return (134);
	bytes = (volatile uint8_t *)(uintptr_t)address;
	if (bytes[0] != 0 || bytes[16383] != 0)
		return (135);
	bytes[0] = 41;
	bytes[16383] = 43;
	if (bytes[0] != 41 || bytes[16383] != 43)
		return (136);
	range.smr_memory = memory;
	range.smr_address = address;
	range.smr_protection = SIX_MEMORY_PROT_WRITE | SIX_MEMORY_PROT_EXEC;
	if (six_memory_protect(&range) != SIX_STATUS_RIGHTS_DENIED)
		return (145);
	range.smr_protection = SIX_MEMORY_PROT_READ;
	if (six_memory_protect(&range) != 0 || bytes[0] != 41)
		return (137);
	range.smr_protection = SIX_MEMORY_PROT_READ | SIX_MEMORY_PROT_WRITE;
	if (six_memory_protect(&range) != 0)
		return (138);
	create.smc_length = 4096;
	create.smc_flags = SIX_MEMORY_CREATE_NONTIER;
	if (six_memory_create(&create, &tcb) != 0)
		return (139);
	map.smm_memory = tcb;
	map.smm_length = 4096;
	if (six_memory_map(&map, &tcb_address) != 0)
		return (140);
	start.stc_stack = memory;
	start.stc_stack_address = address;
	start.stc_tcb = tcb;
	start.stc_tcb_address = address;
	if (six_thread_create(&start, &thread) != SIX_STATUS_INVALID_ARGUMENT)
		return (141);
	start.stc_tcb_address = tcb_address;
	if (six_thread_create(&start, &thread) != 0 ||
	    six_handle_derive(&thread, SIX_RIGHT_QUERY, &restricted) != 0 ||
	    six_thread_join(&restricted, &info) != SIX_STATUS_RIGHTS_DENIED ||
	    six_handle_close(&restricted) != 0 || six_thread_join(&thread, &info) != 0 ||
	    info.sti_size != SIX_THREAD_INFO_SIZE || info.sti_id == 0 ||
	    info.sti_flags != SIX_THREAD_INFO_EXITED || info.sti_value != 37 ||
	    six_handle_close(&thread) != 0)
		return (142);
	range.smr_protection = 0;
	if (six_memory_unmap(&range) != 0 || six_handle_close(&memory) != 0)
		return (143);
	range.smr_memory = tcb;
	range.smr_address = tcb_address;
	range.smr_length = 4096;
	if (six_memory_unmap(&range) != 0 || six_handle_revoke(&tcb) != 0 ||
	    six_memory_unmap(&range) != SIX_STATUS_REVOKED ||
	    six_handle_close(&tcb) != 0)
		return (144);
	return (0);
}

__attribute__((noreturn)) void
_start(void)
{
	uint32_t status;

	if (six_task_query(&task) != 0 || task.sti_size != SIX_TASK_INFO_SIZE ||
	    task.sti_generation != 1 || task.sti_flags !=
	    SIX_TASK_FLAG_SHADOW_NO_LEGACY_PRIVILEGE)
		six_task_exit(100);
	status = five_arg_wrappers();
	if (status == 0)
		status = clock_timer_random();
	if (status == 0)
		status = channels();
	if (status == 0)
		status = memory_threads();
	if (status != 0)
		six_task_exit((int)status);
	/* A successful poweroff is reached only after every native check. */
	(void)six_system_poweroff(&task.sti_power);
	six_task_exit(150);
}
