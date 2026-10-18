/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <stdint.h>

#include <six/six.h>

#include "state-lifecycle.h"

struct state_bootstrap {
	struct six_handle command;
	struct six_handle state;
};

static int
state_equal(const void *left, const void *right, uint32_t size)
{
	const uint8_t *a, *b;
	uint32_t i;

	a = left;
	b = right;
	for (i = 0; i < size; i++) {
		if (a[i] != b[i])
			return (0);
	}
	return (1);
}

static uint32_t
state_now(const struct six_handle *clock, uint64_t *now)
{
	struct six_clock_info info;
	uint32_t status;

	status = six_clock_read(clock, &info);
	if (status != 0)
		return (status);
	if (info.sci_seconds < 0 || (uint64_t)info.sci_seconds >
	    (UINT64_MAX - info.sci_nanoseconds) / 1000000000)
		return (SIX_STATUS_OVERFLOW);
	*now = (uint64_t)info.sci_seconds * 1000000000 +
	    info.sci_nanoseconds;
	return (0);
}

static uint32_t
state_wait(const struct six_handle *ready, const struct six_handle *deadline)
{
	struct six_wait_entry entries[2] = { 0 };
	struct six_wait_result result;
	uint32_t status;

	entries[0].swe_handle = *ready;
	entries[1].swe_handle = *deadline;
	status = six_wait_many(entries, 2, 0, &result);
	if (status == 0 && (result.swr_index != 0 ||
	    result.swr_reserved != 0))
		status = SIX_STATUS_WOULD_BLOCK;
	return (status);
}

static uint32_t
state_ack(const struct six_handle *receive, const struct six_handle *deadline,
    uint64_t tag)
{
	struct six_channel_info info;
	uint32_t status;

	status = state_wait(receive, deadline);
	if (status == 0)
		status = six_channel_receive(receive, 0, 0, &info);
	if (status == 0 && (info.sci_size != sizeof(info) ||
	    info.sci_data_size != 0 || info.sci_tag != tag))
		status = SIX_STATUS_INVALID_ARGUMENT;
	return (status);
}

static int
state_receipt(const struct six_state_receipt *receipt,
    const struct six_file_info *file, uint64_t revision, uint32_t phase)
{

	return (receipt->sr_size == sizeof(*receipt) &&
	    receipt->sr_flags == (phase == SIX_STATE_PHASE_FROZEN ?
	    SIX_STATE_RECEIPT_FROZEN : SIX_STATE_RECEIPT_ACTIVE) &&
	    receipt->sr_phase == phase && receipt->sr_state_id != 0 &&
	    receipt->sr_revision == revision &&
	    receipt->sr_file_system == file->sfi_file_system &&
	    receipt->sr_file_id == file->sfi_file_id &&
	    receipt->sr_file_generation == file->sfi_file_generation &&
	    receipt->sr_file_size == 16 &&
	    receipt->sr_mtime_nanoseconds < 1000000000 &&
	    receipt->sr_reserved[0] == 0 && receipt->sr_reserved[1] == 0 &&
	    receipt->sr_reserved[2] == 0);
}

uint32_t
six_state_lifecycle_parent(const struct six_handle *task)
{
	struct six_state_freeze_desc freeze = {
		.sfd_size = SIX_STATE_FREEZE_DESC_SIZE,
		.sfd_expected_revision = 1,
	};
	struct six_state_activate_desc activate = {
		.sad_size = SIX_STATE_ACTIVATE_DESC_SIZE,
		.sad_expected_revision = 2,
	};
	struct six_state_grant_desc grant = {
		.sgd_size = SIX_STATE_GRANT_DESC_SIZE,
		.sgd_rights = SIX_RIGHT_QUERY | SIX_RIGHT_DERIVE |
		    SIX_RIGHT_FILE_READ | SIX_RIGHT_FILE_WRITE | SIX_RIGHT_FILE_STAT,
		.sgd_expected_revision = 3,
	};
	struct six_channel_desc channel = {
		.scd_size = SIX_CHANNEL_DESC_SIZE,
		.scd_messages = 1,
		.scd_bytes = SIX_HANDLE_SIZE,
	};
	struct six_handle_message_desc message = {
		.sms_size = SIX_HANDLE_MESSAGE_DESC_SIZE,
	};
	struct six_timer_arm_desc arm = {
		.sta_size = SIX_TIMER_ARM_DESC_SIZE,
	};
	struct six_state_receipt frozen, active, retry;
	struct six_file_info file;
	struct six_channel_pair ack, command;
	struct six_handle state, image, restricted, clock, pulse, deadline;
	struct six_timer_info timer_info;
	struct six_wait_entry entry = { 0 };
	struct six_wait_result result;
	struct state_bootstrap bootstrap;
	uint64_t actual, now, end;
	uint8_t bytes[16];
	uint32_t i, status;

	grant.sgd_target = *task;
	for (i = 0; i < sizeof(bytes); i++)
		bytes[i] = (uint8_t)(0x40 + i);
	freeze.sfd_transaction_id[0] = 1;
	activate.sad_transaction_id[0] = 1;
	if (six_state_admit("/var/db/six-state-test", SIX_RIGHTS_FILE_STATE,
	    &state) != 0 || six_sxi_image_admit(
	    "/usr/local/libexec/six-sxi-admission", &image) != 0 ||
	    six_file_write(&state, 0, bytes, sizeof(bytes), &actual) != 0 ||
	    actual != sizeof(bytes) || six_file_stat(&state, &file) != 0)
		return (160);
	activate.sad_image = image;
	if (six_handle_derive(&state, SIX_RIGHT_FILE_READ, &restricted) != 0 ||
	    six_state_freeze(&restricted, &freeze, &frozen) !=
	    SIX_STATUS_RIGHTS_DENIED || six_handle_close(&restricted) != 0)
		return (161);
	if (six_state_freeze(&state, &freeze, 0) != SIX_STATUS_BAD_ADDRESS ||
	    six_state_freeze(&state, &freeze, &frozen) != 0 ||
	    !state_receipt(&frozen, &file, 2, SIX_STATE_PHASE_FROZEN) ||
	    six_state_freeze(&state, &freeze, &retry) != 0 ||
	    !state_equal(&frozen, &retry, sizeof(frozen)) ||
	    six_file_write(&state, 0, bytes, sizeof(bytes), &actual) !=
	    SIX_STATUS_WOULD_BLOCK)
		return (162);
	freeze.sfd_transaction_id[0] = 2;
	activate.sad_transaction_id[0] = 2;
	if (six_state_freeze(&state, &freeze, &retry) !=
	    SIX_STATUS_WOULD_BLOCK ||
	    six_state_activate(&state, &activate, &retry) !=
	    SIX_STATUS_STALE_HANDLE)
		return (163);
	activate.sad_transaction_id[0] = 1;
	activate.sad_image = *task;
	if (six_state_activate(&state, &activate, &retry) !=
	    SIX_STATUS_WRONG_OBJECT)
		return (163);
	activate.sad_image = image;
	if (six_state_activate(&state, &activate, 0) != SIX_STATUS_BAD_ADDRESS ||
	    six_state_activate(&state, &activate, &active) != 0 ||
	    !state_receipt(&active, &file, 3, SIX_STATE_PHASE_ACTIVE) ||
	    active.sr_state_id != frozen.sr_state_id ||
	    !state_equal(active.sr_digest, frozen.sr_digest,
	    sizeof(active.sr_digest)) ||
	    !state_equal(active.sr_application_id, "org.singularity.runtime",
	    sizeof("org.singularity.runtime")) ||
	    six_state_activate(&state, &activate, &retry) != 0 ||
	    !state_equal(&active, &retry, sizeof(active)))
		return (164);
	freeze.sfd_transaction_id[0] = 1;
	if (six_state_freeze(&state, &freeze, &retry) != SIX_STATUS_STALE_HANDLE)
		return (164);
	freeze.sfd_transaction_id[0] = 2;
	if (six_clock_create(SIX_CLOCK_MONOTONIC, SIX_RIGHTS_CLOCK, &clock) != 0 ||
	    six_timer_create(&clock, SIX_RIGHTS_TIMER, &pulse) != 0 ||
	    six_timer_create(&clock, SIX_RIGHTS_TIMER, &deadline) != 0 ||
	    state_now(&clock, &now) != 0 || now > UINT64_MAX - 20000000000ULL)
		return (165);
	end = now + 20000000000ULL;
	arm.sta_flags = SIX_TIMER_ABSOLUTE;
	arm.sta_deadline_ns = end;
	if (six_timer_arm(&deadline, &arm) != 0)
		return (165);
	entry.swe_handle = pulse;
	for (;;) {
		status = six_state_grant(&state, &grant, &bootstrap.state);
		if (status == 0)
			break;
		if ((status != SIX_STATUS_RIGHTS_DENIED &&
		    status != SIX_STATUS_STALE_HANDLE) ||
		    state_now(&clock, &now) != 0 || now >= end)
			return (166);
		arm.sta_flags = 0;
		arm.sta_deadline_ns = 5000000;
		if (six_timer_arm(&pulse, &arm) != 0 ||
		    six_wait_many(&entry, 1, 0, &result) != 0 ||
		    six_timer_take(&pulse, &timer_info) != 0)
			return (166);
	}
	channel.scd_receiver = *task;
	if (six_channel_create(&channel, &command) != 0)
		return (167);
	channel.scd_receiver = (struct six_handle){ 0 };
	channel.scd_bytes = sizeof(bootstrap);
	if (six_channel_create(&channel, &ack) != 0)
		return (167);
	message.sms_handle = ack.scp_send;
	message.sms_rights = SIX_RIGHT_CHANNEL_SEND;
	message.sms_tag = SIX_STATE_TEST_CONTEXT;
	message.sms_data_size = sizeof(bootstrap.state);
	for (i = 0; i < sizeof(bootstrap.state); i++)
		message.sms_data[i] = ((const uint8_t *)&bootstrap.state)[i];
	if (six_handle_send(task, &message) != 0)
		return (168);
	message.sms_handle = command.scp_receive;
	message.sms_rights = SIX_RIGHT_CHANNEL_RECEIVE;
	message.sms_tag = 1;
	message.sms_data_size = 0;
	if (six_handle_send(task, &message) != 0)
		return (168);
	message.sms_handle = deadline;
	message.sms_rights = SIX_RIGHT_TIMER_TAKE;
	message.sms_tag = 0;
	message.sms_data_size = 0;
	if (six_handle_send(task, &message) != 0 ||
	    six_channel_send(&command.scp_send, 0, 0, 1) != 0 ||
	    state_ack(&ack.scp_receive, &deadline, 1) != 0)
		return (169);
	freeze.sfd_expected_revision = 3;
	if (six_state_freeze(&state, &freeze, &frozen) != 0 ||
	    !state_receipt(&frozen, &file, 4, SIX_STATE_PHASE_FROZEN) ||
	    frozen.sr_state_id != active.sr_state_id ||
	    state_equal(frozen.sr_digest, active.sr_digest,
	    sizeof(frozen.sr_digest)) ||
	    six_state_grant(&state, &grant, &restricted) !=
	    SIX_STATUS_WOULD_BLOCK ||
	    six_channel_send(&command.scp_send, 0, 0, 2) != 0 ||
	    state_ack(&ack.scp_receive, &deadline, 2) != 0)
		return (170);
	activate.sad_expected_revision = 4;
	activate.sad_transaction_id[0] = 2;
	if (six_state_activate(&state, &activate, &active) != 0 ||
	    !state_receipt(&active, &file, 5, SIX_STATE_PHASE_ACTIVE))
		return (171);
	if (six_state_grant(&state, &grant, &restricted) !=
	    SIX_STATUS_STALE_HANDLE)
		return (172);
	grant.sgd_expected_revision = 5;
	if (six_handle_derive(task, SIX_RIGHT_TASK_WAIT, &restricted) != 0)
		return (172);
	grant.sgd_target = restricted;
	status = six_state_grant(&state, &grant, &bootstrap.state);
	grant.sgd_target = *task;
	if (status != SIX_STATUS_RIGHTS_DENIED ||
	    six_handle_close(&restricted) != 0)
		return (172);
	grant.sgd_rights |= SIX_RIGHT_FILE_MUTATE;
	if (six_state_grant(&state, &grant, &restricted) !=
	    SIX_STATUS_INVALID_ARGUMENT)
		return (172);
	grant.sgd_rights &= ~SIX_RIGHT_FILE_MUTATE;
	if (six_state_grant(&state, &grant, 0) != SIX_STATUS_BAD_ADDRESS ||
	    six_state_grant(&state, &grant, &bootstrap.state) != 0 ||
	    six_channel_send(&command.scp_send, &bootstrap.state,
	    sizeof(bootstrap.state), 3) != 0 ||
	    state_ack(&ack.scp_receive, &deadline, 3) != 0)
		return (173);
	freeze.sfd_expected_revision = 5;
	freeze.sfd_transaction_id[0] = 3;
	if (six_state_freeze(&state, &freeze, &frozen) != 0 ||
	    !state_receipt(&frozen, &file, 6, SIX_STATE_PHASE_FROZEN) ||
	    six_channel_send(&command.scp_send, 0, 0, 4) != 0 ||
	    state_ack(&ack.scp_receive, &deadline, 4) != 0)
		return (174);
	activate.sad_expected_revision = 6;
	activate.sad_transaction_id[0] = 3;
	if (six_state_activate(&state, &activate, &active) != 0 ||
	    !state_receipt(&active, &file, 7, SIX_STATE_PHASE_ACTIVE) ||
	    six_handle_close(&state) != 0 || six_handle_close(&image) != 0 ||
	    six_handle_close(&command.scp_send) != 0 ||
	    six_handle_close(&command.scp_receive) != 0 ||
	    six_handle_close(&ack.scp_send) != 0 ||
	    six_handle_close(&ack.scp_receive) != 0 ||
	    six_handle_close(&pulse) != 0 || six_handle_close(&deadline) != 0 ||
	    six_handle_close(&clock) != 0)
		return (175);
	return (0);
}

uint32_t
six_state_lifecycle_child(void)
{
	struct six_state_freeze_desc freeze = {
		.sfd_size = SIX_STATE_FREEZE_DESC_SIZE,
		.sfd_expected_revision = 3,
	};
	struct six_state_receipt receipt;
	struct six_handle_message_info message;
	struct six_handle_info info;
	struct six_channel_info command_info;
	struct state_bootstrap bootstrap;
	struct six_handle ack, deadline, derived, old;
	uint64_t actual;
	uint8_t bytes[16];
	uint32_t i, status;

	/* The runner bounds mailbox bootstrap before a timer is delivered. */
	do {
		status = six_handle_receive(&message);
	} while (status == SIX_STATUS_WOULD_BLOCK);
	if (status != 0 || message.smi_size != sizeof(message) ||
	    message.smi_tag != SIX_STATE_TEST_CONTEXT ||
	    message.smi_data_size != sizeof(bootstrap.state))
		return (176);
	for (i = 0; i < sizeof(bootstrap.state); i++)
		((uint8_t *)&bootstrap.state)[i] = message.smi_data[i];
	ack = message.smi_handle;
	do {
		status = six_handle_receive(&message);
	} while (status == SIX_STATUS_WOULD_BLOCK);
	if (status != 0 || message.smi_tag != 1 || message.smi_data_size != 0)
		return (177);
	bootstrap.command = message.smi_handle;
	do {
		status = six_handle_receive(&message);
	} while (status == SIX_STATUS_WOULD_BLOCK);
	if (status != 0 || message.smi_tag != 0 || message.smi_data_size != 0)
		return (177);
	deadline = message.smi_handle;
	freeze.sfd_transaction_id[0] = 2;
	if (state_ack(&bootstrap.command, &deadline, 1) != 0 ||
	    six_handle_query(&bootstrap.state, &info) != 0 ||
	    info.shi_type != SIX_OBJECT_STATE ||
	    (info.shi_rights & SIX_RIGHT_FILE_MUTATE) != 0 ||
	    six_state_freeze(&bootstrap.state, &freeze, &receipt) !=
	    SIX_STATUS_RIGHTS_DENIED ||
	    six_file_read(&bootstrap.state, 0, bytes, sizeof(bytes), &actual) != 0 ||
	    actual != sizeof(bytes))
		return (178);
	for (i = 0; i < sizeof(bytes); i++) {
		if (bytes[i] != (uint8_t)(0x40 + i))
			return (179);
		bytes[i] = (uint8_t)(0x60 + i);
	}
	if (six_file_write(&bootstrap.state, 0, bytes, sizeof(bytes), &actual) != 0 ||
	    actual != sizeof(bytes) || six_handle_derive(&bootstrap.state,
	    SIX_RIGHT_FILE_READ | SIX_RIGHT_FILE_STAT, &derived) != 0 ||
	    six_channel_send(&ack, 0, 0, 1) != 0 ||
	    state_ack(&bootstrap.command, &deadline, 2) != 0)
		return (180);
	if (six_file_read(&bootstrap.state, 0, bytes, sizeof(bytes), &actual) !=
	    SIX_STATUS_REVOKED || six_file_write(&bootstrap.state, 0, bytes,
	    sizeof(bytes), &actual) != SIX_STATUS_WOULD_BLOCK ||
	    six_file_read(&derived, 0, bytes, sizeof(bytes), &actual) !=
	    SIX_STATUS_REVOKED || six_handle_close(&derived) != 0)
		return (181);
	old = bootstrap.state;
	if (six_handle_close(&old) != 0 || six_channel_send(&ack, 0, 0, 2) != 0 ||
	    state_wait(&bootstrap.command, &deadline) != 0 ||
	    six_channel_receive(&bootstrap.command, &bootstrap.state,
	    sizeof(bootstrap.state), &command_info) != 0 ||
	    command_info.sci_tag != 3 ||
	    command_info.sci_data_size != sizeof(bootstrap.state) ||
	    six_handle_query(&old, &info) != SIX_STATUS_STALE_HANDLE ||
	    six_file_read(&bootstrap.state, 0, bytes, sizeof(bytes), &actual) != 0 ||
	    actual != sizeof(bytes))
		return (182);
	for (i = 0; i < sizeof(bytes); i++) {
		if (bytes[i] != (uint8_t)(0x60 + i))
			return (183);
	}
	if (six_channel_send(&ack, 0, 0, 3) != 0 ||
	    state_ack(&bootstrap.command, &deadline, 4) != 0 ||
	    six_file_read(&bootstrap.state, 0, bytes, sizeof(bytes), &actual) !=
	    SIX_STATUS_REVOKED || six_handle_close(&bootstrap.state) != 0 ||
	    six_handle_close(&bootstrap.command) != 0 ||
	    six_handle_close(&deadline) != 0 ||
	    six_channel_send(&ack, 0, 0, 4) != 0 || six_handle_close(&ack) != 0)
		return (184);
	return (0);
}
