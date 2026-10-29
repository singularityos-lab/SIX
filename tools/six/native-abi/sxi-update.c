/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <stdint.h>

#include <six/six.h>

/*
 * Installation, update and rollback of one SXI application under the native
 * launch root.  The registry record lives on the state volume, every slot
 * change freezes the application state, commits the record and activates the
 * state against the admitted image of the selected slot, and each launch
 * proves which release ran through the entry's exit status.
 */

#define	SXI_UPDATE_CONTEXT	0x5349585550443031ULL
#define	SXI_LAUNCH_CONTEXT	0x5349585358493031ULL
#define	SXI_WORKER_CONTEXT	0x5349585550445731ULL

#define	SLOT_ONE		1
#define	SLOT_TWO		2
#define	SLOT_FORGED		3
#define	SLOT_TAMPERED		4

#define	WORKER_DENIED		60

struct sxi_record {
	uint64_t	sr_generation;
	uint64_t	sr_active;
	uint64_t	sr_prior;
	uint64_t	sr_floor;
};

static const char *const slot_admission[] = {
	[SLOT_ONE] = "/usr/local/share/six-sxi/slot-1.admission",
	[SLOT_TWO] = "/usr/local/share/six-sxi/slot-2.admission",
	[SLOT_FORGED] = "/usr/local/share/six-sxi/slot-forged.admission",
	[SLOT_TAMPERED] = "/usr/local/share/six-sxi/slot-tampered.admission",
};

static const uint64_t slot_sequence[] = {
	[SLOT_ONE] = 1,
	[SLOT_TWO] = 2,
};

static struct six_task_info task_info;
static struct six_handle_info handle_info;
static struct six_task_replace_desc replace_desc;
static struct six_task_clone_desc clone_desc;
static struct six_task_wait_info wait_info;
static struct six_handle registry, state, slot_image[3];
static struct sxi_record record;
static uint64_t principal_id, domain_id, state_revision, transaction;

static int
bytes_equal(const void *left, const void *right, uint32_t size)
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

static __attribute__((noreturn)) void
sxi_worker(uint64_t slot)
{
	struct six_handle image;
	uint32_t status;

	if (six_task_query(&task_info) != 0 || task_info.sti_generation != 1 ||
	    task_info.sti_context[0] != SXI_WORKER_CONTEXT ||
	    task_info.sti_context[1] != slot)
		six_task_exit(101);
	status = six_sxi_image_admit(slot_admission[slot], &image);
	if (slot == SLOT_FORGED || slot == SLOT_TAMPERED)
		six_task_exit(status == SIX_STATUS_RIGHTS_DENIED ?
		    WORKER_DENIED : 102);
	if (status != 0)
		six_task_exit(103);
	replace_desc.str_size = SIX_TASK_REPLACE_DESC_SIZE;
	replace_desc.str_expected_generation = 1;
	replace_desc.str_context[0] = SXI_LAUNCH_CONTEXT;
	replace_desc.str_context[1] = principal_id;
	replace_desc.str_context[2] = domain_id;
	replace_desc.str_context[3] = slot;
	(void)six_task_replace(&image, &replace_desc);
	six_task_exit(104);
}

static uint32_t
sxi_run(uint64_t slot, int32_t expected)
{
	struct six_handle child;
	uint64_t role;

	clone_desc.stc_size = SIX_TASK_CLONE_DESC_SIZE;
	clone_desc.stc_context[0] = SXI_WORKER_CONTEXT;
	clone_desc.stc_context[1] = slot;
	role = (uint64_t)-1;
	if (six_task_clone(&clone_desc, &child, &role) != 0)
		return (110);
	if (role == SIX_TASK_CLONE_CHILD)
		sxi_worker(slot);
	if (role != SIX_TASK_CLONE_PARENT ||
	    six_task_wait(&child, &wait_info) != 0 ||
	    wait_info.swi_reason != SIX_TASK_WAIT_EXITED ||
	    six_handle_close(&child) != 0)
		return (111);
	return (wait_info.swi_status == expected ? 0 : 112);
}

static uint32_t
registry_store(void)
{
	struct sxi_record stored;
	uint64_t actual;

	if (six_file_write(&registry, 0, &record, sizeof(record),
	    &actual) != 0 || actual != sizeof(record))
		return (120);
	if (six_file_read(&registry, 0, &stored, sizeof(stored),
	    &actual) != 0 || actual != sizeof(stored) ||
	    !bytes_equal(&stored, &record, sizeof(stored)))
		return (121);
	return (0);
}

/*
 * The manager refuses a launch whose requested generation is not the active
 * one, and a slot change that would select a release below the floor.
 */
static uint32_t
sxi_launch(uint64_t generation, int32_t expected)
{

	if (generation != record.sr_generation)
		return (SIX_STATUS_STALE_HANDLE);
	return (sxi_run(record.sr_active, expected));
}

static uint32_t
sxi_select(uint64_t slot)
{
	struct six_state_freeze_desc freeze = {
		.sfd_size = SIX_STATE_FREEZE_DESC_SIZE,
	};
	struct six_state_activate_desc activate = {
		.sad_size = SIX_STATE_ACTIVATE_DESC_SIZE,
	};
	struct six_state_receipt frozen, active;
	struct sxi_record previous;
	uint32_t status;

	if (slot_sequence[slot] < record.sr_floor)
		return (SIX_STATUS_RIGHTS_DENIED);
	if (record.sr_generation == UINT64_MAX)
		return (SIX_STATUS_OVERFLOW);
	transaction++;
	freeze.sfd_expected_revision = state_revision;
	freeze.sfd_transaction_id[0] = (uint8_t)transaction;
	if (six_state_freeze(&state, &freeze, &frozen) != 0 ||
	    frozen.sr_phase != SIX_STATE_PHASE_FROZEN ||
	    frozen.sr_revision != state_revision + 1)
		return (130);
	previous = record;
	record.sr_generation++;
	record.sr_prior = record.sr_active;
	record.sr_active = slot;
	status = registry_store();
	if (status != 0) {
		record = previous;
		return (status);
	}
	activate.sad_image = slot_image[slot];
	activate.sad_expected_revision = frozen.sr_revision;
	activate.sad_transaction_id[0] = (uint8_t)transaction;
	if (six_state_activate(&state, &activate, &active) != 0 ||
	    active.sr_phase != SIX_STATE_PHASE_ACTIVE ||
	    active.sr_state_id != frozen.sr_state_id ||
	    !bytes_equal(active.sr_digest, frozen.sr_digest,
	    sizeof(active.sr_digest)))
		return (131);
	state_revision = active.sr_revision;
	return (0);
}

static __attribute__((noreturn)) void
sxi_manager(void)
{
	uint64_t actual, stale;
	uint8_t bytes[16], stored[16];
	uint32_t i, status;

	if (task_info.sti_context[0] != SXI_UPDATE_CONTEXT)
		six_task_exit(140);
	if (six_handle_query(&task_info.sti_principal, &handle_info) != 0 ||
	    handle_info.shi_type != SIX_OBJECT_PRINCIPAL)
		six_task_exit(141);
	principal_id = handle_info.shi_object_id;
	if (six_handle_query(&task_info.sti_domain, &handle_info) != 0 ||
	    handle_info.shi_type != SIX_OBJECT_DOMAIN)
		six_task_exit(141);
	domain_id = handle_info.shi_object_id;
	if (six_state_admit("/var/db/six-sxi-registry", SIX_RIGHTS_FILE_STATE,
	    &registry) != 0 || six_state_admit("/var/db/six-state-test",
	    SIX_RIGHTS_FILE_STATE, &state) != 0)
		six_task_exit(142);
	for (i = 0; i < sizeof(bytes); i++)
		bytes[i] = (uint8_t)(0x60 + i);
	if (six_file_write(&state, 0, bytes, sizeof(bytes), &actual) != 0 ||
	    actual != sizeof(bytes))
		six_task_exit(143);
	state_revision = 1;
	if (six_sxi_image_admit(slot_admission[SLOT_ONE],
	    &slot_image[SLOT_ONE]) != 0)
		six_task_exit(144);

	/* Install: the first generation selects slot one. */
	record.sr_floor = 1;
	status = sxi_select(SLOT_ONE);
	if (status != 0)
		six_task_exit(status);
	status = sxi_launch(1, 11);
	if (status != 0)
		six_task_exit(150);

	/* A forged digest and an unlisted admission never admit. */
	if (sxi_run(SLOT_FORGED, WORKER_DENIED) != 0)
		six_task_exit(151);
	if (sxi_run(SLOT_TAMPERED, WORKER_DENIED) != 0)
		six_task_exit(152);

	/* Update: slot two becomes active, slot one stays for rollback. */
	if (six_sxi_image_admit(slot_admission[SLOT_TWO],
	    &slot_image[SLOT_TWO]) != 0)
		six_task_exit(153);
	stale = record.sr_generation;
	status = sxi_select(SLOT_TWO);
	if (status != 0)
		six_task_exit(status);
	if (record.sr_generation != 2 || record.sr_prior != SLOT_ONE)
		six_task_exit(154);
	if (sxi_launch(stale, 12) != SIX_STATUS_STALE_HANDLE)
		six_task_exit(155);
	if (sxi_launch(2, 12) != 0)
		six_task_exit(156);

	/* Rollback: the prior slot returns under a new generation. */
	status = sxi_select(record.sr_prior);
	if (status != 0)
		six_task_exit(status);
	if (record.sr_generation != 3 || record.sr_active != SLOT_ONE ||
	    record.sr_prior != SLOT_TWO || sxi_launch(3, 11) != 0)
		six_task_exit(157);

	/* A raised floor forbids returning to slot one. */
	status = sxi_select(SLOT_TWO);
	if (status != 0)
		six_task_exit(status);
	record.sr_floor = slot_sequence[SLOT_TWO];
	status = registry_store();
	if (status != 0)
		six_task_exit(status);
	if (sxi_select(SLOT_ONE) != SIX_STATUS_RIGHTS_DENIED ||
	    record.sr_generation != 4 || record.sr_active != SLOT_TWO)
		six_task_exit(158);
	if (sxi_launch(4, 12) != 0)
		six_task_exit(159);

	/* The application state survived every slot change unchanged. */
	if (six_file_read(&state, 0, stored, sizeof(stored), &actual) != 0 ||
	    actual != sizeof(stored) || !bytes_equal(stored, bytes,
	    sizeof(stored)))
		six_task_exit(160);
	(void)six_system_poweroff(&task_info.sti_power);
	six_task_exit(161);
}

__attribute__((noreturn)) void
_start(void)
{

	if (six_task_query(&task_info) != 0)
		six_task_exit(170);
	if (task_info.sti_generation == 1) {
		replace_desc.str_size = SIX_TASK_REPLACE_DESC_SIZE;
		replace_desc.str_expected_generation = 1;
		replace_desc.str_context[0] = SXI_UPDATE_CONTEXT;
		(void)six_task_replace(&task_info.sti_image, &replace_desc);
		six_task_exit(171);
	}
	if (task_info.sti_generation == 2)
		sxi_manager();
	six_task_exit(172);
}
