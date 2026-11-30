/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <six/six.h>

#include "state-lifecycle.h"

static struct six_task_info task_info;
static struct six_handle_info handle_info;
static struct six_task_replace_desc replace_desc;
static struct six_task_clone_desc clone_desc;
static struct six_handle handle;

__attribute__((noreturn)) void
_start(void)
{
	uint64_t role;
	uint32_t status;

	if (six_task_query(&task_info) != 0 ||
	    task_info.sti_generation != 2 ||
	    task_info.sti_context[0] != 0x5349585358493031ULL ||
	    task_info.sti_power.sh_table != 0 ||
	    task_info.sti_power.sh_slot != 0 ||
	    task_info.sti_power.sh_generation != 0)
		six_task_exit(128);
	if (six_handle_query(&task_info.sti_image, &handle_info) != 0 ||
	    handle_info.shi_type != SIX_OBJECT_SXI_IMAGE ||
	    handle_info.shi_rights != SIX_RIGHT_QUERY ||
	    six_handle_query(&task_info.sti_principal, &handle_info) != 0 ||
	    handle_info.shi_type != SIX_OBJECT_PRINCIPAL ||
	    handle_info.shi_object_id != task_info.sti_context[1] ||
	    six_handle_query(&task_info.sti_domain, &handle_info) != 0 ||
	    handle_info.shi_type != SIX_OBJECT_DOMAIN ||
	    handle_info.shi_object_id != task_info.sti_context[2] ||
	    six_handle_query(&task_info.sti_power, &handle_info) !=
	    SIX_STATUS_BAD_HANDLE)
		six_task_exit(129);
	if (task_info.sti_context[4] == SIX_STATE_TEST_CONTEXT) {
		status = six_state_lifecycle_child();
		if (status != 0)
			six_task_exit(status);
	}
	clone_desc.stc_size = SIX_TASK_CLONE_DESC_SIZE;
	replace_desc.str_size = SIX_TASK_REPLACE_DESC_SIZE;
	replace_desc.str_expected_generation = 2;
	if (six_event_create(0, SIX_RIGHTS_EVENT_ALL, &handle) != 0 ||
	    six_handle_query(&handle, &handle_info) != 0 ||
	    handle_info.shi_type != SIX_OBJECT_EVENT ||
	    handle_info.shi_rights != SIX_RIGHTS_EVENT_ALL ||
	    six_event_signal(&handle, 1) != 0 ||
	    six_handle_close(&handle) != 0)
		six_task_exit(130);
	if (six_image_seal(&task_info.sti_image, &handle) !=
	    SIX_STATUS_WRONG_OBJECT)
		six_task_exit(131);
	if (six_sxi_image_admit("/usr/local/libexec/six-sxi-admission",
	    &handle) != SIX_STATUS_RIGHTS_DENIED)
		six_task_exit(132);
	if (six_task_clone(&clone_desc, &handle, &role) !=
	    SIX_STATUS_RIGHTS_DENIED)
		six_task_exit(133);
	if (six_task_replace(&task_info.sti_image, &replace_desc) !=
	    SIX_STATUS_RIGHTS_DENIED)
		six_task_exit(134);
#ifdef SIX_SXI_RELEASE
	six_task_exit(10 + SIX_SXI_RELEASE);
#else
	six_task_exit(0);
#endif
}
