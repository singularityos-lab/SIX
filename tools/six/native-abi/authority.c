/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <six/six.h>

static struct six_handle root_handle;
static struct six_handle child_handle;
static struct six_handle grandchild_handle;
static struct six_handle reused_handle;
static struct six_handle forged_handle;
static struct six_handle wrong_table_handle;
static struct six_handle overflow_handle;
static struct six_handle_info handle_info;

#ifdef SIX_AUTHORITY_LIBRARY
#define	six_exit(status)	return (status)
#else
static __attribute__((noreturn)) void
six_exit(uint32_t status)
{

	six_task_exit((int)status);
}
#endif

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
	status = six_handle_query(&root_handle, &handle_info);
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
	if (six_handle_query(&forged_handle, &handle_info) !=
	    SIX_STATUS_STALE_HANDLE)
		six_exit(33);
	wrong_table_handle = root_handle;
	wrong_table_handle.sh_table ^= 1;
	if (six_handle_query(&wrong_table_handle, &handle_info) !=
	    SIX_STATUS_BAD_HANDLE)
		six_exit(34);
	status = six_handle_derive(&root_handle,
	    SIX_RIGHTS_EVENT_ALL | 0x0000000000000400, &child_handle);
	if (status != SIX_STATUS_RIGHTS_DENIED)
		six_exit(35);
	status = six_handle_derive(&root_handle, child_rights, &child_handle);
	if (status != 0)
		six_exit(36);
	status = six_handle_query(&child_handle, &handle_info);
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
	status = six_handle_query(&grandchild_handle, &handle_info);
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
	    six_handle_query(&child_handle, &handle_info) !=
	    SIX_STATUS_REVOKED ||
	    six_event_signal(&grandchild_handle, 1) != SIX_STATUS_REVOKED ||
	    six_handle_query(&grandchild_handle, &handle_info) !=
	    SIX_STATUS_REVOKED)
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
	    six_handle_query(&child_handle, &handle_info) !=
	    SIX_STATUS_STALE_HANDLE)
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
