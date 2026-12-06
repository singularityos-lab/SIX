/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <six/six.h>

#if defined(SIX_DEVELOPER_SINTY)
#include "developer-sinty.h"
#define DEVELOPER_SCRIPT sinty_strings
#elif defined(SIX_DEVELOPER_STEAM)
#include "developer-steam.h"
#define DEVELOPER_SCRIPT steam_strings
#endif

#ifdef SIX_DEVELOPER_LINUX
#define DEVELOPER_PERSONALITY SIX_PERSONALITY_LINUX
#ifdef SIX_DEVELOPER_DYNAMIC
#define DEVELOPER_ARGC 1
#else
#define DEVELOPER_ARGC 2
#endif
#else
#define DEVELOPER_PERSONALITY SIX_PERSONALITY_BSD
#ifdef DEVELOPER_SCRIPT_ARGC
#define DEVELOPER_ARGC DEVELOPER_SCRIPT_ARGC
#elif defined(DEVELOPER_SCRIPT)
#define DEVELOPER_ARGC 3
#else
#define DEVELOPER_ARGC 1
#endif
#endif

static struct six_task_info root;

__attribute__((noreturn)) void
_start(void)
{
#ifndef DEVELOPER_SCRIPT
#ifdef SIX_DEVELOPER_DYNAMIC
	static const char strings[] = "true\0LC_ALL=C\0";
#elif defined(SIX_DEVELOPER_LINUX)
	static const char strings[] = "six-developer-probe\0control\0";
#else
	static const char strings[] = "six-developer-probe\0";
#endif
#endif
	struct six_developer_ticket_desc desc = {
		.sdd_size = SIX_DEVELOPER_TICKET_DESC_SIZE,
#ifdef SIX_DEVELOPER_SYSTEM_IDENTITY
		.sdd_flags = SIX_DEVELOPER_UNCONFINED | SIX_DEVELOPER_SYSTEM,
		.sdd_personality = DEVELOPER_PERSONALITY,
		.sdd_uid = 0,
		.sdd_gid = 0,
#else
		.sdd_flags = SIX_DEVELOPER_UNCONFINED,
		.sdd_personality = DEVELOPER_PERSONALITY,
		.sdd_uid = 1002,
#if defined(SIX_DEVELOPER_STEAM) || defined(SIX_DEVELOPER_SINTY)
		.sdd_gid = 68,
#else
		.sdd_gid = 1002,
#endif
#endif
#ifdef DEVELOPER_LIMITS
		.sdd_limits = DEVELOPER_LIMITS,
#else
		.sdd_limits = { 64, 1024ULL * 1024 * 1024, 4096, 256, 64 },
#endif
	};
	struct six_developer_spawn_desc spawn = {
		.sds_size = SIX_DEVELOPER_SPAWN_DESC_SIZE,
		.sds_flags = SIX_DEVELOPER_UNCONFINED,
		.sds_argc = DEVELOPER_ARGC,
#ifdef SIX_DEVELOPER_DYNAMIC
		.sds_envc = 1,
#endif
#ifdef DEVELOPER_SCRIPT
		.sds_strings = (uint64_t)(uintptr_t)DEVELOPER_SCRIPT,
		.sds_strings_size = sizeof(DEVELOPER_SCRIPT) - 1,
#else
		.sds_strings = (uint64_t)(uintptr_t)strings,
		.sds_strings_size = sizeof(strings) - 1,
#endif
	};
	struct six_developer_ticket_info info;
	struct six_handle image, child;
	struct six_handle_info query;
	struct six_task_wait_info wait;
	struct six_domain_info domain;
	struct six_domain_control_desc control = {
		.sco_size = SIX_DOMAIN_CONTROL_DESC_SIZE,
		.sco_operation = SIX_DOMAIN_CONTROL_QUERY,
	};
#ifdef SIX_DEVELOPER_BOOT_LINUX
	struct six_boot_linux_desc boot = {
		.sbl_size = SIX_BOOT_LINUX_DESC_SIZE,
		.sbl_flags = 1,
	};
	struct six_task_clone_desc clone = {
		.stc_size = SIX_TASK_CLONE_DESC_SIZE,
	};
	uint64_t role;
#endif
	uint64_t drain;

	if (six_task_query(&root) != 0 || root.sti_generation != 1)
		six_task_exit(161);
#ifdef SIX_DEVELOPER_BOOT_LINUX
	boot.sbl_expected_generation = root.sti_generation;
	if (six_boot_linux_prepare(&boot) != SIX_STATUS_INVALID_ARGUMENT)
		six_task_exit(175);
	boot.sbl_flags = 0;
	boot.sbl_expected_generation++;
	if (six_boot_linux_prepare(&boot) != SIX_STATUS_STALE_HANDLE)
		six_task_exit(176);
	boot.sbl_expected_generation--;
	if (six_task_clone(&clone, &child, &role) != 0)
		six_task_exit(177);
	if (role == SIX_TASK_CLONE_CHILD)
		six_task_exit(six_boot_linux_prepare(&boot) ==
		    SIX_STATUS_RIGHTS_DENIED ? 0 : 178);
	if (role != SIX_TASK_CLONE_PARENT || six_task_wait(&child, &wait) != 0 ||
	    wait.swi_reason != SIX_TASK_WAIT_EXITED || wait.swi_status != 0 ||
	    six_handle_close(&child) != 0)
		six_task_exit(179);
	if (six_boot_linux_prepare(&boot) != 0 ||
	    six_boot_linux_prepare(&boot) != 0)
		six_task_exit(180);
#endif
	desc.sdd_expected_generation = root.sti_generation;
	if (six_developer_image_admit("/usr/local/libexec/six-native-root",
	    &image) != SIX_STATUS_RIGHTS_DENIED)
		six_task_exit(162);
	if (six_developer_image_admit("/usr/local/libexec/six-developer-target",
	    &image) != 0 || six_handle_query(&image, &query) != 0 ||
	    query.shi_type != SIX_OBJECT_DEVELOPER_IMAGE ||
	    query.shi_rights != SIX_RIGHTS_DEVELOPER_IMAGE)
		six_task_exit(163);
	desc.sdd_flags = 0;
	if (six_developer_ticket_create(&image, &desc, &info) !=
	    SIX_STATUS_INVALID_ARGUMENT)
		six_task_exit(164);
	desc.sdd_flags = SIX_DEVELOPER_UNCONFINED;
	desc.sdd_uid = 0;
	if (six_developer_ticket_create(&image, &desc, &info) !=
	    SIX_STATUS_INVALID_ARGUMENT)
		six_task_exit(165);
	desc.sdd_uid = 1002;
#ifdef SIX_DEVELOPER_SYSTEM_IDENTITY
	desc.sdd_gid = 1002;
#endif
	desc.sdd_personality = SIX_PERSONALITY_NATIVE;
	if (six_developer_ticket_create(&image, &desc, &info) !=
	    SIX_STATUS_INVALID_ARGUMENT)
		six_task_exit(166);
	desc.sdd_personality = DEVELOPER_PERSONALITY;
	desc.sdd_expected_generation++;
	if (six_developer_ticket_create(&image, &desc, &info) !=
	    SIX_STATUS_STALE_HANDLE)
		six_task_exit(167);
	desc.sdd_expected_generation--;
#ifdef SIX_DEVELOPER_SYSTEM_IDENTITY
	desc.sdd_flags = SIX_DEVELOPER_UNCONFINED | SIX_DEVELOPER_SYSTEM;
	desc.sdd_uid = 0;
	desc.sdd_gid = 0;
#endif
	if (six_developer_ticket_create(&image, &desc, &info) != 0 ||
	    six_handle_query(&info.sdti_ticket, &query) != 0 ||
	    query.shi_type != SIX_OBJECT_DEVELOPER_TICKET ||
	    query.shi_rights != SIX_RIGHTS_DEVELOPER_TICKET)
		six_task_exit(168);
	spawn.sds_ticket = info.sdti_ticket;
	spawn.sds_strings_size++;
	if (six_developer_spawn(&spawn, &child) != SIX_STATUS_INVALID_ARGUMENT)
		six_task_exit(169);
	spawn.sds_strings_size--;
	spawn.sds_argc = SIX_DEVELOPER_VECTOR_MAX + 1;
	if (six_developer_spawn(&spawn, &child) != SIX_STATUS_INVALID_ARGUMENT)
		six_task_exit(170);
	spawn.sds_argc = DEVELOPER_ARGC;
	if (six_developer_spawn(&spawn, &child) != 0 ||
	    six_developer_spawn(&spawn, &image) != SIX_STATUS_TICKET_USED)
		six_task_exit(171);
	if (six_task_wait(&child, &wait) != 0 ||
	    wait.swi_reason != SIX_TASK_WAIT_EXITED || wait.swi_status != 0)
		six_task_exit(172);
	control.sco_domain = info.sdti_domain;
	if (six_handle_close(&child) != 0 ||
	    six_handle_close(&info.sdti_ticket) != 0 ||
	    six_handle_close(&image) != 0)
		six_task_exit(173);
	/* Orphaned descendants are reaped asynchronously by the kernel. */
	for (drain = 0; drain < 20000000; drain++) {
		if (six_domain_control(&control, &domain) != 0)
			six_task_exit(173);
		if (domain.sdi_used[SIX_DOMAIN_RESOURCE_TASK] == 0 &&
		    domain.sdi_used[SIX_DOMAIN_RESOURCE_MEMORY] == 0)
			break;
	}
	if (domain.sdi_used[SIX_DOMAIN_RESOURCE_TASK] != 0)
		six_task_exit(181);
	if (domain.sdi_used[SIX_DOMAIN_RESOURCE_MEMORY] != 0)
		six_task_exit(182);
	(void)six_system_poweroff(&root.sti_power);
	six_task_exit(174);
}
