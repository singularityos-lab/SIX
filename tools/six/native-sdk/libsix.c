/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <six/six.h>

#include <sys/six_syscall.h>

#include "libsix_internal.h"

#define	SIX_ASSERT_SIZE(type, size) \
	_Static_assert(sizeof(type) == (size), #type " size")
#define	SIX_ASSERT_OFFSET(type, field, offset) \
	_Static_assert(__builtin_offsetof(type, field) == (offset), \
	    #type "." #field " offset")

SIX_ASSERT_SIZE(struct six_abi_note, SIX_ABI_NOTE_SIZE);
SIX_ASSERT_SIZE(struct six_abi_info, SIX_ABI_INFO_SIZE);
SIX_ASSERT_OFFSET(struct six_abi_info, sai_size, SIX_ABI_INFO_SIZE_OFFSET);
SIX_ASSERT_OFFSET(struct six_abi_info, sai_epoch, SIX_ABI_INFO_EPOCH_OFFSET);
SIX_ASSERT_OFFSET(struct six_abi_info, sai_features,
    SIX_ABI_INFO_FEATURES_OFFSET);
SIX_ASSERT_OFFSET(struct six_abi_info, sai_kernel_build_id,
    SIX_ABI_INFO_BUILD_ID_OFFSET);
SIX_ASSERT_OFFSET(struct six_abi_info, sai_personality,
    SIX_ABI_INFO_PERSONALITY_OFFSET);
SIX_ASSERT_OFFSET(struct six_abi_info, sai_reserved0,
    SIX_ABI_INFO_RESERVED0_OFFSET);
SIX_ASSERT_OFFSET(struct six_abi_info, sai_reserved,
    SIX_ABI_INFO_RESERVED_OFFSET);
SIX_ASSERT_SIZE(struct six_handle, SIX_HANDLE_SIZE);
SIX_ASSERT_OFFSET(struct six_handle, sh_table, SIX_HANDLE_TABLE_OFFSET);
SIX_ASSERT_OFFSET(struct six_handle, sh_slot, SIX_HANDLE_SLOT_OFFSET);
SIX_ASSERT_OFFSET(struct six_handle, sh_generation,
    SIX_HANDLE_GENERATION_OFFSET);
SIX_ASSERT_SIZE(struct six_handle_info, SIX_HANDLE_INFO_SIZE);
SIX_ASSERT_OFFSET(struct six_handle_info, shi_size,
    SIX_HANDLE_INFO_SIZE_OFFSET);
SIX_ASSERT_OFFSET(struct six_handle_info, shi_type,
    SIX_HANDLE_INFO_TYPE_OFFSET);
SIX_ASSERT_OFFSET(struct six_handle_info, shi_object_id,
    SIX_HANDLE_INFO_OBJECT_ID_OFFSET);
SIX_ASSERT_OFFSET(struct six_handle_info, shi_grant_id,
    SIX_HANDLE_INFO_GRANT_ID_OFFSET);
SIX_ASSERT_OFFSET(struct six_handle_info, shi_rights,
    SIX_HANDLE_INFO_RIGHTS_OFFSET);
SIX_ASSERT_OFFSET(struct six_handle_info, shi_grant_generation,
    SIX_HANDLE_INFO_GRANT_GEN_OFFSET);
SIX_ASSERT_OFFSET(struct six_handle_info, shi_reserved,
    SIX_HANDLE_INFO_RESERVED_OFFSET);
SIX_ASSERT_SIZE(struct six_task_info, SIX_TASK_INFO_SIZE);
SIX_ASSERT_OFFSET(struct six_task_info, sti_size, SIX_TASK_INFO_SIZE_OFFSET);
SIX_ASSERT_OFFSET(struct six_task_info, sti_flags,
    SIX_TASK_INFO_FLAGS_OFFSET);
SIX_ASSERT_OFFSET(struct six_task_info, sti_generation,
    SIX_TASK_INFO_GENERATION_OFFSET);
SIX_ASSERT_OFFSET(struct six_task_info, sti_image,
    SIX_TASK_INFO_IMAGE_OFFSET);
SIX_ASSERT_OFFSET(struct six_task_info, sti_context,
    SIX_TASK_INFO_CONTEXT_OFFSET);
SIX_ASSERT_OFFSET(struct six_task_info, sti_principal,
    SIX_TASK_INFO_PRINCIPAL_OFFSET);
SIX_ASSERT_OFFSET(struct six_task_info, sti_domain,
    SIX_TASK_INFO_DOMAIN_OFFSET);
SIX_ASSERT_OFFSET(struct six_task_info, sti_power,
    SIX_TASK_INFO_POWER_OFFSET);
SIX_ASSERT_SIZE(struct six_task_replace_desc, SIX_TASK_REPLACE_DESC_SIZE);
SIX_ASSERT_OFFSET(struct six_task_replace_desc, str_size,
    SIX_TASK_REPLACE_SIZE_OFFSET);
SIX_ASSERT_OFFSET(struct six_task_replace_desc, str_flags,
    SIX_TASK_REPLACE_FLAGS_OFFSET);
SIX_ASSERT_OFFSET(struct six_task_replace_desc, str_expected_generation,
    SIX_TASK_REPLACE_GENERATION_OFFSET);
SIX_ASSERT_OFFSET(struct six_task_replace_desc, str_context,
    SIX_TASK_REPLACE_CONTEXT_OFFSET);
SIX_ASSERT_OFFSET(struct six_task_replace_desc, str_reserved,
    SIX_TASK_REPLACE_RESERVED_OFFSET);
SIX_ASSERT_SIZE(struct six_task_clone_desc, SIX_TASK_CLONE_DESC_SIZE);
SIX_ASSERT_OFFSET(struct six_task_clone_desc, stc_size,
    SIX_TASK_CLONE_SIZE_OFFSET);
SIX_ASSERT_OFFSET(struct six_task_clone_desc, stc_flags,
    SIX_TASK_CLONE_FLAGS_OFFSET);
SIX_ASSERT_OFFSET(struct six_task_clone_desc, stc_context,
    SIX_TASK_CLONE_CONTEXT_OFFSET);
SIX_ASSERT_OFFSET(struct six_task_clone_desc, stc_reserved,
    SIX_TASK_CLONE_RESERVED_OFFSET);
SIX_ASSERT_SIZE(struct six_task_wait_info, SIX_TASK_WAIT_INFO_SIZE);
SIX_ASSERT_OFFSET(struct six_task_wait_info, swi_size,
    SIX_TASK_WAIT_SIZE_OFFSET);
SIX_ASSERT_OFFSET(struct six_task_wait_info, swi_flags,
    SIX_TASK_WAIT_FLAGS_OFFSET);
SIX_ASSERT_OFFSET(struct six_task_wait_info, swi_status,
    SIX_TASK_WAIT_STATUS_OFFSET);
SIX_ASSERT_OFFSET(struct six_task_wait_info, swi_reason,
    SIX_TASK_WAIT_REASON_OFFSET);
SIX_ASSERT_OFFSET(struct six_task_wait_info, swi_reserved,
    SIX_TASK_WAIT_RESERVED_OFFSET);
SIX_ASSERT_SIZE(struct six_seal_info, SIX_SEAL_INFO_SIZE);
SIX_ASSERT_OFFSET(struct six_seal_info, si_size, SIX_SEAL_INFO_SIZE_OFFSET);
SIX_ASSERT_OFFSET(struct six_seal_info, si_flags,
    SIX_SEAL_INFO_FLAGS_OFFSET);
SIX_ASSERT_OFFSET(struct six_seal_info, si_file_system,
    SIX_SEAL_INFO_FSID_OFFSET);
SIX_ASSERT_OFFSET(struct six_seal_info, si_file_id,
    SIX_SEAL_INFO_FILE_ID_OFFSET);
SIX_ASSERT_OFFSET(struct six_seal_info, si_file_generation,
    SIX_SEAL_INFO_FILE_GEN_OFFSET);
SIX_ASSERT_OFFSET(struct six_seal_info, si_file_size,
    SIX_SEAL_INFO_FILE_SIZE_OFFSET);
SIX_ASSERT_OFFSET(struct six_seal_info, si_principal_id,
    SIX_SEAL_INFO_PRINCIPAL_OFFSET);
SIX_ASSERT_OFFSET(struct six_seal_info, si_domain_id,
    SIX_SEAL_INFO_DOMAIN_OFFSET);
SIX_ASSERT_OFFSET(struct six_seal_info, si_domain_generation,
    SIX_SEAL_INFO_DOMAIN_GEN_OFFSET);
SIX_ASSERT_OFFSET(struct six_seal_info, si_policy_epoch,
    SIX_SEAL_INFO_POLICY_EPOCH_OFFSET);
SIX_ASSERT_OFFSET(struct six_seal_info, si_digest_size,
    SIX_SEAL_INFO_DIGEST_SIZE_OFFSET);
SIX_ASSERT_OFFSET(struct six_seal_info, si_reserved0,
    SIX_SEAL_INFO_RESERVED0_OFFSET);
SIX_ASSERT_OFFSET(struct six_seal_info, si_digest_type,
    SIX_SEAL_INFO_DIGEST_TYPE_OFFSET);
SIX_ASSERT_OFFSET(struct six_seal_info, si_digest,
    SIX_SEAL_INFO_DIGEST_OFFSET);
SIX_ASSERT_OFFSET(struct six_seal_info, si_reserved,
    SIX_SEAL_INFO_RESERVED_OFFSET);
SIX_ASSERT_SIZE(struct six_compat_ticket_desc,
    SIX_COMPAT_TICKET_DESC_SIZE);
SIX_ASSERT_OFFSET(struct six_compat_ticket_desc, sct_size,
    SIX_COMPAT_TICKET_SIZE_OFFSET);
SIX_ASSERT_OFFSET(struct six_compat_ticket_desc, sct_flags,
    SIX_COMPAT_TICKET_FLAGS_OFFSET);
SIX_ASSERT_OFFSET(struct six_compat_ticket_desc, sct_expected_generation,
    SIX_COMPAT_TICKET_GENERATION_OFFSET);
SIX_ASSERT_OFFSET(struct six_compat_ticket_desc, sct_personality,
    SIX_COMPAT_TICKET_PERSONALITY_OFFSET);
SIX_ASSERT_OFFSET(struct six_compat_ticket_desc, sct_authority_profile,
    SIX_COMPAT_TICKET_PROFILE_OFFSET);
SIX_ASSERT_OFFSET(struct six_compat_ticket_desc, sct_confinement_flags,
    SIX_COMPAT_TICKET_CONFINEMENT_OFFSET);
SIX_ASSERT_OFFSET(struct six_compat_ticket_desc, sct_reserved0,
    SIX_COMPAT_TICKET_RESERVED0_OFFSET);
SIX_ASSERT_OFFSET(struct six_compat_ticket_desc, sct_reserved,
    SIX_COMPAT_TICKET_RESERVED_OFFSET);

six_status_t
six_abi_query(struct six_abi_info *info)
{

	return (__six_syscall4(SIX_SYS_six_abi_query,
	    (uint64_t)(uintptr_t)info, SIX_ABI_INFO_SIZE, 0, 0, 0));
}

__attribute__((noreturn)) void
six_task_exit(int status)
{

	(void)__six_syscall4(SIX_SYS_six_task_exit, (uint64_t)status, 0, 0,
	    0, 0);
	__builtin_trap();
}

six_status_t
six_event_create(uint64_t initial, uint64_t rights, struct six_handle *handle)
{

	return (__six_syscall4(SIX_SYS_six_event_create, initial, rights,
	    (uint64_t)(uintptr_t)handle, SIX_HANDLE_SIZE, 0));
}

six_status_t
six_handle_query(const struct six_handle *handle,
    struct six_handle_info *info)
{

	return (__six_syscall4(SIX_SYS_six_handle_query,
	    (uint64_t)(uintptr_t)handle, (uint64_t)(uintptr_t)info,
	    SIX_HANDLE_INFO_SIZE, 0, 0));
}

six_status_t
six_handle_derive(const struct six_handle *handle, uint64_t rights,
    struct six_handle *derived)
{

	return (__six_syscall4(SIX_SYS_six_handle_derive,
	    (uint64_t)(uintptr_t)handle, rights,
	    (uint64_t)(uintptr_t)derived, SIX_HANDLE_SIZE, 0));
}

six_status_t
six_handle_restrict(const struct six_handle *handle, uint64_t rights)
{

	return (__six_syscall4(SIX_SYS_six_handle_restrict,
	    (uint64_t)(uintptr_t)handle, rights, 0, 0, 0));
}

six_status_t
six_handle_revoke(const struct six_handle *handle)
{

	return (__six_syscall4(SIX_SYS_six_handle_revoke,
	    (uint64_t)(uintptr_t)handle, 0, 0, 0, 0));
}

six_status_t
six_event_signal(const struct six_handle *handle, uint64_t value)
{

	return (__six_syscall4(SIX_SYS_six_event_signal,
	    (uint64_t)(uintptr_t)handle, value, 0, 0, 0));
}

six_status_t
six_event_take(const struct six_handle *handle, uint64_t value)
{

	return (__six_syscall4(SIX_SYS_six_event_take,
	    (uint64_t)(uintptr_t)handle, value, 0, 0, 0));
}

six_status_t
six_handle_close(const struct six_handle *handle)
{

	return (__six_syscall4(SIX_SYS_six_handle_close,
	    (uint64_t)(uintptr_t)handle, 0, 0, 0, 0));
}

six_status_t
six_image_seal(const struct six_handle *image, struct six_handle *seal)
{

	return (__six_syscall4(SIX_SYS_six_image_seal,
	    (uint64_t)(uintptr_t)image, (uint64_t)(uintptr_t)seal,
	    SIX_HANDLE_SIZE, 0, 0));
}

six_status_t
six_seal_consume(const struct six_handle *seal, struct six_seal_info *info)
{

	return (__six_syscall4(SIX_SYS_six_seal_consume,
	    (uint64_t)(uintptr_t)seal, (uint64_t)(uintptr_t)info,
	    SIX_SEAL_INFO_SIZE, 0, 0));
}

six_status_t
six_task_query(struct six_task_info *info)
{

	return (__six_syscall4(SIX_SYS_six_task_query,
	    (uint64_t)(uintptr_t)info, SIX_TASK_INFO_SIZE, 0, 0, 0));
}

six_status_t
six_task_replace(const struct six_handle *image,
    const struct six_task_replace_desc *desc)
{

	return (__six_syscall4(SIX_SYS_six_task_replace,
	    (uint64_t)(uintptr_t)image, (uint64_t)(uintptr_t)desc,
	    SIX_TASK_REPLACE_DESC_SIZE, 0, 0));
}

six_status_t
six_system_poweroff(const struct six_handle *power)
{

	return (__six_syscall4(SIX_SYS_six_system_poweroff,
	    (uint64_t)(uintptr_t)power, 0, 0, 0, 0));
}

six_status_t
six_task_clone(const struct six_task_clone_desc *desc,
    struct six_handle *task, uint64_t *role)
{

	return (__six_syscall4(SIX_SYS_six_task_clone,
	    (uint64_t)(uintptr_t)desc, (uint64_t)(uintptr_t)task,
	    SIX_TASK_CLONE_DESC_SIZE, 0, role));
}

six_status_t
six_task_wait(const struct six_handle *task, struct six_task_wait_info *info)
{

	return (__six_syscall4(SIX_SYS_six_task_wait,
	    (uint64_t)(uintptr_t)task, (uint64_t)(uintptr_t)info,
	    SIX_TASK_WAIT_INFO_SIZE, 0, 0));
}

six_status_t
six_compat_image_admit(const char *path, struct six_handle *image)
{

	return (__six_syscall4(SIX_SYS_six_compat_image_admit,
	    (uint64_t)(uintptr_t)path, (uint64_t)(uintptr_t)image,
	    SIX_HANDLE_SIZE, 0, 0));
}

six_status_t
six_compat_ticket_create(const struct six_handle *image,
    const struct six_compat_ticket_desc *desc, struct six_handle *ticket)
{

	return (__six_syscall4(SIX_SYS_six_compat_ticket_create,
	    (uint64_t)(uintptr_t)image, (uint64_t)(uintptr_t)desc,
	    (uint64_t)(uintptr_t)ticket, SIX_COMPAT_TICKET_DESC_SIZE, 0));
}

six_status_t
six_compat_launch(const struct six_handle *ticket)
{

	return (__six_syscall4(SIX_SYS_six_compat_launch,
	    (uint64_t)(uintptr_t)ticket, 0, 0, 0, 0));
}
