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
SIX_ASSERT_SIZE(struct six_file_io_desc, SIX_FILE_IO_DESC_SIZE);
SIX_ASSERT_OFFSET(struct six_file_io_desc, sfi_size,
    SIX_FILE_IO_SIZE_OFFSET);
SIX_ASSERT_OFFSET(struct six_file_io_desc, sfi_flags,
    SIX_FILE_IO_FLAGS_OFFSET);
SIX_ASSERT_OFFSET(struct six_file_io_desc, sfi_offset,
    SIX_FILE_IO_OFFSET_OFFSET);
SIX_ASSERT_OFFSET(struct six_file_io_desc, sfi_buffer,
    SIX_FILE_IO_BUFFER_OFFSET);
SIX_ASSERT_OFFSET(struct six_file_io_desc, sfi_length,
    SIX_FILE_IO_LENGTH_OFFSET);
SIX_ASSERT_OFFSET(struct six_file_io_desc, sfi_actual,
    SIX_FILE_IO_ACTUAL_OFFSET);
SIX_ASSERT_OFFSET(struct six_file_io_desc, sfi_reserved,
    SIX_FILE_IO_RESERVED_OFFSET);
SIX_ASSERT_SIZE(struct six_file_info, SIX_FILE_INFO_SIZE);
SIX_ASSERT_OFFSET(struct six_file_info, sfi_size,
    SIX_FILE_INFO_SIZE_OFFSET);
SIX_ASSERT_OFFSET(struct six_file_info, sfi_flags,
    SIX_FILE_INFO_FLAGS_OFFSET);
SIX_ASSERT_OFFSET(struct six_file_info, sfi_file_size,
    SIX_FILE_INFO_FILE_SIZE_OFFSET);
SIX_ASSERT_OFFSET(struct six_file_info, sfi_file_system,
    SIX_FILE_INFO_FSID_OFFSET);
SIX_ASSERT_OFFSET(struct six_file_info, sfi_file_id,
    SIX_FILE_INFO_FILE_ID_OFFSET);
SIX_ASSERT_OFFSET(struct six_file_info, sfi_file_generation,
    SIX_FILE_INFO_FILE_GEN_OFFSET);
SIX_ASSERT_OFFSET(struct six_file_info, sfi_class,
    SIX_FILE_INFO_CLASS_OFFSET);
SIX_ASSERT_OFFSET(struct six_file_info, sfi_reserved0,
    SIX_FILE_INFO_RESERVED0_OFFSET);
SIX_ASSERT_OFFSET(struct six_file_info, sfi_policy_epoch,
    SIX_FILE_INFO_EPOCH_OFFSET);
SIX_ASSERT_OFFSET(struct six_file_info, sfi_reserved,
    SIX_FILE_INFO_RESERVED_OFFSET);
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
SIX_ASSERT_SIZE(struct six_sxi_admit_desc, SIX_SXI_ADMIT_DESC_SIZE);
SIX_ASSERT_OFFSET(struct six_sxi_admit_desc, sad_size,
    SIX_SXI_ADMIT_SIZE_OFFSET);
SIX_ASSERT_OFFSET(struct six_sxi_admit_desc, sad_flags,
    SIX_SXI_ADMIT_FLAGS_OFFSET);
SIX_ASSERT_OFFSET(struct six_sxi_admit_desc, sad_release_sequence,
    SIX_SXI_ADMIT_RELEASE_OFFSET);
SIX_ASSERT_OFFSET(struct six_sxi_admit_desc, sad_policy_epoch,
    SIX_SXI_ADMIT_POLICY_OFFSET);
SIX_ASSERT_OFFSET(struct six_sxi_admit_desc, sad_trust_epoch,
    SIX_SXI_ADMIT_TRUST_OFFSET);
SIX_ASSERT_OFFSET(struct six_sxi_admit_desc, sad_architecture,
    SIX_SXI_ADMIT_ARCH_OFFSET);
SIX_ASSERT_OFFSET(struct six_sxi_admit_desc, sad_personality,
    SIX_SXI_ADMIT_PERSONALITY_OFFSET);
SIX_ASSERT_OFFSET(struct six_sxi_admit_desc, sad_abi_epoch,
    SIX_SXI_ADMIT_ABI_OFFSET);
SIX_ASSERT_OFFSET(struct six_sxi_admit_desc, sad_requested_grants,
    SIX_SXI_ADMIT_GRANTS_OFFSET);
SIX_ASSERT_OFFSET(struct six_sxi_admit_desc, sad_application_id,
    SIX_SXI_ADMIT_APP_ID_OFFSET);
SIX_ASSERT_OFFSET(struct six_sxi_admit_desc, sad_entry_path,
    SIX_SXI_ADMIT_ENTRY_OFFSET);
SIX_ASSERT_OFFSET(struct six_sxi_admit_desc, sad_manifest_path,
    SIX_SXI_ADMIT_MANIFEST_OFFSET);
SIX_ASSERT_OFFSET(struct six_sxi_admit_desc, sad_publisher_path,
    SIX_SXI_ADMIT_PUBLISHER_OFFSET);
SIX_ASSERT_OFFSET(struct six_sxi_admit_desc, sad_entry_digest,
    SIX_SXI_ADMIT_ENTRY_DIGEST_OFFSET);
SIX_ASSERT_OFFSET(struct six_sxi_admit_desc, sad_manifest_digest,
    SIX_SXI_ADMIT_MANIFEST_DIGEST_OFFSET);
SIX_ASSERT_OFFSET(struct six_sxi_admit_desc, sad_publisher_digest,
    SIX_SXI_ADMIT_PUBLISHER_DIGEST_OFFSET);
SIX_ASSERT_OFFSET(struct six_sxi_admit_desc, sad_release_id,
    SIX_SXI_ADMIT_RELEASE_ID_OFFSET);
SIX_ASSERT_OFFSET(struct six_sxi_admit_desc, sad_reserved,
    SIX_SXI_ADMIT_RESERVED_OFFSET);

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

six_status_t
six_sxi_image_admit(const char *admission_path, struct six_handle *image)
{

	return (__six_syscall4(SIX_SYS_six_sxi_image_admit,
	    (uint64_t)(uintptr_t)admission_path, (uint64_t)(uintptr_t)image,
	    SIX_HANDLE_SIZE, 0, 0));
}

six_status_t
six_file_from_seal(const struct six_handle *seal, uint64_t rights,
    struct six_handle *file)
{

	return (__six_syscall4(SIX_SYS_six_file_from_seal,
	    (uint64_t)(uintptr_t)seal, rights, (uint64_t)(uintptr_t)file,
	    SIX_HANDLE_SIZE, 0));
}

six_status_t
six_file_read(const struct six_handle *file, uint64_t offset, void *buffer,
    uint64_t length, uint64_t *actual)
{
	struct six_file_io_desc io;
	six_status_t status;

	if (actual == 0)
		return (SIX_STATUS_INVALID_ARGUMENT);
	io.sfi_size = sizeof(io);
	io.sfi_flags = 0;
	io.sfi_offset = offset;
	io.sfi_buffer = (uint64_t)(uintptr_t)buffer;
	io.sfi_length = length;
	io.sfi_actual = 0;
	io.sfi_reserved[0] = 0;
	io.sfi_reserved[1] = 0;
	io.sfi_reserved[2] = 0;
	status = __six_syscall4(SIX_SYS_six_file_read,
	    (uint64_t)(uintptr_t)file, (uint64_t)(uintptr_t)&io,
	    SIX_FILE_IO_DESC_SIZE, 0, 0);
	if (status == SIX_STATUS_OK)
		*actual = io.sfi_actual;
	return (status);
}

six_status_t
six_state_admit(const char *path, uint64_t rights, struct six_handle *state)
{

	return (__six_syscall4(SIX_SYS_six_state_admit,
	    (uint64_t)(uintptr_t)path, rights, (uint64_t)(uintptr_t)state,
	    SIX_HANDLE_SIZE, 0));
}

six_status_t
six_file_write(const struct six_handle *state, uint64_t offset,
    const void *buffer, uint64_t length, uint64_t *actual)
{
	struct six_file_io_desc io;
	six_status_t status;

	if (actual == 0)
		return (SIX_STATUS_INVALID_ARGUMENT);
	io.sfi_size = sizeof(io);
	io.sfi_flags = 0;
	io.sfi_offset = offset;
	io.sfi_buffer = (uint64_t)(uintptr_t)buffer;
	io.sfi_length = length;
	io.sfi_actual = 0;
	io.sfi_reserved[0] = 0;
	io.sfi_reserved[1] = 0;
	io.sfi_reserved[2] = 0;
	status = __six_syscall4(SIX_SYS_six_file_write,
	    (uint64_t)(uintptr_t)state, (uint64_t)(uintptr_t)&io,
	    SIX_FILE_IO_DESC_SIZE, 0, 0);
	if (status == SIX_STATUS_OK)
		*actual = io.sfi_actual;
	return (status);
}

six_status_t
six_file_stat(const struct six_handle *file, struct six_file_info *info)
{

	return (__six_syscall4(SIX_SYS_six_file_stat,
	    (uint64_t)(uintptr_t)file, (uint64_t)(uintptr_t)info,
	    SIX_FILE_INFO_SIZE, 0, 0));
}

static six_status_t
six_connection_io(uint64_t syscall_number, const struct six_handle *connection,
    const void *buffer, uint64_t length, uint64_t *actual)
{
	struct six_network_io_desc io;
	six_status_t status;

	if (actual == 0)
		return (SIX_STATUS_INVALID_ARGUMENT);
	io.sni_size = sizeof(io);
	io.sni_flags = 0;
	io.sni_buffer = (uint64_t)(uintptr_t)buffer;
	io.sni_length = length;
	io.sni_actual = 0;
	io.sni_reserved[0] = 0;
	io.sni_reserved[1] = 0;
	status = __six_syscall4(syscall_number,
	    (uint64_t)(uintptr_t)connection, (uint64_t)(uintptr_t)&io,
	    SIX_NETWORK_IO_DESC_SIZE, 0, 0);
	if (status == SIX_STATUS_OK)
		*actual = io.sni_actual;
	return (status);
}

six_status_t
six_connection_send(const struct six_handle *connection, const void *buffer,
    uint64_t length, uint64_t *actual)
{

	return (six_connection_io(SIX_SYS_six_connection_send, connection,
	    buffer, length, actual));
}

six_status_t
six_connection_receive(const struct six_handle *connection, void *buffer,
    uint64_t length, uint64_t *actual)
{

	return (six_connection_io(SIX_SYS_six_connection_receive, connection,
	    buffer, length, actual));
}

six_status_t
six_network_endpoint_query(const struct six_handle *network,
    struct six_endpoint_policy *endpoint)
{

	return (__six_syscall4(SIX_SYS_six_network_endpoint_query,
	    (uint64_t)(uintptr_t)network, (uint64_t)(uintptr_t)endpoint,
	    SIX_ENDPOINT_POLICY_SIZE, 0, 0));
}

six_status_t
six_listener_accept(const struct six_handle *listener,
    struct six_handle *connection)
{

	return (__six_syscall4(SIX_SYS_six_listener_accept,
	    (uint64_t)(uintptr_t)listener, (uint64_t)(uintptr_t)connection,
	    SIX_HANDLE_SIZE, 0, 0));
}

six_status_t
six_portal_request_create(const struct six_portal_request_desc *desc,
    struct six_handle *request)
{

	return (__six_syscall4(SIX_SYS_six_portal_request_create,
	    (uint64_t)(uintptr_t)desc, (uint64_t)(uintptr_t)request,
	    SIX_PORTAL_REQUEST_DESC_SIZE, 0, 0));
}

six_status_t
six_portal_response_take(const struct six_handle *response,
    struct six_portal_response_info *info)
{

	return (__six_syscall4(SIX_SYS_six_portal_response_take,
	    (uint64_t)(uintptr_t)response, (uint64_t)(uintptr_t)info,
	    SIX_PORTAL_RESPONSE_INFO_SIZE, 0, 0));
}

six_status_t
six_portal_response_collect(const struct six_handle *request,
    struct six_handle *response)
{

	return (__six_syscall4(SIX_SYS_six_portal_response_collect,
	    (uint64_t)(uintptr_t)request, (uint64_t)(uintptr_t)response,
	    SIX_HANDLE_SIZE, 0, 0));
}

six_status_t
six_portal_broker_register(const struct six_handle *task, uint64_t seat,
    uint64_t session)
{

	return (__six_syscall4(SIX_SYS_six_portal_broker_register,
	    (uint64_t)(uintptr_t)task, seat, session, 0, 0));
}

six_status_t
six_portal_session_update(uint64_t focus, uint32_t flags)
{

	return (__six_syscall4(SIX_SYS_six_portal_session_update,
	    focus, flags, 0, 0, 0));
}

six_status_t
six_portal_request_route(const struct six_handle *task,
    const struct six_handle *request, const struct six_handle *broker)
{

	return (__six_syscall4(SIX_SYS_six_portal_request_route,
	    (uint64_t)(uintptr_t)task, (uint64_t)(uintptr_t)request,
	    (uint64_t)(uintptr_t)broker, 0, 0));
}

six_status_t
six_portal_prompt_read(const struct six_handle *task,
    const struct six_handle *request, struct six_portal_prompt_info *info)
{

	return (__six_syscall4(SIX_SYS_six_portal_prompt_read,
	    (uint64_t)(uintptr_t)task, (uint64_t)(uintptr_t)request,
	    (uint64_t)(uintptr_t)info, SIX_PORTAL_PROMPT_INFO_SIZE, 0));
}

six_status_t
six_portal_prompt_resolve(const struct six_handle *task,
    const struct six_handle *request,
    const struct six_portal_decision_desc *decision)
{

	return (__six_syscall4(SIX_SYS_six_portal_prompt_resolve,
	    (uint64_t)(uintptr_t)task, (uint64_t)(uintptr_t)request,
	    (uint64_t)(uintptr_t)decision, SIX_PORTAL_DECISION_DESC_SIZE, 0));
}

six_status_t
six_handle_send(const struct six_handle *task,
    const struct six_handle_message_desc *message)
{

	return (__six_syscall4(SIX_SYS_six_handle_send,
	    (uint64_t)(uintptr_t)task, (uint64_t)(uintptr_t)message,
	    SIX_HANDLE_MESSAGE_DESC_SIZE, 0, 0));
}

six_status_t
six_handle_receive(struct six_handle_message_info *message)
{

	return (__six_syscall4(SIX_SYS_six_handle_receive,
	    (uint64_t)(uintptr_t)message, SIX_HANDLE_MESSAGE_INFO_SIZE, 0, 0, 0));
}

six_status_t
six_clock_create(uint32_t kind, uint64_t rights, struct six_handle *clock)
{

	return (__six_syscall4(SIX_SYS_six_clock_create, kind, rights,
	    (uint64_t)(uintptr_t)clock, SIX_HANDLE_SIZE, 0));
}

six_status_t
six_clock_read(const struct six_handle *clock, struct six_clock_info *info)
{

	return (__six_syscall4(SIX_SYS_six_clock_read,
	    (uint64_t)(uintptr_t)clock, (uint64_t)(uintptr_t)info,
	    SIX_CLOCK_INFO_SIZE, 0, 0));
}

six_status_t
six_random_create(uint64_t rights, struct six_handle *random)
{

	return (__six_syscall4(SIX_SYS_six_random_create, rights,
	    (uint64_t)(uintptr_t)random, SIX_HANDLE_SIZE, 0, 0));
}

six_status_t
six_random_read(const struct six_handle *random, void *buffer, uint32_t size)
{

	return (__six_syscall4(SIX_SYS_six_random_read,
	    (uint64_t)(uintptr_t)random, (uint64_t)(uintptr_t)buffer, size, 0, 0));
}

six_status_t
six_timer_create(const struct six_handle *clock, uint64_t rights,
    struct six_handle *timer)
{

	return (__six_syscall4(SIX_SYS_six_timer_create,
	    (uint64_t)(uintptr_t)clock, rights, (uint64_t)(uintptr_t)timer,
	    SIX_HANDLE_SIZE, 0));
}

six_status_t
six_timer_arm(const struct six_handle *timer,
    const struct six_timer_arm_desc *desc)
{

	return (__six_syscall4(SIX_SYS_six_timer_arm,
	    (uint64_t)(uintptr_t)timer, (uint64_t)(uintptr_t)desc,
	    SIX_TIMER_ARM_DESC_SIZE, 0, 0));
}

six_status_t
six_timer_take(const struct six_handle *timer, struct six_timer_info *info)
{

	return (__six_syscall4(SIX_SYS_six_timer_take,
	    (uint64_t)(uintptr_t)timer, (uint64_t)(uintptr_t)info,
	    SIX_TIMER_INFO_SIZE, 0, 0));
}

six_status_t
six_wait_many(const struct six_wait_entry *entries, uint32_t count,
    const struct six_handle *cancel, struct six_wait_result *result)
{

	return (__six_syscall4(SIX_SYS_six_wait_many,
	    (uint64_t)(uintptr_t)entries, count, (uint64_t)(uintptr_t)cancel,
	    (uint64_t)(uintptr_t)result, 0));
}

six_status_t
six_channel_create(const struct six_channel_desc *desc,
    struct six_channel_pair *pair)
{

	return (__six_syscall4(SIX_SYS_six_channel_create,
	    (uint64_t)(uintptr_t)desc, SIX_CHANNEL_DESC_SIZE,
	    (uint64_t)(uintptr_t)pair, 0, 0));
}

six_status_t
six_channel_send(const struct six_handle *endpoint, const void *buffer,
    uint32_t size, uint64_t tag)
{

	return (__six_syscall4(SIX_SYS_six_channel_send,
	    (uint64_t)(uintptr_t)endpoint, (uint64_t)(uintptr_t)buffer,
	    size, tag, 0));
}

six_status_t
six_channel_receive(const struct six_handle *endpoint, void *buffer,
    uint32_t capacity, struct six_channel_info *info)
{

	return (__six_syscall4(SIX_SYS_six_channel_receive,
	    (uint64_t)(uintptr_t)endpoint, (uint64_t)(uintptr_t)buffer,
	    capacity, (uint64_t)(uintptr_t)info, 0));
}

six_status_t
six_channel_send_handle(const struct six_handle *endpoint,
    const struct six_channel_handle_desc *desc, const void *buffer, uint32_t size)
{

	return (__six_syscall4(SIX_SYS_six_channel_send_handle,
	    (uint64_t)(uintptr_t)endpoint, (uint64_t)(uintptr_t)desc,
	    (uint64_t)(uintptr_t)buffer, size, 0));
}

six_status_t
six_channel_receive_handle(const struct six_handle *endpoint, void *buffer,
    uint32_t capacity, struct six_channel_handle_info *info)
{

	return (__six_syscall4(SIX_SYS_six_channel_receive_handle,
	    (uint64_t)(uintptr_t)endpoint, (uint64_t)(uintptr_t)buffer,
	    capacity, (uint64_t)(uintptr_t)info, 0));
}
