/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _SYS_SIX_ABI_H_
#define	_SYS_SIX_ABI_H_

#define	SIX_ABI_NOTE_VENDOR		"SIX"
#define	SIX_ABI_NOTE_NAMESZ		4
#define	SIX_ABI_NOTE_ALIGN		4
#define	NT_SIX_ABI			1

#define	SIX_ABI_EPOCH			1
#define	SIX_ABI_KERNEL_BUILD_ID		7
#define	SIX_ABI_FEATURE_AUTHORITY	0x0000000000000001
#define	SIX_ABI_FEATURE_TASK_REPLACE	0x0000000000000002
#define	SIX_ABI_FEATURE_IDENTITY	0x0000000000000004
#define	SIX_ABI_FEATURE_POWER		0x0000000000000008
#define	SIX_ABI_FEATURE_TASK_SUPERVISION 0x0000000000000010
#define	SIX_ABI_FEATURE_IMAGE_SEAL	0x0000000000000020
#define	SIX_ABI_SUPPORTED_FEATURES	(SIX_ABI_FEATURE_AUTHORITY | \
					 SIX_ABI_FEATURE_TASK_REPLACE | \
					 SIX_ABI_FEATURE_IDENTITY | \
					 SIX_ABI_FEATURE_POWER | \
					 SIX_ABI_FEATURE_TASK_SUPERVISION | \
					 SIX_ABI_FEATURE_IMAGE_SEAL)

#define	SIX_ABI_NOTE_SIZE		40
#define	SIX_ABI_INFO_SIZE		48
#define	SIX_ABI_INFO_SIZE_OFFSET	0
#define	SIX_ABI_INFO_EPOCH_OFFSET	4
#define	SIX_ABI_INFO_FEATURES_OFFSET	8
#define	SIX_ABI_INFO_BUILD_ID_OFFSET	16
#define	SIX_ABI_INFO_PERSONALITY_OFFSET	24
#define	SIX_ABI_INFO_RESERVED0_OFFSET	28
#define	SIX_ABI_INFO_RESERVED_OFFSET	32

#define	SIX_PERSONALITY_NATIVE		1

#define	SIX_STATUS_INVALID_ARGUMENT	0x5301
#define	SIX_STATUS_BAD_ADDRESS		0x5302
#define	SIX_STATUS_NOT_SUPPORTED	0x5303
#define	SIX_STATUS_RESOURCE_EXHAUSTED	0x5304
#define	SIX_STATUS_BAD_HANDLE		0x5305
#define	SIX_STATUS_STALE_HANDLE		0x5306
#define	SIX_STATUS_RIGHTS_DENIED	0x5307
#define	SIX_STATUS_REVOKED		0x5308
#define	SIX_STATUS_WRONG_OBJECT		0x5309
#define	SIX_STATUS_WOULD_BLOCK		0x530a
#define	SIX_STATUS_OVERFLOW		0x530b
#define	SIX_STATUS_INTERRUPTED		0x530c
#define	SIX_STATUS_WRONG_PERSONALITY	0x530d
#define	SIX_STATUS_LIMIT		0x530e
#define	SIX_STATUS_INTERNAL		0x53ff

#define	SIX_HANDLE_SIZE			16
#define	SIX_HANDLE_TABLE_OFFSET		0
#define	SIX_HANDLE_SLOT_OFFSET		8
#define	SIX_HANDLE_GENERATION_OFFSET	12

#define	SIX_HANDLE_INFO_SIZE		48
#define	SIX_HANDLE_INFO_SIZE_OFFSET	0
#define	SIX_HANDLE_INFO_TYPE_OFFSET	4
#define	SIX_HANDLE_INFO_OBJECT_ID_OFFSET	8
#define	SIX_HANDLE_INFO_GRANT_ID_OFFSET	16
#define	SIX_HANDLE_INFO_RIGHTS_OFFSET	24
#define	SIX_HANDLE_INFO_GRANT_GEN_OFFSET	32
#define	SIX_HANDLE_INFO_RESERVED_OFFSET	40

#define	SIX_TASK_CONTEXT_WORDS		5
#define	SIX_TASK_INFO_SIZE		120
#define	SIX_TASK_INFO_SIZE_OFFSET	0
#define	SIX_TASK_INFO_FLAGS_OFFSET	4
#define	SIX_TASK_INFO_GENERATION_OFFSET	8
#define	SIX_TASK_INFO_IMAGE_OFFSET	16
#define	SIX_TASK_INFO_CONTEXT_OFFSET	32
#define	SIX_TASK_INFO_PRINCIPAL_OFFSET	72
#define	SIX_TASK_INFO_DOMAIN_OFFSET	88
#define	SIX_TASK_INFO_POWER_OFFSET	104

#define	SIX_TASK_FLAG_SHADOW_NO_LEGACY_PRIVILEGE 0x00000001

#define	SIX_TASK_REPLACE_DESC_SIZE	72
#define	SIX_TASK_REPLACE_SIZE_OFFSET	0
#define	SIX_TASK_REPLACE_FLAGS_OFFSET	4
#define	SIX_TASK_REPLACE_GENERATION_OFFSET 8
#define	SIX_TASK_REPLACE_CONTEXT_OFFSET	16
#define	SIX_TASK_REPLACE_RESERVED_OFFSET	56

#define	SIX_TASK_CLONE_DESC_SIZE	64
#define	SIX_TASK_CLONE_SIZE_OFFSET	0
#define	SIX_TASK_CLONE_FLAGS_OFFSET	4
#define	SIX_TASK_CLONE_CONTEXT_OFFSET	8
#define	SIX_TASK_CLONE_RESERVED_OFFSET	48

#define	SIX_TASK_WAIT_INFO_SIZE		32
#define	SIX_TASK_WAIT_SIZE_OFFSET	0
#define	SIX_TASK_WAIT_FLAGS_OFFSET	4
#define	SIX_TASK_WAIT_STATUS_OFFSET	8
#define	SIX_TASK_WAIT_REASON_OFFSET	12
#define	SIX_TASK_WAIT_RESERVED_OFFSET	16

#define	SIX_SEAL_INFO_SIZE		176
#define	SIX_SEAL_INFO_SIZE_OFFSET	0
#define	SIX_SEAL_INFO_FLAGS_OFFSET	4
#define	SIX_SEAL_INFO_FSID_OFFSET	8
#define	SIX_SEAL_INFO_FILE_ID_OFFSET	16
#define	SIX_SEAL_INFO_FILE_GEN_OFFSET	24
#define	SIX_SEAL_INFO_FILE_SIZE_OFFSET	32
#define	SIX_SEAL_INFO_PRINCIPAL_OFFSET	40
#define	SIX_SEAL_INFO_DOMAIN_OFFSET	48
#define	SIX_SEAL_INFO_DOMAIN_GEN_OFFSET	56
#define	SIX_SEAL_INFO_POLICY_EPOCH_OFFSET 64
#define	SIX_SEAL_INFO_DIGEST_SIZE_OFFSET 72
#define	SIX_SEAL_INFO_DIGEST_TYPE_OFFSET 80
#define	SIX_SEAL_INFO_DIGEST_OFFSET	96
#define	SIX_SEAL_INFO_RESERVED_OFFSET	160
#define	SIX_SEAL_DIGEST_TYPE_SIZE	16
#define	SIX_SEAL_DIGEST_SIZE		64
#define	SIX_SEAL_INFO_VERIEXEC		0x00000001

#define	SIX_TASK_CLONE_CHILD		0
#define	SIX_TASK_CLONE_PARENT		1
#define	SIX_TASK_WAIT_EXITED		1
#define	SIX_TASK_WAIT_SIGNALED		2

#define	SIX_TASK_CONTEXT_ATOM_MAGIC	0x53495841544f4d31ULL
#define	SIX_TASK_CONTEXT_ATOM_WORKER	0x534958574f524b31ULL
#define	SIX_TASK_CONTEXT_ATOM_SERVICES	1
#define	SIX_TASK_CONTEXT_ATOM_RESTARTS	2

#define	SIX_OBJECT_EVENT		1
#define	SIX_OBJECT_IMAGE		2
#define	SIX_OBJECT_PRINCIPAL		3
#define	SIX_OBJECT_DOMAIN		4
#define	SIX_OBJECT_POWER		5
#define	SIX_OBJECT_TASK			6
#define	SIX_OBJECT_SEAL			7

#define	SIX_RIGHT_QUERY			0x0000000000000001
#define	SIX_RIGHT_DERIVE		0x0000000000000002
#define	SIX_RIGHT_REVOKE		0x0000000000000004
#define	SIX_RIGHT_EVENT_SIGNAL		0x0000000000000100
#define	SIX_RIGHT_EVENT_WAIT		0x0000000000000200
#define	SIX_RIGHT_TASK_REPLACE		0x0000000000001000
#define	SIX_RIGHT_TASK_WAIT		0x0000000000002000
#define	SIX_RIGHT_TASK_CLONE		0x0000000000004000
#define	SIX_RIGHT_SEAL_CONSUME		0x0000000000008000
#define	SIX_RIGHT_POWER_OFF		0x0000000000010000
#define	SIX_RIGHTS_EVENT_ALL		0x0000000000000307
#define	SIX_RIGHTS_IMAGE_ALL		0x0000000000001007
#define	SIX_RIGHTS_TASK_ALL		0x0000000000002007
#define	SIX_RIGHTS_SEAL_ALL		0x0000000000008007
#define	SIX_RIGHTS_PRINCIPAL_SELF	SIX_RIGHT_QUERY
#define	SIX_RIGHTS_DOMAIN_SELF		SIX_RIGHT_QUERY
#define	SIX_RIGHTS_POWER_ALL		0x0000000000010007

#ifndef __ASSEMBLER__
#include <sys/types.h>

struct six_abi_note {
	uint32_t	san_epoch;
	uint32_t	san_size;
	uint64_t	san_required_features;
	uint64_t	san_min_kernel_build_id;
	uint64_t	san_reserved[2];
};

struct six_abi_info {
	uint32_t	sai_size;
	uint32_t	sai_epoch;
	uint64_t	sai_features;
	uint64_t	sai_kernel_build_id;
	uint32_t	sai_personality;
	uint32_t	sai_reserved0;
	uint64_t	sai_reserved[2];
};

struct six_handle {
	uint64_t	sh_table;
	uint32_t	sh_slot;
	uint32_t	sh_generation;
};

struct six_handle_info {
	uint32_t	shi_size;
	uint32_t	shi_type;
	uint64_t	shi_object_id;
	uint64_t	shi_grant_id;
	uint64_t	shi_rights;
	uint64_t	shi_grant_generation;
	uint64_t	shi_reserved;
};

struct six_task_info {
	uint32_t	sti_size;
	uint32_t	sti_flags;
	uint64_t	sti_generation;
	struct six_handle sti_image;
	uint64_t	sti_context[SIX_TASK_CONTEXT_WORDS];
	struct six_handle sti_principal;
	struct six_handle sti_domain;
	struct six_handle sti_power;
};

struct six_task_replace_desc {
	uint32_t	str_size;
	uint32_t	str_flags;
	uint64_t	str_expected_generation;
	uint64_t	str_context[SIX_TASK_CONTEXT_WORDS];
	uint64_t	str_reserved[2];
};

struct six_task_clone_desc {
	uint32_t	stc_size;
	uint32_t	stc_flags;
	uint64_t	stc_context[SIX_TASK_CONTEXT_WORDS];
	uint64_t	stc_reserved[2];
};

struct six_task_wait_info {
	uint32_t	swi_size;
	uint32_t	swi_flags;
	int32_t		swi_status;
	uint32_t	swi_reason;
	uint64_t	swi_reserved[2];
};

struct six_seal_info {
	uint32_t	si_size;
	uint32_t	si_flags;
	uint64_t	si_file_system;
	uint64_t	si_file_id;
	uint64_t	si_file_generation;
	uint64_t	si_file_size;
	uint64_t	si_principal_id;
	uint64_t	si_domain_id;
	uint64_t	si_domain_generation;
	uint64_t	si_policy_epoch;
	uint32_t	si_digest_size;
	uint32_t	si_reserved0;
	char		si_digest_type[SIX_SEAL_DIGEST_TYPE_SIZE];
	uint8_t		si_digest[SIX_SEAL_DIGEST_SIZE];
	uint64_t	si_reserved[2];
};
#endif

#endif /* !_SYS_SIX_ABI_H_ */
