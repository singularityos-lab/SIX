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
#define	SIX_ABI_KERNEL_BUILD_ID		34
#define	SIX_ABI_FEATURE_AUTHORITY	0x0000000000000001
#define	SIX_ABI_FEATURE_TASK_REPLACE	0x0000000000000002
#define	SIX_ABI_FEATURE_IDENTITY	0x0000000000000004
#define	SIX_ABI_FEATURE_POWER		0x0000000000000008
#define	SIX_ABI_FEATURE_TASK_SUPERVISION 0x0000000000000010
#define	SIX_ABI_FEATURE_IMAGE_SEAL	0x0000000000000020
#define	SIX_ABI_FEATURE_COMPAT_LAUNCH	0x0000000000000040
#define	SIX_ABI_FEATURE_SXI_LAUNCH	0x0000000000000080
#define	SIX_ABI_FEATURE_FILE_AUTHORITY	0x0000000000000100
#define	SIX_ABI_FEATURE_STATE_AUTHORITY	0x0000000000000200
#define	SIX_ABI_FEATURE_NETWORK_AUTHORITY 0x0000000000000400
#define	SIX_ABI_FEATURE_PORTAL_AUTHORITY 0x0000000000000800
#define	SIX_ABI_FEATURE_PORTAL_COLLECT	0x0000000000001000
#define	SIX_ABI_FEATURE_PORTAL_SESSION	0x0000000000002000
#define	SIX_ABI_FEATURE_PORTAL_PROMPT	0x0000000000004000
#define	SIX_ABI_FEATURE_HANDLE_MAILBOX	0x0000000000008000
#define	SIX_ABI_FEATURE_CLOCK_RANDOM	0x0000000000010000
#define	SIX_ABI_FEATURE_TIMER		0x0000000000020000
#define	SIX_ABI_FEATURE_WAIT_MANY	0x0000000000040000
#define	SIX_ABI_FEATURE_WAIT_PORTAL	0x0000000000080000
#define	SIX_ABI_FEATURE_WAIT_TASK	0x0000000000100000
#define	SIX_ABI_FEATURE_CHANNEL_DATA	0x0000000000200000
#define	SIX_ABI_FEATURE_WAIT_CHANNEL	0x0000000000400000
#define	SIX_ABI_FEATURE_CHANNEL_HANDLE	0x0000000000800000
#define	SIX_ABI_FEATURE_DOMAIN_QUERY	0x0000000001000000
#define	SIX_ABI_FEATURE_DOMAIN_BUDGET	0x0000000002000000
#define	SIX_ABI_FEATURE_DOMAIN_CREATE	0x0000000004000000
#define	SIX_ABI_FEATURE_DOMAIN_LAUNCH	0x0000000008000000
#define	SIX_ABI_FEATURE_DOMAIN_CONTROL	0x0000000010000000
#define	SIX_ABI_FEATURE_SXI_PUBLISHER_IDENTITY 0x0000000020000000
#define	SIX_ABI_FEATURE_DOMAIN_SUCCESSOR	0x0000000040000000
#define	SIX_ABI_FEATURE_MEMORY		0x0000000080000000
#define	SIX_ABI_FEATURE_THREAD		0x0000000100000000
#define	SIX_ABI_FEATURE_DEVICE_IO	0x0000000200000000
#define	SIX_ABI_FEATURE_BROKER_IMPORT	0x0000000400000000
#define	SIX_ABI_FEATURE_NAME_RESOLUTION 0x0000000800000000
#define	SIX_ABI_FEATURE_STATE_LIFECYCLE 0x0000001000000000
#define	SIX_ABI_FEATURE_ANTIROLLBACK_COMMIT 0x0000002000000000
#define	SIX_ABI_FEATURE_DEVELOPER_SPAWN	0x0000004000000000
#define	SIX_ABI_FEATURE_BOOT_LINUX	0x0000008000000000
#define	SIX_ABI_SUPPORTED_FEATURES	(SIX_ABI_FEATURE_AUTHORITY | \
					 SIX_ABI_FEATURE_TASK_REPLACE | \
					 SIX_ABI_FEATURE_IDENTITY | \
					 SIX_ABI_FEATURE_POWER | \
					 SIX_ABI_FEATURE_TASK_SUPERVISION | \
					 SIX_ABI_FEATURE_IMAGE_SEAL | \
					 SIX_ABI_FEATURE_COMPAT_LAUNCH | \
					 SIX_ABI_FEATURE_SXI_LAUNCH | \
					 SIX_ABI_FEATURE_FILE_AUTHORITY | \
					 SIX_ABI_FEATURE_STATE_AUTHORITY | \
					 SIX_ABI_FEATURE_NETWORK_AUTHORITY | \
					 SIX_ABI_FEATURE_PORTAL_AUTHORITY | \
					 SIX_ABI_FEATURE_PORTAL_COLLECT | \
					 SIX_ABI_FEATURE_PORTAL_SESSION | \
					 SIX_ABI_FEATURE_PORTAL_PROMPT | \
					 SIX_ABI_FEATURE_HANDLE_MAILBOX | \
					 SIX_ABI_FEATURE_CLOCK_RANDOM | \
					 SIX_ABI_FEATURE_TIMER | \
					 SIX_ABI_FEATURE_WAIT_MANY | \
					 SIX_ABI_FEATURE_WAIT_PORTAL | \
					 SIX_ABI_FEATURE_WAIT_TASK | \
					 SIX_ABI_FEATURE_CHANNEL_DATA | \
					 SIX_ABI_FEATURE_WAIT_CHANNEL | \
					 SIX_ABI_FEATURE_CHANNEL_HANDLE | \
					 SIX_ABI_FEATURE_DOMAIN_QUERY | \
					 SIX_ABI_FEATURE_DOMAIN_BUDGET | \
					 SIX_ABI_FEATURE_DOMAIN_CREATE | \
					 SIX_ABI_FEATURE_DOMAIN_LAUNCH | \
					 SIX_ABI_FEATURE_DOMAIN_CONTROL | \
					 SIX_ABI_FEATURE_SXI_PUBLISHER_IDENTITY | \
					 SIX_ABI_FEATURE_DOMAIN_SUCCESSOR | \
					 SIX_ABI_FEATURE_MEMORY | \
					 SIX_ABI_FEATURE_THREAD | \
					 SIX_ABI_FEATURE_DEVICE_IO | \
					 SIX_ABI_FEATURE_BROKER_IMPORT | \
					 SIX_ABI_FEATURE_NAME_RESOLUTION | \
					 SIX_ABI_FEATURE_STATE_LIFECYCLE | \
					 SIX_ABI_FEATURE_ANTIROLLBACK_COMMIT | \
					 SIX_ABI_FEATURE_DEVELOPER_SPAWN | \
					 SIX_ABI_FEATURE_BOOT_LINUX)

#define	SIX_DOMAIN_INFO_SIZE		112
#define	SIX_DOMAIN_INFO_SIZE_OFFSET	0
#define	SIX_DOMAIN_INFO_STATE_OFFSET	4
#define	SIX_DOMAIN_INFO_ID_OFFSET	8
#define	SIX_DOMAIN_INFO_GENERATION_OFFSET 16
#define	SIX_DOMAIN_INFO_EPOCH_OFFSET	24
#define	SIX_DOMAIN_INFO_USED_OFFSET	32
#define	SIX_DOMAIN_INFO_LIMIT_OFFSET	72
#define	SIX_DOMAIN_INFO_ACTIVE		1
#define	SIX_DOMAIN_INFO_REVOKING		2
#define	SIX_DOMAIN_INFO_DEAD		3
#define	SIX_DOMAIN_RESOURCE_TASK		0
#define	SIX_DOMAIN_RESOURCE_MEMORY	1
#define	SIX_DOMAIN_RESOURCE_HANDLE	2
#define	SIX_DOMAIN_RESOURCE_IPC		3
#define	SIX_DOMAIN_RESOURCE_REQUEST	4
#define	SIX_DOMAIN_RESOURCE_COUNT	5
#define	SIX_DOMAIN_CREATE_DESC_SIZE	64
#define	SIX_DOMAIN_TOKEN_SIZE		16
#define	SIX_DOMAIN_LAUNCH_DESC_SIZE	64
#define	SIX_DOMAIN_CONTROL_DESC_SIZE	40
#define	SIX_DOMAIN_CONTROL_QUERY		0
#define	SIX_DOMAIN_CONTROL_BUDGET	1
#define	SIX_DOMAIN_CONTROL_EPOCH		2
#define	SIX_DOMAIN_CONTROL_TEARDOWN	3
#define	SIX_DOMAIN_CONTROL_RELEASE	4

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
#define	SIX_PERSONALITY_BSD		2
#define	SIX_PERSONALITY_LINUX		3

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
#define	SIX_STATUS_TICKET_USED		0x530f
#define	SIX_STATUS_LINUX_DENIED		0x5310
#define	SIX_STATUS_BUFFER_TOO_SMALL	0x5311
#define	SIX_STATUS_PEER_CLOSED		0x5312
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
#define	SIX_SEAL_INFO_RESERVED0_OFFSET	76
#define	SIX_SEAL_INFO_DIGEST_TYPE_OFFSET 80
#define	SIX_SEAL_INFO_DIGEST_OFFSET	96
#define	SIX_SEAL_INFO_RESERVED_OFFSET	160
#define	SIX_SEAL_DIGEST_TYPE_SIZE	16
#define	SIX_SEAL_DIGEST_SIZE		64
#define	SIX_SEAL_INFO_VERIEXEC		0x00000001

#define	SIX_COMPAT_TICKET_DESC_SIZE	48
#define	SIX_COMPAT_TICKET_SIZE_OFFSET	0
#define	SIX_COMPAT_TICKET_FLAGS_OFFSET	4
#define	SIX_COMPAT_TICKET_GENERATION_OFFSET 8
#define	SIX_COMPAT_TICKET_PERSONALITY_OFFSET 16
#define	SIX_COMPAT_TICKET_PROFILE_OFFSET 20
#define	SIX_COMPAT_TICKET_CONFINEMENT_OFFSET 24
#define	SIX_COMPAT_TICKET_RESERVED0_OFFSET 28
#define	SIX_COMPAT_TICKET_RESERVED_OFFSET 32

#define	SIX_TASK_CLONE_CHILD		0
#define	SIX_TASK_CLONE_PARENT		1
#define	SIX_TASK_WAIT_EXITED		1
#define	SIX_TASK_WAIT_SIGNALED		2

#define	SIX_COMPAT_AUTHORITY_PROFILE_MANAGED 1
#define	SIX_COMPAT_CONFINEMENT_MANAGED	0x00000001

#define	SIX_DEVELOPER_UNCONFINED		0x00000001
#define	SIX_DEVELOPER_SYSTEM		0x00000002
#define	SIX_DEVELOPER_TICKET_DESC_SIZE	80
#define	SIX_DEVELOPER_TICKET_INFO_SIZE	32
#define	SIX_DEVELOPER_SPAWN_DESC_SIZE	48
#define	SIX_DEVELOPER_STRINGS_MAX	16384
#define	SIX_DEVELOPER_VECTOR_MAX		64
#define	SIX_BOOT_LINUX_DESC_SIZE		16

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
#define	SIX_OBJECT_COMPAT_TICKET	8
#define	SIX_OBJECT_SXI_IMAGE		9
#define	SIX_OBJECT_FILE			10
#define	SIX_OBJECT_STATE		11
#define	SIX_OBJECT_CONNECTION		12
#define	SIX_OBJECT_LISTENER		13
#define	SIX_OBJECT_PORTAL_REQUEST	14
#define	SIX_OBJECT_PORTAL_RESPONSE	15
#define	SIX_OBJECT_DEVICE		16
#define	SIX_OBJECT_DISPLAY		17
#define	SIX_OBJECT_CLOCK		18
#define	SIX_OBJECT_RANDOM		19
#define	SIX_OBJECT_TIMER		20
#define	SIX_OBJECT_CHANNEL_SEND		21
#define	SIX_OBJECT_CHANNEL_RECEIVE	22
#define	SIX_OBJECT_MEMORY		23
#define	SIX_OBJECT_THREAD		24
#define	SIX_OBJECT_RESOLUTION		25
#define	SIX_OBJECT_DEVELOPER_IMAGE	26
#define	SIX_OBJECT_DEVELOPER_TICKET	27

#define	SIX_THREAD_CREATE_DESC_SIZE	96
#define	SIX_THREAD_INFO_SIZE		24
#define	SIX_THREAD_CREATE_SIZE_OFFSET	0
#define	SIX_THREAD_CREATE_FLAGS_OFFSET	4
#define	SIX_THREAD_CREATE_ENTRY_OFFSET	8
#define	SIX_THREAD_CREATE_ARGUMENT_OFFSET 16
#define	SIX_THREAD_CREATE_STACK_OFFSET	24
#define	SIX_THREAD_CREATE_STACK_ADDRESS_OFFSET 40
#define	SIX_THREAD_CREATE_STACK_LENGTH_OFFSET 48
#define	SIX_THREAD_CREATE_TCB_OFFSET	56
#define	SIX_THREAD_CREATE_TCB_ADDRESS_OFFSET 72
#define	SIX_THREAD_CREATE_TCB_LENGTH_OFFSET 80
#define	SIX_THREAD_CREATE_RESERVED_OFFSET 88
#define	SIX_THREAD_INFO_SIZE_OFFSET	0
#define	SIX_THREAD_INFO_FLAGS_OFFSET	4
#define	SIX_THREAD_INFO_ID_OFFSET	8
#define	SIX_THREAD_INFO_VALUE_OFFSET	16
#define	SIX_THREAD_INFO_EXITED		0x00000001

#define	SIX_MEMORY_CREATE_DESC_SIZE	32
#define	SIX_MEMORY_MAP_DESC_SIZE	56
#define	SIX_MEMORY_RANGE_DESC_SIZE	48
#define	SIX_MEMORY_CREATE_NONTIER	0x00000001
#define	SIX_MEMORY_PROT_READ		0x00000001
#define	SIX_MEMORY_PROT_WRITE		0x00000002
#define	SIX_MEMORY_PROT_EXEC		0x00000004
#define	SIX_MEMORY_PROT_ALL		0x00000007

#define	SIX_CHANNEL_DESC_SIZE		32
#define	SIX_CHANNEL_PAIR_SIZE		32
#define	SIX_CHANNEL_INFO_SIZE		16
#define	SIX_CHANNEL_DATA_MAX		4096
#define	SIX_CHANNEL_RECEIVER_OFFSET	8
#define	SIX_CHANNEL_MESSAGES_OFFSET	24
#define	SIX_CHANNEL_BYTES_OFFSET	28
#define	SIX_CHANNEL_PAIR_RECEIVE_OFFSET	16
#define	SIX_CHANNEL_TAG_OFFSET		8
#define	SIX_CHANNEL_HANDLE_DESC_SIZE	40
#define	SIX_CHANNEL_HANDLE_INFO_SIZE	40
#define	SIX_CHANNEL_INFO_HANDLE		0x00000001

#define	SIX_TIMER_ARM_DESC_SIZE		32
#define	SIX_TIMER_INFO_SIZE		32
#define	SIX_TIMER_ABSOLUTE		0x00000001
#define	SIX_TIMER_DISARM			0x00000002
#define	SIX_TIMER_INFO_DISARMED		0x00000001
#define	SIX_TIMER_INFO_OVERFLOW		0x00000002
#define	SIX_TIMER_DEADLINE_OFFSET	8
#define	SIX_TIMER_INTERVAL_OFFSET	16
#define	SIX_TIMER_EXPIRATIONS_OFFSET	8
#define	SIX_TIMER_NEXT_OFFSET		16

#define	SIX_WAIT_MAX_ENTRIES		32
#define	SIX_WAIT_ENTRY_SIZE		32
#define	SIX_WAIT_RESULT_SIZE		24
#define	SIX_WAIT_VALUE_OFFSET		16
#define	SIX_WAIT_TAG_OFFSET		24
#define	SIX_WAIT_RESULT_VALUE_OFFSET	8
#define	SIX_WAIT_RESULT_TAG_OFFSET	16

#define	SIX_CLOCK_MONOTONIC		1
#define	SIX_CLOCK_CIVIL			2
#define	SIX_CLOCK_INFO_SIZE		24
#define	SIX_CLOCK_SECONDS_OFFSET	8
#define	SIX_CLOCK_NANOSECONDS_OFFSET	16
#define	SIX_RANDOM_SIZE_MAX		256

#define	SIX_RIGHT_QUERY			0x0000000000000001
#define	SIX_RIGHT_DERIVE		0x0000000000000002
#define	SIX_RIGHT_REVOKE		0x0000000000000004
#define	SIX_RIGHT_TIMER_ARM		0x0000000000000008
#define	SIX_RIGHT_TIMER_TAKE		0x0000000000000010
#define	SIX_RIGHTS_TIMER			0x000000000000001f
#define	SIX_RIGHT_CHANNEL_SEND		0x0000000000000020
#define	SIX_RIGHT_CHANNEL_RECEIVE	0x0000000000000040
#define	SIX_RIGHTS_CHANNEL_SEND		0x0000000000000027
#define	SIX_RIGHTS_CHANNEL_RECEIVE	0x0000000000000047
#define	SIX_RIGHTS_MEMORY		0x03e0000000000007
#define	SIX_RIGHT_EVENT_SIGNAL		0x0000000000000100
#define	SIX_RIGHT_EVENT_WAIT		0x0000000000000200
#define	SIX_RIGHT_IMAGE_SEAL		0x0000000000000800
#define	SIX_RIGHT_TASK_REPLACE		0x0000000000001000
#define	SIX_RIGHT_TASK_WAIT		0x0000000000002000
#define	SIX_RIGHT_TASK_CLONE		0x0000000000004000
#define	SIX_RIGHT_SEAL_CONSUME		0x0000000000008000
#define	SIX_RIGHT_POWER_OFF		0x0000000000010000
#define	SIX_RIGHT_COMPAT_TICKET_CREATE	0x0000000000020000
#define	SIX_RIGHT_COMPAT_LAUNCH		0x0000000000040000
#define	SIX_RIGHT_SXI_LAUNCH		0x0000000000080000
#define	SIX_RIGHT_FILE_READ		0x0000000000100000
#define	SIX_RIGHT_FILE_EXEC		0x0000000000200000
#define	SIX_RIGHT_FILE_MAP		0x0000000000400000
#define	SIX_RIGHT_FILE_STAT		0x0000000000800000
#define	SIX_RIGHT_FILE_WRITE		0x0000000001000000
#define	SIX_RIGHT_FILE_MUTATE		0x0000000002000000
#define	SIX_RIGHT_NETWORK_SEND		0x0000000004000000
#define	SIX_RIGHT_NETWORK_RECEIVE	0x0000000008000000
#define	SIX_RIGHT_NETWORK_ACCEPT	0x0000000010000000
#define	SIX_RIGHT_NETWORK_ENDPOINT	0x0000000020000000
#define	SIX_RIGHT_PORTAL_TAKE		0x0000000040000000
#define	SIX_RIGHT_DEVICE_READ		0x0000000080000000
#define	SIX_RIGHT_DEVICE_WRITE		0x0000000100000000
#define	SIX_RIGHT_DEVICE_POLL		0x0000000200000000
#define	SIX_RIGHT_DEVICE_MAP		0x0000000400000000
#define	SIX_RIGHT_DEVICE_IOCTL		0x0000000800000000
#define	SIX_RIGHT_DEVICE_DMA		0x0000001000000000
#define	SIX_RIGHT_GPU_RENDER		0x0000002000000000
#define	SIX_RIGHT_RAW_INPUT		0x0000004000000000
#define	SIX_RIGHT_CAMERA		0x0000008000000000
#define	SIX_RIGHT_MICROPHONE		0x0000010000000000
#define	SIX_RIGHT_RAW_STORAGE		0x0000020000000000
#define	SIX_RIGHT_DISPLAY_CAPTURE	0x0000040000000000
#define	SIX_RIGHT_PORTAL_COLLECT		0x0000080000000000
#define	SIX_RIGHT_TASK_PORTAL		0x0000100000000000
#define	SIX_RIGHT_TASK_SEND		0x0000200000000000
#define	SIX_RIGHT_CLOCK_READ		0x0000400000000000
#define	SIX_RIGHT_RANDOM_READ		0x0000800000000000
#define	SIX_RIGHT_MEMORY_READ		0x0020000000000000
#define	SIX_RIGHT_MEMORY_WRITE		0x0040000000000000
#define	SIX_RIGHT_MEMORY_EXEC		0x0080000000000000
#define	SIX_RIGHT_MEMORY_MAP		0x0100000000000000
#define	SIX_RIGHT_MEMORY_PROTECT	0x0200000000000000
#define	SIX_RIGHT_THREAD_CREATE		0x0400000000000000
#define	SIX_RIGHT_THREAD_JOIN		0x0800000000000000
#define	SIX_RIGHT_BROKER_IMPORT		0x1000000000000000
#define	SIX_RIGHT_TASK_IMPORT		0x2000000000000000
#define	SIX_RIGHT_RESOLUTION_USE	0x4000000000000000
#define	SIX_RIGHT_DEVELOPER_SPAWN	0x8000000000000000
#define	SIX_RIGHTS_DEVELOPER_IMAGE	SIX_RIGHT_QUERY
#define	SIX_RIGHTS_DEVELOPER_TICKET	(SIX_RIGHT_DEVELOPER_SPAWN | \
					 SIX_RIGHT_QUERY | SIX_RIGHT_REVOKE)
#define	SIX_RIGHTS_THREAD		0x0800000000000007
#define	SIX_RIGHTS_RESOLUTION		0x4000000000000007
#define	SIX_RIGHTS_CLOCK			0x0000400000000007
#define	SIX_RIGHTS_RANDOM		0x0000800000000007
#define	SIX_RIGHTS_EVENT_ALL		0x0000000000000307
#define	SIX_RIGHTS_IMAGE_ALL		0x0000000000021807
#define	SIX_RIGHTS_COMPAT_IMAGE		0x0000000000020001
#define	SIX_RIGHTS_TASK_ALL		0x2000300000002007
#define	SIX_RIGHTS_SEAL_ALL		0x0000000000008007
#define	SIX_RIGHTS_COMPAT_TICKET_ALL	0x0000000000040007
#define	SIX_RIGHTS_SXI_IMAGE		0x0000000000081007
#define	SIX_RIGHTS_FILE_SEALED		0x0000000000f00007
#define	SIX_RIGHTS_FILE_STATE		0x0000000003d00007
#define	SIX_RIGHTS_CONNECTION		0x000000002c000007
#define	SIX_RIGHTS_LISTENER		0x0000000030000007
#define	SIX_RIGHTS_PORTAL_REQUEST	0x0000080000000007
#define	SIX_RIGHTS_PORTAL_RESPONSE	0x0000000040000007
#define	SIX_RIGHTS_DEVICE_OPERATIONS	0x0000001f80000000
#define	SIX_RIGHTS_DEVICE_CLASSES	0x000007e000000000
#define	SIX_RIGHTS_DEVICE		0x000007ff80000007

#define	SIX_DEVICE_CLASS_GPU_RENDER	1
#define	SIX_DEVICE_CLASS_INPUT		2
#define	SIX_DEVICE_CLASS_CAMERA		3
#define	SIX_DEVICE_CLASS_MICROPHONE	4
#define	SIX_DEVICE_CLASS_RAW_STORAGE	5
#define	SIX_DEVICE_CLASS_DISPLAY_CAPTURE 6
#define	SIX_DEVICE_CLASS_MEDIATED	7
#define	SIX_DEVICE_IO_DESC_SIZE		48
#define	SIX_DEVICE_CONTROL_DESC_SIZE	64
#define	SIX_DEVICE_POLL_INFO_SIZE	16
#define	SIX_DEVICE_MAP_DESC_SIZE	48
#define	SIX_DEVICE_IO_SIZE_MAX		16777216
#define	SIX_DEVICE_CONTROL_SIZE_MAX	65536
#define	SIX_DEVICE_POLL_READ		0x00000001
#define	SIX_DEVICE_POLL_WRITE		0x00000002
#define	SIX_DEVICE_POLL_ERROR		0x00000004
#define	SIX_DEVICE_POLL_ALL		0x00000007
#define	SIX_DEVICE_SCOPE_INFO_SIZE	48
#define	SIX_DEVICE_IMPORT_DESC_SIZE	120
#define	SIX_DEVICE_SCOPE_CLASS_OFFSET	4
#define	SIX_DEVICE_SCOPE_HASH_OFFSET	8
#define	SIX_DEVICE_IMPORT_FD_OFFSET	8
#define	SIX_DEVICE_IMPORT_RIGHTS_OFFSET	16
#define	SIX_DEVICE_IMPORT_SOURCE_OFFSET	24
#define	SIX_DEVICE_IMPORT_TARGET_OFFSET	40
#define	SIX_DEVICE_IMPORT_RESPONSE_OFFSET 56
#define	SIX_DEVICE_IMPORT_SCOPE_OFFSET	72
#define	SIX_DEVICE_IMPORT_RESERVED_OFFSET 104
#define	SIX_FILE_IO_SIZE_MAX		16777216
#define	SIX_FILE_IO_DESC_SIZE		64
#define	SIX_FILE_IO_SIZE_OFFSET		0
#define	SIX_FILE_IO_FLAGS_OFFSET	4
#define	SIX_FILE_IO_OFFSET_OFFSET	8
#define	SIX_FILE_IO_BUFFER_OFFSET	16
#define	SIX_FILE_IO_LENGTH_OFFSET	24
#define	SIX_FILE_IO_ACTUAL_OFFSET	32
#define	SIX_FILE_IO_RESERVED_OFFSET	40
#define	SIX_FILE_INFO_SIZE		64
#define	SIX_FILE_INFO_SIZE_OFFSET	0
#define	SIX_FILE_INFO_FLAGS_OFFSET	4
#define	SIX_FILE_INFO_FILE_SIZE_OFFSET	8
#define	SIX_FILE_INFO_FSID_OFFSET	16
#define	SIX_FILE_INFO_FILE_ID_OFFSET	24
#define	SIX_FILE_INFO_FILE_GEN_OFFSET	32
#define	SIX_FILE_INFO_CLASS_OFFSET	40
#define	SIX_FILE_INFO_RESERVED0_OFFSET	44
#define	SIX_FILE_INFO_EPOCH_OFFSET	48
#define	SIX_FILE_INFO_RESERVED_OFFSET	56
#define	SIX_FILE_INFO_SEALED		0x00000001
#define	SIX_FILE_INFO_STATE		0x00000002
#define	SIX_FILE_CLASS_FILE		1
#define	SIX_FILE_CLASS_STATE		2
#define	SIX_STATE_FREEZE_DESC_SIZE	64
#define	SIX_STATE_ACTIVATE_DESC_SIZE	64
#define	SIX_STATE_GRANT_DESC_SIZE	64
#define	SIX_STATE_RECEIPT_SIZE		448
#define	SIX_STATE_TRANSACTION_ID_SIZE	32
#define	SIX_STATE_PHASE_ACTIVE		1
#define	SIX_STATE_PHASE_FROZEN		2
#define	SIX_STATE_RECEIPT_FROZEN	0x00000001
#define	SIX_STATE_RECEIPT_ACTIVE	0x00000002
#define	SIX_STATE_FREEZE_REVISION_OFFSET 8
#define	SIX_STATE_FREEZE_TRANSACTION_OFFSET 16
#define	SIX_STATE_ACTIVATE_IMAGE_OFFSET 8
#define	SIX_STATE_ACTIVATE_REVISION_OFFSET 24
#define	SIX_STATE_ACTIVATE_TRANSACTION_OFFSET 32
#define	SIX_STATE_GRANT_TARGET_OFFSET	8
#define	SIX_STATE_GRANT_RIGHTS_OFFSET	24
#define	SIX_STATE_GRANT_REVISION_OFFSET 32
#define	SIX_STATE_RECEIPT_STATE_OFFSET	8
#define	SIX_STATE_RECEIPT_REVISION_OFFSET 16
#define	SIX_STATE_RECEIPT_FSID_OFFSET	24
#define	SIX_STATE_RECEIPT_FILE_ID_OFFSET 32
#define	SIX_STATE_RECEIPT_FILE_GEN_OFFSET 40
#define	SIX_STATE_RECEIPT_FILE_SIZE_OFFSET 48
#define	SIX_STATE_RECEIPT_MTIME_SEC_OFFSET 56
#define	SIX_STATE_RECEIPT_MTIME_NSEC_OFFSET 64
#define	SIX_STATE_RECEIPT_PHASE_OFFSET	68
#define	SIX_STATE_RECEIPT_TRANSACTION_OFFSET 72
#define	SIX_STATE_RECEIPT_DIGEST_OFFSET 104
#define	SIX_STATE_RECEIPT_APPLICATION_OFFSET 136
#define	SIX_STATE_RECEIPT_RELEASE_OFFSET 392
#define	SIX_STATE_RECEIPT_RESERVED_OFFSET 424

#define	SIX_ANTIROLLBACK_COMMIT_DESC_SIZE 40
#define	SIX_ANTIROLLBACK_AUTH_SIZE_MAX	65536
#define	SIX_ANTIROLLBACK_COMMIT_SEQUENCE_OFFSET 8
#define	SIX_ANTIROLLBACK_COMMIT_AUTH_OFFSET 16
#define	SIX_ANTIROLLBACK_COMMIT_AUTH_SIZE_OFFSET 24
#define	SIX_ANTIROLLBACK_COMMIT_RESERVED_OFFSET 32

#define	SIX_NETWORK_IO_SIZE_MAX		16777216
#define	SIX_NETWORK_IO_DESC_SIZE	48
#define	SIX_NETWORK_IO_SIZE_OFFSET	0
#define	SIX_NETWORK_IO_FLAGS_OFFSET	4
#define	SIX_NETWORK_IO_BUFFER_OFFSET	8
#define	SIX_NETWORK_IO_LENGTH_OFFSET	16
#define	SIX_NETWORK_IO_ACTUAL_OFFSET	24
#define	SIX_NETWORK_IO_RESERVED_OFFSET	32

#define	SIX_ENDPOINT_POLICY_SIZE	96
#define	SIX_ENDPOINT_SIZE_OFFSET	0
#define	SIX_ENDPOINT_FLAGS_OFFSET	4
#define	SIX_ENDPOINT_FAMILY_OFFSET	8
#define	SIX_ENDPOINT_TYPE_OFFSET	12
#define	SIX_ENDPOINT_PROTOCOL_OFFSET	16
#define	SIX_ENDPOINT_DIRECTION_OFFSET	20
#define	SIX_ENDPOINT_PORT_OFFSET	24
#define	SIX_ENDPOINT_ADDRESS_OFFSET	28
#define	SIX_ENDPOINT_NAME_HASH_OFFSET	44
#define	SIX_ENDPOINT_DNS_EPOCH_OFFSET	80
#define	SIX_ENDPOINT_RESERVED_OFFSET	88
#define	SIX_ENDPOINT_ADDRESS_SIZE	16
#define	SIX_ENDPOINT_NAME_HASH_SIZE	32
#define	SIX_ENDPOINT_DIRECTION_INGRESS	1
#define	SIX_ENDPOINT_DIRECTION_EGRESS	2
#define	SIX_ENDPOINT_DIRECTION_BIDIRECTIONAL 3
#define	SIX_NETWORK_SCOPE_INFO_SIZE	136
#define	SIX_NETWORK_IMPORT_DESC_SIZE	216
#define	SIX_RESOLUTION_IMPORT_DESC_SIZE 120
#define	SIX_RESOLUTION_INFO_SIZE	160
#define	SIX_NETWORK_SCOPE_ENDPOINT_OFFSET 8
#define	SIX_NETWORK_SCOPE_HASH_OFFSET	104
#define	SIX_NETWORK_IMPORT_FD_OFFSET	8
#define	SIX_NETWORK_IMPORT_LISTENER_OFFSET 12
#define	SIX_NETWORK_IMPORT_RIGHTS_OFFSET	16
#define	SIX_NETWORK_IMPORT_SOURCE_OFFSET	24
#define	SIX_NETWORK_IMPORT_TARGET_OFFSET	40
#define	SIX_NETWORK_IMPORT_RESPONSE_OFFSET 56
#define	SIX_NETWORK_IMPORT_SCOPE_OFFSET	72
#define	SIX_NETWORK_IMPORT_ENDPOINT_OFFSET 104
#define	SIX_NETWORK_IMPORT_RESOLUTION_OFFSET 200
#define	SIX_RESOLUTION_IMPORT_FD_OFFSET 8
#define	SIX_RESOLUTION_IMPORT_RIGHTS_OFFSET 16
#define	SIX_RESOLUTION_IMPORT_SOURCE_OFFSET 24
#define	SIX_RESOLUTION_IMPORT_TARGET_OFFSET 40
#define	SIX_RESOLUTION_IMPORT_RESPONSE_OFFSET 56
#define	SIX_RESOLUTION_IMPORT_NAME_OFFSET 72
#define	SIX_RESOLUTION_IMPORT_RESERVED_OFFSET 104
#define	SIX_RESOLUTION_INFO_HANDLE_OFFSET 8
#define	SIX_RESOLUTION_INFO_ENDPOINT_OFFSET 24
#define	SIX_RESOLUTION_INFO_SCOPE_OFFSET 120
#define	SIX_RESOLUTION_INFO_RESERVED_OFFSET 152

#define	SIX_PORTAL_SCOPE_HASH_SIZE	32
#define	SIX_PORTAL_REQUEST_DESC_SIZE	80
#define	SIX_PORTAL_REQUEST_SIZE_OFFSET	0
#define	SIX_PORTAL_REQUEST_FLAGS_OFFSET	4
#define	SIX_PORTAL_REQUEST_OPERATION_OFFSET 8
#define	SIX_PORTAL_REQUEST_RIGHTS_OFFSET	16
#define	SIX_PORTAL_REQUEST_SCOPE_OFFSET	24
#define	SIX_PORTAL_REQUEST_RESERVED_OFFSET 56
#define	SIX_PORTAL_RESPONSE_INFO_SIZE	104
#define	SIX_PORTAL_RESPONSE_SIZE_OFFSET	0
#define	SIX_PORTAL_RESPONSE_DECISION_OFFSET 4
#define	SIX_PORTAL_RESPONSE_OPERATION_OFFSET 8
#define	SIX_PORTAL_RESPONSE_REQUESTED_OFFSET 16
#define	SIX_PORTAL_RESPONSE_GRANTED_OFFSET 24
#define	SIX_PORTAL_RESPONSE_NONCE_OFFSET	32
#define	SIX_PORTAL_RESPONSE_PRINCIPAL_OFFSET 40
#define	SIX_PORTAL_RESPONSE_DOMAIN_OFFSET	48
#define	SIX_PORTAL_RESPONSE_DOMAIN_GEN_OFFSET 56
#define	SIX_PORTAL_RESPONSE_EPOCH_OFFSET	64
#define	SIX_PORTAL_RESPONSE_SCOPE_OFFSET	72
#define	SIX_PORTAL_DECISION_ALLOW	1
#define	SIX_PORTAL_DECISION_DENY	2
#define	SIX_PORTAL_OPERATION_FILE_SELECT	1
#define	SIX_PORTAL_OPERATION_HOST_INTROSPECT 2
#define	SIX_PORTAL_OPERATION_NOTIFY	3
#define	SIX_PORTAL_OPERATION_INPUT	4
#define	SIX_PORTAL_OPERATION_CAPTURE	5
#define	SIX_PORTAL_OPERATION_SECRET	6
#define	SIX_PORTAL_OPERATION_DEVICE	7
#define	SIX_PORTAL_OPERATION_NETWORK	8
#define	SIX_PORTAL_OPERATION_NAME_RESOLVE 9
#define	SIX_PORTAL_SESSION_LOCKED	0x00000001
#define	SIX_PORTAL_PROMPT_INFO_SIZE	144
#define	SIX_PORTAL_PROMPT_REQUEST_OFFSET	8
#define	SIX_PORTAL_PROMPT_SEAT_OFFSET	112
#define	SIX_PORTAL_PROMPT_GENERATION_OFFSET 136
#define	SIX_PORTAL_DECISION_DESC_SIZE	160
#define	SIX_PORTAL_DECISION_RIGHTS_OFFSET	144
#define	SIX_PORTAL_DECISION_VALUE_OFFSET	152
#define	SIX_PORTAL_DECISION_RESERVED_OFFSET 156
#define	SIX_HANDLE_MESSAGE_LIMIT	32
#define	SIX_HANDLE_MESSAGE_DATA_SIZE	64
#define	SIX_HANDLE_MESSAGE_DESC_SIZE	104
#define	SIX_HANDLE_MESSAGE_INFO_SIZE	144
#define	SIX_HANDLE_MESSAGE_HANDLE_OFFSET	8
#define	SIX_HANDLE_MESSAGE_DESC_DATA_OFFSET 40
#define	SIX_HANDLE_MESSAGE_INFO_DATA_OFFSET 80
#define	SIX_RIGHTS_PRINCIPAL_SELF	SIX_RIGHT_QUERY
#define	SIX_RIGHTS_DOMAIN_SELF		SIX_RIGHT_QUERY
#define	SIX_RIGHTS_POWER_ALL		0x0000000000010007

#define	SIX_SXI_APPLICATION_ID_SIZE	256
#define	SIX_SXI_PATH_SIZE		1024
#define	SIX_SXI_DIGEST_SIZE		32
#define	SIX_SXI_ADMIT_DESC_SIZE		3552
#define	SIX_SXI_ADMIT_PUBLISHER_IDENTITY	0x00000001
#define	SIX_SXI_ADMIT_SIZE_OFFSET	0
#define	SIX_SXI_ADMIT_FLAGS_OFFSET	4
#define	SIX_SXI_ADMIT_RELEASE_OFFSET	8
#define	SIX_SXI_ADMIT_POLICY_OFFSET	16
#define	SIX_SXI_ADMIT_TRUST_OFFSET	24
#define	SIX_SXI_ADMIT_ARCH_OFFSET	32
#define	SIX_SXI_ADMIT_PERSONALITY_OFFSET 36
#define	SIX_SXI_ADMIT_ABI_OFFSET	40
#define	SIX_SXI_ADMIT_GRANTS_OFFSET	44
#define	SIX_SXI_ADMIT_APP_ID_OFFSET	48
#define	SIX_SXI_ADMIT_ENTRY_OFFSET	304
#define	SIX_SXI_ADMIT_MANIFEST_OFFSET	1328
#define	SIX_SXI_ADMIT_PUBLISHER_OFFSET	2352
#define	SIX_SXI_ADMIT_ENTRY_DIGEST_OFFSET 3376
#define	SIX_SXI_ADMIT_MANIFEST_DIGEST_OFFSET 3408
#define	SIX_SXI_ADMIT_PUBLISHER_DIGEST_OFFSET 3440
#define	SIX_SXI_ADMIT_RELEASE_ID_OFFSET	3472
#define	SIX_SXI_ADMIT_PUBLISHER_IDENTITY_OFFSET 3504
#define	SIX_SXI_ADMIT_RESERVED_OFFSET	3536
#define	SIX_SXI_ARCH_AMD64		1
#define	SIX_SXI_ARCH_ARM64		2
#define	SIX_SXI_CONTROL_SIZE_MAX	262144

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

struct six_channel_desc {
	uint32_t	scd_size;
	uint32_t	scd_flags;
	struct six_handle scd_receiver;
	uint32_t	scd_messages;
	uint32_t	scd_bytes;
};

struct six_channel_pair {
	struct six_handle scp_send;
	struct six_handle scp_receive;
};

struct six_channel_info {
	uint32_t	sci_size;
	uint32_t	sci_data_size;
	uint64_t	sci_tag;
};

struct six_channel_handle_desc {
	uint32_t	sch_size;
	uint32_t	sch_flags;
	struct six_handle sch_handle;
	uint64_t	sch_rights;
	uint64_t	sch_tag;
};

struct six_channel_handle_info {
	uint32_t	sch_size;
	uint32_t	sch_flags;
	uint32_t	sch_data_size;
	uint32_t	sch_reserved;
	uint64_t	sch_tag;
	struct six_handle sch_handle;
};

struct six_file_io_desc {
	uint32_t	sfi_size;
	uint32_t	sfi_flags;
	uint64_t	sfi_offset;
	uint64_t	sfi_buffer;
	uint64_t	sfi_length;
	uint64_t	sfi_actual;
	uint64_t	sfi_reserved[3];
};

struct six_file_info {
	uint32_t	sfi_size;
	uint32_t	sfi_flags;
	uint64_t	sfi_file_size;
	uint64_t	sfi_file_system;
	uint64_t	sfi_file_id;
	uint64_t	sfi_file_generation;
	uint32_t	sfi_class;
	uint32_t	sfi_reserved0;
	uint64_t	sfi_policy_epoch;
	uint64_t	sfi_reserved;
};

struct six_state_freeze_desc {
	uint32_t	sfd_size;
	uint32_t	sfd_flags;
	uint64_t	sfd_expected_revision;
	uint8_t		sfd_transaction_id[SIX_STATE_TRANSACTION_ID_SIZE];
	uint64_t	sfd_reserved[2];
};

struct six_state_activate_desc {
	uint32_t	sad_size;
	uint32_t	sad_flags;
	struct six_handle sad_image;
	uint64_t	sad_expected_revision;
	uint8_t		sad_transaction_id[SIX_STATE_TRANSACTION_ID_SIZE];
};

struct six_state_grant_desc {
	uint32_t	sgd_size;
	uint32_t	sgd_flags;
	struct six_handle sgd_target;
	uint64_t	sgd_rights;
	uint64_t	sgd_expected_revision;
	uint64_t	sgd_reserved[3];
};

struct six_state_receipt {
	uint32_t	sr_size;
	uint32_t	sr_flags;
	uint64_t	sr_state_id;
	uint64_t	sr_revision;
	uint64_t	sr_file_system;
	uint64_t	sr_file_id;
	uint64_t	sr_file_generation;
	uint64_t	sr_file_size;
	int64_t		sr_mtime_seconds;
	uint32_t	sr_mtime_nanoseconds;
	uint32_t	sr_phase;
	uint8_t		sr_transaction_id[SIX_STATE_TRANSACTION_ID_SIZE];
	uint8_t		sr_digest[SIX_SXI_DIGEST_SIZE];
	char		sr_application_id[SIX_SXI_APPLICATION_ID_SIZE];
	uint8_t		sr_release_id[SIX_SXI_DIGEST_SIZE];
	uint64_t	sr_reserved[3];
};

struct six_antirollback_commit_desc {
	uint32_t	sac_size;
	uint32_t	sac_flags;
	uint64_t	sac_sequence;
	uint64_t	sac_authentication;
	uint64_t	sac_authentication_size;
	uint64_t	sac_reserved;
};

struct six_network_io_desc {
	uint32_t	sni_size;
	uint32_t	sni_flags;
	uint64_t	sni_buffer;
	uint64_t	sni_length;
	uint64_t	sni_actual;
	uint64_t	sni_reserved[2];
};

struct six_endpoint_policy {
	uint32_t	sep_size;
	uint32_t	sep_flags;
	uint32_t	sep_family;
	uint32_t	sep_type;
	uint32_t	sep_protocol;
	uint32_t	sep_direction;
	uint16_t	sep_port;
	uint16_t	sep_reserved0;
	uint8_t		sep_address[SIX_ENDPOINT_ADDRESS_SIZE];
	uint8_t		sep_name_hash[SIX_ENDPOINT_NAME_HASH_SIZE];
	uint64_t	sep_dns_epoch;
	uint64_t	sep_reserved;
};

struct six_device_scope_info {
	uint32_t	sds_size;
	uint32_t	sds_class;
	uint8_t		sds_scope_hash[SIX_PORTAL_SCOPE_HASH_SIZE];
	uint64_t	sds_reserved;
};

struct six_device_import_desc {
	uint32_t	sdi_size;
	uint32_t	sdi_flags;
	int32_t		sdi_source_fd;
	uint32_t	sdi_reserved0;
	uint64_t	sdi_rights;
	struct six_handle sdi_source_task;
	struct six_handle sdi_target_task;
	struct six_handle sdi_response;
	uint8_t		sdi_scope_hash[SIX_PORTAL_SCOPE_HASH_SIZE];
	uint64_t	sdi_reserved[2];
};

struct six_network_scope_info {
	uint32_t	sns_size;
	uint32_t	sns_flags;
	struct six_endpoint_policy sns_endpoint;
	uint8_t		sns_scope_hash[SIX_PORTAL_SCOPE_HASH_SIZE];
};

struct six_network_import_desc {
	uint32_t	sni_size;
	uint32_t	sni_flags;
	int32_t		sni_source_fd;
	uint32_t	sni_listener;
	uint64_t	sni_rights;
	struct six_handle sni_source_task;
	struct six_handle sni_target_task;
	struct six_handle sni_response;
	uint8_t		sni_scope_hash[SIX_PORTAL_SCOPE_HASH_SIZE];
	struct six_endpoint_policy sni_endpoint;
	struct six_handle sni_resolution;
};

struct six_resolution_import_desc {
	uint32_t	sri_size;
	uint32_t	sri_flags;
	int32_t		sri_source_fd;
	uint32_t	sri_reserved0;
	uint64_t	sri_rights;
	struct six_handle sri_source_task;
	struct six_handle sri_target_task;
	struct six_handle sri_response;
	uint8_t		sri_name_hash[SIX_ENDPOINT_NAME_HASH_SIZE];
	uint64_t	sri_reserved[2];
};

struct six_resolution_info {
	uint32_t	sri_size;
	uint32_t	sri_flags;
	struct six_handle sri_handle;
	struct six_endpoint_policy sri_endpoint;
	uint8_t		sri_scope_hash[SIX_PORTAL_SCOPE_HASH_SIZE];
	uint64_t	sri_reserved;
};

struct six_portal_request_desc {
	uint32_t	spr_size;
	uint32_t	spr_flags;
	uint32_t	spr_operation;
	uint32_t	spr_reserved0;
	uint64_t	spr_requested_rights;
	uint8_t		spr_scope_hash[SIX_PORTAL_SCOPE_HASH_SIZE];
	uint64_t	spr_reserved[3];
};

struct six_portal_response_info {
	uint32_t	spi_size;
	uint32_t	spi_decision;
	uint32_t	spi_operation;
	uint32_t	spi_reserved0;
	uint64_t	spi_requested_rights;
	uint64_t	spi_granted_rights;
	uint64_t	spi_nonce;
	uint64_t	spi_principal_id;
	uint64_t	spi_domain_id;
	uint64_t	spi_domain_generation;
	uint64_t	spi_policy_epoch;
	uint8_t		spi_scope_hash[SIX_PORTAL_SCOPE_HASH_SIZE];
};

struct six_portal_prompt_info {
	uint32_t	spp_size;
	uint32_t	spp_reserved;
	struct six_portal_response_info spp_request;
	uint64_t	spp_seat;
	uint64_t	spp_session;
	uint64_t	spp_focus;
	uint64_t	spp_generation;
};

struct six_portal_decision_desc {
	struct six_portal_prompt_info spd_prompt;
	uint64_t	spd_granted_rights;
	uint32_t	spd_decision;
	uint32_t	spd_reserved;
};

struct six_wait_entry {
	struct six_handle swe_handle;
	uint64_t	swe_value;
	uint64_t	swe_tag;
};

struct six_wait_result {
	uint32_t	swr_index;
	uint32_t	swr_reserved;
	uint64_t	swr_value;
	uint64_t	swr_tag;
};

struct six_timer_arm_desc {
	uint32_t	sta_size;
	uint32_t	sta_flags;
	uint64_t	sta_deadline_ns;
	uint64_t	sta_interval_ns;
	uint64_t	sta_reserved;
};

struct six_timer_info {
	uint32_t	sti_size;
	uint32_t	sti_flags;
	uint64_t	sti_expirations;
	uint64_t	sti_next_ns;
	uint64_t	sti_reserved;
};

struct six_clock_info {
	uint32_t	sci_size;
	uint32_t	sci_kind;
	int64_t		sci_seconds;
	uint32_t	sci_nanoseconds;
	uint32_t	sci_reserved;
};

struct six_handle_message_desc {
	uint32_t	sms_size;
	uint32_t	sms_data_size;
	struct six_handle sms_handle;
	uint64_t	sms_rights;
	uint64_t	sms_tag;
	uint8_t		sms_data[SIX_HANDLE_MESSAGE_DATA_SIZE];
};

struct six_handle_message_info {
	uint32_t	smi_size;
	uint32_t	smi_data_size;
	struct six_handle smi_handle;
	uint64_t	smi_tag;
	uint64_t	smi_principal_id;
	uint64_t	smi_domain_id;
	uint64_t	smi_domain_generation;
	uint64_t	smi_policy_epoch;
	uint64_t	smi_task_generation;
	uint64_t	smi_table_id;
	uint8_t		smi_data[SIX_HANDLE_MESSAGE_DATA_SIZE];
};

struct six_domain_info {
	uint32_t	sdi_size;
	uint32_t	sdi_state;
	uint64_t	sdi_id;
	uint64_t	sdi_generation;
	uint64_t	sdi_policy_epoch;
	uint64_t	sdi_used[SIX_DOMAIN_RESOURCE_COUNT];
	uint64_t	sdi_limit[SIX_DOMAIN_RESOURCE_COUNT];
};

struct six_domain_create_desc {
	uint32_t	sdc_size;
	uint32_t	sdc_flags;
	struct six_handle sdc_image;
	uint64_t	sdc_limits[SIX_DOMAIN_RESOURCE_COUNT];
};

struct six_domain_token {
	uint64_t	sdt_owner;
	uint64_t	sdt_domain;
};

struct six_domain_launch_desc {
	uint32_t	sdl_size;
	uint32_t	sdl_flags;
	struct six_domain_token sdl_domain;
	uint64_t	sdl_context[SIX_TASK_CONTEXT_WORDS];
};

struct six_domain_control_desc {
	uint32_t	sco_size;
	uint32_t	sco_operation;
	struct six_domain_token sco_domain;
	uint64_t	sco_value;
	uint32_t	sco_resource;
	uint32_t	sco_reserved;
};

struct six_memory_create_desc {
	uint32_t	smc_size;
	uint32_t	smc_flags;
	uint64_t	smc_length;
	uint64_t	smc_rights;
	uint64_t	smc_reserved;
};

struct six_memory_map_desc {
	uint32_t	smm_size;
	uint32_t	smm_flags;
	struct six_handle smm_memory;
	uint64_t	smm_offset;
	uint64_t	smm_length;
	uint64_t	smm_hint;
	uint32_t	smm_protection;
	uint32_t	smm_reserved;
};

struct six_memory_range_desc {
	uint32_t	smr_size;
	uint32_t	smr_flags;
	struct six_handle smr_memory;
	uint64_t	smr_address;
	uint64_t	smr_length;
	uint32_t	smr_protection;
	uint32_t	smr_reserved;
};

struct six_device_io_desc {
	uint32_t	sdi_size;
	uint32_t	sdi_flags;
	uint64_t	sdi_offset;
	uint64_t	sdi_buffer;
	uint64_t	sdi_length;
	uint64_t	sdi_actual;
	uint64_t	sdi_reserved;
};

struct six_device_control_desc {
	uint32_t	sdc_size;
	uint32_t	sdc_flags;
	uint64_t	sdc_command;
	uint64_t	sdc_input;
	uint64_t	sdc_input_length;
	uint64_t	sdc_output;
	uint64_t	sdc_output_capacity;
	uint64_t	sdc_output_actual;
	uint64_t	sdc_reserved;
};

struct six_device_poll_info {
	uint32_t	sdp_size;
	uint32_t	sdp_events;
	uint32_t	sdp_ready;
	uint32_t	sdp_reserved;
};

struct six_device_map_desc {
	uint32_t	sdm_size;
	uint32_t	sdm_flags;
	uint64_t	sdm_offset;
	uint64_t	sdm_length;
	uint64_t	sdm_hint;
	uint32_t	sdm_protection;
	uint32_t	sdm_reserved0;
	uint64_t	sdm_reserved;
};

struct six_thread_create_desc {
	uint32_t	stc_size;
	uint32_t	stc_flags;
	uint64_t	stc_entry;
	uint64_t	stc_argument;
	struct six_handle stc_stack;
	uint64_t	stc_stack_address;
	uint64_t	stc_stack_length;
	struct six_handle stc_tcb;
	uint64_t	stc_tcb_address;
	uint64_t	stc_tcb_length;
	uint64_t	stc_reserved;
};

struct six_thread_info {
	uint32_t	sti_size;
	uint32_t	sti_flags;
	uint64_t	sti_id;
	uint64_t	sti_value;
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

struct six_compat_ticket_desc {
	uint32_t	sct_size;
	uint32_t	sct_flags;
	uint64_t	sct_expected_generation;
	uint32_t	sct_personality;
	uint32_t	sct_authority_profile;
	uint32_t	sct_confinement_flags;
	uint32_t	sct_reserved0;
	uint64_t	sct_reserved[2];
};

struct six_boot_linux_desc {
	uint32_t	sbl_size;
	uint32_t	sbl_flags;
	uint64_t	sbl_expected_generation;
};

struct six_developer_ticket_desc {
	uint32_t	sdd_size;
	uint32_t	sdd_flags;
	uint64_t	sdd_expected_generation;
	uint32_t	sdd_personality;
	uint32_t	sdd_uid;
	uint32_t	sdd_gid;
	uint32_t	sdd_reserved0;
	uint64_t	sdd_limits[SIX_DOMAIN_RESOURCE_COUNT];
	uint64_t	sdd_reserved;
};

struct six_developer_ticket_info {
	struct six_handle sdti_ticket;
	struct six_domain_token sdti_domain;
};

/* argv then env, packed as NUL-terminated strings with no trailing bytes. */
struct six_developer_spawn_desc {
	uint32_t	sds_size;
	uint32_t	sds_flags;
	struct six_handle sds_ticket;
	uint32_t	sds_argc;
	uint32_t	sds_envc;
	uint64_t	sds_strings;
	uint32_t	sds_strings_size;
	uint32_t	sds_reserved;
};

struct six_sxi_admit_desc {
	uint32_t	sad_size;
	uint32_t	sad_flags;
	uint64_t	sad_release_sequence;
	uint64_t	sad_policy_epoch;
	uint64_t	sad_trust_epoch;
	uint32_t	sad_architecture;
	uint32_t	sad_personality;
	uint32_t	sad_abi_epoch;
	uint32_t	sad_requested_grants;
	char		sad_application_id[SIX_SXI_APPLICATION_ID_SIZE];
	char		sad_entry_path[SIX_SXI_PATH_SIZE];
	char		sad_manifest_path[SIX_SXI_PATH_SIZE];
	char		sad_publisher_path[SIX_SXI_PATH_SIZE];
	uint8_t		sad_entry_digest[SIX_SXI_DIGEST_SIZE];
	uint8_t		sad_manifest_digest[SIX_SXI_DIGEST_SIZE];
	uint8_t		sad_publisher_digest[SIX_SXI_DIGEST_SIZE];
	uint8_t		sad_release_id[SIX_SXI_DIGEST_SIZE];
	uint8_t		sad_publisher_identity[SIX_SXI_DIGEST_SIZE];
	uint64_t	sad_reserved[2];
};
#endif

#endif /* !_SYS_SIX_ABI_H_ */
