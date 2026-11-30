/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include "opt_six.h"

#include <sys/condvar.h>
#include <sys/param.h>
#include <sys/conf.h>
#include <sys/domain.h>
#include <sys/endian.h>
#include <sys/errno.h>
#include <sys/event.h>
#include <sys/eventhandler.h>
#include <sys/file.h>
#include <sys/fcntl.h>
#include <sys/filedesc.h>
#include <sys/imgact.h>
#include <sys/jail.h>
#include <sys/kernel.h>
#include <sys/kthread.h>
#include <sys/libkern.h>
#include <sys/limits.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mman.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/namei.h>
#include <sys/protosw.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/procdesc.h>
#include <sys/random.h>
#include <sys/refcount.h>
#include <sys/reboot.h>
#include <sys/resourcevar.h>
#include <sys/sched.h>
#include <sys/signalvar.h>
#include <sys/six_abi.h>
#include <sys/socket.h>
#include <sys/socketvar.h>
#include <sys/stat.h>
#include <sys/sx.h>
#include <sys/sysent.h>
#include <sys/sysctl.h>
#include <sys/syscallsubr.h>
#include <sys/systm.h>
#include <sys/time.h>
#include <sys/thr.h>
#include <sys/ucred.h>
#include <sys/uio.h>
#include <sys/unistd.h>
#include <sys/vnode.h>
#include <sys/wait.h>

#include <netinet/in.h>

#include <vm/vm.h>
#include <vm/vm_extern.h>
#include <vm/pmap.h>
#include <vm/vm_kern.h>
#include <vm/vm_map.h>
#include <vm/vm_object.h>
#include <vm/vm_param.h>
#include <vm/vnode_pager.h>
#include <vm/six_mts_pager.h>

#include <machine/atomic.h>
#include <machine/frame.h>

#include <crypto/sha2/sha256.h>

#include <security/mac_veriexec/mac_veriexec.h>
#include <security/mac_veriexec/mac_veriexec_internal.h>
#include <security/mac/mac_framework.h>
#include <security/mac_six/mac_six.h>
#include <security/mac_six/six_domain.h>
#include <security/mac_six/six_resource.h>

#include <six/six_handle.h>
#include <six/six_boot.h>
#include <six/six_antirollback.h>
#include <six/six_channel.h>
#include <six/six_device.h>
#include <six/six_portal.h>
#include <six/six_root_anchor.h>
#include <six/six_wait.h>
#include <six/six_sxi_launch.h>
#include <six/six_sysproto.h>
#include <six/six_tpm.h>

#ifdef COMPAT_LINUX
#include <machine/../linux/linux.h>
#include <machine/../linux/linux_syscall.h>
#include <compat/linux/linux_fork.h>
#include <compat/linux/linux_misc.h>
#include <six/six_linux_policy.h>
#endif

/*
 * Domain control rights are kernel private and must never be confusable with
 * a right that an application handle can carry.
 */
_Static_assert((SIX_DOMAIN_RIGHTS_CONTROLLER & (SIX_RIGHT_QUERY |
    SIX_RIGHT_DERIVE | SIX_RIGHT_REVOKE | SIX_RIGHTS_EVENT_ALL |
    SIX_RIGHTS_IMAGE_ALL | SIX_RIGHTS_TASK_ALL | SIX_RIGHTS_PRINCIPAL_SELF |
    SIX_RIGHTS_DOMAIN_SELF | SIX_RIGHTS_POWER_ALL |
    SIX_RIGHTS_FILE_SEALED | SIX_RIGHTS_FILE_STATE |
    SIX_RIGHTS_CONNECTION | SIX_RIGHTS_LISTENER |
	    SIX_RIGHTS_DEVICE | SIX_RIGHTS_CLOCK | SIX_RIGHTS_RANDOM |
	    SIX_RIGHTS_TIMER | SIX_RIGHTS_CHANNEL_SEND |
	    SIX_RIGHTS_CHANNEL_RECEIVE | SIX_RIGHTS_MEMORY |
	    SIX_RIGHTS_THREAD | SIX_RIGHTS_RESOLUTION |
	    SIX_RIGHT_BROKER_IMPORT | SIX_RIGHT_DEVELOPER_SPAWN)) == 0,
    "MTS domain control rights overlap the public SIX right namespace");

_Static_assert(sizeof(struct six_clock_info) == SIX_CLOCK_INFO_SIZE,
    "SIX clock info size changed");
_Static_assert(sizeof(struct six_channel_desc) == SIX_CHANNEL_DESC_SIZE,
    "SIX channel description size changed");
_Static_assert(sizeof(struct six_channel_pair) == SIX_CHANNEL_PAIR_SIZE,
    "SIX channel pair size changed");
_Static_assert(sizeof(struct six_channel_info) == SIX_CHANNEL_INFO_SIZE,
    "SIX channel info size changed");
_Static_assert(sizeof(struct six_channel_handle_desc) ==
    SIX_CHANNEL_HANDLE_DESC_SIZE, "SIX channel handle description size changed");
_Static_assert(sizeof(struct six_channel_handle_info) ==
    SIX_CHANNEL_HANDLE_INFO_SIZE, "SIX channel handle info size changed");
_Static_assert(offsetof(struct six_channel_desc, scd_receiver) ==
    SIX_CHANNEL_RECEIVER_OFFSET, "SIX channel receiver offset changed");
_Static_assert(offsetof(struct six_channel_desc, scd_messages) ==
    SIX_CHANNEL_MESSAGES_OFFSET, "SIX channel count offset changed");
_Static_assert(offsetof(struct six_channel_desc, scd_bytes) ==
    SIX_CHANNEL_BYTES_OFFSET, "SIX channel bytes offset changed");
_Static_assert(offsetof(struct six_channel_pair, scp_receive) ==
    SIX_CHANNEL_PAIR_RECEIVE_OFFSET, "SIX channel pair offset changed");
_Static_assert(offsetof(struct six_channel_info, sci_tag) ==
    SIX_CHANNEL_TAG_OFFSET, "SIX channel tag offset changed");
_Static_assert(SIX_CHANNEL_DATA_MAX == SIX_CHANNEL_MAX_PAYLOAD,
    "SIX channel payload limit changed");
_Static_assert(offsetof(struct six_clock_info, sci_seconds) ==
    SIX_CLOCK_SECONDS_OFFSET, "SIX clock seconds offset changed");
_Static_assert(offsetof(struct six_clock_info, sci_nanoseconds) ==
    SIX_CLOCK_NANOSECONDS_OFFSET, "SIX clock nanoseconds offset changed");
_Static_assert(sizeof(struct six_timer_arm_desc) == SIX_TIMER_ARM_DESC_SIZE,
    "SIX timer arm size changed");
_Static_assert(sizeof(struct six_timer_info) == SIX_TIMER_INFO_SIZE,
    "SIX timer info size changed");
_Static_assert(offsetof(struct six_timer_arm_desc, sta_deadline_ns) ==
    SIX_TIMER_DEADLINE_OFFSET, "SIX timer deadline offset changed");
_Static_assert(offsetof(struct six_timer_arm_desc, sta_interval_ns) ==
    SIX_TIMER_INTERVAL_OFFSET, "SIX timer interval offset changed");
_Static_assert(offsetof(struct six_timer_info, sti_expirations) ==
    SIX_TIMER_EXPIRATIONS_OFFSET, "SIX timer expirations offset changed");
_Static_assert(offsetof(struct six_timer_info, sti_next_ns) ==
    SIX_TIMER_NEXT_OFFSET, "SIX timer next offset changed");
_Static_assert(sizeof(struct six_state_freeze_desc) ==
    SIX_STATE_FREEZE_DESC_SIZE, "SIX state freeze description size changed");
_Static_assert(sizeof(struct six_state_activate_desc) ==
    SIX_STATE_ACTIVATE_DESC_SIZE,
    "SIX state activation description size changed");
_Static_assert(sizeof(struct six_state_grant_desc) ==
    SIX_STATE_GRANT_DESC_SIZE, "SIX state grant description size changed");
_Static_assert(sizeof(struct six_state_receipt) == SIX_STATE_RECEIPT_SIZE,
    "SIX state receipt size changed");
_Static_assert(sizeof(struct six_antirollback_commit_desc) ==
    SIX_ANTIROLLBACK_COMMIT_DESC_SIZE,
    "SIX anti-rollback commit description size changed");

#define	SIX_HANDLE_SLOT_COUNT	256
#define	SIX_GRANT_MAX_DEPTH	64

struct six_wait_slot {
	struct six_wait_entry sws_entry;
	struct six_grant *sws_grant;
	struct file *sws_task_file;
	struct six_wait_link sws_links[5];
	u_int sws_link_count;
	struct six_wait_link *sws_origins;
	struct six_domain_charge *sws_origin_charge;
	u_int sws_origin_count;
};

struct six_wait_request {
	struct six_waiter swr_waiter;
	struct six_wait_link swr_links[2];
	struct six_wait_slot swr_slots[SIX_WAIT_MAX_ENTRIES + 1];
};

struct six_handle_table;
static int six_wait_origins_link(struct six_handle_table *,
    struct six_waiter *, struct six_wait_slot *);
static int six_compat_issuer_check(struct six_handle_table *);

_Static_assert(sizeof(struct six_wait_entry) == SIX_WAIT_ENTRY_SIZE,
    "SIX wait entry size changed");
_Static_assert(sizeof(struct six_wait_result) == SIX_WAIT_RESULT_SIZE,
    "SIX wait result size changed");
_Static_assert(offsetof(struct six_wait_entry, swe_value) == SIX_WAIT_VALUE_OFFSET,
    "SIX wait value offset changed");
_Static_assert(offsetof(struct six_wait_entry, swe_tag) == SIX_WAIT_TAG_OFFSET,
    "SIX wait tag offset changed");
_Static_assert(offsetof(struct six_wait_result, swr_value) ==
    SIX_WAIT_RESULT_VALUE_OFFSET, "SIX wait result value offset changed");
_Static_assert(offsetof(struct six_wait_result, swr_tag) ==
    SIX_WAIT_RESULT_TAG_OFFSET, "SIX wait result tag offset changed");
#define	SIX_TASK_TRANSITION_MAGIC UINT32_C(0x53495854)
#define	SIX_CONTEXT_FAULT_MISSING	1
#define	SIX_CONTEXT_FAULT_MISMATCH	2
#define	SIX_CONTEXT_FAULT_ROLLBACK	3
#define	SIX_CONTEXT_FAULT_REQUEST_MAGIC	UINT64_C(0x5349585330464c54)

enum six_task_transition_kind {
	SIX_TASK_TRANSITION_BOOTSTRAP = 1,
	SIX_TASK_TRANSITION_REPLACE,
	SIX_TASK_TRANSITION_COMPAT,
};

enum six_sxi_entry_text {
	SIX_SXI_ENTRY_INACTIVE,
	SIX_SXI_ENTRY_ACTIVE,
	SIX_SXI_ENTRY_READONLY,
};

struct six_thread_state {
	u_int		sts_refs;
	struct mtx	sts_lock;
	uint64_t	sts_id;
	uint64_t	sts_value;
	struct six_domain_charge *sts_task_charge;
	struct six_domain_charge *sts_memory_charge;
	bool		sts_exited;
};

struct six_state_record {
	u_int		ssr_refs;
	struct sx	ssr_lock;
	struct vnode	*ssr_vp;
	struct six_resource_tag *ssr_resource_tag;
	struct six_resource_grant *ssr_root_grant;
	struct six_domain_charge *ssr_memory_charge;
	uint64_t	ssr_id;
	uint64_t	ssr_revision;
	uint64_t	ssr_file_system;
	uint64_t	ssr_file_id;
	uint64_t	ssr_file_generation;
	uint64_t	ssr_file_size;
	int64_t		ssr_mtime_seconds;
	uint32_t	ssr_mtime_nanoseconds;
	uint32_t	ssr_phase;
	uint8_t		ssr_transaction_id[SIX_STATE_TRANSACTION_ID_SIZE];
	uint8_t		ssr_digest[SIX_SXI_DIGEST_SIZE];
	char		ssr_application_id[SIX_SXI_APPLICATION_ID_SIZE];
	uint8_t		ssr_release_id[SIX_SXI_DIGEST_SIZE];
	bool		ssr_write_sealed;
};

struct six_object {
	u_int		so_refs;
	uint64_t	so_id;
	uint64_t	so_generation;
	uint32_t	so_type;
	uint32_t	so_clock_kind;
	struct six_channel *so_channel;
	struct six_grant *so_timer_clock;
	struct six_grant_set *so_timer_creator;
	uint64_t	so_timer_domain_generation;
	uint64_t	so_timer_policy_epoch;
	uint64_t	so_timer_deadline;
	uint64_t	so_timer_interval;
	bool		so_timer_armed;
	struct mtx	so_lock;
	uint64_t	so_event_value;
	struct vnode	*so_image_vp;
	struct vnode	*so_sxi_admission_vp;
	struct vnode	*so_sxi_manifest_vp;
	struct vnode	*so_sxi_publisher_vp;
	uint64_t	so_sxi_release_sequence;
	uint64_t	so_sxi_policy_epoch;
	uint64_t	so_sxi_trust_epoch;
	uint32_t	so_sxi_architecture;
	uint32_t	so_sxi_personality;
	uint32_t	so_sxi_abi_epoch;
	uint32_t	so_sxi_requested_grants;
	char		so_sxi_application_id[SIX_SXI_APPLICATION_ID_SIZE];
	char		so_sxi_argv0[SIX_SXI_APPLICATION_ID_SIZE];
	uint8_t		so_sxi_admission_digest[SIX_SXI_DIGEST_SIZE];
	uint8_t		so_sxi_entry_digest[SIX_SXI_DIGEST_SIZE];
	uint8_t		so_sxi_manifest_digest[SIX_SXI_DIGEST_SIZE];
	uint8_t		so_sxi_publisher_digest[SIX_SXI_DIGEST_SIZE];
	uint8_t		so_sxi_release_id[SIX_SXI_DIGEST_SIZE];
	uint8_t		so_sxi_publisher_identity[SIX_SXI_DIGEST_SIZE];
	uint64_t	so_seal_file_system;
	uint64_t	so_seal_file_id;
	uint64_t	so_seal_file_generation;
	uint64_t	so_seal_file_size;
	uint64_t	so_seal_principal_id;
	uint64_t	so_seal_domain_id;
	uint64_t	so_seal_domain_generation;
	uint64_t	so_seal_policy_epoch;
	uint32_t	so_seal_digest_size;
	char		so_seal_digest_type[SIX_SEAL_DIGEST_TYPE_SIZE];
	uint8_t		so_seal_digest[SIX_SEAL_DIGEST_SIZE];
	struct six_grant *so_seal_source_grant;
	struct six_resource_tag *so_resource_tag;
	struct six_resource_grant *so_resource_grant;
	struct six_state_record *so_state_record;
	struct six_domain_charge *so_metadata_charge;
	bool		so_state_controller;
	vm_object_t	so_memory_object;
	uint64_t	so_memory_size;
	uint32_t	so_memory_flags;
	struct six_thread_state *so_thread_state;
	struct file	*so_network_file;
	struct file	*so_device_file;
	struct six_device_backend *so_device_backend;
	struct six_device_binding *so_device_binding;
	struct six_domain *so_device_domain;
	uint64_t	so_device_context;
	bool		so_device_dma;
	struct six_endpoint_policy so_endpoint;
	bool		so_resolution_taken;
	struct six_domain_request so_portal_request;
	struct six_object *so_portal_response;
	struct six_portal_session *so_portal_session;
	struct six_portal_context so_portal_context;
	uint64_t	so_portal_principal_id;
	uint64_t	so_portal_domain_id;
	uint64_t	so_portal_domain_generation;
	uint64_t	so_portal_policy_epoch;
	uint64_t	so_portal_requested_rights;
	uint64_t	so_portal_granted_rights;
	uint64_t	so_portal_nonce;
	uint32_t	so_portal_operation;
	uint32_t	so_portal_decision;
	uint8_t		so_portal_scope_hash[SIX_PORTAL_SCOPE_HASH_SIZE];
	bool		so_portal_completed;
	bool		so_portal_taken;
#ifdef SIX_DEVELOPMENT_NATIVE
	bool		so_portal_test_unbound;
#endif
	struct mac_six_procdesc_tag *so_procdesc_tag;
	struct six_close_authority *so_close_authority;
	struct file	*so_task_file;
	struct six_object *so_ticket_image;
	struct six_object *so_ticket_principal;
	struct six_object *so_ticket_domain;
	struct six_grant_set *so_ticket_grant_set;
	struct six_launch_domain *so_developer_launch;
	uint64_t	so_developer_principal;
	uid_t		so_developer_uid;
	gid_t		so_developer_gid;
	uint64_t	so_ticket_task_generation;
	uint64_t	so_ticket_domain_generation;
	uint64_t	so_ticket_policy_epoch;
	uint32_t	so_ticket_personality;
	uint32_t	so_ticket_authority_profile;
	uint32_t	so_ticket_confinement_flags;
	struct six_domain_charge *so_task_charge;
	bool		so_task_reaped;
	bool		so_task_waiting;
	bool		so_ticket_consumed;
};

struct six_authority {
	u_int		sa_refs;
	struct sx	sa_lock;
	struct six_object *sa_object;
};

struct six_grant {
	u_int		sg_refs;
	struct six_authority *sg_authority;
	struct six_grant *sg_parent;
	struct six_grant_set *sg_origin;
	uint64_t	sg_origin_generation;
	uint64_t	sg_origin_epoch;
	struct six_domain_charge *sg_handle_charge;
	struct six_domain_charge *sg_memory_charge;
	uint64_t	sg_id;
	uint64_t	sg_rights;
	uint64_t	sg_generation;
	uint32_t	sg_depth;
	struct mac_six_procdesc_grant *sg_procdesc_grant;
	struct mac_six_procdesc_tag *sg_procdesc_tag;
	bool		sg_revoked;
	bool		sg_procdesc_registered;
	bool		sg_procdesc_root;
};

struct six_handle_entry {
	struct six_grant *she_grant;
	uint64_t	she_rights;
	uint32_t	she_generation;
	bool		she_reserved;
};

struct six_handle_message {
	TAILQ_ENTRY(six_handle_message) shm_link;
	struct six_grant *shm_grant;
	struct six_domain_charge *shm_ipc_charge;
	struct six_domain_charge *shm_memory_charge;
	struct six_grant_set *shm_sender;
	struct six_handle_message_info shm_info;
};

struct six_launch_domain {
	LIST_ENTRY(six_launch_domain) sld_link;
	u_int		sld_refs;
	struct six_domain *sld_domain;
	struct six_domain_controller sld_controller;
	struct six_object *sld_identity;
	struct six_grant *sld_image;
	struct six_domain_charge *sld_memory;
};

struct six_handle_table {
	u_int		sht_refs;
	struct mtx	sht_lock;
	uint64_t	sht_id;
	uint64_t	sht_task_generation;
	uint64_t	sht_authority_ceiling;
	uint64_t	sht_task_clones;
	uint64_t	sht_task_waits;
	uint64_t	sht_task_failures;
	uint64_t	sht_domain_generation;
	/*
	 * The policy epoch this task was bound under.  It is immutable for the
	 * life of the table; the domain control record owns the live epoch.
	 */
	uint64_t	sht_policy_epoch;
	uint32_t	sht_flags;
	uint32_t	sht_confinement_flags;
	uint32_t	sht_personality;
	struct six_handle sht_image;
	struct six_handle sht_principal;
	struct six_handle sht_domain;
	struct six_handle sht_power;
	struct six_object *sht_image_object;
	struct six_object *sht_principal_object;
	struct six_object *sht_domain_object;
	struct six_object *sht_power_object;
	struct six_grant_set *sht_grant_set;
	struct six_domain *sht_domain_control;
	struct six_domain_charge *sht_domain_charge;
	struct six_domain_charge *sht_memory_charge;
	struct six_domain_controller sht_domain_controller;
	LIST_HEAD(, six_launch_domain) sht_launch_domains;
	struct six_portal_session *sht_portal_session;
	TAILQ_HEAD(, six_handle_message) sht_messages;
	u_int		sht_message_count;
	bool		sht_mailbox_closed;
	uint64_t	sht_context[SIX_TASK_CONTEXT_WORDS];
	bool		sht_domain_controller_held;
	bool		sht_kernel_launch_root;
	bool		sht_sxi_launch;
	bool		sht_supervised_task;
	struct six_handle_entry sht_entries[SIX_HANDLE_SLOT_COUNT];
};

struct six_origin_guards {
	struct six_domain_charge *sog_charge;
	u_int		sog_count;
	struct mac_six_effect_guard sog_guards[];
};

struct six_close_origin {
	struct six_grant_set *sco_set;
	uint64_t	sco_generation;
	uint64_t	sco_epoch;
	struct mac_six_effect_guard sco_guard;
};

struct six_close_authority {
	struct six_domain_charge *sca_charge;
	u_int		sca_count;
	struct six_close_origin sca_origins[];
};

struct six_task_transition {
	uint32_t	stt_magic;
	uint32_t	stt_kind;
	uint32_t	stt_flags;
	uint32_t	stt_reserved;
	uint64_t	stt_generation;
	uint64_t	stt_context[SIX_TASK_CONTEXT_WORDS];
	struct six_handle_table *stt_previous;
	struct six_handle_table *stt_next;
	struct six_grant *stt_power_grant;
	uint64_t	stt_power_rights;
	struct ucred	*stt_shadow_cred;
	struct proc	*stt_marked_proc;
	struct six_grant *stt_effect_grant;
	struct six_authority *stt_effect_authority;
	struct mac_six_effect_guard stt_effect_guard;
	struct six_origin_guards *stt_origins;
	struct six_domain_charge *stt_memory_charge;
	uint32_t	stt_personality;
	uint32_t	stt_authority_profile;
	uint32_t	stt_confinement_flags;
	bool		stt_kernel_launch_root;
	bool		stt_activated;
	bool		stt_sxi_launch;
};

struct six_consumed_handle {
	struct six_grant *sch_grant;
	struct six_authority *sch_authority;
	struct six_object *sch_object;
	struct mac_six_effect_guard sch_effect_guard;
	struct six_origin_guards *sch_origins;
	uint64_t	sch_rights;
};

struct six_task_target {
	struct six_consumed_handle stt_handle;
	struct mac_six_procdesc_guard stt_guard;
	struct proc	*stt_proc;
	struct file	*stt_file;
};

struct six_developer_start {
	struct mtx	sds_lock;
	struct cv	sds_cv;
	u_int		sds_refs;
	struct six_domain_charge *sds_memory_charge;
	struct image_args sds_args;
	struct vnode	*sds_vp;
	uint32_t	sds_personality;
	int		sds_error;
	bool		sds_activated;
	bool		sds_complete;
	bool		sds_released;
	bool		sds_abort;
};

struct six_channel_transfer {
	struct six_grant *sct_grant;
	struct six_domain_charge *sct_memory;
};

struct six_seal_consumption {
	struct six_consumed_handle ssc_seal;
	struct six_authority *ssc_source_authority;
	struct six_origin_guards *ssc_source_origins;
};

typedef int (*six_seal_handoff_t)(const void *, void *, size_t);

static void	six_object_hold(struct six_object *);
static void	six_thread_state_drop(struct six_thread_state *);
static int	six_task_target_acquire(struct thread *,
	    struct six_handle_table *, const struct six_handle *, uint64_t,
	    uint32_t, struct six_task_target *);
static void	six_task_target_release(struct six_task_target *);
static void	six_target_handle_discard(struct proc *,
	    const struct six_handle *);

#ifdef SIX_DEVELOPMENT_NATIVE
enum six_handle_test_point {
	SIX_HANDLE_TEST_CONSUME_PINNED = 1,
	SIX_HANDLE_TEST_CONSUME_ACTIVE,
	SIX_HANDLE_TEST_DERIVE_PINNED,
	SIX_HANDLE_TEST_DERIVE_INSTALLED,
	SIX_HANDLE_TEST_EVENT_EFFECT,
	SIX_HANDLE_TEST_REVOKE_COMMIT,
	SIX_HANDLE_TEST_RESTRICT_COMMIT,
	SIX_HANDLE_TEST_DERIVE_COMMIT,
	SIX_HANDLE_TEST_REVOKE_XLOCK,
	SIX_HANDLE_TEST_RESTRICT_XLOCK,
	SIX_HANDLE_TEST_POINT_COUNT,
};

struct six_handle_test_gate {
	struct mtx	shtg_lock;
	struct cv	shtg_cv;
	struct cv	shtg_drain_cv;
	struct six_handle_table *shtg_table;
	enum six_handle_test_point shtg_target;
	u_int		shtg_readers;
	bool		shtg_reached;
	bool		shtg_release;
	bool		shtg_xlock_blocked[SIX_HANDLE_TEST_POINT_COUNT];
	uint64_t	shtg_sequence;
	uint64_t	shtg_order[SIX_HANDLE_TEST_POINT_COUNT];
};

static struct six_handle_test_gate *six_handle_test_gate;
static struct mtx six_handle_test_registry_lock;
MTX_SYSINIT(six_handle_test_registry, &six_handle_test_registry_lock,
    "six handle test registry", MTX_DEF);
static volatile u_int six_authority_race_status;
static volatile u_int six_compat_launch_status;
static volatile u_int six_domain_control_status;
static bool six_development_fail_after_transition_mark;

static int
six_authority_race_sysctl(SYSCTL_HANDLER_ARGS)
{
	int status;

	status = atomic_load_acq_int(&six_authority_race_status);
	return (sysctl_handle_int(oidp, &status, 0, req));
}

static int
six_domain_control_sysctl(SYSCTL_HANDLER_ARGS)
{
	int status;

	status = atomic_load_acq_int(&six_domain_control_status);
	return (sysctl_handle_int(oidp, &status, 0, req));
}

SYSCTL_NODE(_debug, OID_AUTO, six, CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
    "SIX development diagnostics");
SYSCTL_PROC(_debug_six, OID_AUTO, authority_race_status,
    CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    six_authority_race_sysctl, "I", "Native authority race test status");

static int
six_compat_launch_sysctl(SYSCTL_HANDLER_ARGS)
{
	int status;

	status = atomic_load_acq_int(&six_compat_launch_status);
	return (sysctl_handle_int(oidp, &status, 0, req));
}

SYSCTL_PROC(_debug_six, OID_AUTO, compat_launch_status,
    CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    six_compat_launch_sysctl, "I", "Compatibility launch test status");
SYSCTL_PROC(_debug_six, OID_AUTO, domain_control_status,
    CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    six_domain_control_sysctl, "I", "MTS domain control test status");
#ifdef SIX_DEVELOPMENT_NATIVE
SYSCTL_BOOL(_debug_six, OID_AUTO, fail_after_transition_mark, CTLFLAG_RW,
    &six_development_fail_after_transition_mark, 0,
    "Fail development exec after installing the transition marker");
#endif

#ifdef SIX_DEVELOPMENT_NATIVE
static u_int
six_context_fault_request(const struct six_task_transition *transition)
{
	const struct six_handle_table *previous;
	uint64_t mode;

	if (transition->stt_kind != SIX_TASK_TRANSITION_REPLACE ||
	    transition->stt_previous == NULL)
		return (0);
	previous = transition->stt_previous;
	if (previous->sht_principal_object == NULL ||
	    previous->sht_domain_object == NULL)
		return (0);
	mode = transition->stt_context[1];
	if ((previous->sht_confinement_flags &
	    MAC_SIX_CONTEXT_LAUNCH_ROOT) == 0 ||
	    transition->stt_context[0] != SIX_CONTEXT_FAULT_REQUEST_MAGIC ||
	    transition->stt_context[2] !=
	    previous->sht_principal_object->so_id ||
	    transition->stt_context[3] != previous->sht_domain_object->so_id ||
	    transition->stt_context[4] != previous->sht_domain_generation ||
	    mode > SIX_CONTEXT_FAULT_ROLLBACK)
		return (0);
	return ((u_int)mode);
}
#endif

static struct six_handle_test_gate *
six_handle_test_gate_enter(struct six_handle_table *table)
{
	struct six_handle_test_gate *gate;

	mtx_lock(&six_handle_test_registry_lock);
	gate = six_handle_test_gate;
	if (gate != NULL && gate->shtg_table == table)
		gate->shtg_readers++;
	else
		gate = NULL;
	mtx_unlock(&six_handle_test_registry_lock);
	return (gate);
}

static void
six_handle_test_gate_exit(struct six_handle_test_gate *gate)
{

	mtx_lock(&six_handle_test_registry_lock);
	KASSERT(gate->shtg_readers != 0,
	    ("SIX handle test gate reader underflow"));
	gate->shtg_readers--;
	if (gate->shtg_readers == 0)
		cv_broadcast(&gate->shtg_drain_cv);
	mtx_unlock(&six_handle_test_registry_lock);
}

static void
six_handle_test_pause(struct six_handle_table *table,
    enum six_handle_test_point point)
{
	struct six_handle_test_gate *gate;

	gate = six_handle_test_gate_enter(table);
	if (gate == NULL)
		return;
	mtx_lock(&gate->shtg_lock);
	if (gate->shtg_order[point] == 0) {
		gate->shtg_order[point] = ++gate->shtg_sequence;
		cv_broadcast(&gate->shtg_cv);
	}
	if (gate->shtg_target == point) {
		gate->shtg_reached = true;
		cv_broadcast(&gate->shtg_cv);
		while (!gate->shtg_release)
			cv_wait(&gate->shtg_cv, &gate->shtg_lock);
	}
	mtx_unlock(&gate->shtg_lock);
	six_handle_test_gate_exit(gate);
}

static void
six_handle_test_xlock(struct six_handle_table *table, struct sx *lock,
    enum six_handle_test_point point)
{
	struct six_handle_test_gate *gate;
	bool blocked;

	gate = six_handle_test_gate_enter(table);
	if (gate == NULL) {
		sx_xlock(lock);
		return;
	}
	blocked = sx_try_xlock(lock) == 0;
	if (!blocked)
		sx_xunlock(lock);
	mtx_lock(&gate->shtg_lock);
	if (gate->shtg_order[point] == 0)
		gate->shtg_order[point] = ++gate->shtg_sequence;
	gate->shtg_xlock_blocked[point] = blocked;
	cv_broadcast(&gate->shtg_cv);
	mtx_unlock(&gate->shtg_lock);
	six_handle_test_gate_exit(gate);
	sx_xlock(lock);
}
#define	SIX_HANDLE_TEST_PAUSE(table, point) \
	six_handle_test_pause((table), (point))
#define	SIX_HANDLE_TEST_XLOCK(table, lock, point) \
	six_handle_test_xlock((table), (lock), (point))
#else
#define	SIX_HANDLE_TEST_PAUSE(table, point)	do { } while (0)
#define	SIX_HANDLE_TEST_XLOCK(table, lock, point)	sx_xlock(lock)
#endif

static MALLOC_DEFINE(M_SIX_HANDLE, "six_handle", "SIX native handles");

static struct mtx six_identity_lock;
static uint64_t six_identity_sequence;
static uint64_t six_identity_mask;
static volatile u_int six_identity_initialized;
MTX_SYSINIT(six_identity, &six_identity_lock, "SIX identity", MTX_DEF);

static struct mtx six_resolution_lock;
static uint64_t six_resolution_sequence;
static uint64_t six_resolution_mask;
static volatile u_int six_resolution_initialized;
MTX_SYSINIT(six_resolution, &six_resolution_lock, "SIX resolution", MTX_DEF);

static void	six_handle_table_drop(struct six_handle_table *);
static int	six_compat_image_policy_check(struct thread *, struct vnode *,
	    struct vattr *, bool);
static void	six_launch_domain_free(struct six_launch_domain *);
static int	six_developer_image_policy_check(struct thread *, struct vnode *,
	    struct vattr *, bool);
static void	six_developer_exec_free(void *);

_Static_assert(sizeof(struct six_developer_ticket_desc) ==
    SIX_DEVELOPER_TICKET_DESC_SIZE, "SIX developer ticket size changed");
_Static_assert(sizeof(struct six_developer_ticket_info) ==
    SIX_DEVELOPER_TICKET_INFO_SIZE, "SIX developer result size changed");
_Static_assert(sizeof(struct six_developer_spawn_desc) ==
    SIX_DEVELOPER_SPAWN_DESC_SIZE, "SIX developer spawn size changed");
_Static_assert(offsetof(struct six_developer_spawn_desc, sds_strings) == 32,
    "SIX developer string address offset changed");

_Static_assert(sizeof(struct six_handle) == SIX_HANDLE_SIZE,
    "SIX handle size changed");
_Static_assert(offsetof(struct six_handle, sh_table) ==
    SIX_HANDLE_TABLE_OFFSET, "SIX handle table offset changed");
_Static_assert(offsetof(struct six_handle, sh_slot) ==
    SIX_HANDLE_SLOT_OFFSET, "SIX handle slot offset changed");
_Static_assert(offsetof(struct six_handle, sh_generation) ==
    SIX_HANDLE_GENERATION_OFFSET, "SIX handle generation offset changed");
_Static_assert(sizeof(struct six_handle_info) == SIX_HANDLE_INFO_SIZE,
    "SIX handle info size changed");
_Static_assert(offsetof(struct six_handle_info, shi_size) ==
    SIX_HANDLE_INFO_SIZE_OFFSET, "SIX handle info size offset changed");
_Static_assert(offsetof(struct six_handle_info, shi_type) ==
    SIX_HANDLE_INFO_TYPE_OFFSET, "SIX handle info type offset changed");
_Static_assert(offsetof(struct six_handle_info, shi_object_id) ==
    SIX_HANDLE_INFO_OBJECT_ID_OFFSET,
    "SIX handle info object offset changed");
_Static_assert(offsetof(struct six_handle_info, shi_grant_id) ==
    SIX_HANDLE_INFO_GRANT_ID_OFFSET,
    "SIX handle info grant offset changed");
_Static_assert(offsetof(struct six_handle_info, shi_rights) ==
    SIX_HANDLE_INFO_RIGHTS_OFFSET,
    "SIX handle info rights offset changed");
_Static_assert(offsetof(struct six_handle_info, shi_grant_generation) ==
    SIX_HANDLE_INFO_GRANT_GEN_OFFSET,
    "SIX handle info grant generation offset changed");
_Static_assert(offsetof(struct six_handle_info, shi_reserved) ==
    SIX_HANDLE_INFO_RESERVED_OFFSET,
    "SIX handle info reserved offset changed");
_Static_assert(sizeof(struct six_file_io_desc) == SIX_FILE_IO_DESC_SIZE,
    "SIX file I/O descriptor size changed");
_Static_assert(offsetof(struct six_file_io_desc, sfi_size) ==
    SIX_FILE_IO_SIZE_OFFSET, "SIX file I/O size offset changed");
_Static_assert(offsetof(struct six_file_io_desc, sfi_flags) ==
    SIX_FILE_IO_FLAGS_OFFSET, "SIX file I/O flags offset changed");
_Static_assert(offsetof(struct six_file_io_desc, sfi_offset) ==
    SIX_FILE_IO_OFFSET_OFFSET, "SIX file I/O offset offset changed");
_Static_assert(offsetof(struct six_file_io_desc, sfi_buffer) ==
    SIX_FILE_IO_BUFFER_OFFSET, "SIX file I/O buffer offset changed");
_Static_assert(offsetof(struct six_file_io_desc, sfi_length) ==
    SIX_FILE_IO_LENGTH_OFFSET, "SIX file I/O length offset changed");
_Static_assert(offsetof(struct six_file_io_desc, sfi_actual) ==
    SIX_FILE_IO_ACTUAL_OFFSET, "SIX file I/O actual offset changed");
_Static_assert(offsetof(struct six_file_io_desc, sfi_reserved) ==
    SIX_FILE_IO_RESERVED_OFFSET, "SIX file I/O reserved offset changed");
_Static_assert(sizeof(struct six_network_io_desc) ==
    SIX_NETWORK_IO_DESC_SIZE, "SIX network I/O ABI size changed");
_Static_assert(offsetof(struct six_network_io_desc, sni_size) ==
    SIX_NETWORK_IO_SIZE_OFFSET, "SIX network I/O size offset changed");
_Static_assert(offsetof(struct six_network_io_desc, sni_flags) ==
    SIX_NETWORK_IO_FLAGS_OFFSET, "SIX network I/O flags offset changed");
_Static_assert(offsetof(struct six_network_io_desc, sni_buffer) ==
    SIX_NETWORK_IO_BUFFER_OFFSET, "SIX network I/O buffer offset changed");
_Static_assert(offsetof(struct six_network_io_desc, sni_length) ==
    SIX_NETWORK_IO_LENGTH_OFFSET, "SIX network I/O length offset changed");
_Static_assert(offsetof(struct six_network_io_desc, sni_actual) ==
    SIX_NETWORK_IO_ACTUAL_OFFSET, "SIX network I/O actual offset changed");
_Static_assert(offsetof(struct six_network_io_desc, sni_reserved) ==
    SIX_NETWORK_IO_RESERVED_OFFSET,
    "SIX network I/O reserved offset changed");
_Static_assert(sizeof(struct six_endpoint_policy) ==
    SIX_ENDPOINT_POLICY_SIZE, "SIX endpoint policy ABI size changed");
_Static_assert(sizeof(struct six_device_scope_info) ==
    SIX_DEVICE_SCOPE_INFO_SIZE, "SIX device scope ABI size changed");
_Static_assert(sizeof(struct six_device_import_desc) ==
    SIX_DEVICE_IMPORT_DESC_SIZE, "SIX device import ABI size changed");
_Static_assert(sizeof(struct six_network_scope_info) ==
    SIX_NETWORK_SCOPE_INFO_SIZE, "SIX network scope ABI size changed");
_Static_assert(sizeof(struct six_network_import_desc) ==
    SIX_NETWORK_IMPORT_DESC_SIZE, "SIX network import ABI size changed");
_Static_assert(sizeof(struct six_resolution_import_desc) ==
    SIX_RESOLUTION_IMPORT_DESC_SIZE, "SIX resolution import ABI size changed");
_Static_assert(sizeof(struct six_resolution_info) == SIX_RESOLUTION_INFO_SIZE,
    "SIX resolution info ABI size changed");
_Static_assert(sizeof(struct six_device_io_desc) ==
    SIX_DEVICE_IO_DESC_SIZE, "SIX device I/O ABI size changed");
_Static_assert(sizeof(struct six_device_control_desc) ==
    SIX_DEVICE_CONTROL_DESC_SIZE, "SIX device control ABI size changed");
_Static_assert(sizeof(struct six_device_poll_info) ==
    SIX_DEVICE_POLL_INFO_SIZE, "SIX device poll ABI size changed");
_Static_assert(sizeof(struct six_device_map_desc) ==
    SIX_DEVICE_MAP_DESC_SIZE, "SIX device map ABI size changed");
_Static_assert(offsetof(struct six_device_scope_info, sds_class) ==
    SIX_DEVICE_SCOPE_CLASS_OFFSET, "SIX device scope class changed");
_Static_assert(offsetof(struct six_device_scope_info, sds_scope_hash) ==
    SIX_DEVICE_SCOPE_HASH_OFFSET, "SIX device scope hash changed");
_Static_assert(offsetof(struct six_device_import_desc, sdi_source_fd) ==
    SIX_DEVICE_IMPORT_FD_OFFSET, "SIX device import fd changed");
_Static_assert(offsetof(struct six_device_import_desc, sdi_rights) ==
    SIX_DEVICE_IMPORT_RIGHTS_OFFSET, "SIX device import rights changed");
_Static_assert(offsetof(struct six_device_import_desc, sdi_source_task) ==
    SIX_DEVICE_IMPORT_SOURCE_OFFSET, "SIX device import source changed");
_Static_assert(offsetof(struct six_device_import_desc, sdi_target_task) ==
    SIX_DEVICE_IMPORT_TARGET_OFFSET, "SIX device import target changed");
_Static_assert(offsetof(struct six_device_import_desc, sdi_response) ==
    SIX_DEVICE_IMPORT_RESPONSE_OFFSET, "SIX device import response changed");
_Static_assert(offsetof(struct six_device_import_desc, sdi_scope_hash) ==
    SIX_DEVICE_IMPORT_SCOPE_OFFSET, "SIX device import scope changed");
_Static_assert(offsetof(struct six_device_import_desc, sdi_reserved) ==
    SIX_DEVICE_IMPORT_RESERVED_OFFSET, "SIX device import reserved changed");
_Static_assert(offsetof(struct six_network_scope_info, sns_endpoint) ==
    SIX_NETWORK_SCOPE_ENDPOINT_OFFSET, "SIX network scope endpoint changed");
_Static_assert(offsetof(struct six_network_scope_info, sns_scope_hash) ==
    SIX_NETWORK_SCOPE_HASH_OFFSET, "SIX network scope hash changed");
_Static_assert(offsetof(struct six_network_import_desc, sni_source_fd) ==
    SIX_NETWORK_IMPORT_FD_OFFSET, "SIX network import fd changed");
_Static_assert(offsetof(struct six_network_import_desc, sni_listener) ==
    SIX_NETWORK_IMPORT_LISTENER_OFFSET, "SIX network listener changed");
_Static_assert(offsetof(struct six_network_import_desc, sni_rights) ==
    SIX_NETWORK_IMPORT_RIGHTS_OFFSET, "SIX network import rights changed");
_Static_assert(offsetof(struct six_network_import_desc, sni_source_task) ==
    SIX_NETWORK_IMPORT_SOURCE_OFFSET, "SIX network import source changed");
_Static_assert(offsetof(struct six_network_import_desc, sni_target_task) ==
    SIX_NETWORK_IMPORT_TARGET_OFFSET, "SIX network import target changed");
_Static_assert(offsetof(struct six_network_import_desc, sni_response) ==
    SIX_NETWORK_IMPORT_RESPONSE_OFFSET, "SIX network response changed");
_Static_assert(offsetof(struct six_network_import_desc, sni_scope_hash) ==
    SIX_NETWORK_IMPORT_SCOPE_OFFSET, "SIX network import scope changed");
_Static_assert(offsetof(struct six_network_import_desc, sni_endpoint) ==
    SIX_NETWORK_IMPORT_ENDPOINT_OFFSET, "SIX network endpoint changed");
_Static_assert(offsetof(struct six_network_import_desc, sni_resolution) ==
    SIX_NETWORK_IMPORT_RESOLUTION_OFFSET, "SIX network resolution changed");
_Static_assert(offsetof(struct six_resolution_import_desc, sri_source_fd) ==
    SIX_RESOLUTION_IMPORT_FD_OFFSET, "SIX resolution import fd changed");
_Static_assert(offsetof(struct six_resolution_import_desc, sri_rights) ==
    SIX_RESOLUTION_IMPORT_RIGHTS_OFFSET, "SIX resolution rights changed");
_Static_assert(offsetof(struct six_resolution_import_desc, sri_source_task) ==
    SIX_RESOLUTION_IMPORT_SOURCE_OFFSET, "SIX resolution source changed");
_Static_assert(offsetof(struct six_resolution_import_desc, sri_target_task) ==
    SIX_RESOLUTION_IMPORT_TARGET_OFFSET, "SIX resolution target changed");
_Static_assert(offsetof(struct six_resolution_import_desc, sri_response) ==
    SIX_RESOLUTION_IMPORT_RESPONSE_OFFSET, "SIX resolution response changed");
_Static_assert(offsetof(struct six_resolution_import_desc, sri_name_hash) ==
    SIX_RESOLUTION_IMPORT_NAME_OFFSET, "SIX resolution name changed");
_Static_assert(offsetof(struct six_resolution_import_desc, sri_reserved) ==
    SIX_RESOLUTION_IMPORT_RESERVED_OFFSET, "SIX resolution reserved changed");
_Static_assert(offsetof(struct six_resolution_info, sri_handle) ==
    SIX_RESOLUTION_INFO_HANDLE_OFFSET, "SIX resolution handle changed");
_Static_assert(offsetof(struct six_resolution_info, sri_endpoint) ==
    SIX_RESOLUTION_INFO_ENDPOINT_OFFSET, "SIX resolution endpoint changed");
_Static_assert(offsetof(struct six_resolution_info, sri_scope_hash) ==
    SIX_RESOLUTION_INFO_SCOPE_OFFSET, "SIX resolution scope changed");
_Static_assert(offsetof(struct six_resolution_info, sri_reserved) ==
    SIX_RESOLUTION_INFO_RESERVED_OFFSET, "SIX resolution info reserved changed");
_Static_assert(offsetof(struct six_endpoint_policy, sep_size) ==
    SIX_ENDPOINT_SIZE_OFFSET, "SIX endpoint size offset changed");
_Static_assert(offsetof(struct six_endpoint_policy, sep_flags) ==
    SIX_ENDPOINT_FLAGS_OFFSET, "SIX endpoint flags offset changed");
_Static_assert(offsetof(struct six_endpoint_policy, sep_family) ==
    SIX_ENDPOINT_FAMILY_OFFSET, "SIX endpoint family offset changed");
_Static_assert(offsetof(struct six_endpoint_policy, sep_type) ==
    SIX_ENDPOINT_TYPE_OFFSET, "SIX endpoint type offset changed");
_Static_assert(offsetof(struct six_endpoint_policy, sep_protocol) ==
    SIX_ENDPOINT_PROTOCOL_OFFSET, "SIX endpoint protocol offset changed");
_Static_assert(offsetof(struct six_endpoint_policy, sep_direction) ==
    SIX_ENDPOINT_DIRECTION_OFFSET, "SIX endpoint direction offset changed");
_Static_assert(offsetof(struct six_endpoint_policy, sep_port) ==
    SIX_ENDPOINT_PORT_OFFSET, "SIX endpoint port offset changed");
_Static_assert(offsetof(struct six_endpoint_policy, sep_address) ==
    SIX_ENDPOINT_ADDRESS_OFFSET, "SIX endpoint address offset changed");
_Static_assert(offsetof(struct six_endpoint_policy, sep_name_hash) ==
    SIX_ENDPOINT_NAME_HASH_OFFSET, "SIX endpoint name hash offset changed");
_Static_assert(offsetof(struct six_endpoint_policy, sep_dns_epoch) ==
    SIX_ENDPOINT_DNS_EPOCH_OFFSET, "SIX endpoint DNS epoch offset changed");
_Static_assert(offsetof(struct six_endpoint_policy, sep_reserved) ==
    SIX_ENDPOINT_RESERVED_OFFSET, "SIX endpoint reserved offset changed");
_Static_assert(sizeof(struct six_portal_request_desc) ==
    SIX_PORTAL_REQUEST_DESC_SIZE, "SIX portal request size changed");
_Static_assert(offsetof(struct six_portal_request_desc, spr_size) ==
    SIX_PORTAL_REQUEST_SIZE_OFFSET, "SIX portal request size offset changed");
_Static_assert(offsetof(struct six_portal_request_desc, spr_flags) ==
    SIX_PORTAL_REQUEST_FLAGS_OFFSET,
    "SIX portal request flags offset changed");
_Static_assert(offsetof(struct six_portal_request_desc, spr_operation) ==
    SIX_PORTAL_REQUEST_OPERATION_OFFSET,
    "SIX portal request operation offset changed");
_Static_assert(offsetof(struct six_portal_request_desc,
    spr_requested_rights) == SIX_PORTAL_REQUEST_RIGHTS_OFFSET,
    "SIX portal request rights offset changed");
_Static_assert(offsetof(struct six_portal_request_desc, spr_scope_hash) ==
    SIX_PORTAL_REQUEST_SCOPE_OFFSET,
    "SIX portal request scope offset changed");
_Static_assert(offsetof(struct six_portal_request_desc, spr_reserved) ==
    SIX_PORTAL_REQUEST_RESERVED_OFFSET,
    "SIX portal request reserved offset changed");
_Static_assert(sizeof(struct six_portal_response_info) ==
    SIX_PORTAL_RESPONSE_INFO_SIZE, "SIX portal response size changed");
_Static_assert(sizeof(struct six_portal_prompt_info) ==
    SIX_PORTAL_PROMPT_INFO_SIZE, "SIX portal prompt size changed");
_Static_assert(sizeof(struct six_handle_message_desc) ==
    SIX_HANDLE_MESSAGE_DESC_SIZE, "SIX handle message descriptor changed");
_Static_assert(sizeof(struct six_handle_message_info) ==
    SIX_HANDLE_MESSAGE_INFO_SIZE, "SIX handle message result changed");
_Static_assert(offsetof(struct six_handle_message_desc, sms_handle) ==
    SIX_HANDLE_MESSAGE_HANDLE_OFFSET, "SIX message handle offset changed");
_Static_assert(offsetof(struct six_handle_message_info, smi_handle) ==
    SIX_HANDLE_MESSAGE_HANDLE_OFFSET, "SIX message result handle changed");
_Static_assert(offsetof(struct six_handle_message_desc, sms_data) ==
    SIX_HANDLE_MESSAGE_DESC_DATA_OFFSET, "SIX message payload offset changed");
_Static_assert(offsetof(struct six_handle_message_info, smi_data) ==
    SIX_HANDLE_MESSAGE_INFO_DATA_OFFSET, "SIX message result payload changed");
_Static_assert(offsetof(struct six_portal_prompt_info, spp_request) ==
    SIX_PORTAL_PROMPT_REQUEST_OFFSET, "SIX portal prompt request changed");
_Static_assert(offsetof(struct six_portal_prompt_info, spp_seat) ==
    SIX_PORTAL_PROMPT_SEAT_OFFSET, "SIX portal prompt seat changed");
_Static_assert(offsetof(struct six_portal_prompt_info, spp_generation) ==
    SIX_PORTAL_PROMPT_GENERATION_OFFSET, "SIX portal prompt generation changed");
_Static_assert(sizeof(struct six_portal_decision_desc) ==
    SIX_PORTAL_DECISION_DESC_SIZE, "SIX portal decision size changed");
_Static_assert(offsetof(struct six_portal_decision_desc, spd_granted_rights) ==
    SIX_PORTAL_DECISION_RIGHTS_OFFSET, "SIX portal decision rights changed");
_Static_assert(offsetof(struct six_portal_decision_desc, spd_decision) ==
    SIX_PORTAL_DECISION_VALUE_OFFSET, "SIX portal decision value changed");
_Static_assert(offsetof(struct six_portal_decision_desc, spd_reserved) ==
    SIX_PORTAL_DECISION_RESERVED_OFFSET, "SIX portal decision reserved changed");
_Static_assert(offsetof(struct six_portal_response_info, spi_size) ==
    SIX_PORTAL_RESPONSE_SIZE_OFFSET,
    "SIX portal response size offset changed");
_Static_assert(offsetof(struct six_portal_response_info, spi_decision) ==
    SIX_PORTAL_RESPONSE_DECISION_OFFSET,
    "SIX portal response decision offset changed");
_Static_assert(offsetof(struct six_portal_response_info, spi_operation) ==
    SIX_PORTAL_RESPONSE_OPERATION_OFFSET,
    "SIX portal response operation offset changed");
_Static_assert(offsetof(struct six_portal_response_info,
    spi_requested_rights) == SIX_PORTAL_RESPONSE_REQUESTED_OFFSET,
    "SIX portal response requested rights offset changed");
_Static_assert(offsetof(struct six_portal_response_info,
    spi_granted_rights) == SIX_PORTAL_RESPONSE_GRANTED_OFFSET,
    "SIX portal response granted rights offset changed");
_Static_assert(offsetof(struct six_portal_response_info, spi_nonce) ==
    SIX_PORTAL_RESPONSE_NONCE_OFFSET,
    "SIX portal response nonce offset changed");
_Static_assert(offsetof(struct six_portal_response_info, spi_principal_id) ==
    SIX_PORTAL_RESPONSE_PRINCIPAL_OFFSET,
    "SIX portal response principal offset changed");
_Static_assert(offsetof(struct six_portal_response_info, spi_domain_id) ==
    SIX_PORTAL_RESPONSE_DOMAIN_OFFSET,
    "SIX portal response domain offset changed");
_Static_assert(offsetof(struct six_portal_response_info,
    spi_domain_generation) == SIX_PORTAL_RESPONSE_DOMAIN_GEN_OFFSET,
    "SIX portal response domain generation offset changed");
_Static_assert(offsetof(struct six_portal_response_info, spi_policy_epoch) ==
    SIX_PORTAL_RESPONSE_EPOCH_OFFSET,
    "SIX portal response policy epoch offset changed");
_Static_assert(offsetof(struct six_portal_response_info, spi_scope_hash) ==
    SIX_PORTAL_RESPONSE_SCOPE_OFFSET,
    "SIX portal response scope offset changed");
_Static_assert(sizeof(struct six_file_info) == SIX_FILE_INFO_SIZE,
    "SIX file info size changed");
_Static_assert(offsetof(struct six_file_info, sfi_size) ==
    SIX_FILE_INFO_SIZE_OFFSET, "SIX file info size offset changed");
_Static_assert(offsetof(struct six_file_info, sfi_flags) ==
    SIX_FILE_INFO_FLAGS_OFFSET, "SIX file info flags offset changed");
_Static_assert(offsetof(struct six_file_info, sfi_file_size) ==
    SIX_FILE_INFO_FILE_SIZE_OFFSET, "SIX file info file size offset changed");
_Static_assert(offsetof(struct six_file_info, sfi_file_system) ==
    SIX_FILE_INFO_FSID_OFFSET, "SIX file info fsid offset changed");
_Static_assert(offsetof(struct six_file_info, sfi_file_id) ==
    SIX_FILE_INFO_FILE_ID_OFFSET, "SIX file info file ID offset changed");
_Static_assert(offsetof(struct six_file_info, sfi_file_generation) ==
    SIX_FILE_INFO_FILE_GEN_OFFSET,
    "SIX file info file generation offset changed");
_Static_assert(offsetof(struct six_file_info, sfi_class) ==
    SIX_FILE_INFO_CLASS_OFFSET, "SIX file info class offset changed");
_Static_assert(offsetof(struct six_file_info, sfi_reserved0) ==
    SIX_FILE_INFO_RESERVED0_OFFSET,
    "SIX file info reserved0 offset changed");
_Static_assert(offsetof(struct six_file_info, sfi_policy_epoch) ==
    SIX_FILE_INFO_EPOCH_OFFSET, "SIX file info epoch offset changed");
_Static_assert(offsetof(struct six_file_info, sfi_reserved) ==
    SIX_FILE_INFO_RESERVED_OFFSET, "SIX file info reserved offset changed");
_Static_assert(sizeof(struct six_task_info) == SIX_TASK_INFO_SIZE,
    "SIX task info size changed");
_Static_assert(offsetof(struct six_task_info, sti_size) ==
    SIX_TASK_INFO_SIZE_OFFSET, "SIX task info size offset changed");
_Static_assert(offsetof(struct six_task_info, sti_flags) ==
	SIX_TASK_INFO_FLAGS_OFFSET, "SIX task info flags offset changed");
_Static_assert(offsetof(struct six_task_info, sti_generation) ==
    SIX_TASK_INFO_GENERATION_OFFSET,
    "SIX task info generation offset changed");
_Static_assert(offsetof(struct six_task_info, sti_image) ==
    SIX_TASK_INFO_IMAGE_OFFSET, "SIX task info image offset changed");
_Static_assert(offsetof(struct six_task_info, sti_context) ==
	SIX_TASK_INFO_CONTEXT_OFFSET,
	"SIX task info context offset changed");
_Static_assert(offsetof(struct six_task_info, sti_principal) ==
	SIX_TASK_INFO_PRINCIPAL_OFFSET,
	"SIX task info principal offset changed");
_Static_assert(offsetof(struct six_task_info, sti_domain) ==
	SIX_TASK_INFO_DOMAIN_OFFSET,
	"SIX task info domain offset changed");
_Static_assert(offsetof(struct six_task_info, sti_power) ==
	SIX_TASK_INFO_POWER_OFFSET,
	"SIX task info power offset changed");
_Static_assert(sizeof(struct six_task_replace_desc) ==
    SIX_TASK_REPLACE_DESC_SIZE, "SIX task replacement size changed");
_Static_assert(offsetof(struct six_task_replace_desc, str_size) ==
    SIX_TASK_REPLACE_SIZE_OFFSET,
    "SIX task replacement size offset changed");
_Static_assert(offsetof(struct six_task_replace_desc, str_flags) ==
    SIX_TASK_REPLACE_FLAGS_OFFSET,
    "SIX task replacement flags offset changed");
_Static_assert(offsetof(struct six_task_replace_desc,
    str_expected_generation) == SIX_TASK_REPLACE_GENERATION_OFFSET,
    "SIX task replacement generation offset changed");
_Static_assert(offsetof(struct six_task_replace_desc, str_context) ==
    SIX_TASK_REPLACE_CONTEXT_OFFSET,
    "SIX task replacement context offset changed");
_Static_assert(offsetof(struct six_task_replace_desc, str_reserved) ==
    SIX_TASK_REPLACE_RESERVED_OFFSET,
    "SIX task replacement reserved offset changed");
_Static_assert(sizeof(struct six_task_clone_desc) ==
    SIX_TASK_CLONE_DESC_SIZE, "SIX task clone size changed");
_Static_assert(offsetof(struct six_task_clone_desc, stc_size) ==
    SIX_TASK_CLONE_SIZE_OFFSET, "SIX task clone size offset changed");
_Static_assert(offsetof(struct six_task_clone_desc, stc_flags) ==
    SIX_TASK_CLONE_FLAGS_OFFSET, "SIX task clone flags offset changed");
_Static_assert(offsetof(struct six_task_clone_desc, stc_context) ==
    SIX_TASK_CLONE_CONTEXT_OFFSET, "SIX task clone context offset changed");
_Static_assert(offsetof(struct six_task_clone_desc, stc_reserved) ==
    SIX_TASK_CLONE_RESERVED_OFFSET,
    "SIX task clone reserved offset changed");
_Static_assert(sizeof(struct six_task_wait_info) ==
    SIX_TASK_WAIT_INFO_SIZE, "SIX task wait size changed");
_Static_assert(offsetof(struct six_task_wait_info, swi_size) ==
    SIX_TASK_WAIT_SIZE_OFFSET, "SIX task wait size offset changed");
_Static_assert(offsetof(struct six_task_wait_info, swi_flags) ==
    SIX_TASK_WAIT_FLAGS_OFFSET, "SIX task wait flags offset changed");
_Static_assert(offsetof(struct six_task_wait_info, swi_status) ==
    SIX_TASK_WAIT_STATUS_OFFSET, "SIX task wait status offset changed");
_Static_assert(offsetof(struct six_task_wait_info, swi_reason) ==
    SIX_TASK_WAIT_REASON_OFFSET, "SIX task wait reason offset changed");
_Static_assert(offsetof(struct six_task_wait_info, swi_reserved) ==
    SIX_TASK_WAIT_RESERVED_OFFSET,
    "SIX task wait reserved offset changed");
_Static_assert(sizeof(struct six_seal_info) == SIX_SEAL_INFO_SIZE,
    "SIX seal info size changed");
_Static_assert(offsetof(struct six_seal_info, si_size) ==
    SIX_SEAL_INFO_SIZE_OFFSET, "SIX seal info size offset changed");
_Static_assert(offsetof(struct six_seal_info, si_flags) ==
    SIX_SEAL_INFO_FLAGS_OFFSET, "SIX seal info flags offset changed");
_Static_assert(offsetof(struct six_seal_info, si_file_system) ==
    SIX_SEAL_INFO_FSID_OFFSET, "SIX seal file system offset changed");
_Static_assert(offsetof(struct six_seal_info, si_file_id) ==
    SIX_SEAL_INFO_FILE_ID_OFFSET, "SIX seal file ID offset changed");
_Static_assert(offsetof(struct six_seal_info, si_file_generation) ==
    SIX_SEAL_INFO_FILE_GEN_OFFSET,
    "SIX seal file generation offset changed");
_Static_assert(offsetof(struct six_seal_info, si_file_size) ==
    SIX_SEAL_INFO_FILE_SIZE_OFFSET, "SIX seal file size offset changed");
_Static_assert(offsetof(struct six_seal_info, si_principal_id) ==
    SIX_SEAL_INFO_PRINCIPAL_OFFSET,
    "SIX seal principal offset changed");
_Static_assert(offsetof(struct six_seal_info, si_domain_id) ==
    SIX_SEAL_INFO_DOMAIN_OFFSET, "SIX seal domain offset changed");
_Static_assert(offsetof(struct six_seal_info, si_domain_generation) ==
    SIX_SEAL_INFO_DOMAIN_GEN_OFFSET,
    "SIX seal domain generation offset changed");
_Static_assert(offsetof(struct six_seal_info, si_policy_epoch) ==
    SIX_SEAL_INFO_POLICY_EPOCH_OFFSET,
    "SIX seal policy epoch offset changed");
_Static_assert(offsetof(struct six_seal_info, si_digest_size) ==
    SIX_SEAL_INFO_DIGEST_SIZE_OFFSET,
    "SIX seal digest size offset changed");
_Static_assert(offsetof(struct six_seal_info, si_reserved0) ==
    SIX_SEAL_INFO_RESERVED0_OFFSET,
    "SIX seal reserved0 offset changed");
_Static_assert(offsetof(struct six_seal_info, si_digest_type) ==
    SIX_SEAL_INFO_DIGEST_TYPE_OFFSET,
    "SIX seal digest type offset changed");
_Static_assert(offsetof(struct six_seal_info, si_digest) ==
    SIX_SEAL_INFO_DIGEST_OFFSET, "SIX seal digest offset changed");
_Static_assert(offsetof(struct six_seal_info, si_reserved) ==
    SIX_SEAL_INFO_RESERVED_OFFSET, "SIX seal reserved offset changed");
_Static_assert(sizeof(struct six_compat_ticket_desc) ==
    SIX_COMPAT_TICKET_DESC_SIZE, "SIX compatibility ticket size changed");
_Static_assert(offsetof(struct six_compat_ticket_desc, sct_size) ==
    SIX_COMPAT_TICKET_SIZE_OFFSET,
    "SIX compatibility ticket size offset changed");
_Static_assert(offsetof(struct six_compat_ticket_desc, sct_flags) ==
    SIX_COMPAT_TICKET_FLAGS_OFFSET,
    "SIX compatibility ticket flags offset changed");
_Static_assert(offsetof(struct six_compat_ticket_desc,
    sct_expected_generation) == SIX_COMPAT_TICKET_GENERATION_OFFSET,
    "SIX compatibility ticket generation offset changed");
_Static_assert(offsetof(struct six_compat_ticket_desc, sct_personality) ==
    SIX_COMPAT_TICKET_PERSONALITY_OFFSET,
    "SIX compatibility ticket personality offset changed");
_Static_assert(offsetof(struct six_compat_ticket_desc,
    sct_authority_profile) == SIX_COMPAT_TICKET_PROFILE_OFFSET,
    "SIX compatibility ticket profile offset changed");
_Static_assert(offsetof(struct six_compat_ticket_desc,
    sct_confinement_flags) == SIX_COMPAT_TICKET_CONFINEMENT_OFFSET,
    "SIX compatibility ticket confinement offset changed");
_Static_assert(offsetof(struct six_compat_ticket_desc, sct_reserved0) ==
    SIX_COMPAT_TICKET_RESERVED0_OFFSET,
    "SIX compatibility ticket reserved offset changed");
_Static_assert(offsetof(struct six_compat_ticket_desc, sct_reserved) ==
    SIX_COMPAT_TICKET_RESERVED_OFFSET,
    "SIX compatibility ticket reserved array offset changed");
_Static_assert(sizeof(struct six_sxi_admit_desc) == SIX_SXI_ADMIT_DESC_SIZE,
    "SIX SXI admission descriptor size changed");
_Static_assert(offsetof(struct six_sxi_admit_desc, sad_release_sequence) ==
    SIX_SXI_ADMIT_RELEASE_OFFSET, "SIX SXI release offset changed");
_Static_assert(offsetof(struct six_sxi_admit_desc, sad_application_id) ==
    SIX_SXI_ADMIT_APP_ID_OFFSET, "SIX SXI application ID offset changed");
_Static_assert(offsetof(struct six_sxi_admit_desc, sad_entry_path) ==
    SIX_SXI_ADMIT_ENTRY_OFFSET, "SIX SXI entry offset changed");
_Static_assert(offsetof(struct six_sxi_admit_desc, sad_manifest_path) ==
    SIX_SXI_ADMIT_MANIFEST_OFFSET, "SIX SXI manifest offset changed");
_Static_assert(offsetof(struct six_sxi_admit_desc, sad_publisher_path) ==
    SIX_SXI_ADMIT_PUBLISHER_OFFSET, "SIX SXI publisher offset changed");
_Static_assert(offsetof(struct six_sxi_admit_desc, sad_entry_digest) ==
    SIX_SXI_ADMIT_ENTRY_DIGEST_OFFSET,
    "SIX SXI entry digest offset changed");
_Static_assert(offsetof(struct six_sxi_admit_desc, sad_manifest_digest) ==
    SIX_SXI_ADMIT_MANIFEST_DIGEST_OFFSET,
    "SIX SXI manifest digest offset changed");
_Static_assert(offsetof(struct six_sxi_admit_desc, sad_publisher_digest) ==
    SIX_SXI_ADMIT_PUBLISHER_DIGEST_OFFSET,
    "SIX SXI publisher digest offset changed");
_Static_assert(offsetof(struct six_sxi_admit_desc, sad_release_id) ==
    SIX_SXI_ADMIT_RELEASE_ID_OFFSET, "SIX SXI release ID offset changed");
_Static_assert(offsetof(struct six_sxi_admit_desc, sad_reserved) ==
    SIX_SXI_ADMIT_RESERVED_OFFSET, "SIX SXI reserved offset changed");
_Static_assert(offsetof(struct six_sxi_admit_desc, sad_publisher_identity) ==
    SIX_SXI_ADMIT_PUBLISHER_IDENTITY_OFFSET,
    "SIX SXI publisher identity offset changed");

static uint64_t
six_random_id(void)
{
	uint64_t id;

	do {
		arc4random_buf(&id, sizeof(id));
	} while (id == 0);
	return (id);
}

static struct six_handle_table *
six_handle_table_alloc_common(struct six_grant_set *grant_set)
{
	struct six_handle_table *table;
	uint32_t slot;

	table = malloc(sizeof(*table), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	refcount_init(&table->sht_refs, 1);
	mtx_init(&table->sht_lock, "six handles", NULL, MTX_DEF);
	table->sht_id = six_random_id();
	if (grant_set == NULL) {
		table->sht_grant_set = mac_six_grant_set_alloc(1, 1);
		KASSERT(table->sht_grant_set != NULL,
		    ("failed to allocate SIX grant set"));
	} else {
		table->sht_grant_set = grant_set;
		mac_six_grant_set_hold(grant_set);
	}
	table->sht_domain_generation = 1;
	table->sht_policy_epoch = 1;
	table->sht_personality = SIX_PERSONALITY_NATIVE;
	LIST_INIT(&table->sht_launch_domains);
	TAILQ_INIT(&table->sht_messages);
	for (slot = 0; slot < SIX_HANDLE_SLOT_COUNT; slot++)
		table->sht_entries[slot].she_generation = 1;
	return (table);
}

/* Bootstrap and isolated diagnostics precede domain binding. */
static struct six_handle_table *
six_handle_table_alloc(void)
{

	return (six_handle_table_alloc_common(NULL));
}

static int
six_handle_table_alloc_domain(struct six_domain *domain, uint64_t generation,
    uint64_t epoch, struct six_handle_table **tablep)
{
	struct six_handle_table *table;
	struct six_domain_charge *memory;
	int error;

	*tablep = NULL;
	if (domain == NULL || epoch == 0)
		return (EAUTH);
	error = six_domain_charge_try_acquire(domain, SIX_DOMAIN_CHARGE_MEMORY,
	    sizeof(*table), generation, &memory);
	if (error != 0)
		return (error);
	table = six_handle_table_alloc_common(six_domain_grant_set(domain));
	table->sht_memory_charge = memory;
	table->sht_domain_control = domain;
	six_domain_hold(domain);
	table->sht_domain_generation = generation;
	table->sht_policy_epoch = epoch;
	*tablep = table;
	return (0);
}

static void	six_grant_hold(struct six_grant *);
static void	six_grant_drop(struct six_grant *);

static int
six_object_alloc_domain(struct six_handle_table *table,
    struct six_object **objectp)
{
	struct six_domain_charge *memory;
	struct six_object *object;
	int error;

	*objectp = NULL;
	if (table->sht_domain_control == NULL)
		return (ENOTCAPABLE);
	error = six_domain_charge_try_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*object),
	    table->sht_domain_generation, &memory);
	if (error != 0)
		return (error);
	object = malloc(sizeof(*object), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	refcount_init(&object->so_refs, 1);
	object->so_id = six_random_id();
	object->so_metadata_charge = memory;
	*objectp = object;
	return (0);
}

/* Bootstrap precedes domain creation; requests use six_image_alloc(). */
static struct six_object *
six_image_alloc_bootstrap(struct vnode *vp)
{
	struct six_object *object;

	object = malloc(sizeof(*object), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	refcount_init(&object->so_refs, 1);
	object->so_id = six_random_id();
	object->so_type = SIX_OBJECT_IMAGE;
	object->so_image_vp = vp;
	vrefact(vp);
	mtx_init(&object->so_lock, "six image", NULL, MTX_DEF);
	return (object);
}

static int
six_image_alloc(struct six_handle_table *table, struct vnode *vp,
    struct six_object **objectp)
{
	struct six_object *object;
	int error;

	error = six_object_alloc_domain(table, &object);
	if (error != 0)
		return (error);
	object->so_type = SIX_OBJECT_IMAGE;
	object->so_image_vp = vp;
	vrefact(vp);
	mtx_init(&object->so_lock, "six image", NULL, MTX_DEF);
	*objectp = object;
	return (0);
}

static int
six_sxi_image_alloc(struct thread *td, struct six_handle_table *table,
    struct vnode *admission,
    struct vnode *entry,
    struct vnode *manifest, struct vnode *publisher,
    const struct six_sxi_admit_desc *desc,
    const uint8_t admission_digest[SIX_SXI_DIGEST_SIZE],
    struct six_object **objectp)
{
	const char *argv0;
	struct six_resource_key key;
	struct six_resource_grant *resource_grant;
	struct six_resource_tag *resource_tag;
	struct six_object *object;
	struct vattr attr;
	int error;

	error = vn_lock(entry, LK_EXCLUSIVE | LK_RETRY);
	if (error != 0)
		return (error);
	error = VOP_GETATTR(entry, &attr, td->td_ucred);
	if (error == 0 && (attr.va_fsid == 0 || attr.va_fileid == 0 ||
	    attr.va_gen == 0))
		error = EOPNOTSUPP;
	if (error == 0) {
		memset(&key, 0, sizeof(key));
		key.srk_scope = attr.va_fsid;
		key.srk_object = attr.va_fileid;
		key.srk_generation = attr.va_gen;
		key.srk_class = SIX_RESOURCE_FILE;
		key.srk_flags = SIX_RESOURCE_KEY_SEALED;
		error = mac_six_vnode_resource_acquire(entry, &key,
		    table->sht_domain_control, table->sht_domain_generation,
		    &resource_tag);
	}
	VOP_UNLOCK(entry);
	if (error != 0)
		return (error);
	error = six_resource_grant_alloc_domain(resource_tag, NULL, td->td_ucred,
	    SIX_RIGHTS_FILE_SEALED, table->sht_domain_control, &resource_grant);
	if (error != 0) {
		six_resource_tag_drop(resource_tag);
		return (error);
	}

	argv0 = strrchr(desc->sad_entry_path, '/');
	argv0 = argv0 == NULL ? desc->sad_entry_path : argv0 + 1;
	if (argv0[0] == '\0' || strlen(argv0) >= SIX_SXI_APPLICATION_ID_SIZE) {
		six_resource_grant_drop(resource_grant);
		six_resource_tag_drop(resource_tag);
		return (EINVAL);
	}
	error = six_object_alloc_domain(table, &object);
	if (error != 0) {
		six_resource_grant_drop(resource_grant);
		six_resource_tag_drop(resource_tag);
		return (error);
	}
	object->so_type = SIX_OBJECT_SXI_IMAGE;
	object->so_image_vp = entry;
	object->so_sxi_admission_vp = admission;
	object->so_sxi_manifest_vp = manifest;
	object->so_sxi_publisher_vp = publisher;
	vrefact(admission);
	vrefact(entry);
	vrefact(manifest);
	vrefact(publisher);
	object->so_sxi_release_sequence = desc->sad_release_sequence;
	object->so_sxi_policy_epoch = desc->sad_policy_epoch;
	object->so_sxi_trust_epoch = desc->sad_trust_epoch;
	object->so_sxi_architecture = desc->sad_architecture;
	object->so_sxi_personality = desc->sad_personality;
	object->so_sxi_abi_epoch = desc->sad_abi_epoch;
	object->so_sxi_requested_grants = desc->sad_requested_grants;
	memcpy(object->so_sxi_application_id, desc->sad_application_id,
	    sizeof(object->so_sxi_application_id));
	strlcpy(object->so_sxi_argv0, argv0, sizeof(object->so_sxi_argv0));
	memcpy(object->so_sxi_admission_digest, admission_digest,
	    sizeof(object->so_sxi_admission_digest));
	memcpy(object->so_sxi_entry_digest, desc->sad_entry_digest,
	    sizeof(object->so_sxi_entry_digest));
	memcpy(object->so_sxi_manifest_digest, desc->sad_manifest_digest,
	    sizeof(object->so_sxi_manifest_digest));
	memcpy(object->so_sxi_publisher_digest, desc->sad_publisher_digest,
	    sizeof(object->so_sxi_publisher_digest));
	memcpy(object->so_sxi_release_id, desc->sad_release_id,
	    sizeof(object->so_sxi_release_id));
	memcpy(object->so_sxi_publisher_identity, desc->sad_publisher_identity,
	    sizeof(object->so_sxi_publisher_identity));
	object->so_resource_tag = resource_tag;
	object->so_resource_grant = resource_grant;
	mtx_init(&object->so_lock, "six sxi image", NULL, MTX_DEF);
	*objectp = object;
	return (0);
}

static int
six_sxi_image_policy_check(struct thread *td, struct six_object *object,
    enum six_sxi_entry_text entry_text)
{
	struct vattr attr;
	bool entry_text_active;
	int error;

	if ((entry_text != SIX_SXI_ENTRY_INACTIVE &&
	    entry_text != SIX_SXI_ENTRY_ACTIVE &&
	    entry_text != SIX_SXI_ENTRY_READONLY) ||
	    object == NULL || object->so_type != SIX_OBJECT_SXI_IMAGE ||
	    object->so_image_vp == NULL || object->so_sxi_admission_vp == NULL ||
	    object->so_sxi_manifest_vp == NULL ||
	    object->so_sxi_publisher_vp == NULL)
		return (EAUTH);
	error = vn_lock(object->so_sxi_admission_vp, LK_SHARED | LK_RETRY);
	if (error == 0) {
		error = six_sxi_admit_file_check(td,
		    object->so_sxi_admission_vp, VERIEXEC_SIX_SXI_ADMISSION,
		    object->so_sxi_admission_digest, SIX_SXI_ADMIT_DESC_SIZE,
		    false, &attr, NULL);
		if (error == 0 && attr.va_size != SIX_SXI_ADMIT_DESC_SIZE)
			error = EAUTH;
		VOP_UNLOCK(object->so_sxi_admission_vp);
	}
	if (error != 0)
		return (error);
	error = vn_lock(object->so_image_vp, LK_SHARED | LK_RETRY);
	if (error == 0) {
		entry_text_active = entry_text == SIX_SXI_ENTRY_ACTIVE ||
		    (entry_text == SIX_SXI_ENTRY_READONLY &&
		    object->so_image_vp->v_writecount < 0);
		error = six_sxi_admit_file_check(td, object->so_image_vp,
		    VERIEXEC_SIX_LAUNCH_SXI, object->so_sxi_entry_digest, 0,
		    entry_text_active, &attr, NULL);
		VOP_UNLOCK(object->so_image_vp);
	}
	if (error != 0)
		return (error);
	error = vn_lock(object->so_sxi_manifest_vp, LK_SHARED | LK_RETRY);
	if (error == 0) {
		error = six_sxi_admit_file_check(td, object->so_sxi_manifest_vp,
		    VERIEXEC_SIX_SXI_MANIFEST, object->so_sxi_manifest_digest,
		    SIX_SXI_CONTROL_SIZE_MAX, false, &attr, NULL);
		VOP_UNLOCK(object->so_sxi_manifest_vp);
	}
	if (error != 0)
		return (error);
	error = vn_lock(object->so_sxi_publisher_vp, LK_SHARED | LK_RETRY);
	if (error == 0) {
		error = six_sxi_admit_file_check(td, object->so_sxi_publisher_vp,
		    VERIEXEC_SIX_SXI_PUBLISHER, object->so_sxi_publisher_digest,
		    SIX_SXI_CONTROL_SIZE_MAX, false, &attr, NULL);
		VOP_UNLOCK(object->so_sxi_publisher_vp);
	}
	return (error);
}

static int
six_seal_alloc(struct vnode *vp, const struct vattr *va,
    const struct mac_veriexec_file_info *file_info,
    struct six_handle_table *table, struct six_grant *source_grant,
    struct six_object **objectp)
{
	struct six_object *object;
	int error;

	error = six_object_alloc_domain(table, &object);
	if (error != 0)
		return (error);
	object->so_type = SIX_OBJECT_SEAL;
	object->so_image_vp = vp;
	vrefact(vp);
	object->so_seal_file_system = va->va_fsid;
	object->so_seal_file_id = va->va_fileid;
	object->so_seal_file_generation = va->va_gen;
	object->so_seal_file_size = va->va_size;
	object->so_seal_principal_id = table->sht_principal_object->so_id;
	object->so_seal_domain_id = table->sht_domain_object->so_id;
	object->so_seal_domain_generation = table->sht_domain_generation;
	object->so_seal_policy_epoch = table->sht_policy_epoch;
	object->so_seal_source_grant = source_grant;
	six_grant_hold(source_grant);
	object->so_seal_digest_size = file_info->ops->digest_len;
	strlcpy(object->so_seal_digest_type, file_info->ops->type,
	    sizeof(object->so_seal_digest_type));
	memcpy(object->so_seal_digest, file_info->fingerprint,
	    object->so_seal_digest_size);
	mtx_init(&object->so_lock, "six seal", NULL, MTX_DEF);
	*objectp = object;
	return (0);
}

static int
six_file_alloc_from_seal(struct thread *td, struct six_handle_table *table,
    struct six_object *seal,
    uint64_t rights, struct six_object **objectp)
{
	struct six_resource_key key;
	struct six_resource_grant *resource_grant;
	struct six_resource_tag *resource_tag;
	struct six_object *object;
	int error;

	memset(&key, 0, sizeof(key));
	key.srk_scope = seal->so_seal_file_system;
	key.srk_object = seal->so_seal_file_id;
	key.srk_generation = seal->so_seal_file_generation;
	key.srk_class = SIX_RESOURCE_FILE;
	key.srk_flags = SIX_RESOURCE_KEY_SEALED;
	error = vn_lock(seal->so_image_vp, LK_EXCLUSIVE | LK_RETRY);
	if (error != 0)
		return (error);
	error = mac_six_vnode_resource_acquire(seal->so_image_vp, &key,
	    table->sht_domain_control, table->sht_domain_generation, &resource_tag);
	VOP_UNLOCK(seal->so_image_vp);
	if (error != 0)
		return (error);
	error = six_resource_grant_alloc_domain(resource_tag, NULL, td->td_ucred,
	    rights, table->sht_domain_control, &resource_grant);
	if (error != 0) {
		six_resource_tag_drop(resource_tag);
		return (error);
	}
	error = six_object_alloc_domain(table, &object);
	if (error != 0) {
		six_resource_grant_drop(resource_grant);
		six_resource_tag_drop(resource_tag);
		return (error);
	}
	object->so_type = SIX_OBJECT_FILE;
	object->so_image_vp = seal->so_image_vp;
	vrefact(object->so_image_vp);
	object->so_seal_file_system = seal->so_seal_file_system;
	object->so_seal_file_id = seal->so_seal_file_id;
	object->so_seal_file_generation = seal->so_seal_file_generation;
	object->so_seal_file_size = seal->so_seal_file_size;
	object->so_seal_principal_id = seal->so_seal_principal_id;
	object->so_seal_domain_id = seal->so_seal_domain_id;
	object->so_seal_domain_generation = seal->so_seal_domain_generation;
	object->so_seal_policy_epoch = seal->so_seal_policy_epoch;
	object->so_seal_digest_size = seal->so_seal_digest_size;
	strlcpy(object->so_seal_digest_type, seal->so_seal_digest_type,
	    sizeof(object->so_seal_digest_type));
	memcpy(object->so_seal_digest, seal->so_seal_digest,
	    sizeof(object->so_seal_digest));
	object->so_seal_source_grant = seal->so_seal_source_grant;
	six_grant_hold(object->so_seal_source_grant);
	object->so_resource_tag = resource_tag;
	object->so_resource_grant = resource_grant;
	mtx_init(&object->so_lock, "six file", NULL, MTX_DEF);
	*objectp = object;
	return (0);
}

static int
six_state_record_alloc(struct six_handle_table *table, struct vnode *vp,
    const struct vattr *va, struct six_resource_tag *resource_tag,
    struct six_resource_grant *root_grant, uint64_t id,
    struct six_state_record **recordp)
{
	struct six_state_record *record;
	struct six_domain_charge *memory;
	int error;

	error = six_domain_charge_try_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*record),
	    table->sht_domain_generation, &memory);
	if (error != 0)
		return (error);
	record = malloc(sizeof(*record), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	refcount_init(&record->ssr_refs, 1);
	sx_init(&record->ssr_lock, "six state record");
	record->ssr_vp = vp;
	vrefact(vp);
	record->ssr_resource_tag = resource_tag;
	six_resource_tag_hold(resource_tag);
	record->ssr_root_grant = root_grant;
	six_resource_grant_hold(root_grant);
	record->ssr_memory_charge = memory;
	record->ssr_id = id;
	record->ssr_revision = 1;
	record->ssr_file_system = va->va_fsid;
	record->ssr_file_id = va->va_fileid;
	record->ssr_file_generation = va->va_gen;
	record->ssr_file_size = va->va_size;
	record->ssr_mtime_seconds = va->va_mtime.tv_sec;
	record->ssr_mtime_nanoseconds = va->va_mtime.tv_nsec;
	record->ssr_phase = SIX_STATE_PHASE_ACTIVE;
	*recordp = record;
	return (0);
}

static void
six_state_record_hold(struct six_state_record *record)
{

	refcount_acquire(&record->ssr_refs);
}

static void
six_state_record_drop(struct six_state_record *record)
{
	struct six_domain_charge *memory;

	if (record == NULL || !refcount_release(&record->ssr_refs))
		return;
	memory = record->ssr_memory_charge;
	if (record->ssr_write_sealed) {
		vn_lock(record->ssr_vp, LK_EXCLUSIVE | LK_RETRY);
		VOP_UNSET_TEXT_CHECKED(record->ssr_vp);
		VOP_UNLOCK(record->ssr_vp);
	}
	six_resource_grant_drop(record->ssr_root_grant);
	six_resource_tag_drop(record->ssr_resource_tag);
	vrele(record->ssr_vp);
	sx_destroy(&record->ssr_lock);
	explicit_bzero(record, sizeof(*record));
	free(record, M_SIX_HANDLE);
	six_domain_charge_release(memory);
}

static int
six_state_alloc(struct thread *td, struct six_handle_table *table,
    struct vnode *vp, const struct vattr *va, uint64_t rights,
    struct six_object **objectp)
{
	struct six_state_record *record;
	struct six_resource_key key;
	struct six_resource_grant *resource_grant;
	struct six_resource_tag *resource_tag;
	struct six_object *object;
	struct six_domain_charge *memory;
	int error;

	ASSERT_VOP_ELOCKED(vp, "six_state_alloc");
	if (table->sht_domain_control == NULL)
		return (ENOTCAPABLE);
	error = six_domain_charge_try_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*object),
	    table->sht_domain_generation, &memory);
	if (error != 0)
		return (error);
	memset(&key, 0, sizeof(key));
	key.srk_scope = va->va_fsid;
	key.srk_object = va->va_fileid;
	key.srk_generation = va->va_gen;
	key.srk_class = SIX_RESOURCE_STATE;
	error = mac_six_vnode_resource_prepare(vp, &key,
	    table->sht_domain_control, table->sht_domain_generation, &resource_tag);
	if (error != 0) {
		six_domain_charge_release(memory);
		return (error);
	}
	error = six_resource_grant_alloc_domain(resource_tag, NULL, td->td_ucred,
	    rights, table->sht_domain_control, &resource_grant);
	if (error != 0) {
		six_resource_tag_drop(resource_tag);
		six_domain_charge_release(memory);
		return (error);
	}
	object = malloc(sizeof(*object), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	refcount_init(&object->so_refs, 1);
	object->so_id = six_random_id();
	error = six_state_record_alloc(table, vp, va, resource_tag, resource_grant,
	    object->so_id, &record);
	if (error != 0) {
		free(object, M_SIX_HANDLE);
		six_resource_grant_drop(resource_grant);
		six_resource_tag_drop(resource_tag);
		six_domain_charge_release(memory);
		return (error);
	}
	object->so_type = SIX_OBJECT_STATE;
	object->so_image_vp = vp;
	vrefact(vp);
	object->so_seal_file_system = va->va_fsid;
	object->so_seal_file_id = va->va_fileid;
	object->so_seal_file_generation = va->va_gen;
	object->so_seal_file_size = va->va_size;
	object->so_seal_principal_id = table->sht_principal_object->so_id;
	object->so_seal_domain_id = table->sht_domain_object->so_id;
	object->so_seal_domain_generation = table->sht_domain_generation;
	object->so_seal_policy_epoch = table->sht_policy_epoch;
	object->so_resource_tag = resource_tag;
	object->so_resource_grant = resource_grant;
	object->so_state_record = record;
	object->so_metadata_charge = memory;
	object->so_state_controller = true;
	mtx_init(&object->so_lock, "six state", NULL, MTX_DEF);
	*objectp = object;
	return (0);
}

static int
six_state_child_alloc(struct six_state_record *record,
    struct six_handle_table *table, struct ucred *cred, uint64_t rights,
    struct six_object **objectp)
{
	struct six_resource_grant *resource_grant;
	struct six_object *object;
	struct six_domain_charge *memory;
	int error;

	if (table->sht_domain_control == NULL)
		return (ENOTCAPABLE);
	error = six_domain_charge_try_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*object),
	    table->sht_domain_generation, &memory);
	if (error != 0)
		return (error);
	error = six_resource_grant_alloc_domain(record->ssr_resource_tag,
	    record->ssr_root_grant, cred, rights, table->sht_domain_control,
	    &resource_grant);
	if (error != 0) {
		six_domain_charge_release(memory);
		return (error);
	}
	object = malloc(sizeof(*object), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	refcount_init(&object->so_refs, 1);
	object->so_id = six_random_id();
	object->so_type = SIX_OBJECT_STATE;
	object->so_image_vp = record->ssr_vp;
	vrefact(object->so_image_vp);
	object->so_seal_file_system = record->ssr_file_system;
	object->so_seal_file_id = record->ssr_file_id;
	object->so_seal_file_generation = record->ssr_file_generation;
	object->so_seal_file_size = record->ssr_file_size;
	object->so_seal_principal_id = table->sht_principal_object->so_id;
	object->so_seal_domain_id = table->sht_domain_object->so_id;
	object->so_seal_domain_generation = table->sht_domain_generation;
	object->so_seal_policy_epoch = table->sht_policy_epoch;
	object->so_resource_tag = record->ssr_resource_tag;
	six_resource_tag_hold(object->so_resource_tag);
	object->so_resource_grant = resource_grant;
	object->so_state_record = record;
	object->so_metadata_charge = memory;
	six_state_record_hold(record);
	mtx_init(&object->so_lock, "six state child", NULL, MTX_DEF);
	*objectp = object;
	return (0);
}

static bool
six_state_bytes_present(const uint8_t *bytes, size_t length)
{
	size_t i;

	for (i = 0; i < length; i++) {
		if (bytes[i] != 0)
			return (true);
	}
	return (false);
}

static int
six_state_hash_locked(struct thread *td, struct six_handle_table *table,
    struct vnode *vp, off_t length,
    uint8_t digest[SIX_SXI_DIGEST_SIZE])
{
	SHA256_CTX context;
	struct six_domain_charge *memory;
	uint8_t *buffer;
	off_t offset;
	ssize_t resid;
	size_t count;
	int error;

	ASSERT_VOP_LOCKED(vp, "six_state_hash_locked");
	error = six_domain_charge_try_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_MEMORY, PAGE_SIZE, table->sht_domain_generation,
	    &memory);
	if (error != 0)
		return (error);
	buffer = malloc(PAGE_SIZE, M_SIX_HANDLE, M_NOWAIT);
	if (buffer == NULL) {
		six_domain_charge_release(memory);
		return (ENOMEM);
	}
	SHA256_Init(&context);
	error = 0;
	for (offset = 0; offset < length; offset += count) {
		count = MIN((off_t)PAGE_SIZE, length - offset);
		resid = 0;
		error = vn_rdwr(UIO_READ, vp, buffer, (int)count, offset,
		    UIO_SYSSPACE, IO_NODELOCKED, td->td_ucred, NOCRED, &resid,
		    td);
		if (error != 0 || resid != 0) {
			if (error == 0)
				error = EIO;
			break;
		}
		SHA256_Update(&context, buffer, count);
	}
	if (error == 0)
		SHA256_Final(digest, &context);
	else
		explicit_bzero(&context, sizeof(context));
	explicit_bzero(buffer, PAGE_SIZE);
	free(buffer, M_SIX_HANDLE);
	six_domain_charge_release(memory);
	return (error);
}

static bool
six_state_vnode_match(const struct six_state_record *record,
    const struct vattr *attr)
{

	return (attr->va_fsid == record->ssr_file_system &&
	    attr->va_fileid == record->ssr_file_id &&
	    attr->va_gen == record->ssr_file_generation &&
	    attr->va_size >= 0 && attr->va_size <= OFF_MAX);
}

static void
six_state_receipt_fill_locked(const struct six_state_record *record,
    uint32_t flags, struct six_state_receipt *receipt)
{

	sx_assert(&record->ssr_lock, SA_LOCKED);
	memset(receipt, 0, sizeof(*receipt));
	receipt->sr_size = sizeof(*receipt);
	receipt->sr_flags = flags;
	receipt->sr_state_id = record->ssr_id;
	receipt->sr_revision = record->ssr_revision;
	receipt->sr_file_system = record->ssr_file_system;
	receipt->sr_file_id = record->ssr_file_id;
	receipt->sr_file_generation = record->ssr_file_generation;
	receipt->sr_file_size = record->ssr_file_size;
	receipt->sr_mtime_seconds = record->ssr_mtime_seconds;
	receipt->sr_mtime_nanoseconds = record->ssr_mtime_nanoseconds;
	receipt->sr_phase = record->ssr_phase;
	memcpy(receipt->sr_transaction_id, record->ssr_transaction_id,
	    sizeof(receipt->sr_transaction_id));
	memcpy(receipt->sr_digest, record->ssr_digest,
	    sizeof(receipt->sr_digest));
	memcpy(receipt->sr_application_id, record->ssr_application_id,
	    sizeof(receipt->sr_application_id));
	memcpy(receipt->sr_release_id, record->ssr_release_id,
	    sizeof(receipt->sr_release_id));
}

static int
six_event_alloc(struct six_handle_table *table, uint64_t initial,
    struct six_object **objectp)
{
	struct six_object *object;
	int error;

	error = six_object_alloc_domain(table, &object);
	if (error != 0)
		return (error);
	object->so_type = SIX_OBJECT_EVENT;
	object->so_event_value = initial;
	mtx_init(&object->so_lock, "six event", NULL, MTX_DEF);
	*objectp = object;
	return (0);
}

static uint64_t
six_identity_id(void)
{
	uint64_t id, mask;

	mask = 0;
	if (atomic_load_acq_int(&six_identity_initialized) == 0)
		arc4random_buf(&mask, sizeof(mask));
	mtx_lock(&six_identity_lock);
	if (six_identity_initialized == 0) {
		six_identity_mask = mask;
		atomic_store_rel_int(&six_identity_initialized, 1);
	}
	id = 0;
	while (id == 0 && six_identity_sequence != UINT64_MAX)
		id = ++six_identity_sequence ^ six_identity_mask;
	mtx_unlock(&six_identity_lock);
	return (id);
}

static uint64_t
six_resolution_epoch(void)
{
	uint64_t epoch, mask;

	mask = 0;
	if (atomic_load_acq_int(&six_resolution_initialized) == 0)
		arc4random_buf(&mask, sizeof(mask));
	mtx_lock(&six_resolution_lock);
	if (six_resolution_initialized == 0) {
		six_resolution_mask = mask;
		atomic_store_rel_int(&six_resolution_initialized, 1);
	}
	epoch = 0;
	while (epoch == 0 && six_resolution_sequence != UINT64_MAX)
		epoch = ++six_resolution_sequence ^ six_resolution_mask;
	mtx_unlock(&six_resolution_lock);
	return (epoch);
}

static struct six_object *
six_identity_alloc(uint32_t type, uint64_t generation)
{
	struct six_object *object;
	uint64_t id;

	KASSERT(type == SIX_OBJECT_PRINCIPAL || type == SIX_OBJECT_DOMAIN,
	    ("invalid SIX identity object type %u", type));
	KASSERT(generation != 0, ("invalid SIX identity generation"));
	id = six_identity_id();
	if (id == 0)
		return (NULL);
	object = malloc(sizeof(*object), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	refcount_init(&object->so_refs, 1);
	object->so_id = id;
	object->so_generation = generation;
	object->so_type = type;
	mtx_init(&object->so_lock, "six identity", NULL, MTX_DEF);
	return (object);
}

static struct six_object *
six_power_alloc(void)
{
	struct six_object *object;

	object = malloc(sizeof(*object), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	refcount_init(&object->so_refs, 1);
	object->so_id = six_random_id();
	object->so_type = SIX_OBJECT_POWER;
	mtx_init(&object->so_lock, "six power", NULL, MTX_DEF);
	return (object);
}

static int
six_identity_alloc_domain(struct six_handle_table *table, uint32_t type,
    uint64_t generation, struct six_object **objectp)
{
	struct six_object *object;
	uint64_t id;
	int error;

	*objectp = NULL;
	if ((type != SIX_OBJECT_PRINCIPAL && type != SIX_OBJECT_DOMAIN) ||
	    generation == 0)
		return (EINVAL);
	id = six_identity_id();
	if (id == 0)
		return (EOVERFLOW);
	error = six_object_alloc_domain(table, &object);
	if (error != 0)
		return (error);
	object->so_id = id;
	object->so_generation = generation;
	object->so_type = type;
	mtx_init(&object->so_lock, "six identity", NULL, MTX_DEF);
	*objectp = object;
	return (0);
}

static int
six_task_alloc(struct six_handle_table *table, struct six_object **objectp)
{
	struct six_object *object;
	int error;

	error = six_object_alloc_domain(table, &object);
	if (error != 0)
		return (error);
	object->so_type = SIX_OBJECT_TASK;
	mtx_init(&object->so_lock, "six task", NULL, MTX_DEF);
	*objectp = object;
	return (0);
}

static int
six_compat_ticket_alloc(struct six_handle_table *table,
    struct six_object *image, const struct six_compat_ticket_desc *desc,
    struct six_object **objectp)
{
	struct six_object *object;
	int error;

	error = six_object_alloc_domain(table, &object);
	if (error != 0)
		return (error);
	object->so_type = SIX_OBJECT_COMPAT_TICKET;
	object->so_ticket_image = image;
	six_object_hold(object->so_ticket_image);
	object->so_ticket_principal = table->sht_principal_object;
	six_object_hold(object->so_ticket_principal);
	object->so_ticket_domain = table->sht_domain_object;
	six_object_hold(object->so_ticket_domain);
	object->so_ticket_grant_set = table->sht_grant_set;
	mac_six_grant_set_hold(object->so_ticket_grant_set);
	object->so_ticket_task_generation = desc->sct_expected_generation;
	object->so_ticket_domain_generation = table->sht_domain_generation;
	object->so_ticket_policy_epoch = table->sht_policy_epoch;
	object->so_ticket_personality = desc->sct_personality;
	object->so_ticket_authority_profile = desc->sct_authority_profile;
	object->so_ticket_confinement_flags = desc->sct_confinement_flags;
	mtx_init(&object->so_lock, "six compat ticket", NULL, MTX_DEF);
	*objectp = object;
	return (0);
}

static uint32_t
six_task_procdesc_rights(uint64_t rights)
{
	uint32_t procdesc_rights;

	procdesc_rights = 0;
	if ((rights & (SIX_RIGHT_TASK_WAIT | SIX_RIGHT_TASK_PORTAL |
	    SIX_RIGHT_TASK_SEND | SIX_RIGHT_TASK_IMPORT)) != 0)
		procdesc_rights |= MAC_SIX_PROCDESC_OBSERVE;
	if ((rights & SIX_RIGHT_REVOKE) != 0)
		procdesc_rights |= MAC_SIX_PROCDESC_CONTROL;
	return (procdesc_rights);
}

static bool six_grant_lineage_live(struct six_grant *);

static int
six_task_procdesc_bind(struct six_grant *grant, struct proc *p)
{
	struct six_object *object;
	struct six_domain *owner;
	struct mac_six_procdesc_tag *tag;
	uint32_t rights;
	int error;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	sx_assert(&grant->sg_authority->sa_lock, SA_XLOCKED);
	KASSERT(grant->sg_authority->sa_object->so_type == SIX_OBJECT_TASK,
	    ("binding non-task SIX procdesc"));
	KASSERT(grant->sg_procdesc_tag == NULL && p->p_procdesc != NULL,
	    ("invalid SIX procdesc bind state"));
	if (!six_grant_lineage_live(grant))
		return (ECANCELED);
	if (grant->sg_memory_charge == NULL)
		return (EAUTH);
	owner = six_domain_charge_domain(grant->sg_memory_charge);
	error = mac_six_procdesc_tag_alloc(p->p_ucred, owner,
	    six_domain_generation(owner), &tag);
	if (error != 0)
		return (error);
	rights = six_task_procdesc_rights(grant->sg_rights);
	error = mac_six_procdesc_grant_alloc(tag, NULL, rights,
	    owner, six_domain_generation(owner),
	    &grant->sg_procdesc_grant);
	if (error != 0) {
		mac_six_procdesc_tag_drop(tag);
		return (error);
	}
	grant->sg_procdesc_tag = tag;
	grant->sg_procdesc_registered = true;
	grant->sg_procdesc_root = true;
	object = grant->sg_authority->sa_object;
	mtx_lock(&object->so_lock);
	KASSERT(object->so_procdesc_tag == NULL,
	    ("SIX task object already has a procdesc tag"));
	mac_six_procdesc_tag_hold(tag);
	object->so_procdesc_tag = tag;
	mtx_unlock(&object->so_lock);
	procdesc_six_attach(p->p_procdesc, tag);
	return (0);
}

static void
six_object_hold(struct six_object *object)
{

	refcount_acquire(&object->so_refs);
}

static void
six_close_authority_drop(struct six_close_authority *close)
{
	struct six_domain_charge *charge;
	u_int i;

	if (close == NULL)
		return;
	for (i = 0; i < close->sca_count; i++) {
		mac_six_effect_guard_exit(&close->sca_origins[i].sco_guard);
		mac_six_grant_set_drop(close->sca_origins[i].sco_set);
	}
	charge = close->sca_charge;
	free(close, M_SIX_HANDLE);
	six_domain_charge_release(charge);
}

static struct six_close_authority *
six_close_authority_alloc(struct six_handle_table *table,
    struct six_grant *grant)
{
	struct six_close_authority *close;
	struct six_close_origin *origin;
	struct six_domain_charge *charge;
	struct six_grant *ancestor;
	size_t size;
	u_int count;

	if (grant->sg_procdesc_tag == NULL)
		return (NULL);
	count = 1;
	for (ancestor = grant; ancestor != NULL; ancestor = ancestor->sg_parent)
		if (ancestor->sg_origin != NULL)
			count++;
	size = sizeof(*close) + count * sizeof(close->sca_origins[0]);
	if (six_domain_charge_try_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_MEMORY, size, table->sht_domain_generation,
	    &charge) != 0)
		return (NULL);
	close = malloc(size, M_SIX_HANDLE, M_NOWAIT | M_ZERO);
	if (close == NULL) {
		six_domain_charge_release(charge);
		return (NULL);
	}
	close->sca_charge = charge;
	origin = &close->sca_origins[close->sca_count++];
	origin->sco_set = table->sht_grant_set;
	origin->sco_generation = table->sht_domain_generation;
	origin->sco_epoch = table->sht_policy_epoch;
	mac_six_grant_set_hold(origin->sco_set);
	/* Retaining the grant itself would cycle through its task object. */
	for (ancestor = grant; ancestor != NULL; ancestor = ancestor->sg_parent) {
		if (ancestor->sg_origin == NULL)
			continue;
		origin = &close->sca_origins[close->sca_count++];
		origin->sco_set = ancestor->sg_origin;
		origin->sco_generation = ancestor->sg_origin_generation;
		origin->sco_epoch = ancestor->sg_origin_epoch;
		mac_six_grant_set_hold(origin->sco_set);
	}
	return (close);
}

static bool
six_close_authority_enter(struct six_close_authority *close)
{
	struct six_close_origin *origin;
	u_int i;

	if (close == NULL)
		return (false);
	for (i = 0; i < close->sca_count; i++) {
		origin = &close->sca_origins[i];
		if (mac_six_effect_guard_enter(origin->sco_set,
		    origin->sco_generation, origin->sco_epoch,
		    &origin->sco_guard) != 0) {
			while (i != 0)
				mac_six_effect_guard_exit(
				    &close->sca_origins[--i].sco_guard);
			return (false);
		}
	}
	return (true);
}

static int
six_thread_state_alloc(struct six_handle_table *table,
    struct six_domain_charge *task_charge, struct six_thread_state **statep)
{
	struct six_thread_state *state;
	struct six_domain_charge *memory;
	int error;

	*statep = NULL;
	if (table->sht_domain_control == NULL)
		return (ENOTCAPABLE);
	error = six_domain_charge_try_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*state),
	    table->sht_domain_generation, &memory);
	if (error != 0)
		return (error);
	state = malloc(sizeof(*state), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	refcount_init(&state->sts_refs, 1);
	mtx_init(&state->sts_lock, "six thread", NULL, MTX_DEF);
	state->sts_task_charge = task_charge;
	state->sts_memory_charge = memory;
	*statep = state;
	return (0);
}

static void
six_thread_state_hold(struct six_thread_state *state)
{

	refcount_acquire(&state->sts_refs);
}

static void
six_thread_state_drop(struct six_thread_state *state)
{
	struct six_domain_charge *task_charge, *memory_charge;

	if (!refcount_release(&state->sts_refs))
		return;
	task_charge = state->sts_task_charge;
	state->sts_task_charge = NULL;
	memory_charge = state->sts_memory_charge;
	mtx_destroy(&state->sts_lock);
	free(state, M_SIX_HANDLE);
	six_domain_charge_release(task_charge);
	six_domain_charge_release(memory_charge);
}

static void
six_thread_state_exit(struct six_thread_state *state, uint64_t value,
    bool explicit)
{
	bool notify;

	mtx_lock(&state->sts_lock);
	notify = !state->sts_exited;
	if (notify) {
		state->sts_exited = true;
		state->sts_value = explicit ? value : 0;
	}
	mtx_unlock(&state->sts_lock);
	if (notify)
		six_wait_notify(state);
}

static void
six_thread_dtor(void *arg __unused, struct thread *td)
{
	struct six_domain_charge *task_charge;
	struct six_thread_state *state;

	state = td->td_six_thread;
	if (state == NULL)
		return;
	td->td_six_thread = NULL;
	six_thread_state_exit(state, 0, false);
	mtx_lock(&state->sts_lock);
	task_charge = state->sts_task_charge;
	state->sts_task_charge = NULL;
	mtx_unlock(&state->sts_lock);
	six_domain_charge_release(task_charge);
	six_thread_state_drop(state);
}

static void
six_thread_sysinit(void *arg __unused)
{

	EVENTHANDLER_REGISTER(thread_dtor, six_thread_dtor, NULL,
	    EVENTHANDLER_PRI_ANY);
}
SYSINIT(six_thread_dtor, SI_SUB_EVENTHANDLER + 1, SI_ORDER_ANY,
    six_thread_sysinit, NULL);

static void
six_object_drop(struct six_object *object)
{
	struct mac_six_procdesc_tag *procdesc_tag;
	struct six_domain_charge *charge, *memory;
	struct file *task_file;
	struct file *network_file;
	struct file *device_file;
	bool resource_drain;
	int error;

	if (!refcount_release(&object->so_refs))
		return;
	resource_drain = true;
	if (object->so_channel != NULL) {
		if (object->so_type == SIX_OBJECT_CHANNEL_SEND)
			six_channel_shutdown_send(object->so_channel);
		else
			six_channel_close(object->so_channel);
		six_channel_drop(object->so_channel);
	}
	if (object->so_type == SIX_OBJECT_SXI_IMAGE) {
		vrele(object->so_sxi_admission_vp);
		vrele(object->so_sxi_manifest_vp);
		vrele(object->so_sxi_publisher_vp);
	}
	if (object->so_seal_source_grant != NULL)
		six_grant_drop(object->so_seal_source_grant);
	if (object->so_timer_clock != NULL)
		six_grant_drop(object->so_timer_clock);
	if (object->so_timer_creator != NULL)
		mac_six_grant_set_drop(object->so_timer_creator);
	if (object->so_device_backend != NULL) {
		if (object->so_resource_grant != NULL)
			six_resource_grant_retire(object->so_resource_grant);
		six_device_binding_revoke(object->so_device_binding);
		six_device_binding_drop(object->so_device_binding);
		object->so_device_binding = NULL;
		if (object->so_device_dma) {
			error = six_device_backend_revoke(object->so_device_backend,
			    object->so_device_domain, object->so_generation,
			    object->so_device_context);
			resource_drain = error == 0 || error == ESTALE;
		}
		six_device_backend_drop(object->so_device_backend);
		six_domain_drop(object->so_device_domain);
		object->so_device_backend = NULL;
		object->so_device_domain = NULL;
	}
	if (object->so_resource_grant != NULL) {
		if (object->so_type != SIX_OBJECT_SXI_IMAGE && resource_drain) {
			six_resource_grant_revoke_begin(
			    object->so_resource_grant);
			six_resource_grant_revoke_drain(
			    object->so_resource_grant);
		}
		six_resource_grant_drop(object->so_resource_grant);
	}
	if (object->so_resource_tag != NULL)
		six_resource_tag_drop(object->so_resource_tag);
	if (object->so_state_record != NULL)
		six_state_record_drop(object->so_state_record);
	if (object->so_memory_object != NULL)
		vm_object_deallocate(object->so_memory_object);
	if (object->so_thread_state != NULL)
		six_thread_state_drop(object->so_thread_state);
	if (object->so_type == SIX_OBJECT_IMAGE ||
	    object->so_type == SIX_OBJECT_DEVELOPER_IMAGE ||
	    object->so_type == SIX_OBJECT_SXI_IMAGE ||
	    object->so_type == SIX_OBJECT_SEAL ||
	    object->so_type == SIX_OBJECT_FILE ||
	    object->so_type == SIX_OBJECT_STATE)
		vrele(object->so_image_vp);
	if (object->so_type == SIX_OBJECT_COMPAT_TICKET ||
	    object->so_type == SIX_OBJECT_DEVELOPER_TICKET) {
		six_object_drop(object->so_ticket_image);
		six_object_drop(object->so_ticket_principal);
		six_object_drop(object->so_ticket_domain);
		mac_six_grant_set_drop(object->so_ticket_grant_set);
	}
	if (object->so_developer_launch != NULL)
		six_launch_domain_free(object->so_developer_launch);
	if (object->so_type == SIX_OBJECT_PORTAL_REQUEST &&
	    object->so_portal_request.sdr_domain != NULL)
		(void)six_domain_request_cancel(
		    object->so_portal_request.sdr_domain,
		    &object->so_portal_request);
	if (object->so_portal_response != NULL)
		six_object_drop(object->so_portal_response);
	if (object->so_portal_session != NULL)
		six_portal_session_drop(object->so_portal_session);
	network_file = object->so_network_file;
	object->so_network_file = NULL;
	if (network_file != NULL)
		fdrop(network_file, curthread);
	device_file = object->so_device_file;
	object->so_device_file = NULL;
	if (device_file != NULL)
		fdrop(device_file, curthread);
	procdesc_tag = object->so_procdesc_tag;
	object->so_procdesc_tag = NULL;
	task_file = object->so_task_file;
	object->so_task_file = NULL;
	charge = object->so_task_charge;
	object->so_task_charge = NULL;
	if (task_file != NULL && procdesc_tag != NULL) {
		if (six_close_authority_enter(object->so_close_authority))
			(void)mac_six_procdesc_close_arm_native(procdesc_tag, curthread);
		else {
			mac_six_procdesc_close_disarm(procdesc_tag, curthread);
			(void)mac_six_procdesc_close_arm(procdesc_tag, curthread);
		}
	}
	if (task_file != NULL)
		fdrop(task_file, curthread);
	if (procdesc_tag != NULL)
		mac_six_procdesc_close_disarm(procdesc_tag, curthread);
	six_close_authority_drop(object->so_close_authority);
	mac_six_procdesc_tag_drop(procdesc_tag);
	/* Retain task accounting until descriptor cleanup completes. */
	if (charge != NULL)
		six_domain_charge_release(charge);
	mtx_destroy(&object->so_lock);
	memory = object->so_metadata_charge;
	free(object, M_SIX_HANDLE);
	six_domain_charge_release(memory);
}

static struct six_authority *
six_authority_alloc(struct six_object *object)
{
	struct six_authority *authority;

	authority = malloc(sizeof(*authority), M_SIX_HANDLE,
	    M_WAITOK | M_ZERO);
	refcount_init(&authority->sa_refs, 1);
	authority->sa_object = object;
	sx_init(&authority->sa_lock, "six authority");
	return (authority);
}

static void
six_authority_hold(struct six_authority *authority)
{

	refcount_acquire(&authority->sa_refs);
}

static void
six_authority_drop(struct six_authority *authority)
{

	if (!refcount_release(&authority->sa_refs))
		return;
	sx_destroy(&authority->sa_lock);
	six_object_drop(authority->sa_object);
	free(authority, M_SIX_HANDLE);
}

static struct six_grant *
six_grant_alloc_root(struct six_object *object, uint64_t rights)
{
	struct six_authority *authority;
	struct six_grant *grant;

	authority = six_authority_alloc(object);
	grant = malloc(sizeof(*grant), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	refcount_init(&grant->sg_refs, 1);
	grant->sg_authority = authority;
	grant->sg_id = six_random_id();
	grant->sg_rights = rights;
	grant->sg_generation = 1;
	if (object->so_type == SIX_OBJECT_CHANNEL_RECEIVE)
		six_channel_root_hold(object->so_channel);
	return (grant);
}

static void
six_grant_hold(struct six_grant *grant)
{

	if (grant->sg_authority->sa_object->so_type == SIX_OBJECT_CHANNEL_RECEIVE)
		six_channel_root_hold(grant->sg_authority->sa_object->so_channel);
	refcount_acquire(&grant->sg_refs);
}

static void
six_grant_drop_ref(struct six_grant *grant, bool root)
{
	struct six_authority *authority;
	struct six_grant_set *origin;
	struct six_domain_charge *handle_charge, *memory_charge;
	struct mac_six_procdesc_grant *procdesc_grant;
	struct mac_six_procdesc_tag *procdesc_tag;
	struct six_grant *parent;

	if (root && grant->sg_authority->sa_object->so_type ==
	    SIX_OBJECT_CHANNEL_RECEIVE)
		six_channel_root_drop(grant->sg_authority->sa_object->so_channel);
	if (!refcount_release(&grant->sg_refs))
		return;
	KASSERT(!grant->sg_procdesc_registered,
	    ("destroying registered SIX procdesc grant"));
	authority = grant->sg_authority;
	procdesc_grant = grant->sg_procdesc_grant;
	procdesc_tag = grant->sg_procdesc_tag;
	parent = grant->sg_parent;
	origin = grant->sg_origin;
	handle_charge = grant->sg_handle_charge;
	memory_charge = grant->sg_memory_charge;
	free(grant, M_SIX_HANDLE);
	mac_six_procdesc_grant_drop(procdesc_grant);
	mac_six_procdesc_tag_drop(procdesc_tag);
	six_authority_drop(authority);
	if (parent != NULL)
		six_grant_drop_ref(parent, false);
	if (origin != NULL)
		mac_six_grant_set_drop(origin);
	six_domain_charge_release(handle_charge);
	six_domain_charge_release(memory_charge);
}

static void
six_grant_drop(struct six_grant *grant)
{

	six_grant_drop_ref(grant, true);
}

static struct six_grant *
six_grant_alloc_child(struct six_grant *parent, uint64_t rights)
{
	struct six_grant *grant;

	grant = malloc(sizeof(*grant), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	refcount_init(&grant->sg_refs, 1);
	grant->sg_authority = parent->sg_authority;
	six_authority_hold(grant->sg_authority);
	grant->sg_parent = parent;
	/* Lineage retention does not make an endpoint reachable by a task. */
	refcount_acquire(&parent->sg_refs);
	if (grant->sg_authority->sa_object->so_type == SIX_OBJECT_CHANNEL_RECEIVE)
		six_channel_root_hold(grant->sg_authority->sa_object->so_channel);
	grant->sg_id = six_random_id();
	grant->sg_rights = rights;
	grant->sg_generation = 1;
	grant->sg_depth = parent->sg_depth + 1;
	grant->sg_procdesc_tag = parent->sg_procdesc_tag;
	if (grant->sg_procdesc_tag != NULL)
		mac_six_procdesc_tag_hold(grant->sg_procdesc_tag);
	return (grant);
}

static bool
six_grant_lineage_live(struct six_grant *grant)
{

	for (; grant != NULL; grant = grant->sg_parent) {
		if (grant->sg_revoked)
			return (false);
	}
	return (true);
}

static void
six_grant_origins_exit(struct six_origin_guards *origins)
{
	struct six_domain_charge *charge;

	if (origins == NULL)
		return;
	while (origins->sog_count != 0)
		mac_six_effect_guard_exit(
		    &origins->sog_guards[--origins->sog_count]);
	charge = origins->sog_charge;
	free(origins, M_SIX_HANDLE);
	six_domain_charge_release(charge);
}

static int
six_grant_origins_enter(struct six_handle_table *table,
    struct six_grant *grant, struct six_origin_guards **originsp)
{
	struct six_domain_charge *charge;
	struct six_origin_guards *origins;
	struct six_grant *ancestor;
	size_t size;
	u_int count;
	int error;

	*originsp = NULL;
	count = 0;
	/* Parent links and transfer epochs are immutable once published. */
	for (ancestor = grant; ancestor != NULL; ancestor = ancestor->sg_parent)
		if (ancestor->sg_origin != NULL)
			count++;
	if (count == 0)
		return (0);
	KASSERT(count <= SIX_GRANT_MAX_DEPTH,
	    ("SIX transfer lineage exceeds depth limit"));
	size = sizeof(*origins) + count * sizeof(origins->sog_guards[0]);
	error = six_domain_charge_try_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_MEMORY, size, table->sht_domain_generation, &charge);
	if (error != 0)
		return (error);
	origins = malloc(size, M_SIX_HANDLE, M_NOWAIT | M_ZERO);
	if (origins == NULL) {
		six_domain_charge_release(charge);
		return (ENOMEM);
	}
	origins->sog_charge = charge;
	for (ancestor = grant; ancestor != NULL; ancestor = ancestor->sg_parent) {
		if (ancestor->sg_origin == NULL)
			continue;
		error = mac_six_effect_guard_enter(ancestor->sg_origin,
		    ancestor->sg_origin_generation, ancestor->sg_origin_epoch,
		    &origins->sog_guards[origins->sog_count]);
		if (error != 0) {
			six_grant_origins_exit(origins);
			return (error);
		}
		origins->sog_count++;
	}
	*originsp = origins;
	return (0);
}

static bool
six_seal_source_lock(const struct six_object *object,
    struct six_authority **authorityp)
{
	struct six_authority *authority;
	struct six_grant *grant;

	*authorityp = NULL;
	grant = object->so_seal_source_grant;
	if (grant == NULL)
		return (false);
	authority = grant->sg_authority;
	sx_slock(&authority->sa_lock);
	if (!six_grant_lineage_live(grant)) {
		sx_sunlock(&authority->sa_lock);
		return (false);
	}
	*authorityp = authority;
	return (true);
}

static uint64_t
six_object_rights(const struct six_object *object)
{

	switch (object->so_type) {
	case SIX_OBJECT_EVENT:
		return (SIX_RIGHTS_EVENT_ALL);
	case SIX_OBJECT_IMAGE:
		return (SIX_RIGHTS_IMAGE_ALL);
	case SIX_OBJECT_PRINCIPAL:
		return (SIX_RIGHTS_PRINCIPAL_SELF);
	case SIX_OBJECT_DOMAIN:
		return (SIX_RIGHTS_DOMAIN_SELF);
	case SIX_OBJECT_POWER:
		return (SIX_RIGHTS_POWER_ALL);
	case SIX_OBJECT_TASK:
		return (SIX_RIGHTS_TASK_ALL);
	case SIX_OBJECT_SEAL:
		return (SIX_RIGHTS_SEAL_ALL);
	case SIX_OBJECT_COMPAT_TICKET:
		return (SIX_RIGHTS_COMPAT_TICKET_ALL);
	case SIX_OBJECT_DEVELOPER_IMAGE:
		return (SIX_RIGHTS_DEVELOPER_IMAGE);
	case SIX_OBJECT_DEVELOPER_TICKET:
		return (SIX_RIGHTS_DEVELOPER_TICKET);
	case SIX_OBJECT_SXI_IMAGE:
		return (SIX_RIGHTS_SXI_IMAGE);
	case SIX_OBJECT_FILE:
		return (SIX_RIGHTS_FILE_SEALED | SIX_RIGHTS_FILE_STATE);
	case SIX_OBJECT_STATE:
		return (SIX_RIGHTS_FILE_STATE);
	case SIX_OBJECT_CONNECTION:
		return (SIX_RIGHTS_CONNECTION);
	case SIX_OBJECT_LISTENER:
		return (SIX_RIGHTS_LISTENER);
	case SIX_OBJECT_PORTAL_REQUEST:
		return (SIX_RIGHTS_PORTAL_REQUEST);
	case SIX_OBJECT_PORTAL_RESPONSE:
		return (SIX_RIGHTS_PORTAL_RESPONSE);
	case SIX_OBJECT_DEVICE:
	case SIX_OBJECT_DISPLAY:
		return (SIX_RIGHTS_DEVICE);
	case SIX_OBJECT_CLOCK:
		return (SIX_RIGHTS_CLOCK);
	case SIX_OBJECT_RANDOM:
		return (SIX_RIGHTS_RANDOM);
	case SIX_OBJECT_TIMER:
		return (SIX_RIGHTS_TIMER);
	case SIX_OBJECT_CHANNEL_SEND:
		return (SIX_RIGHTS_CHANNEL_SEND);
	case SIX_OBJECT_CHANNEL_RECEIVE:
		return (SIX_RIGHTS_CHANNEL_RECEIVE);
	case SIX_OBJECT_MEMORY:
		return (SIX_RIGHTS_MEMORY);
	case SIX_OBJECT_THREAD:
		return (SIX_RIGHTS_THREAD);
	case SIX_OBJECT_RESOLUTION:
		return (SIX_RIGHTS_RESOLUTION);
	default:
		return (0);
	}
}

static bool
six_rights_subset(uint64_t requested, uint64_t current)
{

	return ((requested & ~current) == 0);
}

static int
six_handle_context_match(struct six_handle_table *table,
    const struct ucred *cred)
{

	if (table->sht_principal_object == NULL ||
	    table->sht_domain_object == NULL ||
	    table->sht_grant_set == NULL ||
	    cred == NULL || (cred->cr_flags & CRED_FLAG_SIX_SHADOW) == 0 ||
	    table->sht_domain_generation == 0 || table->sht_policy_epoch == 0 ||
	    table->sht_domain_object->so_generation !=
	    table->sht_domain_generation)
		return (EAUTH);
	/*
	 * The domain control record is the authority for identity and
	 * generation.  A table that disagrees with it is stale.
	 */
	if (table->sht_domain_control != NULL &&
	    (six_domain_id(table->sht_domain_control) !=
	    table->sht_domain_object->so_id ||
	    six_domain_generation(table->sht_domain_control) !=
	    table->sht_domain_generation ||
	    six_domain_grant_set(table->sht_domain_control) !=
	    table->sht_grant_set))
		return (EAUTH);
	return (mac_six_cred_match(cred, table->sht_grant_set,
	    table->sht_principal_object->so_id,
	    table->sht_domain_object->so_id,
	    table->sht_domain_generation,
	    table->sht_policy_epoch, table->sht_personality,
	    table->sht_confinement_flags));
}

static int
six_handle_context_verify(struct six_handle_table *table,
    const struct ucred *cred)
{
	int error;

	error = six_handle_context_match(table, cred);
	if (error != 0)
		return (error);
	/*
	 * sht_policy_epoch records the epoch this task was bound under and is
	 * never rewritten in place: doing so would silently promote a grant
	 * taken under an older policy into the current one.  A controller
	 * epoch advance therefore fences every already bound task out here,
	 * and nothing lifts that fence: a replacement inherits the epoch of
	 * the table it replaces, so no transition carries a bound context
	 * forward.  Rebinding a context is not copying the epoch forward; it
	 * is re-deriving the grant set under the new policy and dropping what
	 * that policy no longer allows.  No production path does that yet, so
	 * an advanced epoch fences the old context out instead of promoting it.
	 */
	if (table->sht_domain_control != NULL &&
	    six_domain_policy_epoch(table->sht_domain_control) !=
	    table->sht_policy_epoch)
		return (ESTALE);
	return (mac_six_cred_verify(cred, table->sht_grant_set,
	    table->sht_principal_object->so_id,
	    table->sht_domain_object->so_id,
	    table->sht_domain_generation,
	    table->sht_policy_epoch, table->sht_personality,
	    table->sht_confinement_flags));
}

static int
six_handle_table_get(struct proc *p, struct six_handle_table **tablep)
{
	struct six_handle_table *table;
	struct ucred *cred;
	int error;

	if (SV_PROC_ABI(p) != SV_ABI_SIX)
		return (EPROTONOSUPPORT);
	PROC_LOCK(p);
	table = p->p_six_handles;
	if (table != NULL) {
		refcount_acquire(&table->sht_refs);
		cred = crhold(p->p_ucred);
	} else {
		cred = NULL;
	}
	PROC_UNLOCK(p);
	if (table == NULL)
		return (ENXIO);
	error = (cred->cr_flags & CRED_FLAG_SIX_SHADOW) == 0 ? EAUTH :
	    six_handle_context_verify(table, cred);
	crfree(cred);
	if (error != 0) {
		six_handle_table_drop(table);
		return (error);
	}
	*tablep = table;
	return (0);
}

/*
 * six_handle_domain_borrow()
 *
 * Return a held reference to the MTS domain control record bound to p's task,
 * together with the domain generation the task was admitted under, or NULL if
 * p carries no SIX handle table or no bound domain.
 *
 * This is the cheap sibling of six_handle_table_get(): it takes PROC_LOCK only
 * long enough to read p_six_handles and sht_domain_control, holds the domain
 * with six_domain_hold(), and returns.  It deliberately skips the credential
 * shadow gate and six_handle_context_verify() that six_handle_table_get()
 * runs.  This is a resource-accounting reference, not an authority check.
 * The locked variant is also used for recipient-owned signal storage.
 * The epoch variants also return the table's immutable admitted policy epoch.
 * It is never called on the fault path, where PROC_LOCK cannot be taken under
 * the vm_object write lock (the exact reason the pager binds at alloc time and
 * never resolves a domain per fault).  The returned reference must be released
 * with six_domain_drop().
 */
struct six_domain *
six_handle_domain_borrow(struct proc *p, uint64_t *generationp)
{

	return (six_handle_domain_borrow_epoch(p, generationp, NULL));
}

struct six_domain *
six_handle_domain_borrow_epoch(struct proc *p, uint64_t *generationp,
    uint64_t *policy_epochp)
{
	struct six_domain *domain;

	PROC_LOCK(p);
	domain = six_handle_domain_borrow_epoch_locked(p, generationp,
	    policy_epochp);
	PROC_UNLOCK(p);
	return (domain);
}

struct six_domain *
six_handle_domain_borrow_locked(struct proc *p, uint64_t *generationp)
{

	return (six_handle_domain_borrow_epoch_locked(p, generationp, NULL));
}

struct six_domain *
six_handle_domain_borrow_epoch_locked(struct proc *p, uint64_t *generationp,
    uint64_t *policy_epochp)
{
	struct six_handle_table *table;
	struct six_domain *domain;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	if (policy_epochp != NULL)
		*policy_epochp = 0;
	if (SV_PROC_ABI(p) != SV_ABI_SIX)
		return (NULL);
	table = p->p_six_handles;
	if (table == NULL || table->sht_domain_control == NULL)
		return (NULL);
	domain = table->sht_domain_control;
	six_domain_hold(domain);
	if (generationp != NULL)
		*generationp = table->sht_domain_generation;
	if (policy_epochp != NULL)
		*policy_epochp = table->sht_policy_epoch;
	return (domain);
}

static int
six_handle_copyin(const struct six_handle *user_handle,
    struct six_handle *handle)
{
	int error;

	error = copyin(user_handle, handle, sizeof(*handle));
	if (error != 0)
		return (error);
	if (handle->sh_table == 0 || handle->sh_generation == 0)
		return (EBADF);
	return (0);
}

static int
six_handle_validate_locked(struct six_handle_table *table,
    const struct six_handle *handle, struct six_handle_entry **entryp)
{
	struct six_handle_entry *entry;

	mtx_assert(&table->sht_lock, MA_OWNED);
	if (handle->sh_table != table->sht_id ||
	    handle->sh_slot >= SIX_HANDLE_SLOT_COUNT)
		return (EBADF);
	entry = &table->sht_entries[handle->sh_slot];
	if (handle->sh_generation != entry->she_generation)
		return (ESTALE);
	if (entry->she_grant == NULL)
		return (EBADF);
	*entryp = entry;
	return (0);
}

static int
six_handle_reserve_locked(struct six_handle_table *table,
    struct six_handle *handle)
{
	struct six_handle_entry *entry;
	uint32_t slot;

	mtx_assert(&table->sht_lock, MA_OWNED);
	for (slot = 0; slot < SIX_HANDLE_SLOT_COUNT; slot++) {
		entry = &table->sht_entries[slot];
		if (entry->she_grant == NULL && !entry->she_reserved &&
		    entry->she_generation != 0)
			break;
	}
	if (slot == SIX_HANDLE_SLOT_COUNT)
		return (EMFILE);
	entry->she_reserved = true;
	handle->sh_table = table->sht_id;
	handle->sh_slot = slot;
	handle->sh_generation = entry->she_generation;
	return (0);
}

static void
six_handle_publish_locked(struct six_handle_table *table,
    struct six_grant *grant, uint64_t rights, const struct six_handle *handle)
{
	struct six_handle_entry *entry;

	mtx_assert(&table->sht_lock, MA_OWNED);
	KASSERT(handle->sh_table == table->sht_id &&
	    handle->sh_slot < SIX_HANDLE_SLOT_COUNT,
	    ("publishing SIX handle in wrong table"));
	entry = &table->sht_entries[handle->sh_slot];
	KASSERT(entry->she_reserved && entry->she_grant == NULL &&
	    entry->she_generation == handle->sh_generation,
	    ("publishing unreserved SIX handle"));
	entry->she_grant = grant;
	entry->she_rights = rights;
	entry->she_reserved = false;
}

static int
six_handle_install_locked(struct six_handle_table *table,
    struct six_grant *grant, uint64_t rights, struct six_handle *handle)
{
	struct six_handle reservation;
	uint32_t procdesc_rights;
	int error;

	error = six_handle_reserve_locked(table, &reservation);
	if (error != 0)
		return (error);
	if (grant->sg_procdesc_tag != NULL &&
	    !grant->sg_procdesc_registered) {
		KASSERT(!grant->sg_procdesc_registered,
		    ("installing registered SIX procdesc grant"));
		KASSERT(grant->sg_parent != NULL,
		    ("installing unbound root SIX procdesc grant"));
		procdesc_rights = six_task_procdesc_rights(rights);
		error = mac_six_procdesc_grant_alloc(grant->sg_procdesc_tag,
		    grant->sg_parent->sg_procdesc_grant, procdesc_rights,
		    table->sht_domain_control, table->sht_domain_generation,
		    &grant->sg_procdesc_grant);
		if (error != 0) {
			table->sht_entries[reservation.sh_slot].she_reserved = false;
			return (error);
		}
		grant->sg_procdesc_registered = true;
	} else if (grant->sg_procdesc_tag != NULL) {
		KASSERT(grant->sg_procdesc_root && grant->sg_parent == NULL,
		    ("installing pre-bound non-root SIX procdesc grant"));
		if (!six_grant_lineage_live(grant)) {
			table->sht_entries[reservation.sh_slot].she_reserved = false;
			return (ECANCELED);
		}
	}
	six_handle_publish_locked(table, grant, rights, &reservation);
	*handle = reservation;
	return (0);
}

static int
six_handle_grant_alloc(struct six_handle_table *table,
    struct six_object *object, uint64_t rights, struct six_grant **grantp)
{
	struct six_grant *grant;
	struct six_domain_charge *handles, *memory;
	int error;

	handles = NULL;
	memory = NULL;
	if (table->sht_domain_control != NULL) {
		error = six_domain_charge_try_acquire(table->sht_domain_control,
		    SIX_DOMAIN_CHARGE_HANDLE, 1, table->sht_domain_generation,
		    &handles);
		if (error != 0)
			return (error);
		error = six_domain_charge_try_acquire(table->sht_domain_control,
		    SIX_DOMAIN_CHARGE_MEMORY,
		    sizeof(*grant) + sizeof(struct six_authority),
		    table->sht_domain_generation, &memory);
		if (error != 0) {
			six_domain_charge_release(handles);
			return (error);
		}
	}
	six_object_hold(object);
	grant = six_grant_alloc_root(object, rights);
	grant->sg_handle_charge = handles;
	grant->sg_memory_charge = memory;
	*grantp = grant;
	return (0);
}

static int
six_handle_install_object(struct six_handle_table *table,
    struct six_object *object, uint64_t rights, struct six_handle *handle)
{
	struct six_grant *grant;
	int error;

	error = six_handle_grant_alloc(table, object, rights, &grant);
	if (error != 0)
		return (error);
	mtx_lock(&table->sht_lock);
	error = six_handle_install_locked(table, grant, rights, handle);
	mtx_unlock(&table->sht_lock);
	if (error != 0)
		six_grant_drop(grant);
	return (error);
}

static int six_handle_pin(struct six_handle_table *,
    const struct six_handle *, struct six_grant **);

static int
six_handle_close_value(struct six_handle_table *table,
    const struct six_handle *handle)
{
	struct six_handle_entry *entry;
	struct six_authority *authority;
	struct six_grant *entry_grant, *grant;
	struct six_close_authority *close, *previous_close;
	uint64_t rights;
	bool close_authorized;
	bool drain_procdesc;
	int error;

	error = six_handle_pin(table, handle, &grant);
	if (error != 0)
		return (error);
	close = six_close_authority_alloc(table, grant);
	previous_close = NULL;
	authority = grant->sg_authority;
	drain_procdesc = false;
	sx_xlock(&authority->sa_lock);
	mtx_lock(&table->sht_lock);
	error = six_handle_validate_locked(table, handle, &entry);
	if (error == 0 && entry->she_grant != grant)
		error = ESTALE;
	if (error == 0) {
		rights = entry->she_rights & grant->sg_rights &
		    six_object_rights(authority->sa_object);
		close_authorized = six_grant_lineage_live(grant) &&
		    six_rights_subset(SIX_RIGHT_REVOKE, rights);
		if (grant->sg_procdesc_registered) {
			previous_close = authority->sa_object->so_close_authority;
			authority->sa_object->so_close_authority = close;
			close_authorized = close_authorized && close != NULL;
			close = NULL;
			mac_six_procdesc_grant_unregister_begin(
			    grant->sg_procdesc_grant, close_authorized);
			grant->sg_procdesc_registered = false;
			drain_procdesc = true;
		}
		entry_grant = entry->she_grant;
		entry->she_grant = NULL;
		entry->she_rights = 0;
		entry->she_generation++;
		six_wait_notify(table);
	} else {
		entry_grant = NULL;
	}
	mtx_unlock(&table->sht_lock);
	sx_xunlock(&authority->sa_lock);
	six_close_authority_drop(close);
	six_close_authority_drop(previous_close);
	if (drain_procdesc)
		mac_six_procdesc_grant_drain(grant->sg_procdesc_grant);
	if (entry_grant != NULL)
		six_grant_drop(entry_grant);
	six_grant_drop(grant);
	return (error);
}

static int
six_handle_pin(struct six_handle_table *table,
    const struct six_handle *handle, struct six_grant **grantp)
{
	struct six_handle_entry *entry;
	int error;

	mtx_lock(&table->sht_lock);
	error = six_handle_validate_locked(table, handle, &entry);
	if (error == 0) {
		six_grant_hold(entry->she_grant);
		*grantp = entry->she_grant;
	}
	mtx_unlock(&table->sht_lock);
	return (error);
}

static int
six_handle_consume_flags(struct six_handle_table *table,
    const struct six_handle *handle,
    uint64_t required, uint32_t type, struct six_consumed_handle *consumed,
    bool wait)
{
	struct six_handle_entry *entry;
	struct six_authority *authority;
	struct six_grant *grant;
	struct six_object *object;
	uint64_t rights;
	int error;

	memset(consumed, 0, sizeof(*consumed));
	error = six_handle_pin(table, handle, &grant);
	if (error != 0)
		return (error);
	error = mac_six_effect_guard_enter(table->sht_grant_set,
	    table->sht_domain_generation, table->sht_policy_epoch,
	    &consumed->sch_effect_guard);
	if (error == 0)
		error = six_grant_origins_enter(table, grant,
		    &consumed->sch_origins);
	if (error != 0) {
		mac_six_effect_guard_exit(&consumed->sch_effect_guard);
		six_grant_drop(grant);
		return (error);
	}
	SIX_HANDLE_TEST_PAUSE(table, SIX_HANDLE_TEST_CONSUME_PINNED);
	authority = grant->sg_authority;
	if (wait)
		sx_slock(&authority->sa_lock);
	else if (!sx_try_slock(&authority->sa_lock)) {
		six_grant_origins_exit(consumed->sch_origins);
		consumed->sch_origins = NULL;
		six_grant_drop(grant);
		mac_six_effect_guard_exit(&consumed->sch_effect_guard);
		return (EAGAIN);
	}
	mtx_lock(&table->sht_lock);
	error = six_handle_validate_locked(table, handle, &entry);
	if (error == 0 && entry->she_grant != grant)
		error = ESTALE;
	object = authority->sa_object;
	if (error == 0) {
		rights = entry->she_rights & grant->sg_rights &
		    six_object_rights(object);
		if (type != 0 && object->so_type != type)
			error = ENOTTY;
		else if (!six_rights_subset(required, rights))
			error = ENOTCAPABLE;
		else if (!six_grant_lineage_live(grant))
			error = ECANCELED;
	}
	mtx_unlock(&table->sht_lock);
	if (error != 0) {
		sx_sunlock(&authority->sa_lock);
		six_grant_origins_exit(consumed->sch_origins);
		consumed->sch_origins = NULL;
		six_grant_drop(grant);
		mac_six_effect_guard_exit(&consumed->sch_effect_guard);
		return (error);
	}
	SIX_HANDLE_TEST_PAUSE(table, SIX_HANDLE_TEST_CONSUME_ACTIVE);
	consumed->sch_grant = grant;
	consumed->sch_authority = authority;
	consumed->sch_object = object;
	consumed->sch_rights = rights;
	return (0);
}

static int
six_handle_consume(struct six_handle_table *table,
    const struct six_handle *handle, uint64_t required, uint32_t type,
    struct six_consumed_handle *consumed)
{

	return (six_handle_consume_flags(table, handle, required, type, consumed,
	    true));
}

static void
six_handle_unlock(struct six_consumed_handle *consumed)
{

	KASSERT(consumed->sch_authority != NULL,
	    ("SIX consumed handle is not locked"));
	sx_sunlock(&consumed->sch_authority->sa_lock);
	consumed->sch_authority = NULL;
	six_grant_origins_exit(consumed->sch_origins);
	consumed->sch_origins = NULL;
	mac_six_effect_guard_exit(&consumed->sch_effect_guard);
}

static void
six_handle_release(struct six_consumed_handle *consumed)
{

	if (consumed->sch_authority != NULL)
		sx_sunlock(&consumed->sch_authority->sa_lock);
	six_grant_origins_exit(consumed->sch_origins);
	mac_six_effect_guard_exit(&consumed->sch_effect_guard);
	six_grant_drop(consumed->sch_grant);
}

static void
six_handle_message_drop(struct six_handle_message *message)
{
	struct six_domain_charge *ipc_charge, *memory_charge;

	if (message->shm_grant != NULL)
		six_grant_drop(message->shm_grant);
	mac_six_grant_set_drop(message->shm_sender);
	ipc_charge = message->shm_ipc_charge;
	memory_charge = message->shm_memory_charge;
	free(message, M_SIX_HANDLE);
	six_domain_charge_release(ipc_charge);
	six_domain_charge_release(memory_charge);
}

static void
six_handle_mailbox_close(struct six_handle_table *table)
{
	struct six_handle_message *message;
	TAILQ_HEAD(, six_handle_message) pending;

	TAILQ_INIT(&pending);
	mtx_lock(&table->sht_lock);
	table->sht_mailbox_closed = true;
	TAILQ_CONCAT(&pending, &table->sht_messages, shm_link);
	TAILQ_FOREACH(message, &pending, shm_link)
		table->sht_message_count--;
	mtx_unlock(&table->sht_lock);
	while ((message = TAILQ_FIRST(&pending)) != NULL) {
		TAILQ_REMOVE(&pending, message, shm_link);
		six_handle_message_drop(message);
	}
}

static void
six_portal_table_revoke(struct six_handle_table *table)
{
	struct six_portal_session *session;

	mtx_lock(&table->sht_lock);
	session = table->sht_portal_session;
	table->sht_portal_session = NULL;
	mtx_unlock(&table->sht_lock);
	if (session != NULL) {
		six_portal_session_revoke(session);
		six_portal_session_drop(session);
	}
}

static void
six_launch_domain_free(struct six_launch_domain *launch)
{
	struct six_domain_charge *memory;

	if (!refcount_release(&launch->sld_refs))
		return;
	if (launch->sld_domain != NULL) {
		(void)six_domain_teardown(&launch->sld_controller);
		six_domain_controller_release(&launch->sld_controller);
		six_domain_drop(launch->sld_domain);
	}
	if (launch->sld_identity != NULL)
		six_object_drop(launch->sld_identity);
	if (launch->sld_image != NULL)
		six_grant_drop(launch->sld_image);
	memory = launch->sld_memory;
	free(launch, M_SIX_HANDLE);
	six_domain_charge_release(memory);
}

static void
six_handle_table_drop(struct six_handle_table *table)
{
	struct six_domain_charge *memory;
	struct six_authority *authority;
	struct six_grant *grant;
	struct six_close_authority *close, *previous_close;
	struct six_launch_domain *launch;
	uint64_t rights;
	bool close_authorized;
	uint32_t slot;

	if (!refcount_release(&table->sht_refs))
		return;
	six_portal_table_revoke(table);
	six_handle_mailbox_close(table);
	for (slot = 0; slot < SIX_HANDLE_SLOT_COUNT; slot++) {
		KASSERT(!table->sht_entries[slot].she_reserved,
		    ("destroying SIX table with reserved handles"));
		grant = table->sht_entries[slot].she_grant;
		if (grant != NULL) {
			close = six_close_authority_alloc(table, grant);
			previous_close = NULL;
			authority = grant->sg_authority;
			sx_xlock(&authority->sa_lock);
			rights = table->sht_entries[slot].she_rights &
			    grant->sg_rights &
			    six_object_rights(authority->sa_object);
			close_authorized = six_grant_lineage_live(grant) &&
			    six_rights_subset(SIX_RIGHT_REVOKE, rights);
			if (grant->sg_procdesc_registered) {
				previous_close = authority->sa_object->so_close_authority;
				authority->sa_object->so_close_authority = close;
				close_authorized = close_authorized && close != NULL;
				close = NULL;
				mac_six_procdesc_grant_unregister_begin(
				    grant->sg_procdesc_grant,
				    close_authorized);
				grant->sg_procdesc_registered = false;
			}
			sx_xunlock(&authority->sa_lock);
			six_close_authority_drop(close);
			six_close_authority_drop(previous_close);
			mac_six_procdesc_grant_drain(
			    grant->sg_procdesc_grant);
			six_grant_drop(grant);
		}
	}
	if (table->sht_image_object != NULL)
		six_object_drop(table->sht_image_object);
	while ((launch = LIST_FIRST(&table->sht_launch_domains)) != NULL) {
		LIST_REMOVE(launch, sld_link);
		six_launch_domain_free(launch);
	}
	if (table->sht_principal_object != NULL)
		six_object_drop(table->sht_principal_object);
	if (table->sht_domain_object != NULL)
		six_object_drop(table->sht_domain_object);
	if (table->sht_power_object != NULL)
		six_object_drop(table->sht_power_object);
	if (table->sht_domain_charge != NULL) {
		six_domain_charge_release(table->sht_domain_charge);
		table->sht_domain_charge = NULL;
	}
	if (table->sht_domain_controller_held) {
		six_domain_controller_release(&table->sht_domain_controller);
		table->sht_domain_controller_held = false;
	}
	if (table->sht_domain_control != NULL)
		six_domain_drop(table->sht_domain_control);
	mac_six_grant_set_drop(table->sht_grant_set);
	mtx_destroy(&table->sht_lock);
	memory = table->sht_memory_charge;
	free(table, M_SIX_HANDLE);
	six_domain_charge_release(memory);
}

static void
six_handle_table_destroy(struct proc *p)
{
	struct six_handle_table *table;

	PROC_LOCK(p);
	table = p->p_six_handles;
	p->p_six_handles = NULL;
	PROC_UNLOCK(p);
	if (table != NULL) {
		six_wait_notify(table);
		six_portal_table_revoke(table);
		six_handle_mailbox_close(table);
		six_handle_table_drop(table);
	}
}

void
six_handle_onreap(struct proc *p)
{
	struct six_domain_charge *charge;

	charge = p->p_six_task_charge;
	p->p_six_task_charge = NULL;
	six_domain_charge_release(charge);
}

static int
six_task_transition_alloc(struct six_handle_table *table,
    enum six_task_transition_kind kind, struct six_task_transition **transitionp)
{
	struct six_task_transition *transition;
	struct six_domain_charge *memory;
	int error;

	*transitionp = NULL;
	if (kind != SIX_TASK_TRANSITION_REPLACE &&
	    kind != SIX_TASK_TRANSITION_COMPAT)
		return (EINVAL);
	if (table->sht_domain_control == NULL)
		return (ENOTCAPABLE);
	error = six_domain_charge_try_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*transition) +
	    (uint64_t)exec_map_entry_size, table->sht_domain_generation, &memory);
	if (error != 0)
		return (error);
	transition = malloc(sizeof(*transition), M_SIX_HANDLE,
	    M_WAITOK | M_ZERO);
	transition->stt_magic = SIX_TASK_TRANSITION_MAGIC;
	transition->stt_kind = kind;
	transition->stt_memory_charge = memory;
	*transitionp = transition;
	return (0);
}

static bool
six_task_transition_valid(const struct six_task_transition *transition)
{

	return (transition != NULL &&
	    transition->stt_magic == SIX_TASK_TRANSITION_MAGIC &&
	    transition->stt_reserved == 0 &&
	    (transition->stt_kind == SIX_TASK_TRANSITION_BOOTSTRAP ||
	    transition->stt_kind == SIX_TASK_TRANSITION_REPLACE ||
	    transition->stt_kind == SIX_TASK_TRANSITION_COMPAT));
}

static void
six_task_transition_free(void *data)
{
	struct six_task_transition *transition;
	struct six_domain_charge *memory;
	struct proc *p;

	transition = data;
	if (transition == NULL)
		return;
	KASSERT(six_task_transition_valid(transition),
	    ("invalid SIX task transition destructor"));
	p = transition->stt_marked_proc;
	if (p != NULL) {
		PROC_LOCK(p);
		KASSERT((p->p_flag & P_SIX_TRANSITION) != 0,
		    ("missing SIX task transition marker"));
		p->p_flag &= ~P_SIX_TRANSITION;
		PROC_UNLOCK(p);
		transition->stt_marked_proc = NULL;
	}
	if (transition->stt_effect_authority != NULL) {
		sx_sunlock(&transition->stt_effect_authority->sa_lock);
		transition->stt_effect_authority = NULL;
	}
	mac_six_effect_guard_exit(&transition->stt_effect_guard);
	six_grant_origins_exit(transition->stt_origins);
	if (transition->stt_effect_grant != NULL) {
		six_grant_drop(transition->stt_effect_grant);
		transition->stt_effect_grant = NULL;
	}
	if (transition->stt_previous != NULL)
		six_handle_table_drop(transition->stt_previous);
	if (transition->stt_next != NULL)
		six_handle_table_drop(transition->stt_next);
	if (transition->stt_power_grant != NULL)
		six_grant_drop(transition->stt_power_grant);
	if (transition->stt_shadow_cred != NULL)
		crfree(transition->stt_shadow_cred);
	memory = transition->stt_memory_charge;
	transition->stt_magic = 0;
	free(transition, M_SIX_HANDLE);
	six_domain_charge_release(memory);
}

static uint32_t
six_compat_personality(const struct sysentvec *sv)
{
	uint32_t abi;

	if (sv == NULL)
		return (0);
	abi = sv->sv_flags & SV_ABI_MASK;
	if (abi == SV_ABI_FREEBSD)
		return (SIX_PERSONALITY_BSD);
	if (abi == SV_ABI_LINUX)
		return (SIX_PERSONALITY_LINUX);
	return (0);
}

static bool
six_compat_image_valid(struct image_params *imgp)
{
	struct vattr attr;

	return (imgp != NULL && imgp->vp != NULL && imgp->textset &&
	    six_compat_image_policy_check(curthread, imgp->vp, &attr, true) == 0);
}

static bool
six_unsigned_setid(const struct image_params *imgp)
{

	return (imgp->credential_setid && !imgp->signed_image);
}

int
six_handle_exec_activate(struct image_params *imgp,
    const struct sysentvec *sv, bool has_interp)
{
	struct six_developer_start *start;
	struct six_object *ticket;
	struct six_task_transition *transition;
	uint32_t personality;
	int error;

	if (imgp->args->exec_data_free == six_developer_exec_free) {
		start = imgp->args->exec_data;
		if (start == NULL || start->sds_activated || imgp->interpreted ||
		    !imgp->args->exec_vp_authorized ||
		    imgp->vp != start->sds_vp ||
		    six_compat_personality(sv) != start->sds_personality ||
		    !mac_six_cred_developer(curthread->td_ucred))
			return (EAUTH);
		error = six_developer_image_policy_check(curthread, imgp->vp,
		    imgp->attr, true);
		if (error == 0)
			error = mac_six_developer_exec(curthread->td_ucred,
			    start->sds_personality, imgp->credential_setid);
		if (error == 0)
			start->sds_activated = true;
		return (error);
	}
	if (imgp->args->exec_data_free != six_task_transition_free) {
		if (mac_six_cred_managed(curthread->td_ucred))
			return (EAUTH);
		return (mac_six_developer_exec(curthread->td_ucred,
		    six_compat_personality(sv), six_unsigned_setid(imgp)));
	}
	transition = imgp->args->exec_data;
	if (!six_task_transition_valid(transition) || imgp->interpreted ||
	    sv == NULL || transition->stt_activated)
		return (EAUTH);
	if (transition->stt_kind != SIX_TASK_TRANSITION_COMPAT) {
		if ((sv->sv_flags & SV_ABI_MASK) != SV_ABI_SIX)
			return (EAUTH);
		transition->stt_activated = true;
		return (0);
	}
	personality = six_compat_personality(sv);
	ticket = transition->stt_effect_authority == NULL ? NULL :
	    transition->stt_effect_authority->sa_object;
	if (personality == 0 || personality != transition->stt_personality)
		return (EPROTONOSUPPORT);
	if (has_interp ||
	    transition->stt_authority_profile !=
	    SIX_COMPAT_AUTHORITY_PROFILE_MANAGED ||
	    transition->stt_confinement_flags !=
	    SIX_COMPAT_CONFINEMENT_MANAGED ||
	    !imgp->args->exec_vp_authorized || imgp->credential_setid ||
	    transition->stt_previous == NULL || ticket == NULL)
		return (EAUTH);
	if (transition->stt_sxi_launch) {
		if (ticket->so_type != SIX_OBJECT_SXI_IMAGE ||
		    ticket->so_sxi_personality != transition->stt_personality ||
		    ticket->so_image_vp != imgp->vp ||
		    six_sxi_image_policy_check(curthread, ticket,
		    SIX_SXI_ENTRY_ACTIVE) != 0)
			return (EAUTH);
	} else if (ticket->so_type != SIX_OBJECT_COMPAT_TICKET ||
	    ticket->so_ticket_image == NULL ||
	    ticket->so_ticket_image->so_image_vp != imgp->vp ||
	    !six_compat_image_valid(imgp))
		return (EAUTH);
	error = six_handle_context_verify(transition->stt_previous,
	    curthread->td_ucred);
	if (error != 0)
		return (error);
	transition->stt_activated = true;
	return (0);
}

int
six_handle_exec_check(struct image_params *imgp, const struct sysentvec *sv)
{
	struct six_developer_start *start;
	struct six_task_transition *transition;
	uint32_t personality;
	int error;

	if (imgp->unverified_compat && sv != NULL &&
	    (sv->sv_flags & SV_ABI_MASK) != SV_ABI_LINUX)
		return (EAUTH);
	if (imgp->args->exec_data_free == six_developer_exec_free) {
		start = imgp->args->exec_data;
		if (start == NULL || !start->sds_activated ||
		    imgp->vp != start->sds_vp || imgp->interpreted ||
		    six_compat_personality(sv) != start->sds_personality)
			return (EAUTH);
		return (mac_six_developer_exec(curthread->td_ucred,
		    start->sds_personality, imgp->credential_setid));
	}
	if (imgp->args->exec_data_free != six_task_transition_free) {
		if (mac_six_cred_managed(curthread->td_ucred))
			return (EAUTH);
		/* The shell activator has not selected the interpreter ABI yet. */
		if (imgp->interpreted == IMGACT_SHELL && sv == NULL &&
		    mac_six_cred_developer(curthread->td_ucred)) {
			error = mac_six_developer_exec(curthread->td_ucred,
			    six_compat_personality(curthread->td_proc->p_sysent),
			    six_unsigned_setid(imgp));
			if (error == 0)
				error = six_developer_vnode_exec_check(curthread,
				    imgp->vp);
#ifdef SIX_DEVELOPMENT_NATIVE
			printf("SIX_DEVELOPER_SCRIPT_CHECK error=%d\n", error);
#endif
			return (error);
		}
		return (mac_six_developer_exec(curthread->td_ucred,
		    six_compat_personality(sv), six_unsigned_setid(imgp)));
	}
	transition = imgp->args->exec_data;
	if (!six_task_transition_valid(transition) ||
	    !transition->stt_activated || imgp->interpreted || sv == NULL)
		return (EAUTH);
	if (!six_mts_available())
		return (ENXIO);
	if (transition->stt_kind == SIX_TASK_TRANSITION_COMPAT) {
		personality = six_compat_personality(sv);
		if (personality == 0 ||
		    personality != transition->stt_personality)
			return (EPROTONOSUPPORT);
	} else if ((sv->sv_flags & SV_ABI_MASK) != SV_ABI_SIX)
		return (EAUTH);
	vmspace_six_bind(imgp->proc->p_vmspace,
	    transition->stt_next->sht_domain_control,
	    transition->stt_next->sht_domain_generation);
	return (0);
}

int
six_handle_bootstrap_args(struct thread *td, struct image_args *args)
{
	struct six_task_transition *transition;
	struct proc *p;
	bool authorized;

	p = td->td_proc;
	if (args->exec_data != NULL || args->exec_data_free != NULL ||
	    args->exec_vp != NULL || args->exec_vp_authorized)
		return (EINVAL);
	PROC_LOCK(p);
	authorized = p == initproc && p->p_pid == 1 &&
	    td == FIRST_THREAD_IN_PROC(p) && (p->p_flag & P_SYSTEM) != 0 &&
	    p->p_textvp == NULL && p->p_six_handles == NULL;
	PROC_UNLOCK(p);
	if (!authorized)
		return (EPERM);
	transition = malloc(sizeof(*transition), M_SIX_HANDLE,
	    M_WAITOK | M_ZERO);
	transition->stt_magic = SIX_TASK_TRANSITION_MAGIC;
	transition->stt_kind = SIX_TASK_TRANSITION_BOOTSTRAP;
	transition->stt_generation = 1;
	transition->stt_kernel_launch_root = true;
	args->exec_data = transition;
	args->exec_data_free = six_task_transition_free;
	return (0);
}

static int
six_kernel_launch_policy_check(struct image_params *imgp)
{
	const int required_state = VERIEXEC_STATE_ACTIVE |
	    VERIEXEC_STATE_LOCKED | VERIEXEC_STATE_ENFORCE;
	int error, flags;

	if ((mac_veriexec_in_state(required_state) & required_state) !=
	    required_state ||
	    mac_veriexec_get_fingerprint_status(imgp->vp) != FINGERPRINT_VALID) {
		printf("six: launch root refused, veriexec state=0x%x of 0x%x "
		    "fingerprint=%d\n", mac_veriexec_in_state(required_state),
		    required_state,
		    (int)mac_veriexec_get_fingerprint_status(imgp->vp));
		return (EAUTH);
	}
	error = mac_veriexec_metadata_get_file_flags(imgp->attr->va_fsid,
	    imgp->attr->va_fileid, imgp->attr->va_gen, &flags, 0);
	if (error != 0) {
		printf("six: launch root refused, no veriexec flags, error=%d\n",
		    error);
		return (error);
	}
	if ((flags & VERIEXEC_SIX_LAUNCH_ROOT) == 0)
		printf("six: launch root refused, flags=0x%x lack the launch "
		    "root mark\n", flags);
	if ((flags & VERIEXEC_SIX_LAUNCH_ROOT) == 0 ||
	    (flags & (VERIEXEC_SIX_COMPAT_IMAGE | VERIEXEC_SIX_LAUNCH_SXI |
	    VERIEXEC_SIX_SXI_MANIFEST | VERIEXEC_SIX_SXI_PUBLISHER |
	    VERIEXEC_SIX_SXI_ADMISSION | VERIEXEC_SIX_DEVELOPER_IMAGE)) != 0)
		return (EAUTH);
#ifdef SIX_TPM
	/*
	 * Measured-boot verifier: the kernel must extend PCR 11 with the
	 * achieved launch state and then unseal the SIX secret under a
	 * policy bound to PCR 7, 8, 9, 10, 11.  If the TPM refuses to release
	 * the secret the launch root is not authorised, however valid the
	 * veriexec state looks.
	 */
	error = six_tpm_launch_gate(imgp);
	if (error != 0)
		return (error);
#endif
	return (0);
}

static int
six_handle_snapshot_power(struct six_handle_table *table,
    struct six_grant **grantp, uint64_t *rightsp)
{
	struct six_handle_entry *entry;
	struct six_grant *grant;
	struct six_object *object;
	int error;

	*grantp = NULL;
	*rightsp = 0;
	mtx_lock(&table->sht_lock);
	if (table->sht_power.sh_table == 0) {
		error = 0;
		goto out;
	}
	if (table->sht_power.sh_table != table->sht_id ||
	    table->sht_power.sh_slot >= SIX_HANDLE_SLOT_COUNT) {
		error = ESTALE;
		goto out;
	}
	entry = &table->sht_entries[table->sht_power.sh_slot];
	if (entry->she_grant == NULL) {
		error = 0;
		goto out;
	}
	if (entry->she_generation != table->sht_power.sh_generation) {
		error = ESTALE;
		goto out;
	}
	grant = entry->she_grant;
	object = grant->sg_authority->sa_object;
	if (object != table->sht_power_object ||
	    object->so_type != SIX_OBJECT_POWER) {
		error = EAUTH;
		goto out;
	}
	six_grant_hold(grant);
	*grantp = grant;
	*rightsp = entry->she_rights & grant->sg_rights &
	    six_object_rights(object);
	error = 0;
out:
	mtx_unlock(&table->sht_lock);
	return (error);
}

static int
six_shadow_cred_alloc(struct proc *p, struct ucred **credp)
{
	struct uidinfo *nobody;
	struct ucred *oldcred, *shadow;

	PROC_LOCK(p);
	oldcred = crhold(p->p_ucred);
	PROC_UNLOCK(p);
	shadow = crdup(oldcred);
	crfree(oldcred);
	shadow->cr_flags |= CRED_FLAG_SIX_SHADOW;
	nobody = uifind(UID_NOBODY);
	change_euid(shadow, nobody);
	change_ruid(shadow, nobody);
	change_svuid(shadow, UID_NOBODY);
	uifree(nobody);
	change_egid(shadow, GID_NOBODY);
	change_rgid(shadow, GID_NOBODY);
	change_svgid(shadow, GID_NOBODY);
	crsetgroups(shadow, 0, NULL);
	if (shadow->cr_uid != UID_NOBODY ||
	    shadow->cr_ruid != UID_NOBODY ||
	    shadow->cr_svuid != UID_NOBODY ||
	    shadow->cr_gid != GID_NOBODY ||
	    shadow->cr_rgid != GID_NOBODY ||
	    shadow->cr_svgid != GID_NOBODY || shadow->cr_ngroups != 0 ||
	    (shadow->cr_flags & CRED_FLAG_SIX_SHADOW) == 0 ||
	    priv_check_cred(shadow, PRIV_KMEM_WRITE) == 0) {
		crfree(shadow);
		return (EPERM);
	}
	*credp = shadow;
	return (0);
}

int
six_handle_onexec_pre(struct proc *p, struct image_params *imgp)
{
	struct six_task_transition *transition;
	struct six_handle_table *current;
	struct pgrp *pgrp;
	bool inherited_cpu_timer, inherited_group_sigio, inherited_procdesc;
	bool supervised_task;
	int error;

	transition = imgp->args->exec_data;
	if (transition == NULL)
		return (EACCES);
	if (!six_task_transition_valid(transition) ||
	    imgp->args->exec_data_free != six_task_transition_free)
		return (EACCES);
	if (!transition->stt_activated)
		return (EACCES);
	if (transition->stt_kind == SIX_TASK_TRANSITION_BOOTSTRAP) {
		if (!transition->stt_kernel_launch_root ||
		    transition->stt_sxi_launch ||
		    transition->stt_generation != 1 ||
		    transition->stt_previous != NULL ||
		    transition->stt_next != NULL ||
		    transition->stt_shadow_cred != NULL ||
		    imgp->args->exec_vp_authorized || imgp->interpreted ||
		    p != initproc || p->p_pid != 1)
			return (EACCES);
		error = six_kernel_launch_policy_check(imgp);
		if (error != 0)
			return (error);
	} else {
		if ((transition->stt_kind != SIX_TASK_TRANSITION_REPLACE &&
		    transition->stt_kind != SIX_TASK_TRANSITION_COMPAT) ||
		    !imgp->args->exec_vp_authorized ||
		    transition->stt_previous == NULL ||
		    transition->stt_next != NULL ||
		    transition->stt_shadow_cred != NULL)
			return (EACCES);
		PROC_LOCK(p);
		current = p->p_six_handles;
		PROC_UNLOCK(p);
		if (current != transition->stt_previous ||
		    transition->stt_generation == 0 ||
		    transition->stt_previous->sht_task_generation == UINT64_MAX ||
		    transition->stt_generation !=
		    transition->stt_previous->sht_task_generation + 1 ||
		    transition->stt_previous->sht_principal_object == NULL ||
		    transition->stt_previous->sht_domain_object == NULL ||
		    (transition->stt_kind == SIX_TASK_TRANSITION_REPLACE &&
		    transition->stt_kernel_launch_root !=
		    transition->stt_previous->sht_kernel_launch_root) ||
		    (transition->stt_kind == SIX_TASK_TRANSITION_COMPAT &&
		    transition->stt_kernel_launch_root))
			return (ESTALE);
		if (transition->stt_sxi_launch) {
			if (transition->stt_kernel_launch_root)
				return (EACCES);
			error = six_sxi_launch_policy_check(imgp);
			if (error != 0)
				return (error);
			if (transition->stt_effect_authority == NULL ||
			    transition->stt_effect_authority->sa_object->so_image_vp !=
			    imgp->vp)
				return (EAUTH);
			error = six_sxi_image_policy_check(curthread,
			    transition->stt_effect_authority->sa_object,
			    SIX_SXI_ENTRY_ACTIVE);
			if (error != 0)
				return (error);
		}
	}

	PROC_ITIMLOCK(p);
	inherited_cpu_timer =
	    timevalisset(&p->p_stats->p_timer[ITIMER_VIRTUAL].it_value) ||
	    timevalisset(&p->p_stats->p_timer[ITIMER_PROF].it_value);
	PROC_ITIMUNLOCK(p);

	sx_slock(&proctree_lock);
	supervised_task =
	    transition->stt_kind != SIX_TASK_TRANSITION_BOOTSTRAP &&
	    transition->stt_previous->sht_supervised_task;
	inherited_procdesc = p->p_procdesc != NULL && !supervised_task;
	pgrp = p->p_pgrp;
	PGRP_LOCK(pgrp);
	inherited_group_sigio = !SLIST_EMPTY(&pgrp->pg_sigiolst);
	PGRP_UNLOCK(pgrp);

	PROC_LOCK(p);
	error = inherited_cpu_timer || inherited_procdesc ||
	    inherited_group_sigio ||
	    (p->p_flag & (P_TRACED | P_CONTROLT | P_HWPMC |
	    P_SIX_TRANSITION)) != 0 ||
	    (p->p_flag2 & P2_HWT) != 0 || p->p_pdeathsig != 0 ||
	    timevalisset(&p->p_realtimer.it_value) || p->p_itimers != NULL ||
	    p->p_aioinfo != NULL || p->p_ktrioparms != NULL ||
	    p->p_filemon != NULL ||
	    !SLIST_EMPTY(&p->p_sigiolst) || !KNLIST_EMPTY(p->p_klist) ||
	    !SIGISEMPTY(p->p_siglist) ||
	    !SIGISEMPTY(curthread->td_siglist) || p->p_pendingcnt != 0 ?
	    EACCES : 0;
	if (error == 0) {
		p->p_flag |= P_SIX_TRANSITION;
		transition->stt_marked_proc = p;
	}
	PROC_UNLOCK(p);
	sx_sunlock(&proctree_lock);
	if (error != 0)
		return (error);
	error = six_shadow_cred_alloc(p, &transition->stt_shadow_cred);
	if (error == 0) {
		transition->stt_flags |=
		    SIX_TASK_FLAG_SHADOW_NO_LEGACY_PRIVILEGE;
#ifdef SIX_DEVELOPMENT_NATIVE
		if (atomic_load_bool(&six_development_fail_after_transition_mark))
			return (EIO);
#endif
	} else {
		PROC_LOCK(p);
		KASSERT((p->p_flag & P_SIX_TRANSITION) != 0,
		    ("missing failed SIX task transition marker"));
		p->p_flag &= ~P_SIX_TRANSITION;
		PROC_UNLOCK(p);
		transition->stt_marked_proc = NULL;
	}
	return (error);
}

/*
 * Build the MTS domain control record for an authenticated bootstrap, hand
 * its controller to the launch root, and charge the bootstrap task itself.
 * Every step rolls back through the table teardown path.
 */
static int
six_handle_domain_bootstrap(struct six_handle_table *table)
{
	struct six_domain_config config;
	int error;

	KASSERT(table->sht_domain_control == NULL &&
	    table->sht_domain_charge == NULL &&
	    table->sht_memory_charge == NULL &&
	    !table->sht_domain_controller_held,
	    ("SIX domain bootstrap on a bound table"));
	memset(&config, 0, sizeof(config));
	config.sdc_id = table->sht_domain_object->so_id;
	config.sdc_generation = table->sht_domain_generation;
	config.sdc_policy_epoch = table->sht_policy_epoch;
	config.sdc_image_id = table->sht_image_object->so_id;
	config.sdc_grant_set = table->sht_grant_set;
	six_domain_limits_default(&config.sdc_limits);
	table->sht_domain_control = six_domain_alloc(&config);
	if (table->sht_domain_control == NULL)
		return (EINVAL);
	error = six_domain_charge_try_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*table),
	    table->sht_domain_generation, &table->sht_memory_charge);
	if (error != 0)
		return (error);
	if (table->sht_kernel_launch_root) {
		error = six_domain_controller_bind(table->sht_domain_control,
		    SIX_DOMAIN_RIGHTS_CONTROLLER,
		    &table->sht_domain_controller);
		if (error != 0)
			return (error);
		table->sht_domain_controller_held = true;
	}
	return (six_domain_charge_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_TASK, 1, table->sht_domain_generation,
	    &table->sht_domain_charge));
}

/*
 * Move the task charge and the controller reference from the replaced task
 * to its replacement.  The caller runs at the exec commit point, which cannot
 * fail, so the transfer never leaves the domain double charged or without a
 * controller.
 */
static void
six_handle_domain_transfer(struct six_handle_table *previous,
    struct six_handle_table *next)
{
	struct six_launch_domain *launch;

	KASSERT(previous->sht_domain_control == next->sht_domain_control,
	    ("SIX replacement changed the domain control record"));
	KASSERT(next->sht_domain_charge == NULL &&
	    !next->sht_domain_controller_held,
	    ("SIX replacement already holds domain state"));
	next->sht_domain_charge = previous->sht_domain_charge;
	previous->sht_domain_charge = NULL;
	if (previous->sht_domain_controller_held) {
		next->sht_domain_controller = previous->sht_domain_controller;
		next->sht_domain_controller_held = true;
		memset(&previous->sht_domain_controller, 0,
		    sizeof(previous->sht_domain_controller));
		previous->sht_domain_controller_held = false;
	}
	if (next->sht_kernel_launch_root) {
		mtx_lock(&previous->sht_lock);
		while ((launch = LIST_FIRST(&previous->sht_launch_domains)) !=
		    NULL) {
			LIST_REMOVE(launch, sld_link);
			LIST_INSERT_HEAD(&next->sht_launch_domains, launch, sld_link);
		}
		mtx_unlock(&previous->sht_lock);
	}
}

static int
six_handle_bootstrap_metadata_charge(struct six_handle_table *table)
{
	struct six_object *objects[4];
	u_int i;
	int error;

	KASSERT(table->sht_kernel_launch_root &&
	    table->sht_domain_control != NULL && table->sht_task_generation == 1,
	    ("SIX metadata bootstrap on a bound task"));
	objects[0] = table->sht_image_object;
	objects[1] = table->sht_principal_object;
	objects[2] = table->sht_domain_object;
	objects[3] = table->sht_power_object;
	for (i = 0; i < nitems(objects); i++) {
		KASSERT(objects[i] != NULL &&
		    objects[i]->so_metadata_charge == NULL,
		    ("SIX bootstrap metadata already charged"));
		error = six_domain_charge_try_acquire(table->sht_domain_control,
		    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*objects[i]),
		    table->sht_domain_generation, &objects[i]->so_metadata_charge);
		if (error != 0)
			return (error);
	}
	return (0);
}

int
six_handle_onexec(struct proc *p, struct image_params *imgp)
{
	struct six_object *ticket;
	struct six_task_transition *transition;
	struct six_handle_table *table;
	uint64_t bind_principal_id, domain_generation, principal_id;
	uint64_t image_rights;
	bool bind_context, compatibility;
#ifdef SIX_DEVELOPMENT_NATIVE
	uint64_t domain_id;
	u_int context_fault;
#endif
	int error;

	six_handle_table_destroy(p);
	transition = imgp->args->exec_data;
	if (!six_task_transition_valid(transition) ||
	    transition->stt_shadow_cred == NULL ||
	    transition->stt_next != NULL)
		return (EACCES);
	compatibility =
	    transition->stt_kind == SIX_TASK_TRANSITION_COMPAT;
	ticket = compatibility && transition->stt_effect_authority != NULL ?
	    transition->stt_effect_authority->sa_object : NULL;
	if (compatibility && (ticket == NULL ||
	    (transition->stt_sxi_launch ?
	    ticket->so_type != SIX_OBJECT_SXI_IMAGE :
	    (ticket->so_type != SIX_OBJECT_COMPAT_TICKET ||
	    ticket->so_ticket_image == NULL))))
		return (EACCES);
	if (transition->stt_kind == SIX_TASK_TRANSITION_BOOTSTRAP)
		table = six_handle_table_alloc();
	else {
		if (transition->stt_previous == NULL ||
		    transition->stt_previous->sht_domain_control == NULL)
			return (ESTALE);
		error = six_handle_table_alloc_domain(
		    transition->stt_previous->sht_domain_control,
		    transition->stt_previous->sht_domain_generation,
		    transition->stt_previous->sht_policy_epoch, &table);
		if (error != 0)
			return (error);
	}
	bind_context = true;
#ifdef SIX_DEVELOPMENT_NATIVE
	context_fault = six_context_fault_request(transition);
	if (context_fault == SIX_CONTEXT_FAULT_MISSING) {
		error = mac_six_cred_clear_private(transition->stt_shadow_cred);
		if (error != 0) {
			six_handle_table_drop(table);
			return (error);
		}
		bind_context = false;
	}
#endif
	table->sht_task_generation = transition->stt_generation;
	table->sht_flags = transition->stt_flags;
	table->sht_kernel_launch_root = transition->stt_kernel_launch_root;
	table->sht_sxi_launch = transition->stt_sxi_launch;
	if (compatibility) {
		table->sht_personality = transition->stt_personality;
		table->sht_confinement_flags = MAC_SIX_CONTEXT_MANAGED |
		    MAC_SIX_CONTEXT_COMPAT;
	} else {
		table->sht_personality = SIX_PERSONALITY_NATIVE;
		table->sht_confinement_flags = MAC_SIX_CONTEXT_MANAGED |
		    MAC_SIX_CONTEXT_NATIVE;
		if (transition->stt_kernel_launch_root)
			table->sht_confinement_flags |=
			    MAC_SIX_CONTEXT_LAUNCH_ROOT;
	}
	memcpy(table->sht_context, transition->stt_context,
	    sizeof(table->sht_context));
	if (compatibility && transition->stt_sxi_launch) {
		table->sht_image_object = ticket;
		six_object_hold(table->sht_image_object);
	} else if (compatibility) {
		table->sht_image_object = ticket->so_ticket_image;
		six_object_hold(table->sht_image_object);
	} else if (transition->stt_sxi_launch) {
		table->sht_image_object =
		    transition->stt_effect_authority->sa_object;
		six_object_hold(table->sht_image_object);
	} else if (transition->stt_kind == SIX_TASK_TRANSITION_BOOTSTRAP) {
		table->sht_image_object = six_image_alloc_bootstrap(imgp->vp);
	} else {
		error = six_image_alloc(transition->stt_previous, imgp->vp,
		    &table->sht_image_object);
		if (error != 0) {
			six_handle_table_drop(table);
			return (error);
		}
	}
	if (transition->stt_kind == SIX_TASK_TRANSITION_BOOTSTRAP) {
		domain_generation = table->sht_domain_generation;
		table->sht_principal_object =
		    six_identity_alloc(SIX_OBJECT_PRINCIPAL, 1);
		table->sht_domain_object = six_identity_alloc(SIX_OBJECT_DOMAIN,
		    domain_generation);
		if (table->sht_principal_object == NULL ||
		    table->sht_domain_object == NULL) {
			six_handle_table_drop(table);
			return (EOVERFLOW);
		}
		table->sht_power_object = six_power_alloc();
		table->sht_authority_ceiling = SIX_RIGHT_TASK_REPLACE |
		    SIX_RIGHT_TASK_CLONE | SIX_RIGHT_COMPAT_LAUNCH |
		    SIX_RIGHT_SXI_LAUNCH | SIX_RIGHT_THREAD_CREATE |
		    SIX_RIGHT_DEVELOPER_SPAWN;
		error = six_handle_domain_bootstrap(table);
		if (error == 0)
			error = six_handle_bootstrap_metadata_charge(table);
		/* Account the argument storage acquired before domain creation. */
		if (error == 0)
			error = six_domain_charge_try_acquire(table->sht_domain_control,
			    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*transition) +
			    (uint64_t)exec_map_entry_size,
			    table->sht_domain_generation,
			    &transition->stt_memory_charge);
		if (error != 0) {
			six_handle_table_drop(table);
			return (error);
		}
	} else {
		/*
		 * The epoch comes from the table being replaced and not from
		 * the live domain record: a replacement carries the context it
		 * was granted rather than re-deriving one under the current
		 * policy.  Reading the controller epoch here would silently
		 * promote a task bound under an older policy.  See the epoch
		 * note in six_handle_context_verify.
		 */
		table->sht_policy_epoch =
		    transition->stt_previous->sht_policy_epoch;
		table->sht_domain_generation =
		    transition->stt_previous->sht_domain_generation;
		table->sht_supervised_task =
		    transition->stt_previous->sht_supervised_task;
		/*
		 * A replacement keeps the domain control record.  The task
		 * charge and the controller reference move only at commit,
		 * so a failed replacement leaves the previous task holding
		 * exactly what it held before.
		 */
		mtx_lock(&transition->stt_previous->sht_lock);
		table->sht_task_clones =
		    transition->stt_previous->sht_task_clones;
		table->sht_task_waits =
		    transition->stt_previous->sht_task_waits;
		table->sht_task_failures =
		    transition->stt_previous->sht_task_failures;
		mtx_unlock(&transition->stt_previous->sht_lock);
		six_object_hold(
		    transition->stt_previous->sht_principal_object);
		table->sht_principal_object =
		    transition->stt_previous->sht_principal_object;
		six_object_hold(transition->stt_previous->sht_domain_object);
		table->sht_domain_object =
		    transition->stt_previous->sht_domain_object;
		if (transition->stt_power_grant != NULL) {
			table->sht_power_object = transition->stt_power_grant->
			    sg_authority->sa_object;
			six_object_hold(table->sht_power_object);
		}
		table->sht_authority_ceiling =
		    transition->stt_previous->sht_authority_ceiling;
		if (compatibility) {
			table->sht_authority_ceiling = 0;
			table->sht_kernel_launch_root = false;
		} else {
			table->sht_confinement_flags =
			    transition->stt_previous->sht_confinement_flags;
		}
	}
	if (table->sht_sxi_launch) {
		table->sht_authority_ceiling = SIX_RIGHT_THREAD_CREATE;
		table->sht_kernel_launch_root = false;
		table->sht_confinement_flags &= ~MAC_SIX_CONTEXT_LAUNCH_ROOT;
		table->sht_confinement_flags |= MAC_SIX_CONTEXT_LAUNCH_SXI;
	}
	image_rights = compatibility || table->sht_sxi_launch ? SIX_RIGHT_QUERY :
	    SIX_RIGHTS_IMAGE_ALL;
	error = six_handle_install_object(table, table->sht_image_object,
	    image_rights, &table->sht_image);
	if (error == 0)
		error = six_handle_install_object(table,
		    table->sht_principal_object, SIX_RIGHTS_PRINCIPAL_SELF,
		    &table->sht_principal);
	if (error == 0)
		error = six_handle_install_object(table,
		    table->sht_domain_object, SIX_RIGHTS_DOMAIN_SELF,
		    &table->sht_domain);
	if (error == 0 && transition->stt_kind == SIX_TASK_TRANSITION_BOOTSTRAP)
		error = six_handle_install_object(table, table->sht_power_object,
		    SIX_RIGHTS_POWER_ALL, &table->sht_power);
	if (error == 0 && transition->stt_power_grant != NULL) {
		mtx_lock(&table->sht_lock);
		error = six_handle_install_locked(table,
		    transition->stt_power_grant, transition->stt_power_rights,
		    &table->sht_power);
		mtx_unlock(&table->sht_lock);
		if (error == 0)
			transition->stt_power_grant = NULL;
	}
	principal_id = table->sht_principal_object->so_id;
#ifdef SIX_DEVELOPMENT_NATIVE
	domain_id = table->sht_domain_object->so_id;
	domain_generation = table->sht_domain_generation;
#endif
	bind_principal_id = principal_id;
#ifdef SIX_DEVELOPMENT_NATIVE
	if (context_fault == SIX_CONTEXT_FAULT_MISMATCH) {
		do {
			bind_principal_id = six_random_id();
		} while (bind_principal_id == principal_id);
	}
#endif
	if (error == 0 && bind_context &&
	    transition->stt_effect_guard.meg_active)
		error = mac_six_cred_bind_domain(transition->stt_shadow_cred,
		    table->sht_domain_control, bind_principal_id,
		    table->sht_domain_generation,
		    table->sht_policy_epoch, table->sht_personality,
		    table->sht_confinement_flags,
		    &transition->stt_effect_guard);
	else if (error == 0 && bind_context)
		error = mac_six_cred_bind_domain(transition->stt_shadow_cred,
		    table->sht_domain_control, bind_principal_id,
		    table->sht_domain_generation,
		    table->sht_policy_epoch, table->sht_personality,
		    table->sht_confinement_flags, NULL);
	if (error == 0)
		error = six_handle_context_match(table,
		    transition->stt_shadow_cred);
#ifdef SIX_DEVELOPMENT_NATIVE
	if (context_fault == SIX_CONTEXT_FAULT_MISMATCH &&
	    (transition->stt_kind != SIX_TASK_TRANSITION_REPLACE ||
	    table->sht_principal_object->so_id != principal_id ||
	    (transition->stt_previous->sht_principal_object !=
	    table->sht_principal_object ||
	    transition->stt_previous->sht_principal_object->so_id !=
	    principal_id ||
	    transition->stt_previous->sht_domain_object !=
	    table->sht_domain_object ||
	    table->sht_domain_object->so_id != domain_id ||
	    transition->stt_previous->sht_domain_object->so_id != domain_id ||
	    table->sht_domain_generation != domain_generation ||
	    transition->stt_previous->sht_domain_generation !=
	    domain_generation))) {
		printf("SIX_S0_EXEC_NEGATIVE_FAIL mode=identity-mismatch "
		    "shared-identity=changed\n");
		error = EIO;
	}
	if (context_fault == SIX_CONTEXT_FAULT_MISSING && error == EAUTH)
		printf("SIX_S0_EXEC_NEGATIVE_OK mode=missing-context "
		    "errno=%d\n", error);
	else if (context_fault == SIX_CONTEXT_FAULT_MISMATCH &&
	    transition->stt_kind == SIX_TASK_TRANSITION_REPLACE &&
	    error == EAUTH) {
		printf("SIX_S0_EXEC_NEGATIVE_OK mode=identity-mismatch "
		    "errno=%d\n", error);
		printf("SIX_S0_CONTEXT_FAULT_ISOLATION_OK replacement=1 "
		    "previous_identity=unchanged domain_generation=unchanged\n");
	} else if (error == 0 &&
	    context_fault == SIX_CONTEXT_FAULT_ROLLBACK) {
		error = EIO;
		printf("SIX_S0_EXEC_NEGATIVE_OK mode=post-bind-rollback "
		    "errno=%d\n", error);
	}
#endif
	if (error != 0) {
		six_handle_table_drop(table);
		return (error);
	}
#ifdef SIX_DEVELOPMENT_NATIVE
	if (transition->stt_kind == SIX_TASK_TRANSITION_BOOTSTRAP)
		printf("SIX_S0_BOOTSTRAP_CONTEXT_OK identity=allocated "
		    "bind=after-identity\n");
#endif
	transition->stt_next = table;
	imgp->close_all_fds = true;
	return (0);
}

void
six_handle_onexec_cred(struct proc *p, struct image_params *imgp)
{
	struct six_task_transition *transition;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	transition = imgp->args->exec_data;
	KASSERT(six_task_transition_valid(transition) &&
	    transition->stt_shadow_cred != NULL && imgp->newcred == NULL,
	    ("invalid SIX shadow credential commit"));
	imgp->newcred = transition->stt_shadow_cred;
	imgp->credential_transition = true;
	transition->stt_shadow_cred = NULL;
}

void
six_handle_onexec_commit(struct proc *p, struct image_params *imgp)
{
	struct six_task_transition *transition;
	int error;

	PROC_LOCK_ASSERT(p, MA_OWNED);
	transition = imgp->args->exec_data;
	KASSERT(six_task_transition_valid(transition) &&
	    transition->stt_next != NULL &&
	    transition->stt_shadow_cred == NULL &&
	    transition->stt_marked_proc == p &&
	    (p->p_flag & P_SIX_TRANSITION) != 0 &&
	    p->p_six_handles == NULL && p->p_ucred == imgp->newcred,
	    ("invalid SIX task state commit"));
	error = six_handle_context_match(transition->stt_next, p->p_ucred);
	if (error != 0)
		panic("invalid SIX security context at exec commit: %d", error);
	if (transition->stt_kind == SIX_TASK_TRANSITION_REPLACE ||
	    transition->stt_kind == SIX_TASK_TRANSITION_COMPAT) {
		KASSERT(transition->stt_effect_authority != NULL &&
		    transition->stt_effect_guard.meg_active,
		    ("SIX exec transition lost its effect guard"));
		sx_assert(&transition->stt_effect_authority->sa_lock,
		    SA_SLOCKED);
#ifdef SIX_DEVELOPMENT_NATIVE
		if (transition->stt_sxi_launch &&
		    transition->stt_kind == SIX_TASK_TRANSITION_COMPAT)
			printf("SIX_SXI_LAUNCH_OK generation=%ju "
			    "authority=none confinement=managed-compat-sxi "
			    "image=admitted personality=%u\n",
			    (uintmax_t)transition->stt_generation,
			    transition->stt_personality);
		else if (transition->stt_sxi_launch)
			printf("SIX_SXI_LAUNCH_OK generation=%ju "
			    "authority=none confinement=managed-native-sxi "
			    "image=admitted\n",
			    (uintmax_t)transition->stt_generation);
		else if (transition->stt_kind == SIX_TASK_TRANSITION_REPLACE)
			printf("SIX_S0_REPLACE_GUARD_OK authority=held "
			    "domain=held context=matched\n");
		else
			printf("SIX_S3_COMPAT_LAUNCH_OK personality=%u "
			    "ticket=consumed principal=preserved "
			    "domain=preserved credentials=locked\n",
			    transition->stt_personality);
#endif
		six_handle_domain_transfer(transition->stt_previous,
		    transition->stt_next);
	}
	if (p->p_six_task_charge == NULL) {
		p->p_six_task_charge = transition->stt_next->sht_domain_charge;
		six_domain_charge_ref(p->p_six_task_charge);
	} else {
		KASSERT(p->p_six_task_charge ==
		    transition->stt_next->sht_domain_charge,
		    ("SIX replacement changed process task accounting"));
	}
	p->p_six_handles = transition->stt_next;
	transition->stt_next = NULL;
	p->p_flag &= ~P_SIX_TRANSITION;
	transition->stt_marked_proc = NULL;
}

int
six_handle_compat_onexec_pre(struct proc *p, struct image_params *imgp)
{
	struct six_task_transition *transition;

	if (imgp->args->exec_data_free != six_task_transition_free)
		return (0);
	transition = imgp->args->exec_data;
	if (!six_task_transition_valid(transition))
		return (EAUTH);
	if (transition->stt_kind != SIX_TASK_TRANSITION_COMPAT)
		return (0);
	return (six_handle_onexec_pre(p, imgp));
}

int
six_handle_compat_onexec(struct proc *p, struct image_params *imgp)
{
	struct six_task_transition *transition;
	struct six_domain *domain;
	int error;

	if (imgp->args->exec_data_free != six_task_transition_free) {
		error = mac_six_developer_domain(curthread->td_ucred, &domain);
		if (error != 0)
			return (error);
		if (domain != NULL) {
			vmspace_six_bind(p->p_vmspace, domain,
			    six_domain_generation(domain));
			six_domain_drop(domain);
		}
		return (0);
	}
	transition = imgp->args->exec_data;
	if (!six_task_transition_valid(transition))
		return (EAUTH);
	if (transition->stt_kind != SIX_TASK_TRANSITION_COMPAT)
		return (0);
	if (!transition->stt_activated ||
	    six_compat_personality(imgp->sysent) !=
	    transition->stt_personality)
		return (EAUTH);
	return (six_handle_onexec(p, imgp));
}

void
six_handle_compat_onexec_cred(struct proc *p, struct image_params *imgp)
{
	struct six_task_transition *transition;

	if (imgp->args->exec_data_free != six_task_transition_free)
		return;
	transition = imgp->args->exec_data;
	if (!six_task_transition_valid(transition) ||
	    transition->stt_kind != SIX_TASK_TRANSITION_COMPAT)
		return;
	six_handle_onexec_cred(p, imgp);
}

void
six_handle_compat_onexec_commit(struct proc *p, struct image_params *imgp)
{
	struct six_task_transition *transition;

	if (imgp->args->exec_data_free != six_task_transition_free)
		return;
	transition = imgp->args->exec_data;
	if (!six_task_transition_valid(transition) ||
	    transition->stt_kind != SIX_TASK_TRANSITION_COMPAT)
		return;
	six_handle_onexec_commit(p, imgp);
}

void
six_handle_compat_onexit(struct proc *p)
{

	if (p->p_six_handles != NULL)
		six_handle_table_destroy(p);
}

int
six_handle_fork_check(struct thread *td)
{

	if (SV_PROC_ABI(td->td_proc) != SV_ABI_SIX &&
	    mac_six_cred_managed(td->td_ucred))
		return (EPERM);
	return (0);
}

void
six_handle_onexec_old(struct thread *td)
{

	six_handle_table_destroy(td->td_proc);
	exec_onexec_old(td);
}

void
six_handle_onexit(struct proc *p)
{

	six_handle_table_destroy(p);
	exit_onexit(p);
}

int
six_setid_allowed(struct thread *td __unused,
    struct image_params *imgp __unused)
{

	return (0);
}

static int
six_event_create_value(struct six_handle_table *table, uint64_t initial,
    uint64_t rights, struct six_handle *handle)
{
	struct mac_six_effect_guard effect_guard;
	struct six_object *object;
	int error;

	if (rights == 0 || !six_rights_subset(rights, SIX_RIGHTS_EVENT_ALL))
		return (EINVAL);
	error = mac_six_effect_guard_enter(table->sht_grant_set,
	    table->sht_domain_generation, table->sht_policy_epoch,
	    &effect_guard);
	if (error != 0)
		return (error);
	error = six_event_alloc(table, initial, &object);
	if (error == 0) {
		error = six_handle_install_object(table, object, rights, handle);
		six_object_drop(object);
	}
	mac_six_effect_guard_exit(&effect_guard);
	return (error);
}

static int
six_seal_veriexec_info(struct vnode *vp, const struct vattr *va,
    struct mac_veriexec_file_info **file_infop)
{
	const int required_state = VERIEXEC_STATE_ACTIVE |
	    VERIEXEC_STATE_LOCKED | VERIEXEC_STATE_ENFORCE;
	struct mac_veriexec_file_info *file_info;
	int error;

	if ((mac_veriexec_in_state(required_state) & required_state) !=
	    required_state ||
	    mac_veriexec_get_fingerprint_status(vp) != FINGERPRINT_VALID)
		return (ESTALE);
	error = mac_veriexec_metadata_get_file_info(va->va_fsid,
	    va->va_fileid, va->va_gen, NULL, &file_info, 0);
	if (error != 0 || file_info == NULL || file_info->ops == NULL ||
	    file_info->ops->type == NULL ||
	    file_info->ops->digest_len == 0 ||
	    file_info->ops->digest_len > SIX_SEAL_DIGEST_SIZE ||
	    strnlen(file_info->ops->type, SIX_SEAL_DIGEST_TYPE_SIZE) ==
	    SIX_SEAL_DIGEST_TYPE_SIZE)
		return (ESTALE);
	*file_infop = file_info;
	return (0);
}

static int
six_image_seal_value(struct thread *td, struct six_handle_table *table,
    const struct six_handle *image, struct six_handle *seal)
{
	struct mac_veriexec_file_info *file_info;
	struct six_consumed_handle consumed;
	struct six_object *object;
	struct vattr va;
	struct vnode *vp;
	bool locked;
	int error;

	error = six_handle_consume(table, image, SIX_RIGHT_IMAGE_SEAL,
	    SIX_OBJECT_IMAGE, &consumed);
	if (error != 0)
		return (error);
	vp = consumed.sch_object->so_image_vp;
	locked = false;
	error = vn_lock(vp, LK_SHARED | LK_RETRY);
	if (error == 0) {
		locked = true;
		error = VOP_GETATTR(vp, &va, td->td_ucred);
	}
	if (error == 0 && (vp->v_type != VREG || va.va_type != VREG ||
	    vp->v_writecount > 0))
		error = ESTALE;
	if (error == 0)
		error = six_seal_veriexec_info(vp, &va, &file_info);
	if (error == 0)
		error = six_seal_alloc(vp, &va, file_info, table,
		    consumed.sch_grant, &object);
	else
		object = NULL;
	if (locked)
		VOP_UNLOCK(vp);
	if (error == 0) {
		error = six_handle_install_object(table, object,
		    SIX_RIGHTS_SEAL_ALL, seal);
		six_object_drop(object);
	}
	six_handle_release(&consumed);
	return (error);
}

static void
six_seal_consumption_release(struct six_seal_consumption *consumption)
{

	if (consumption->ssc_source_authority != NULL) {
		sx_sunlock(&consumption->ssc_source_authority->sa_lock);
		consumption->ssc_source_authority = NULL;
	}
	six_grant_origins_exit(consumption->ssc_source_origins);
	consumption->ssc_source_origins = NULL;
	if (consumption->ssc_seal.sch_grant != NULL) {
		six_handle_release(&consumption->ssc_seal);
		consumption->ssc_seal.sch_grant = NULL;
	}
}

static int
six_seal_consume_handoff(struct six_seal_consumption *consumption,
    const struct six_seal_info *info, void *destination,
    six_seal_handoff_t handoff)
{
	int error;

	error = handoff(info, destination, sizeof(*info));
	six_seal_consumption_release(consumption);
	return (error);
}

static int
six_sealed_object_validate(struct thread *td, struct six_object *object)
{
	struct mac_veriexec_file_info *file_info;
	struct vattr va;
	struct vnode *vp;
	int error;

	vp = object->so_image_vp;
	error = vn_lock(vp, LK_SHARED | LK_RETRY);
	if (error != 0)
		return (error);
	error = VOP_GETATTR(vp, &va, td->td_ucred);
	if (error == 0 && (vp->v_type != VREG || va.va_type != VREG ||
	    vp->v_writecount > 0 ||
	    (uint64_t)va.va_fsid != object->so_seal_file_system ||
	    (uint64_t)va.va_fileid != object->so_seal_file_id ||
	    (uint64_t)va.va_gen != object->so_seal_file_generation ||
	    (uint64_t)va.va_size != object->so_seal_file_size))
		error = ESTALE;
	if (error == 0)
		error = six_seal_veriexec_info(vp, &va, &file_info);
	if (error == 0 &&
	    (file_info->ops->digest_len != object->so_seal_digest_size ||
	    strcmp(file_info->ops->type, object->so_seal_digest_type) != 0 ||
	    memcmp(file_info->fingerprint, object->so_seal_digest,
	    object->so_seal_digest_size) != 0))
		error = ESTALE;
	VOP_UNLOCK(vp);
	return (error);
}

static int
six_seal_consume_value(struct thread *td, struct six_handle_table *table,
    const struct six_handle *seal, struct six_seal_info *info,
    struct six_seal_consumption *consumption)
{
	struct six_object *object;
	int error;

	memset(consumption, 0, sizeof(*consumption));
	error = six_handle_consume(table, seal, SIX_RIGHT_SEAL_CONSUME,
	    SIX_OBJECT_SEAL, &consumption->ssc_seal);
	if (error != 0)
		return (error);
	object = consumption->ssc_seal.sch_object;
	error = six_grant_origins_enter(table, object->so_seal_source_grant,
	    &consumption->ssc_source_origins);
	if (error != 0)
		goto out;
	if (!six_seal_source_lock(object,
	    &consumption->ssc_source_authority)) {
		error = ECANCELED;
		goto out;
	}
	if (table->sht_principal_object->so_id !=
	    object->so_seal_principal_id ||
	    table->sht_domain_object->so_id != object->so_seal_domain_id ||
	    table->sht_domain_generation !=
	    object->so_seal_domain_generation ||
	    table->sht_policy_epoch != object->so_seal_policy_epoch) {
		error = ESTALE;
		goto out;
	}
	error = six_sealed_object_validate(td, object);
	if (error != 0)
		goto out;
	memset(info, 0, sizeof(*info));
	info->si_size = sizeof(*info);
	info->si_flags = SIX_SEAL_INFO_VERIEXEC;
	info->si_file_system = object->so_seal_file_system;
	info->si_file_id = object->so_seal_file_id;
	info->si_file_generation = object->so_seal_file_generation;
	info->si_file_size = object->so_seal_file_size;
	info->si_principal_id = object->so_seal_principal_id;
	info->si_domain_id = object->so_seal_domain_id;
	info->si_domain_generation = object->so_seal_domain_generation;
	info->si_policy_epoch = object->so_seal_policy_epoch;
	info->si_digest_size = object->so_seal_digest_size;
	strlcpy(info->si_digest_type, object->so_seal_digest_type,
	    sizeof(info->si_digest_type));
	/*
	 * The seal ABI exposes the digest algorithm as a canonical
	 * lowercase name; the mac_veriexec fingerprint module registers it
	 * uppercase (for example "SHA256").  Normalise only the exported
	 * copy so the internal re-validation against the live fingerprint
	 * type keeps comparing the verbatim veriexec name.
	 */
	{
		char *p;

		for (p = info->si_digest_type; *p != '\0'; p++) {
			if (*p >= 'A' && *p <= 'Z')
				*p += 'a' - 'A';
		}
	}
	memcpy(info->si_digest, object->so_seal_digest,
	    object->so_seal_digest_size);
out:
	if (error != 0)
		six_seal_consumption_release(consumption);
	return (error);
}

static int
six_file_from_seal_value(struct thread *td, struct six_handle_table *table,
    const struct six_handle *seal, uint64_t rights, struct six_handle *file)
{
	struct six_seal_consumption consumption;
	struct six_seal_info info;
	struct six_object *object;
	int error;

	if (rights == 0 ||
	    (rights & (SIX_RIGHT_FILE_READ | SIX_RIGHT_FILE_EXEC |
	    SIX_RIGHT_FILE_MAP | SIX_RIGHT_FILE_STAT)) == 0 ||
	    !six_rights_subset(rights, SIX_RIGHTS_FILE_SEALED))
		return (EINVAL);
	error = six_seal_consume_value(td, table, seal, &info, &consumption);
	if (error != 0)
		return (error);
	error = six_file_alloc_from_seal(td, table,
	    consumption.ssc_seal.sch_object, rights, &object);
	if (error == 0) {
		error = six_handle_install_object(table, object, rights, file);
		six_object_drop(object);
	}
	six_seal_consumption_release(&consumption);
	return (error);
}

static int
six_file_read_value(struct thread *td, struct six_handle_table *table,
    const struct six_handle *file, uint64_t offset, void *buffer,
    uint64_t length, uint64_t *actual)
{
	struct six_consumed_handle consumed;
	struct six_resource_guard resource_guard;
	struct six_authority *source_authority;
	struct six_origin_guards *source_origins;
	struct six_object *object;
	ssize_t resid;
	bool source_locked;
	int error;

	if (buffer == NULL || actual == NULL || length > SIX_FILE_IO_SIZE_MAX ||
	    offset > OFF_MAX || length > (uint64_t)OFF_MAX - offset)
		return (EINVAL);
	*actual = 0;
	error = six_handle_consume(table, file, SIX_RIGHT_FILE_READ, 0, &consumed);
	if (error != 0)
		return (error);
	object = consumed.sch_object;
	if (object->so_type != SIX_OBJECT_FILE &&
	    object->so_type != SIX_OBJECT_STATE) {
		error = ENOTTY;
		goto out;
	}
	if (length == 0) {
		six_handle_release(&consumed);
		return (0);
	}
	source_locked = false;
	source_origins = NULL;
	if (object->so_type == SIX_OBJECT_FILE) {
		error = six_grant_origins_enter(table, object->so_seal_source_grant,
		    &source_origins);
		if (error != 0)
			goto out_source;
		if (!six_seal_source_lock(object, &source_authority)) {
			error = ECANCELED;
			goto out_source;
		}
		source_locked = true;
		error = six_sealed_object_validate(td, object);
		if (error != 0)
			goto out_source;
	}
	error = six_resource_guard_enter(object->so_resource_tag,
	    object->so_resource_grant, td->td_ucred, SIX_RIGHT_FILE_READ,
	    &resource_guard);
	if (error != 0)
		goto out_source;
	resid = 0;
	error = vn_rdwr(UIO_READ, object->so_image_vp, buffer, (int)length,
	    (off_t)offset, UIO_USERSPACE, 0, td->td_ucred, NOCRED, &resid, td);
	if (error == 0)
		*actual = length - (uint64_t)resid;
	six_resource_guard_exit(&resource_guard);
out_source:
	if (source_locked)
		sx_sunlock(&source_authority->sa_lock);
	six_grant_origins_exit(source_origins);
out:
	six_handle_release(&consumed);
	return (error);
}

static int
six_file_write_value(struct thread *td, struct six_handle_table *table,
    const struct six_handle *state, uint64_t offset, const void *buffer,
    uint64_t length, uint64_t *actual)
{
	struct six_consumed_handle consumed;
	struct six_resource_guard resource_guard;
	struct six_object *object;
	ssize_t resid;
	int error;

	if (buffer == NULL || actual == NULL || length > SIX_FILE_IO_SIZE_MAX ||
	    offset > OFF_MAX || length > (uint64_t)OFF_MAX - offset)
		return (EINVAL);
	*actual = 0;
	error = six_handle_consume(table, state, SIX_RIGHT_FILE_WRITE,
	    SIX_OBJECT_STATE, &consumed);
	if (error != 0)
		return (error);
	if (length == 0) {
		six_handle_release(&consumed);
		return (0);
	}
	object = consumed.sch_object;
	if (object->so_state_record == NULL) {
		error = EAUTH;
		goto out;
	}
	sx_slock(&object->so_state_record->ssr_lock);
	if (object->so_state_record->ssr_phase != SIX_STATE_PHASE_ACTIVE) {
		error = EBUSY;
		goto out_state;
	}
	error = six_resource_guard_enter(object->so_resource_tag,
	    object->so_resource_grant, td->td_ucred, SIX_RIGHT_FILE_WRITE,
	    &resource_guard);
	if (error != 0)
		goto out_state;
	resid = 0;
	error = vn_rdwr(UIO_WRITE, object->so_image_vp,
	    __DECONST(void *, buffer), (int)length, (off_t)offset, UIO_USERSPACE,
	    0, td->td_ucred, NOCRED, &resid, td);
	if (error == 0)
		*actual = length - (uint64_t)resid;
	six_resource_guard_exit(&resource_guard);
out_state:
	sx_sunlock(&object->so_state_record->ssr_lock);
out:
	six_handle_release(&consumed);
	return (error);
}

static int
six_file_stat_value(struct thread *td, struct six_handle_table *table,
    const struct six_handle *file, struct six_file_info *info)
{
	struct six_consumed_handle consumed;
	struct six_resource_guard resource_guard;
	struct six_authority *source_authority;
	struct six_origin_guards *source_origins;
	struct six_object *object;
	struct vattr attr;
	bool source_locked;
	int error;

	error = six_handle_consume(table, file, SIX_RIGHT_FILE_STAT, 0, &consumed);
	if (error != 0)
		return (error);
	object = consumed.sch_object;
	if (object->so_type != SIX_OBJECT_FILE &&
	    object->so_type != SIX_OBJECT_STATE) {
		error = ENOTTY;
		goto out;
	}
	source_locked = false;
	source_origins = NULL;
	if (object->so_type == SIX_OBJECT_FILE) {
		error = six_grant_origins_enter(table, object->so_seal_source_grant,
		    &source_origins);
		if (error != 0)
			goto out_source;
		if (!six_seal_source_lock(object, &source_authority)) {
			error = ECANCELED;
			goto out_source;
		}
		source_locked = true;
		error = six_sealed_object_validate(td, object);
		if (error != 0)
			goto out_source;
	}
	error = six_resource_guard_enter(object->so_resource_tag,
	    object->so_resource_grant, td->td_ucred, SIX_RIGHT_FILE_STAT,
	    &resource_guard);
	if (error != 0)
		goto out_source;
	error = vn_lock(object->so_image_vp, LK_SHARED | LK_RETRY);
	if (error == 0) {
		error = VOP_GETATTR(object->so_image_vp, &attr, td->td_ucred);
		VOP_UNLOCK(object->so_image_vp);
	}
	if (error == 0) {
		memset(info, 0, sizeof(*info));
		info->sfi_size = sizeof(*info);
		info->sfi_flags = object->so_type == SIX_OBJECT_FILE ?
		    SIX_FILE_INFO_SEALED : SIX_FILE_INFO_STATE;
		info->sfi_file_size = attr.va_size;
		info->sfi_file_system = attr.va_fsid;
		info->sfi_file_id = attr.va_fileid;
		info->sfi_file_generation = attr.va_gen;
		info->sfi_class = object->so_type == SIX_OBJECT_FILE ?
		    SIX_FILE_CLASS_FILE : SIX_FILE_CLASS_STATE;
		info->sfi_policy_epoch = object->so_seal_policy_epoch;
	}
	six_resource_guard_exit(&resource_guard);
out_source:
	if (source_locked)
		sx_sunlock(&source_authority->sa_lock);
	six_grant_origins_exit(source_origins);
out:
	six_handle_release(&consumed);
	return (error);
}

static bool
six_endpoint_name_present(const struct six_endpoint_policy *endpoint)
{
	size_t i;

	for (i = 0; i < sizeof(endpoint->sep_name_hash); i++) {
		if (endpoint->sep_name_hash[i] != 0)
			return (true);
	}
	return (false);
}

static int
six_endpoint_policy_check(const struct six_endpoint_policy *endpoint,
    bool listener)
{
	bool named;

	if (endpoint == NULL || endpoint->sep_size != sizeof(*endpoint) ||
	    endpoint->sep_flags != 0 || endpoint->sep_reserved0 != 0 ||
	    endpoint->sep_reserved != 0 ||
	    (endpoint->sep_family != AF_INET &&
	    endpoint->sep_family != AF_INET6) || endpoint->sep_type == 0 ||
	    endpoint->sep_protocol == 0 || endpoint->sep_port == 0)
		return (EINVAL);
	if (listener) {
		if (endpoint->sep_direction != SIX_ENDPOINT_DIRECTION_INGRESS &&
		    endpoint->sep_direction != SIX_ENDPOINT_DIRECTION_BIDIRECTIONAL)
			return (EINVAL);
	} else if (endpoint->sep_direction != SIX_ENDPOINT_DIRECTION_INGRESS &&
	    endpoint->sep_direction != SIX_ENDPOINT_DIRECTION_EGRESS &&
	    endpoint->sep_direction != SIX_ENDPOINT_DIRECTION_BIDIRECTIONAL) {
		return (EINVAL);
	}
	named = six_endpoint_name_present(endpoint);
	if (named != (endpoint->sep_dns_epoch != 0))
		return (EINVAL);
	return (0);
}

static int
six_endpoint_socket_export(struct socket *so, uint32_t direction,
    struct six_endpoint_policy *endpoint)
{
	struct sockaddr_storage storage;
	struct sockaddr *sa;
	int error;

	if (so == NULL || so->so_proto == NULL ||
	    so->so_proto->pr_domain == NULL || endpoint == NULL)
		return (EINVAL);
	memset(&storage, 0, sizeof(storage));
	storage.ss_len = sizeof(storage);
	sa = (struct sockaddr *)&storage;
	error = sopeeraddr(so, sa);
	if (error != 0)
		return (error);
	memset(endpoint, 0, sizeof(*endpoint));
	endpoint->sep_size = sizeof(*endpoint);
	endpoint->sep_family = so->so_proto->pr_domain->dom_family;
	endpoint->sep_type = so->so_type;
	endpoint->sep_protocol = so->so_proto->pr_protocol;
	endpoint->sep_direction = direction;
	if (sa->sa_family == AF_INET) {
		struct sockaddr_in *sin;

		sin = (struct sockaddr_in *)sa;
		endpoint->sep_port = ntohs(sin->sin_port);
		memcpy(endpoint->sep_address, &sin->sin_addr,
		    sizeof(sin->sin_addr));
	} else if (sa->sa_family == AF_INET6) {
		struct sockaddr_in6 *sin6;

		sin6 = (struct sockaddr_in6 *)sa;
		endpoint->sep_port = ntohs(sin6->sin6_port);
		memcpy(endpoint->sep_address, &sin6->sin6_addr,
		    sizeof(sin6->sin6_addr));
	} else {
		return (EAFNOSUPPORT);
	}
	return (six_endpoint_policy_check(endpoint, false));
}

static int
six_endpoint_socket_check(struct socket *so,
    const struct six_endpoint_policy *endpoint, bool listener)
{
	struct sockaddr_storage storage;
	struct sockaddr *sa;
	uint16_t port;
	const void *address;
	size_t address_size;
	int error;

	error = six_endpoint_policy_check(endpoint, listener);
	if (error != 0 || so == NULL || so->so_proto == NULL ||
	    so->so_proto->pr_domain == NULL ||
	    so->so_proto->pr_domain->dom_family != endpoint->sep_family ||
	    so->so_type != endpoint->sep_type ||
	    so->so_proto->pr_protocol != endpoint->sep_protocol ||
	    (listener != SOLISTENING(so)))
		return (error != 0 ? error : EACCES);
	memset(&storage, 0, sizeof(storage));
	storage.ss_len = sizeof(storage);
	sa = (struct sockaddr *)&storage;
	error = listener ? sosockaddr(so, sa) : sopeeraddr(so, sa);
	if (error != 0 || sa->sa_family != endpoint->sep_family)
		return (error != 0 ? error : EACCES);
	if (sa->sa_family == AF_INET) {
		struct sockaddr_in *sin;

		sin = (struct sockaddr_in *)sa;
		port = ntohs(sin->sin_port);
		address = &sin->sin_addr;
		address_size = sizeof(sin->sin_addr);
	} else {
		struct sockaddr_in6 *sin6;

		sin6 = (struct sockaddr_in6 *)sa;
		port = ntohs(sin6->sin6_port);
		address = &sin6->sin6_addr;
		address_size = sizeof(sin6->sin6_addr);
	}
	if (port != endpoint->sep_port || memcmp(address,
	    endpoint->sep_address, address_size) != 0)
		return (EACCES);
	return (0);
}

static void
six_network_scope_hash(const struct six_endpoint_policy *endpoint,
    uint8_t scope[SIX_PORTAL_SCOPE_HASH_SIZE])
{
	static const uint8_t domain[] = "SIX network scope v1";
	SHA256_CTX context;
	uint8_t wire[80];

	memset(wire, 0, sizeof(wire));
	be32enc(wire + 0, endpoint->sep_family);
	be32enc(wire + 4, endpoint->sep_type);
	be32enc(wire + 8, endpoint->sep_protocol);
	be32enc(wire + 12, endpoint->sep_direction);
	be16enc(wire + 16, endpoint->sep_port);
	memcpy(wire + 18, endpoint->sep_address,
	    sizeof(endpoint->sep_address));
	memcpy(wire + 34, endpoint->sep_name_hash,
	    sizeof(endpoint->sep_name_hash));
	be64enc(wire + 66, endpoint->sep_dns_epoch);
	SHA256_Init(&context);
	SHA256_Update(&context, domain, sizeof(domain));
	SHA256_Update(&context, wire, sizeof(wire));
	SHA256_Final(scope, &context);
	explicit_bzero(&context, sizeof(context));
	explicit_bzero(wire, sizeof(wire));
}

static int
six_network_scope_value(struct file *fp, bool listener,
    struct six_network_scope_info *info)
{
	struct sockaddr_storage storage;
	struct sockaddr *sa;
	struct socket *so;
	int error;

	if (fp == NULL || info == NULL || fp->f_type != DTYPE_SOCKET ||
	    fp->f_data == NULL)
		return (EINVAL);
	so = fp->f_data;
	if (listener) {
		if (so->so_proto == NULL || so->so_proto->pr_domain == NULL)
			return (EINVAL);
		memset(&storage, 0, sizeof(storage));
		storage.ss_len = sizeof(storage);
		sa = (struct sockaddr *)&storage;
		error = sosockaddr(so, sa);
		if (error != 0)
			return (error);
		memset(&info->sns_endpoint, 0, sizeof(info->sns_endpoint));
		info->sns_endpoint.sep_size = sizeof(info->sns_endpoint);
		info->sns_endpoint.sep_family = so->so_proto->pr_domain->dom_family;
		info->sns_endpoint.sep_type = so->so_type;
		info->sns_endpoint.sep_protocol = so->so_proto->pr_protocol;
		info->sns_endpoint.sep_direction = SIX_ENDPOINT_DIRECTION_INGRESS;
		if (sa->sa_family == AF_INET) {
			struct sockaddr_in *sin;

			sin = (struct sockaddr_in *)sa;
			info->sns_endpoint.sep_port = ntohs(sin->sin_port);
			memcpy(info->sns_endpoint.sep_address, &sin->sin_addr,
			    sizeof(sin->sin_addr));
		} else if (sa->sa_family == AF_INET6) {
			struct sockaddr_in6 *sin6;

			sin6 = (struct sockaddr_in6 *)sa;
			info->sns_endpoint.sep_port = ntohs(sin6->sin6_port);
			memcpy(info->sns_endpoint.sep_address, &sin6->sin6_addr,
			    sizeof(sin6->sin6_addr));
		} else
			return (EAFNOSUPPORT);
		error = six_endpoint_socket_check(so, &info->sns_endpoint, true);
	} else {
		error = six_endpoint_socket_export(so,
		    SIX_ENDPOINT_DIRECTION_EGRESS, &info->sns_endpoint);
	}
	if (error != 0)
		return (error);
	memset(info, 0, offsetof(struct six_network_scope_info, sns_endpoint));
	info->sns_size = sizeof(*info);
	six_network_scope_hash(&info->sns_endpoint, info->sns_scope_hash);
	return (0);
}

static void
six_device_scope_hash(const struct six_resource_key *key, uint64_t instance,
    uint8_t scope[SIX_PORTAL_SCOPE_HASH_SIZE])
{
	static const uint8_t domain[] = "SIX device scope v1";
	SHA256_CTX context;
	uint8_t wire[32];

	memset(wire, 0, sizeof(wire));
	be32enc(wire + 0, key->srk_class);
	be32enc(wire + 4, (uint32_t)key->srk_scope);
	be64enc(wire + 8, instance);
	be64enc(wire + 16, key->srk_generation);
	be32enc(wire + 24, key->srk_flags);
	SHA256_Init(&context);
	SHA256_Update(&context, domain, sizeof(domain));
	SHA256_Update(&context, wire, sizeof(wire));
	SHA256_Final(scope, &context);
	explicit_bzero(&context, sizeof(context));
	explicit_bzero(wire, sizeof(wire));
}

static int
six_device_scope_value(struct file *fp, struct six_device_scope_info *info)
{
	struct six_device_backend *backend;
	struct six_resource_key key;
	struct six_resource_tag *tag;
	uint64_t instance;
	uint32_t device_class;
	int error;

	if (fp == NULL || info == NULL || fp->f_type != DTYPE_VNODE ||
	    fp->f_vnode == NULL || fp->f_vnode->v_type != VCHR)
		return (EINVAL);
	tag = NULL;
	backend = NULL;
	error = mac_six_vnode_resource_hold(fp->f_vnode, SIX_RESOURCE_DEVICE,
	    &tag);
	if (error != 0)
		error = mac_six_vnode_resource_hold(fp->f_vnode,
		    SIX_RESOURCE_DISPLAY, &tag);
	if (error != 0)
		return (error);
	error = six_resource_tag_key(tag, &key);
	if (error == 0)
		error = six_device_backend_hold(fp->f_vnode->v_rdev,
		    (uint32_t)key.srk_scope, &backend);
	if (error == 0)
		error = six_device_backend_identity(backend, &instance,
		    &device_class);
	if (error == 0 && device_class != key.srk_scope)
		error = EAUTH;
	if (error == 0) {
		memset(info, 0, sizeof(*info));
		info->sds_size = sizeof(*info);
		info->sds_class = device_class;
		six_device_scope_hash(&key, instance, info->sds_scope_hash);
	}
	if (backend != NULL)
		six_device_backend_drop(backend);
	six_resource_tag_drop(tag);
	return (error);
}

static int
six_network_object_alloc(struct six_handle_table *table,
    const struct ucred *cred, struct file *fp,
    const struct six_endpoint_policy *endpoint, bool listener, uint64_t rights,
    struct six_object **objectp)
{
	struct six_resource_key key;
	struct six_resource_grant *resource_grant;
	struct six_resource_tag *resource_tag;
	struct six_object *object;
	struct socket *so;
	uint64_t resource_rights;
	int error;

	*objectp = NULL;
	if (fp == NULL || fp->f_type != DTYPE_SOCKET || fp->f_data == NULL)
		return (ENOTSOCK);
	so = fp->f_data;
	error = six_endpoint_socket_check(so, endpoint, listener);
	if (error != 0)
		return (error);
	if (!fhold(fp))
		return (EBADF);
	memset(&key, 0, sizeof(key));
	key.srk_scope = table->sht_domain_object->so_id;
	key.srk_object = six_random_id();
	key.srk_generation = table->sht_domain_generation;
	key.srk_class = SIX_RESOURCE_NETWORK;
	key.srk_flags = SIX_RESOURCE_KEY_TEMPORARY |
	    SIX_RESOURCE_KEY_DIRECTIONAL;
	error = six_resource_tag_alloc_domain(&key, table->sht_domain_control,
	    table->sht_domain_generation, &resource_tag);
	if (error != 0) {
		fdrop(fp, curthread);
		return (error);
	}
	resource_rights = 0;
	if ((rights & SIX_RIGHT_NETWORK_RECEIVE) != 0)
		resource_rights |= MAC_SIX_RESOURCE_READ |
		    MAC_SIX_RESOURCE_DELIVER;
	if ((rights & SIX_RIGHT_NETWORK_SEND) != 0)
		resource_rights |= MAC_SIX_RESOURCE_WRITE;
	if ((rights & SIX_RIGHT_NETWORK_ACCEPT) != 0)
		resource_rights |= MAC_SIX_RESOURCE_ACCEPT;
	if ((rights & SIX_RIGHT_NETWORK_ENDPOINT) != 0)
		resource_rights |= MAC_SIX_RESOURCE_STAT;
	if (!listener)
		resource_rights |= MAC_SIX_RESOURCE_POLL;
	error = six_resource_grant_alloc_domain(resource_tag, NULL, cred,
	    resource_rights, table->sht_domain_control, &resource_grant);
	if (error != 0) {
		six_resource_tag_drop(resource_tag);
		fdrop(fp, curthread);
		return (error);
	}
	error = six_object_alloc_domain(table, &object);
	if (error != 0) {
		six_resource_grant_drop(resource_grant);
		six_resource_tag_drop(resource_tag);
		fdrop(fp, curthread);
		return (error);
	}
	object->so_generation = table->sht_domain_generation;
	object->so_type = listener ? SIX_OBJECT_LISTENER :
	    SIX_OBJECT_CONNECTION;
	object->so_resource_tag = resource_tag;
	object->so_resource_grant = resource_grant;
	object->so_network_file = fp;
	object->so_endpoint = *endpoint;
	mtx_init(&object->so_lock, "six network", NULL, MTX_DEF);
	*objectp = object;
	return (0);
}

static int
six_network_install(struct six_handle_table *table, const struct ucred *cred,
    struct file *fp, const struct six_endpoint_policy *endpoint,
    bool listener, uint64_t rights, struct six_handle *handle)
{
	struct six_object *object;
	int error;

	if (rights == 0 || !six_rights_subset(rights, listener ?
	    SIX_RIGHTS_LISTENER : SIX_RIGHTS_CONNECTION) ||
	    (listener && (rights & SIX_RIGHT_NETWORK_ACCEPT) == 0) ||
	    (!listener && (rights & (SIX_RIGHT_NETWORK_SEND |
	    SIX_RIGHT_NETWORK_RECEIVE)) == 0))
		return (EINVAL);
	error = six_network_object_alloc(table, cred, fp, endpoint, listener,
	    rights, &object);
	if (error != 0)
		return (error);
	error = six_handle_install_object(table, object, rights, handle);
	six_object_drop(object);
	return (error);
}

int
six_network_handle_import(struct proc *target, struct file *fp,
    const struct six_endpoint_policy *endpoint, bool listener,
    struct six_handle *handle)
{
	struct six_handle_table *table;
	struct socket *so;
	struct ucred *cred;
	int error;

	if (target == NULL || fp == NULL || endpoint == NULL || handle == NULL ||
	    fp->f_type != DTYPE_SOCKET || fp->f_data == NULL ||
	    six_endpoint_name_present(endpoint))
		return (EINVAL);
	error = six_handle_table_get(target, &table);
	if (error != 0)
		return (error);
	PROC_LOCK(target);
	cred = crhold(target->p_ucred);
	PROC_UNLOCK(target);
	so = fp->f_data;
	error = six_endpoint_socket_check(so, endpoint, listener);
	if (error == 0)
		error = mac_six_resource_label_import(so->so_label, cred,
		    SIX_RESOURCE_NETWORK);
	if (error == 0)
		error = six_network_install(table, cred, fp, endpoint, listener,
		    listener ? SIX_RIGHTS_LISTENER : SIX_RIGHTS_CONNECTION, handle);
	crfree(cred);
	six_handle_table_drop(table);
	return (error);
}

static int
six_connection_io_value(struct thread *td, struct six_handle_table *table,
    const struct six_handle *connection, void *buffer, uint64_t length,
    uint64_t *actual, bool send)
{
	struct six_consumed_handle consumed;
	struct six_resource_guard resource_guard;
	struct six_object *object;
	struct socket *so;
	struct iovec iov;
	struct uio uio;
	uint64_t handle_right, resource_right;
	int error;

	if (buffer == NULL || actual == NULL ||
	    length > SIX_NETWORK_IO_SIZE_MAX)
		return (EINVAL);
	*actual = 0;
	handle_right = send ? SIX_RIGHT_NETWORK_SEND :
	    SIX_RIGHT_NETWORK_RECEIVE;
	resource_right = send ? MAC_SIX_RESOURCE_WRITE :
	    MAC_SIX_RESOURCE_READ;
	error = six_handle_consume(table, connection, handle_right,
	    SIX_OBJECT_CONNECTION, &consumed);
	if (error != 0)
		return (error);
	object = consumed.sch_object;
	so = object->so_network_file->f_data;
	error = six_endpoint_socket_check(so, &object->so_endpoint, false);
	if (error != 0)
		goto out;
	error = six_resource_guard_enter(object->so_resource_tag,
	    object->so_resource_grant, td->td_ucred, resource_right,
	    &resource_guard);
	if (error != 0)
		goto out;
	iov.iov_base = buffer;
	iov.iov_len = length;
	memset(&uio, 0, sizeof(uio));
	uio.uio_iov = &iov;
	uio.uio_iovcnt = 1;
	uio.uio_resid = length;
	uio.uio_segflg = UIO_USERSPACE;
	uio.uio_rw = send ? UIO_WRITE : UIO_READ;
	uio.uio_td = td;
	error = send ? sosend(so, NULL, &uio, NULL, NULL, 0, td) :
	    soreceive(so, NULL, &uio, NULL, NULL, NULL);
	if (error == 0)
		*actual = length - uio.uio_resid;
	six_resource_guard_exit(&resource_guard);
out:
	six_handle_release(&consumed);
	return (error);
}

static int
six_handle_query_value(struct six_handle_table *table,
    const struct six_handle *handle, struct six_handle_info *info)
{
	struct six_consumed_handle consumed;
	int error;

	error = six_handle_consume(table, handle, SIX_RIGHT_QUERY, 0,
	    &consumed);
	if (error != 0)
		return (error);
	memset(info, 0, sizeof(*info));
	info->shi_size = sizeof(*info);
	info->shi_type = consumed.sch_object->so_type;
	info->shi_object_id = consumed.sch_object->so_id;
	info->shi_grant_id = consumed.sch_grant->sg_id;
	info->shi_rights = consumed.sch_rights;
	info->shi_grant_generation = consumed.sch_grant->sg_generation;
	six_handle_release(&consumed);
	return (0);
}

static int
six_handle_derive_value(struct six_handle_table *table,
    const struct six_handle *handle, uint64_t requested,
    struct six_handle *new_handle)
{
	struct mac_six_effect_guard effect_guard;
	struct six_handle_entry *entry;
	struct six_authority *authority;
	struct six_grant *child, *parent;
	struct six_origin_guards *origins;
	uint64_t rights;
	int error;

	if (requested == 0)
		return (EINVAL);
	error = mac_six_effect_guard_enter(table->sht_grant_set,
	    table->sht_domain_generation, table->sht_policy_epoch,
	    &effect_guard);
	if (error != 0)
		return (error);
	error = six_handle_pin(table, handle, &parent);
	if (error != 0) {
		mac_six_effect_guard_exit(&effect_guard);
		return (error);
	}
	if (parent->sg_depth >= SIX_GRANT_MAX_DEPTH) {
		six_grant_drop(parent);
		mac_six_effect_guard_exit(&effect_guard);
		return (ELOOP);
	}
	error = six_grant_origins_enter(table, parent, &origins);
	if (error != 0) {
		six_grant_drop(parent);
		mac_six_effect_guard_exit(&effect_guard);
		return (error);
	}
	child = six_grant_alloc_child(parent, requested);
	SIX_HANDLE_TEST_PAUSE(table, SIX_HANDLE_TEST_DERIVE_PINNED);
	authority = parent->sg_authority;
	sx_xlock(&authority->sa_lock);
	mtx_lock(&table->sht_lock);
	error = six_handle_validate_locked(table, handle, &entry);
	if (error == 0 && entry->she_grant != parent)
		error = ESTALE;
	if (error == 0) {
		rights = entry->she_rights & parent->sg_rights &
		    six_object_rights(authority->sa_object);
		if (!six_rights_subset(SIX_RIGHT_DERIVE, rights) ||
		    !six_rights_subset(requested, rights))
			error = ENOTCAPABLE;
		else if (!six_grant_lineage_live(parent))
			error = ECANCELED;
		else {
			error = six_handle_install_locked(table, child, requested,
			    new_handle);
			if (error == 0)
				SIX_HANDLE_TEST_PAUSE(table,
				    SIX_HANDLE_TEST_DERIVE_COMMIT);
		}
	}
	mtx_unlock(&table->sht_lock);
	if (error == 0)
		SIX_HANDLE_TEST_PAUSE(table,
		    SIX_HANDLE_TEST_DERIVE_INSTALLED);
	sx_xunlock(&authority->sa_lock);
	six_grant_origins_exit(origins);
	six_grant_drop(parent);
	if (error != 0)
		six_grant_drop(child);
	mac_six_effect_guard_exit(&effect_guard);
	return (error);
}

static int
six_handle_clone_to_table(struct six_handle_table *parent,
    const struct six_handle *handle, uint64_t requested,
    struct six_handle_table *child, struct six_handle *child_handle)
{
	struct six_handle_entry *entry;
	struct six_authority *authority;
	struct six_grant *child_grant, *parent_grant;
	struct six_origin_guards *origins;
	uint64_t rights;
	int error;

	error = six_handle_pin(parent, handle, &parent_grant);
	if (error != 0)
		return (error);
	if (parent_grant->sg_depth >= SIX_GRANT_MAX_DEPTH) {
		six_grant_drop(parent_grant);
		return (ELOOP);
	}
	error = six_grant_origins_enter(parent, parent_grant, &origins);
	if (error != 0) {
		six_grant_drop(parent_grant);
		return (error);
	}
	child_grant = six_grant_alloc_child(parent_grant, requested);
	authority = parent_grant->sg_authority;
	sx_xlock(&authority->sa_lock);
	mtx_lock(&parent->sht_lock);
	error = six_handle_validate_locked(parent, handle, &entry);
	if (error == 0 && entry->she_grant != parent_grant)
		error = ESTALE;
	if (error == 0) {
		rights = entry->she_rights & parent_grant->sg_rights &
		    six_object_rights(authority->sa_object);
		if (!six_rights_subset(requested, rights))
			error = ENOTCAPABLE;
		else if (!six_grant_lineage_live(parent_grant))
			error = ECANCELED;
	}
	if (error == 0) {
		mtx_lock(&child->sht_lock);
		error = six_handle_install_locked(child, child_grant, requested,
		    child_handle);
		mtx_unlock(&child->sht_lock);
	}
	mtx_unlock(&parent->sht_lock);
	sx_xunlock(&authority->sa_lock);
	six_grant_origins_exit(origins);
	six_grant_drop(parent_grant);
	if (error != 0)
		six_grant_drop(child_grant);
	return (error);
}

static int
six_handle_table_clone(struct six_handle_table *parent,
    const struct six_task_clone_desc *desc,
    struct six_handle_table **childp)
{
	struct six_handle_table *child;
	struct six_handle domain, image, principal;
	int error;

	*childp = NULL;
	if (parent->sht_domain_control == NULL)
		return (EAUTH);
	error = six_handle_table_alloc_domain(parent->sht_domain_control,
	    parent->sht_domain_generation, parent->sht_policy_epoch, &child);
	if (error != 0)
		return (error);
	child->sht_task_generation = 1;
	child->sht_authority_ceiling = SIX_RIGHT_TASK_REPLACE |
	    SIX_RIGHT_SXI_LAUNCH | SIX_RIGHT_THREAD_CREATE;
	child->sht_supervised_task = true;
	memcpy(child->sht_context, desc->stc_context,
	    sizeof(child->sht_context));

	mtx_lock(&parent->sht_lock);
	child->sht_flags = parent->sht_flags;
	child->sht_domain_generation = parent->sht_domain_generation;
	child->sht_policy_epoch = parent->sht_policy_epoch;
	child->sht_confinement_flags = parent->sht_confinement_flags &
	    ~MAC_SIX_CONTEXT_LAUNCH_ROOT;
	child->sht_personality = parent->sht_personality;
	child->sht_kernel_launch_root = false;
	child->sht_sxi_launch = parent->sht_sxi_launch;
	if (!child->sht_sxi_launch)
		child->sht_confinement_flags &=
		    ~MAC_SIX_CONTEXT_LAUNCH_SXI;
	child->sht_image_object = parent->sht_image_object;
	child->sht_principal_object = parent->sht_principal_object;
	child->sht_domain_object = parent->sht_domain_object;
	image = parent->sht_image;
	principal = parent->sht_principal;
	domain = parent->sht_domain;
	if (child->sht_image_object != NULL)
		six_object_hold(child->sht_image_object);
	if (child->sht_principal_object != NULL)
		six_object_hold(child->sht_principal_object);
	if (child->sht_domain_object != NULL)
		six_object_hold(child->sht_domain_object);
	mtx_unlock(&parent->sht_lock);
	if (child->sht_image_object == NULL ||
	    child->sht_principal_object == NULL ||
	    child->sht_domain_object == NULL) {
		error = ESTALE;
		goto fail;
	}

	/*
	 * Charge the domain task budget before the child exists.  The child
	 * table owns the charge, so every rollback below and every later exit
	 * releases it exactly once.  The child never receives a controller.
	 */
	error = six_domain_charge_acquire(child->sht_domain_control,
	    SIX_DOMAIN_CHARGE_TASK, 1, child->sht_domain_generation,
	    &child->sht_domain_charge);
	if (error != 0)
		goto fail;

	error = six_handle_clone_to_table(parent, &image,
	    SIX_RIGHTS_IMAGE_ALL, child, &child->sht_image);
	if (error == 0)
		error = six_handle_clone_to_table(parent,
		    &principal, SIX_RIGHTS_PRINCIPAL_SELF, child,
		    &child->sht_principal);
	if (error == 0)
		error = six_handle_clone_to_table(parent, &domain,
		    SIX_RIGHTS_DOMAIN_SELF, child, &child->sht_domain);
	if (error != 0)
		goto fail;
	*childp = child;
	return (0);

fail:
	six_handle_table_drop(child);
	return (error);
}

static int
six_handle_restrict_value(struct six_handle_table *table,
    const struct six_handle *handle, uint64_t requested)
{
	struct mac_six_effect_guard effect_guard;
	struct six_handle_entry *entry;
	struct six_authority *authority;
	struct six_grant *grant;
	struct six_origin_guards *origins;
	uint64_t rights;
	uint32_t new_procdesc_rights;
	bool drain_procdesc;
	int error;

	if (!six_rights_subset(requested,
	    SIX_RIGHTS_EVENT_ALL | SIX_RIGHTS_IMAGE_ALL |
	    SIX_RIGHTS_TASK_ALL | SIX_RIGHTS_POWER_ALL |
	    SIX_RIGHTS_SEAL_ALL |
	    SIX_RIGHTS_COMPAT_TICKET_ALL | SIX_RIGHTS_SXI_IMAGE |
	    SIX_RIGHTS_FILE_SEALED | SIX_RIGHTS_FILE_STATE |
	    SIX_RIGHTS_CONNECTION | SIX_RIGHTS_LISTENER |
	    SIX_RIGHTS_PORTAL_REQUEST | SIX_RIGHTS_PORTAL_RESPONSE |
	    SIX_RIGHTS_DEVICE | SIX_RIGHTS_CLOCK | SIX_RIGHTS_RANDOM |
	    SIX_RIGHTS_TIMER | SIX_RIGHTS_CHANNEL_SEND |
	    SIX_RIGHTS_CHANNEL_RECEIVE | SIX_RIGHTS_MEMORY |
	    SIX_RIGHTS_THREAD | SIX_RIGHTS_RESOLUTION))
		return (EINVAL);
	error = mac_six_effect_guard_enter(table->sht_grant_set,
	    table->sht_domain_generation, table->sht_policy_epoch,
	    &effect_guard);
	if (error != 0)
		return (error);
	error = six_handle_pin(table, handle, &grant);
	if (error != 0) {
		mac_six_effect_guard_exit(&effect_guard);
		return (error);
	}
	error = six_grant_origins_enter(table, grant, &origins);
	if (error != 0) {
		six_grant_drop(grant);
		mac_six_effect_guard_exit(&effect_guard);
		return (error);
	}
	authority = grant->sg_authority;
	drain_procdesc = false;
	SIX_HANDLE_TEST_XLOCK(table, &authority->sa_lock,
	    SIX_HANDLE_TEST_RESTRICT_XLOCK);
	mtx_lock(&table->sht_lock);
	error = six_handle_validate_locked(table, handle, &entry);
	if (error == 0 && entry->she_grant != grant)
		error = ESTALE;
	if (error == 0) {
		rights = entry->she_rights & grant->sg_rights &
		    six_object_rights(authority->sa_object);
		if (!six_rights_subset(requested, rights))
			error = ENOTCAPABLE;
		else if (!six_grant_lineage_live(grant))
			error = ECANCELED;
		else {
			if (grant->sg_procdesc_registered) {
				new_procdesc_rights =
				    six_task_procdesc_rights(requested);
				error = mac_six_procdesc_grant_update_begin(
				    grant->sg_procdesc_grant,
				    new_procdesc_rights);
				if (error == 0)
					drain_procdesc = true;
			}
			if (error == 0) {
				entry->she_rights = requested;
				six_wait_notify(table);
				SIX_HANDLE_TEST_PAUSE(table,
				    SIX_HANDLE_TEST_RESTRICT_COMMIT);
			}
		}
	}
	mtx_unlock(&table->sht_lock);
	sx_xunlock(&authority->sa_lock);
	if (drain_procdesc)
		mac_six_procdesc_grant_drain(grant->sg_procdesc_grant);
	six_grant_origins_exit(origins);
	six_grant_drop(grant);
	mac_six_effect_guard_exit(&effect_guard);
	return (error);
}

static int
six_handle_revoke_value(struct six_handle_table *table,
    const struct six_handle *handle)
{
	struct mac_six_effect_guard effect_guard;
	struct six_handle_entry *entry;
	struct six_authority *authority;
	struct six_grant *grant;
	struct six_origin_guards *origins;
	uint64_t rights;
	bool device_revoke, channel_revoke, resource_revoke;
	bool drain_procdesc_grant, drain_procdesc_tag;
	int error;

	error = mac_six_effect_guard_enter(table->sht_grant_set,
	    table->sht_domain_generation, table->sht_policy_epoch,
	    &effect_guard);
	if (error != 0)
		return (error);
	error = six_handle_pin(table, handle, &grant);
	if (error != 0) {
		mac_six_effect_guard_exit(&effect_guard);
		return (error);
	}
	error = six_grant_origins_enter(table, grant, &origins);
	if (error != 0) {
		six_grant_drop(grant);
		mac_six_effect_guard_exit(&effect_guard);
		return (error);
	}
	authority = grant->sg_authority;
	drain_procdesc_grant = false;
	drain_procdesc_tag = false;
	device_revoke = false;
	channel_revoke = false;
	resource_revoke = false;
	SIX_HANDLE_TEST_XLOCK(table, &authority->sa_lock,
	    SIX_HANDLE_TEST_REVOKE_XLOCK);
	mtx_lock(&table->sht_lock);
	error = six_handle_validate_locked(table, handle, &entry);
	if (error == 0 && entry->she_grant != grant)
		error = ESTALE;
	if (error == 0) {
		rights = entry->she_rights & grant->sg_rights &
		    six_object_rights(authority->sa_object);
		if (!six_rights_subset(SIX_RIGHT_REVOKE, rights))
			error = ENOTCAPABLE;
		else if (!six_grant_lineage_live(grant))
			error = ECANCELED;
		else
			device_revoke = grant->sg_parent == NULL &&
			    authority->sa_object->so_device_backend != NULL &&
			    authority->sa_object->so_device_dma;
	}
	if (error == 0) {
		grant->sg_revoked = true;
		grant->sg_generation++;
		channel_revoke = grant->sg_parent == NULL &&
		    authority->sa_object->so_channel != NULL;
		resource_revoke = grant->sg_parent == NULL &&
		    (authority->sa_object->so_type == SIX_OBJECT_MEMORY ||
		    authority->sa_object->so_device_backend != NULL);
		six_wait_notify(authority);
		if (grant->sg_procdesc_registered) {
			mac_six_procdesc_grant_revoke_begin(
			    grant->sg_procdesc_grant);
			grant->sg_procdesc_registered = false;
			drain_procdesc_grant = true;
		}
		if (grant->sg_procdesc_root) {
			mac_six_procdesc_tag_revoke_begin(
			    grant->sg_procdesc_tag);
			drain_procdesc_tag = true;
		}
		SIX_HANDLE_TEST_PAUSE(table, SIX_HANDLE_TEST_REVOKE_COMMIT);
	}
	mtx_unlock(&table->sht_lock);
	sx_xunlock(&authority->sa_lock);
	if (channel_revoke)
		six_channel_revoke(authority->sa_object->so_channel);
	if (resource_revoke)
		six_resource_grant_retire(
		    authority->sa_object->so_resource_grant);
	if (resource_revoke)
		six_device_binding_revoke(authority->sa_object->so_device_binding);
	if (device_revoke) {
		error = six_device_backend_revoke(
		    authority->sa_object->so_device_backend,
		    authority->sa_object->so_device_domain,
		    authority->sa_object->so_generation,
		    authority->sa_object->so_device_context);
		/* A stale context was already retired; never touch its successor. */
		if (error == ESTALE)
			error = 0;
	}
	if (resource_revoke && error == 0)
		six_resource_grant_revoke_drain(
		    authority->sa_object->so_resource_grant);
	if (drain_procdesc_tag)
		mac_six_procdesc_tag_revoke_drain(grant->sg_procdesc_tag);
	else if (drain_procdesc_grant)
		mac_six_procdesc_grant_drain(grant->sg_procdesc_grant);
	six_grant_origins_exit(origins);
	six_grant_drop(grant);
	mac_six_effect_guard_exit(&effect_guard);
	return (error);
}

static int
six_event_signal_value(struct six_handle_table *table,
    const struct six_handle *handle, uint64_t value)
{
	struct six_consumed_handle consumed;
	int error;

	if (value == 0)
		return (EINVAL);
	error = six_handle_consume(table, handle, SIX_RIGHT_EVENT_SIGNAL,
	    SIX_OBJECT_EVENT, &consumed);
	if (error != 0)
		return (error);
	mtx_lock(&consumed.sch_object->so_lock);
	if (UINT64_MAX - consumed.sch_object->so_event_value < value)
		error = EOVERFLOW;
	else {
		consumed.sch_object->so_event_value += value;
		six_wait_notify(consumed.sch_object);
		SIX_HANDLE_TEST_PAUSE(table, SIX_HANDLE_TEST_EVENT_EFFECT);
	}
	mtx_unlock(&consumed.sch_object->so_lock);
	six_handle_release(&consumed);
	return (error);
}

static int
six_event_take_value(struct six_handle_table *table,
    const struct six_handle *handle, uint64_t value)
{
	struct six_consumed_handle consumed;
	int error;

	if (value == 0)
		return (EINVAL);
	error = six_handle_consume(table, handle, SIX_RIGHT_EVENT_WAIT,
	    SIX_OBJECT_EVENT, &consumed);
	if (error != 0)
		return (error);
	mtx_lock(&consumed.sch_object->so_lock);
	if (consumed.sch_object->so_event_value < value)
		error = EAGAIN;
	else
		consumed.sch_object->so_event_value -= value;
	mtx_unlock(&consumed.sch_object->so_lock);
	six_handle_release(&consumed);
	return (error);
}

static void
six_task_query_value(struct six_handle_table *table,
    struct six_task_info *info)
{

	memset(info, 0, sizeof(*info));
	mtx_lock(&table->sht_lock);
	info->sti_size = sizeof(*info);
	info->sti_flags = table->sht_flags;
	info->sti_generation = table->sht_task_generation;
	info->sti_image = table->sht_image;
	memcpy(info->sti_context, table->sht_context,
	    sizeof(info->sti_context));
	info->sti_principal = table->sht_principal;
	info->sti_domain = table->sht_domain;
	info->sti_power = table->sht_power;
	mtx_unlock(&table->sht_lock);
}

int
sys_six_task_query(struct thread *td, struct six_task_query_args *uap)
{
	struct six_handle_table *table;
	struct six_task_info info;
	int error;

	if (uap->size != sizeof(info))
		return (EINVAL);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	six_task_query_value(table, &info);
	error = copyout(&info, uap->info, sizeof(info));
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_domain_query(struct thread *td, struct six_domain_query_args *uap)
{
	struct six_handle_table *table;
	struct six_domain_status status;
	struct six_domain_info info;
	int error;

	CTASSERT(sizeof(info) == SIX_DOMAIN_INFO_SIZE);
	CTASSERT(SIX_DOMAIN_CHARGE_TASK == SIX_DOMAIN_RESOURCE_TASK);
	CTASSERT(SIX_DOMAIN_CHARGE_MEMORY == SIX_DOMAIN_RESOURCE_MEMORY);
	CTASSERT(SIX_DOMAIN_CHARGE_HANDLE == SIX_DOMAIN_RESOURCE_HANDLE);
	CTASSERT(SIX_DOMAIN_CHARGE_IPC == SIX_DOMAIN_RESOURCE_IPC);
	CTASSERT(SIX_DOMAIN_CHARGE_REQUEST == SIX_DOMAIN_RESOURCE_REQUEST);
	CTASSERT(SIX_DOMAIN_CHARGE_COUNT == SIX_DOMAIN_RESOURCE_COUNT);
	CTASSERT(SIX_DOMAIN_ACTIVE == SIX_DOMAIN_INFO_ACTIVE);
	CTASSERT(SIX_DOMAIN_REVOKING == SIX_DOMAIN_INFO_REVOKING);
	CTASSERT(SIX_DOMAIN_DEAD == SIX_DOMAIN_INFO_DEAD);
	if (uap->size != sizeof(info))
		return (EINVAL);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	if (table->sht_domain_control == NULL) {
		error = ENOTCAPABLE;
		goto out;
	}
	six_domain_snapshot(table->sht_domain_control, &status);
	memset(&info, 0, sizeof(info));
	info.sdi_size = sizeof(info);
	info.sdi_state = status.sds_state;
	info.sdi_id = status.sds_id;
	info.sdi_generation = status.sds_generation;
	info.sdi_policy_epoch = status.sds_policy_epoch;
	memcpy(info.sdi_used, status.sds_used, sizeof(info.sdi_used));
	memcpy(info.sdi_limit, status.sds_limit, sizeof(info.sdi_limit));
	error = copyout(&info, uap->info, sizeof(info));
out:
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_domain_budget(struct thread *td, struct six_domain_budget_args *uap)
{
	struct mac_six_effect_guard guard;
	struct six_handle_table *table;
	int error;

	if (uap->resource >= SIX_DOMAIN_RESOURCE_COUNT)
		return (EINVAL);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	if (!table->sht_kernel_launch_root ||
	    !table->sht_domain_controller_held) {
		error = ENOTCAPABLE;
		goto out;
	}
	error = mac_six_effect_guard_enter(table->sht_grant_set,
	    table->sht_domain_generation, table->sht_policy_epoch, &guard);
	if (error != 0)
		goto out;
	error = six_domain_set_limit(&table->sht_domain_controller,
	    (enum six_domain_charge_class)uap->resource, uap->limit);
	mac_six_effect_guard_exit(&guard);
out:
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_antirollback_commit(struct thread *td,
    struct six_antirollback_commit_args *uap)
{
	struct six_antirollback_commit_desc desc;
	struct six_domain_charge *memory, *request;
	struct six_domain_effect effect;
	struct six_handle_table *table;
	struct mac_six_effect_guard guard;
	void *authentication;
	int error;

	CTASSERT(sizeof(desc) == SIX_ANTIROLLBACK_COMMIT_DESC_SIZE);
	if (uap->size != sizeof(desc))
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	if (error != 0)
		return (error);
	if (desc.sac_size != sizeof(desc) || desc.sac_flags != 0 ||
	    desc.sac_reserved != 0 || desc.sac_sequence == 0 ||
	    desc.sac_authentication_size > SIX_ANTIROLLBACK_AUTH_SIZE_MAX ||
	    ((desc.sac_authentication == 0) !=
	    (desc.sac_authentication_size == 0)))
		return (EINVAL);
	if (!six_root_anchor_configured() ||
	    desc.sac_sequence != six_root_anchor.sra_sequence)
		return (ENOTCAPABLE);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	memory = NULL;
	request = NULL;
	authentication = NULL;
	memset(&guard, 0, sizeof(guard));
	memset(&effect, 0, sizeof(effect));
	error = six_compat_issuer_check(table);
	if (error != 0 || !table->sht_domain_controller_held) {
		if (error == 0)
			error = ENOTCAPABLE;
		goto out;
	}
	error = six_domain_controller_check(&table->sht_domain_controller,
	    SIX_DOMAIN_RIGHT_CREATE);
	if (error != 0)
		goto out;
	error = mac_six_effect_guard_enter(table->sht_grant_set,
	    table->sht_domain_generation, table->sht_policy_epoch, &guard);
	if (error != 0)
		goto out;
	error = six_domain_effect_enter(table->sht_domain_control,
	    table->sht_domain_generation, table->sht_policy_epoch, &effect);
	if (error != 0)
		goto out;
	error = six_domain_charge_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_REQUEST, 1, table->sht_domain_generation,
	    &request);
	if (error != 0)
		goto out;
	if (desc.sac_authentication_size != 0) {
		error = six_domain_charge_acquire(table->sht_domain_control,
		    SIX_DOMAIN_CHARGE_MEMORY, desc.sac_authentication_size,
		    table->sht_domain_generation, &memory);
		if (error != 0)
			goto out;
		authentication = malloc(desc.sac_authentication_size,
		    M_SIX_HANDLE, M_WAITOK);
		error = copyin((const void *)(uintptr_t)desc.sac_authentication,
		    authentication, desc.sac_authentication_size);
		if (error != 0)
			goto out;
	}
	error = six_antirollback_raise(desc.sac_sequence, authentication,
	    desc.sac_authentication_size);
out:
	if (authentication != NULL) {
		explicit_bzero(authentication, desc.sac_authentication_size);
		free(authentication, M_SIX_HANDLE);
	}
	six_domain_charge_release(memory);
	six_domain_charge_release(request);
	six_domain_effect_exit(&effect);
	mac_six_effect_guard_exit(&guard);
	six_handle_table_drop(table);
	return (error);
}

static int six_launch_domain_get(struct six_handle_table *,
    const struct six_domain_token *, struct six_launch_domain **);

static int
six_memory_protection(uint32_t protection, uint64_t *rightsp,
    vm_prot_t *protp)
{
	uint64_t rights;
	vm_prot_t prot;

	if ((protection & ~SIX_MEMORY_PROT_ALL) != 0)
		return (EINVAL);
	if ((protection & (SIX_MEMORY_PROT_WRITE | SIX_MEMORY_PROT_EXEC)) ==
	    (SIX_MEMORY_PROT_WRITE | SIX_MEMORY_PROT_EXEC))
		return (EACCES);
	rights = SIX_RIGHT_MEMORY_MAP;
	prot = VM_PROT_NONE;
	if ((protection & SIX_MEMORY_PROT_READ) != 0) {
		rights |= SIX_RIGHT_MEMORY_READ;
		prot |= VM_PROT_READ;
	}
	if ((protection & SIX_MEMORY_PROT_WRITE) != 0) {
		rights |= SIX_RIGHT_MEMORY_WRITE;
		prot |= VM_PROT_WRITE;
	}
	if ((protection & SIX_MEMORY_PROT_EXEC) != 0) {
		rights |= SIX_RIGHT_MEMORY_EXEC;
		prot |= VM_PROT_EXECUTE;
	}
	*rightsp = rights;
	*protp = prot;
	return (0);
}

static int
six_memory_object_alloc(struct thread *td, struct six_handle_table *table,
    const struct six_memory_create_desc *desc, struct six_object **objectp,
    struct six_domain_charge **handle_chargep,
    struct six_domain_charge **memory_chargep)
{
	struct six_resource_key key;
	struct six_resource_grant *resource_grant;
	struct six_resource_tag *resource_tag;
	struct six_domain_charge *handle_charge, *memory_charge;
	struct six_object *object;
	vm_object_t memory_object;
	uint64_t length;
	uint32_t mts_flags;
	int error;

	*objectp = NULL;
	*handle_chargep = NULL;
	*memory_chargep = NULL;
	if (desc->smc_size != sizeof(*desc) || desc->smc_reserved != 0 ||
	    (desc->smc_flags & ~SIX_MEMORY_CREATE_NONTIER) != 0 ||
	    desc->smc_length == 0 || desc->smc_length > OFF_MAX ||
	    desc->smc_length > UINT64_MAX - PAGE_MASK || desc->smc_rights == 0 ||
	    !six_rights_subset(desc->smc_rights, SIX_RIGHTS_MEMORY))
		return (EINVAL);
	length = round_page(desc->smc_length);
	if (length == 0 || length > OFF_MAX)
		return (EINVAL);
	error = six_domain_charge_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_HANDLE, 1, table->sht_domain_generation,
	    &handle_charge);
	if (error != 0)
		return (error);
	error = six_domain_charge_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*object) +
	    sizeof(struct six_grant) + sizeof(struct six_authority),
	    table->sht_domain_generation, &memory_charge);
	if (error != 0) {
		six_domain_charge_release(handle_charge);
		return (error);
	}
	mts_flags = (desc->smc_flags & SIX_MEMORY_CREATE_NONTIER) != 0 ?
	    SIX_MTS_SOFTC_NONTIER : 0;
	memory_object = six_mts_object_alloc_domain(length,
	    table->sht_domain_control, table->sht_domain_generation, mts_flags,
	    td->td_ucred);
	if (memory_object == NULL) {
		error = ENOMEM;
		goto fail_charge;
	}
	object = malloc(sizeof(*object), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	refcount_init(&object->so_refs, 1);
	object->so_id = six_random_id();
	object->so_generation = table->sht_domain_generation;
	object->so_type = SIX_OBJECT_MEMORY;
	object->so_memory_object = memory_object;
	object->so_memory_size = length;
	object->so_memory_flags = desc->smc_flags;
	mtx_init(&object->so_lock, "six memory", NULL, MTX_DEF);
	memset(&key, 0, sizeof(key));
	key.srk_scope = table->sht_domain_object->so_id;
	key.srk_object = object->so_id;
	key.srk_generation = object->so_generation;
	key.srk_class = SIX_RESOURCE_MEMORY;
	key.srk_flags = SIX_RESOURCE_KEY_TEMPORARY;
	error = six_resource_tag_alloc_domain(&key, table->sht_domain_control,
	    table->sht_domain_generation, &resource_tag);
	if (error != 0)
		goto fail_object;
	error = six_resource_grant_alloc_domain(resource_tag, NULL, td->td_ucred,
	    desc->smc_rights, table->sht_domain_control, &resource_grant);
	if (error != 0) {
		six_resource_tag_drop(resource_tag);
		goto fail_object;
	}
	object->so_resource_tag = resource_tag;
	object->so_resource_grant = resource_grant;
	*objectp = object;
	*handle_chargep = handle_charge;
	*memory_chargep = memory_charge;
	return (0);

fail_object:
	six_object_drop(object);
fail_charge:
	six_domain_charge_release(handle_charge);
	six_domain_charge_release(memory_charge);
	return (error);
}

int
sys_six_memory_create(struct thread *td, struct six_memory_create_args *uap)
{
	struct six_memory_create_desc desc;
	struct six_domain_effect effect;
	struct mac_six_effect_guard guard;
	struct six_domain_charge *handle_charge, *memory_charge;
	struct six_handle_table *table;
	struct six_object *object;
	struct six_grant *grant;
	struct six_handle handle;
	int error;

	CTASSERT(sizeof(desc) == SIX_MEMORY_CREATE_DESC_SIZE);
	if (uap->size != sizeof(desc))
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	memset(&guard, 0, sizeof(guard));
	memset(&effect, 0, sizeof(effect));
	error = mac_six_effect_guard_enter(table->sht_grant_set,
	    table->sht_domain_generation, table->sht_policy_epoch, &guard);
	if (error != 0)
		goto out;
	error = six_domain_effect_enter(table->sht_domain_control,
	    table->sht_domain_generation, table->sht_policy_epoch, &effect);
	if (error != 0)
		goto out;
	error = six_memory_object_alloc(td, table, &desc, &object,
	    &handle_charge, &memory_charge);
	if (error != 0)
		goto out;
	grant = six_grant_alloc_root(object, desc.smc_rights);
	grant->sg_handle_charge = handle_charge;
	grant->sg_memory_charge = memory_charge;
	mtx_lock(&table->sht_lock);
	error = six_handle_install_locked(table, grant, desc.smc_rights, &handle);
	mtx_unlock(&table->sht_lock);
	if (error != 0)
		six_grant_drop(grant);
	else {
		error = copyout(&handle, uap->memory, sizeof(handle));
		if (error != 0)
			(void)six_handle_close_value(table, &handle);
	}
out:
	six_domain_effect_exit(&effect);
	mac_six_effect_guard_exit(&guard);
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_memory_map(struct thread *td, struct six_memory_map_args *uap)
{
	struct six_memory_map_desc desc;
	struct six_consumed_handle memory;
	struct six_resource_guard resource_guard;
	struct six_handle_table *table;
	vm_offset_t address;
	vm_prot_t maxprot, prot;
	uint64_t required;
	int error;

	CTASSERT(sizeof(desc) == SIX_MEMORY_MAP_DESC_SIZE);
	if (uap->size != sizeof(desc))
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	if (error != 0)
		return (error);
	if (desc.smm_size != sizeof(desc) || desc.smm_flags != 0 ||
	    desc.smm_reserved != 0 || desc.smm_length == 0 ||
	    (desc.smm_offset & PAGE_MASK) != 0 ||
	    (desc.smm_length & PAGE_MASK) != 0 ||
	    (desc.smm_hint & PAGE_MASK) != 0 ||
	    desc.smm_offset > UINT64_MAX - desc.smm_length)
		return (EINVAL);
	error = six_memory_protection(desc.smm_protection, &required, &prot);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_handle_consume(table, &desc.smm_memory, required,
	    SIX_OBJECT_MEMORY, &memory);
	if (error != 0)
		goto out_table;
	if (desc.smm_offset + desc.smm_length >
	    memory.sch_object->so_memory_size) {
		error = EINVAL;
		goto out_memory;
	}
	maxprot = VM_PROT_NONE;
	if ((memory.sch_rights & SIX_RIGHT_MEMORY_READ) != 0)
		maxprot |= VM_PROT_READ;
	if ((memory.sch_rights & SIX_RIGHT_MEMORY_WRITE) != 0)
		maxprot |= VM_PROT_WRITE;
	if ((memory.sch_rights & SIX_RIGHT_MEMORY_EXEC) != 0)
		maxprot |= VM_PROT_EXECUTE;
	error = six_resource_guard_enter(memory.sch_object->so_resource_tag,
	    memory.sch_object->so_resource_grant, td->td_ucred, required,
	    &resource_guard);
	if (error != 0)
		goto out_memory;
	address = desc.smm_hint;
	vm_object_reference(memory.sch_object->so_memory_object);
	error = vm_mmap_object_six(&td->td_proc->p_vmspace->vm_map, &address,
	    desc.smm_length, prot, maxprot, MAP_SHARED,
	    memory.sch_object->so_memory_object, desc.smm_offset, FALSE, td,
	    memory.sch_object->so_resource_grant);
	if (error != 0)
		vm_object_deallocate(memory.sch_object->so_memory_object);
	else {
		error = copyout(&address, uap->address, sizeof(address));
		if (error != 0)
			(void)vm_map_remove_six(&td->td_proc->p_vmspace->vm_map,
			    address, address + desc.smm_length,
			    memory.sch_object->so_resource_grant);
	}
	six_resource_guard_exit(&resource_guard);
out_memory:
	six_handle_release(&memory);
out_table:
	six_handle_table_drop(table);
	return (error);
}

static int
six_memory_range(struct thread *td, const struct six_memory_range_desc *desc,
    bool protect)
{
	struct six_consumed_handle memory;
	struct six_resource_guard resource_guard;
	struct six_handle_table *table;
	vm_prot_t prot;
	uint64_t required;
	int error, rv;

	if (desc->smr_size != sizeof(*desc) || desc->smr_flags != 0 ||
	    desc->smr_reserved != 0 || desc->smr_length == 0 ||
	    (desc->smr_address & PAGE_MASK) != 0 ||
	    (desc->smr_length & PAGE_MASK) != 0 ||
	    desc->smr_address > UINT64_MAX - desc->smr_length ||
	    (!protect && desc->smr_protection != 0))
		return (EINVAL);
	if (protect) {
		error = six_memory_protection(desc->smr_protection, &required,
		    &prot);
		required |= SIX_RIGHT_MEMORY_PROTECT;
	} else {
		error = 0;
		required = SIX_RIGHT_MEMORY_MAP;
		prot = VM_PROT_NONE;
	}
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	if (desc->smr_address <
	    vm_map_min(&td->td_proc->p_vmspace->vm_map) ||
	    desc->smr_address + desc->smr_length >
	    vm_map_max(&td->td_proc->p_vmspace->vm_map)) {
		error = EINVAL;
		goto out_table;
	}
	error = six_handle_consume(table, &desc->smr_memory, required,
	    SIX_OBJECT_MEMORY, &memory);
	if (error != 0)
		goto out_table;
	error = six_resource_guard_enter(memory.sch_object->so_resource_tag,
	    memory.sch_object->so_resource_grant, td->td_ucred, required,
	    &resource_guard);
	if (error != 0)
		goto out_memory;
	if (protect)
		rv = vm_map_protect_six(&td->td_proc->p_vmspace->vm_map,
		    desc->smr_address, desc->smr_address + desc->smr_length,
		    prot, VM_PROT_NONE, VM_MAP_PROTECT_SET_PROT,
		    memory.sch_object->so_resource_grant);
	else
		rv = vm_map_remove_six(&td->td_proc->p_vmspace->vm_map,
		    desc->smr_address, desc->smr_address + desc->smr_length,
		    memory.sch_object->so_resource_grant);
	error = vm_mmap_to_errno(rv);
	six_resource_guard_exit(&resource_guard);
out_memory:
	six_handle_release(&memory);
out_table:
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_memory_protect(struct thread *td, struct six_memory_protect_args *uap)
{
	struct six_memory_range_desc desc;
	int error;

	CTASSERT(sizeof(desc) == SIX_MEMORY_RANGE_DESC_SIZE);
	if (uap->size != sizeof(desc))
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	return (error == 0 ? six_memory_range(td, &desc, true) : error);
}

int
sys_six_memory_unmap(struct thread *td, struct six_memory_unmap_args *uap)
{
	struct six_memory_range_desc desc;
	int error;

	CTASSERT(sizeof(desc) == SIX_MEMORY_RANGE_DESC_SIZE);
	if (uap->size != sizeof(desc))
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	return (error == 0 ? six_memory_range(td, &desc, false) : error);
}

struct six_thread_start {
	struct six_thread_state *sts_state;
	uint64_t	sts_entry;
	uint64_t	sts_argument;
	uint64_t	sts_stack_address;
	uint64_t	sts_stack_length;
	uint64_t	sts_tcb_address;
};

static int
six_thread_entry_check(struct vm_map *map, uint64_t entry)
{
	bool executable;

	if (entry < vm_map_min(map) || entry >= vm_map_max(map))
		return (EINVAL);
	vm_map_lock_read(map);
	executable = vm_map_check_protection(map, entry, entry + 1,
	    VM_PROT_EXECUTE);
	vm_map_unlock_read(map);
	return (executable ? 0 : EACCES);
}

static int
six_thread_memory_check(struct thread *td, struct six_handle_table *table,
    const struct six_handle *handle, uint64_t address, uint64_t length,
    uint64_t rights, vm_prot_t required, bool nontier)
{
	struct six_consumed_handle memory;
	struct six_object *object;
	int error;

	error = six_handle_consume(table, handle, rights, SIX_OBJECT_MEMORY,
	    &memory);
	if (error != 0)
		return (error);
	object = memory.sch_object;
	if (nontier &&
	    (object->so_memory_flags & SIX_MEMORY_CREATE_NONTIER) == 0)
		error = ENOTCAPABLE;
	else
		error = vm_mmap_to_errno(vm_map_six_range_check(
		    &td->td_proc->p_vmspace->vm_map, address, address + length,
		    object->so_resource_grant, required, VM_PROT_EXECUTE));
	six_handle_release(&memory);
	return (error);
}

static int
six_thread_initialize(struct thread *td, void *arg)
{
	struct six_thread_start *start;
	stack_t stack;
	int error;

	start = arg;
	memset(&stack, 0, sizeof(stack));
	stack.ss_sp = (void *)(uintptr_t)start->sts_stack_address;
	stack.ss_size = start->sts_stack_length;
	error = cpu_set_upcall(td,
	    (void (*)(void *))(uintptr_t)start->sts_entry,
	    (void *)(uintptr_t)start->sts_argument, &stack);
	if (error != 0)
		return (error);
	error = cpu_set_user_tls(td,
	    (void *)(uintptr_t)start->sts_tcb_address, 0);
	if (error != 0)
		return (error);
	six_thread_state_hold(start->sts_state);
	td->td_six_thread = start->sts_state;
	mtx_lock(&start->sts_state->sts_lock);
	start->sts_state->sts_id = td->td_tid;
	mtx_unlock(&start->sts_state->sts_lock);
	return (0);
}

int
sys_six_thread_create(struct thread *td, struct six_thread_create_args *uap)
{
	struct six_thread_create_desc desc;
	struct six_thread_start start;
	struct six_domain_effect effect;
	struct mac_six_effect_guard guard;
	struct six_domain_charge *handle_charge, *memory_charge, *task_charge;
	struct six_handle_table *table;
	struct six_thread_state *state;
	struct six_object *object;
	struct six_grant *grant;
	struct six_handle handle;
	uint64_t authority, stack_end, tcb_end;
	int error;

	CTASSERT(sizeof(desc) == SIX_THREAD_CREATE_DESC_SIZE);
	if (uap->size != sizeof(desc))
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	if (error != 0)
		return (error);
	if (desc.stc_size != sizeof(desc) || desc.stc_flags != 0 ||
	    desc.stc_reserved != 0 || desc.stc_entry == 0 ||
	    desc.stc_stack_length == 0 ||
	    (desc.stc_stack_address & PAGE_MASK) != 0 ||
	    (desc.stc_stack_length & PAGE_MASK) != 0 ||
	    desc.stc_stack_address > UINT64_MAX - desc.stc_stack_length ||
	    desc.stc_tcb_length != PAGE_SIZE ||
	    (desc.stc_tcb_address & PAGE_MASK) != 0 ||
	    desc.stc_tcb_address > UINT64_MAX - desc.stc_tcb_length)
		return (EINVAL);
	stack_end = desc.stc_stack_address + desc.stc_stack_length;
	tcb_end = desc.stc_tcb_address + desc.stc_tcb_length;
	if (desc.stc_stack_address < tcb_end && desc.stc_tcb_address < stack_end)
		return (EINVAL);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	mtx_lock(&table->sht_lock);
	authority = table->sht_authority_ceiling;
	mtx_unlock(&table->sht_lock);
	if ((authority & SIX_RIGHT_THREAD_CREATE) == 0) {
		error = ENOTCAPABLE;
		goto out_table;
	}
	memset(&guard, 0, sizeof(guard));
	memset(&effect, 0, sizeof(effect));
	error = mac_six_effect_guard_enter(table->sht_grant_set,
	    table->sht_domain_generation, table->sht_policy_epoch, &guard);
	if (error != 0)
		goto out_table;
	error = six_domain_effect_enter(table->sht_domain_control,
	    table->sht_domain_generation, table->sht_policy_epoch, &effect);
	if (error != 0)
		goto out_effect;
	error = six_thread_entry_check(&td->td_proc->p_vmspace->vm_map,
	    desc.stc_entry);
	if (error != 0)
		goto out_effect;
	error = six_thread_memory_check(td, table, &desc.stc_stack,
	    desc.stc_stack_address, desc.stc_stack_length,
	    SIX_RIGHT_MEMORY_MAP | SIX_RIGHT_MEMORY_WRITE, VM_PROT_WRITE, false);
	if (error != 0)
		goto out_effect;
	error = six_thread_memory_check(td, table, &desc.stc_tcb,
	    desc.stc_tcb_address, desc.stc_tcb_length,
	    SIX_RIGHT_MEMORY_MAP | SIX_RIGHT_MEMORY_READ |
	    SIX_RIGHT_MEMORY_WRITE, VM_PROT_READ | VM_PROT_WRITE, true);
	if (error != 0)
		goto out_effect;
	task_charge = NULL;
	handle_charge = NULL;
	memory_charge = NULL;
	state = NULL;
	error = six_domain_charge_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_TASK, 1, table->sht_domain_generation,
	    &task_charge);
	if (error != 0)
		goto out_effect;
	error = six_domain_charge_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_HANDLE, 1, table->sht_domain_generation,
	    &handle_charge);
	if (error != 0)
		goto fail_charge;
	error = six_domain_charge_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_MEMORY,
	    sizeof(*object) + sizeof(*grant) +
	    sizeof(struct six_authority), table->sht_domain_generation,
	    &memory_charge);
	if (error != 0)
		goto fail_charge;
	error = six_thread_state_alloc(table, task_charge, &state);
	if (error != 0)
		goto fail_charge;
	task_charge = NULL;
	object = malloc(sizeof(*object), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	refcount_init(&object->so_refs, 1);
	object->so_id = six_random_id();
	object->so_generation = table->sht_domain_generation;
	object->so_type = SIX_OBJECT_THREAD;
	object->so_thread_state = state;
	/* Retain the creator's reference through thread initialization. */
	six_thread_state_hold(state);
	mtx_init(&object->so_lock, "six thread object", NULL, MTX_DEF);
	grant = six_grant_alloc_root(object, SIX_RIGHTS_THREAD);
	grant->sg_handle_charge = handle_charge;
	grant->sg_memory_charge = memory_charge;
	handle_charge = NULL;
	memory_charge = NULL;
	mtx_lock(&table->sht_lock);
	error = six_handle_install_locked(table, grant, SIX_RIGHTS_THREAD,
	    &handle);
	mtx_unlock(&table->sht_lock);
	if (error != 0) {
		six_grant_drop(grant);
		goto fail_charge;
	}
	error = copyout(&handle, uap->thread, sizeof(handle));
	if (error != 0) {
		(void)six_handle_close_value(table, &handle);
		goto fail_charge;
	}
	memset(&start, 0, sizeof(start));
	start.sts_state = state;
	start.sts_entry = desc.stc_entry;
	start.sts_argument = desc.stc_argument;
	start.sts_stack_address = desc.stc_stack_address;
	start.sts_stack_length = desc.stc_stack_length;
	start.sts_tcb_address = desc.stc_tcb_address;
	error = thread_create(td, NULL, six_thread_initialize, &start);
	if (error != 0)
		(void)six_handle_close_value(table, &handle);

fail_charge:
	if (state != NULL)
		six_thread_state_drop(state);
	six_domain_charge_release(task_charge);
	six_domain_charge_release(handle_charge);
	six_domain_charge_release(memory_charge);
out_effect:
	six_domain_effect_exit(&effect);
	mac_six_effect_guard_exit(&guard);
out_table:
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_thread_join(struct thread *td, struct six_thread_join_args *uap)
{
	struct six_consumed_handle consumed, wakeup;
	struct six_domain_charge *request_charge;
	struct six_handle_table *table;
	struct six_thread_state *state;
	struct six_thread_info info;
	struct six_handle handle;
	struct six_waiter waiter;
	struct six_wait_link state_link, table_link, authority_link;
	bool exited, wakeup_active;
	int error;

	CTASSERT(sizeof(info) == SIX_THREAD_INFO_SIZE);
	if (uap->size != sizeof(info))
		return (EINVAL);
	error = six_handle_copyin(uap->thread, &handle);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_handle_consume(table, &handle, SIX_RIGHT_THREAD_JOIN,
	    SIX_OBJECT_THREAD, &consumed);
	if (error != 0)
		goto out_table;
	state = consumed.sch_object->so_thread_state;
	six_thread_state_hold(state);
	mtx_lock(&state->sts_lock);
	if (!state->sts_exited && state->sts_id == (uint64_t)td->td_tid)
		error = EDEADLK;
	mtx_unlock(&state->sts_lock);
	if (error != 0)
		goto out_consumed;
	error = six_domain_charge_try_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_REQUEST, 1, table->sht_domain_generation,
	    &request_charge);
	if (error != 0)
		goto out_consumed;
	six_handle_unlock(&consumed);
	six_waiter_init(&waiter);
	six_wait_link(&state_link, &waiter, state);
	six_wait_link(&table_link, &waiter, table);
	six_wait_link(&authority_link, &waiter,
	    consumed.sch_grant->sg_authority);
	wakeup_active = false;
	exited = false;
	while (error == 0 && !exited) {
		six_waiter_prepare(&waiter);
		error = six_handle_consume(table, &handle,
		    SIX_RIGHT_THREAD_JOIN, SIX_OBJECT_THREAD, &wakeup);
		if (error != 0)
			break;
		wakeup_active = true;
		if (wakeup.sch_grant != consumed.sch_grant)
			error = ESTALE;
		else {
			mtx_lock(&state->sts_lock);
			exited = state->sts_exited;
			if (exited) {
				memset(&info, 0, sizeof(info));
				info.sti_size = sizeof(info);
				info.sti_flags = SIX_THREAD_INFO_EXITED;
				info.sti_id = state->sts_id;
				info.sti_value = state->sts_value;
			}
			mtx_unlock(&state->sts_lock);
		}
		six_handle_release(&wakeup);
		wakeup_active = false;
		if (error == 0 && !exited)
			error = six_waiter_sleep(&waiter, 0);
	}
	if (wakeup_active)
		six_handle_release(&wakeup);
	six_wait_unlink(&authority_link);
	six_wait_unlink(&table_link);
	six_wait_unlink(&state_link);
	six_waiter_destroy(&waiter);
	if (error == 0)
		error = copyout(&info, uap->info, sizeof(info));
	six_domain_charge_release(request_charge);
	six_grant_drop(consumed.sch_grant);
	consumed.sch_grant = NULL;
	goto out_state;

out_consumed:
	six_handle_release(&consumed);
out_state:
	six_thread_state_drop(state);
out_table:
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_thread_exit(struct thread *td, struct six_thread_exit_args *uap)
{
	struct six_thread_state *state;

	state = td->td_six_thread;
	if (state == NULL)
		return (EAUTH);
	six_thread_state_exit(state, uap->value, true);
	if (kern_thr_exit(td) != 0)
		return (EINTR);
	exit1(td, (int)uap->value, 0);
}

static int
six_domain_publish(struct thread *td, struct six_domain_create_args *uap,
    const struct six_domain_token *predecessor)
{
	static const uint8_t no_identity[SIX_SXI_DIGEST_SIZE];
	struct six_domain_create_desc desc;
	struct six_domain_config config;
	struct six_domain_token token;
	struct six_domain_effect effect;
	struct six_consumed_handle image;
	struct six_handle_table *table;
	struct six_launch_domain *launch, *previous;
	struct six_domain_charge *memory;
	struct six_grant_set *grant_set;
	struct six_object *old_image;
	uint64_t generation;
	int error;

	CTASSERT(sizeof(desc) == SIX_DOMAIN_CREATE_DESC_SIZE);
	CTASSERT(sizeof(token) == SIX_DOMAIN_TOKEN_SIZE);
	if (uap->size != sizeof(desc))
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	if (error != 0)
		return (error);
	if (desc.sdc_size != sizeof(desc) || desc.sdc_flags != 0)
		return (EINVAL);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	previous = NULL;
	memset(&effect, 0, sizeof(effect));
	generation = 1;
	if (!table->sht_kernel_launch_root ||
	    !table->sht_domain_controller_held) {
		error = ENOTCAPABLE;
		goto out_table;
	}
	if (predecessor != NULL) {
		error = six_launch_domain_get(table, predecessor, &previous);
		if (error != 0)
			goto out_table;
		generation = six_domain_generation(previous->sld_domain);
		if (generation == UINT64_MAX) {
			error = EOVERFLOW;
			goto out_table;
		}
		generation++;
	}
	error = six_handle_consume(table, &desc.sdc_image,
	    SIX_RIGHT_SXI_LAUNCH, SIX_OBJECT_SXI_IMAGE, &image);
	if (error != 0)
		goto out_table;
	error = six_domain_effect_enter(table->sht_domain_control,
	    table->sht_domain_generation, table->sht_policy_epoch, &effect);
	if (error != 0)
		goto out_image;
	if (previous != NULL) {
		old_image = previous->sld_image->sg_authority->sa_object;
		if (timingsafe_bcmp(old_image->so_sxi_publisher_identity,
		    no_identity, sizeof(no_identity)) == 0 ||
		    timingsafe_bcmp(old_image->so_sxi_publisher_identity,
		    image.sch_object->so_sxi_publisher_identity,
		    sizeof(no_identity)) != 0 ||
		    strcmp(old_image->so_sxi_application_id,
		    image.sch_object->so_sxi_application_id) != 0) {
			error = EAUTH;
			goto out_image;
		}
	}
	if (image.sch_object->so_sxi_policy_epoch != table->sht_policy_epoch ||
	    !six_sxi_trust_epoch_valid(image.sch_object->so_sxi_trust_epoch)) {
		error = EAUTH;
		goto out_image;
	}
	error = six_sxi_image_policy_check(td, image.sch_object,
	    SIX_SXI_ENTRY_INACTIVE);
	if (error != 0)
		goto out_image;
	error = six_domain_charge_try_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*launch),
	    table->sht_domain_generation, &memory);
	if (error != 0)
		goto out_image;
	launch = malloc(sizeof(*launch), M_SIX_HANDLE, M_NOWAIT | M_ZERO);
	if (launch == NULL) {
		six_domain_charge_release(memory);
		error = ENOMEM;
		goto out_image;
	}
	launch->sld_memory = memory;
	refcount_init(&launch->sld_refs, 1);
	error = six_identity_alloc_domain(table, SIX_OBJECT_DOMAIN, generation,
	    &launch->sld_identity);
	if (error != 0)
		goto out_launch;
	error = mac_six_grant_set_alloc_owned(table->sht_domain_control,
	    table->sht_domain_generation, generation, table->sht_policy_epoch,
	    &grant_set);
	if (error != 0)
		goto out_launch;
	memset(&config, 0, sizeof(config));
	config.sdc_id = launch->sld_identity->so_id;
	config.sdc_generation = generation;
	config.sdc_policy_epoch = table->sht_policy_epoch;
	config.sdc_image_id = image.sch_object->so_id;
	config.sdc_grant_set = grant_set;
	memcpy(config.sdc_limits.sdl_limit, desc.sdc_limits,
	    sizeof(config.sdc_limits.sdl_limit));
	if (previous == NULL)
		error = six_domain_create(&table->sht_domain_controller, &config,
		    &launch->sld_domain, &launch->sld_controller);
	else {
		error = six_domain_successor_prepare(&previous->sld_controller,
		    &config, &launch->sld_domain);
		if (error == 0)
			error = six_domain_controller_bind(launch->sld_domain,
			    SIX_DOMAIN_RIGHTS_CONTROLLER & ~SIX_DOMAIN_RIGHT_CREATE,
			    &launch->sld_controller);
	}
	mac_six_grant_set_drop(grant_set);
	if (error != 0)
		goto out_launch;
	launch->sld_image = image.sch_grant;
	six_grant_hold(launch->sld_image);
	token.sdt_owner = table->sht_domain_object->so_id;
	token.sdt_domain = config.sdc_id;
	error = copyout(&token, uap->domain, sizeof(token));
	if (error != 0)
		goto out_launch;
	PROC_LOCK(td->td_proc);
	if (td->td_proc->p_six_handles != table ||
	    (td->td_proc->p_flag & (P_WEXIT | P_SIX_TRANSITION)) != 0)
		error = ESTALE;
	else {
		mtx_lock(&table->sht_lock);
		if (previous != NULL)
			error = six_domain_successor_commit(launch->sld_domain);
		if (error == 0) {
			LIST_INSERT_HEAD(&table->sht_launch_domains, launch, sld_link);
			launch = NULL;
		}
		mtx_unlock(&table->sht_lock);
	}
	PROC_UNLOCK(td->td_proc);
out_launch:
	if (launch != NULL)
		six_launch_domain_free(launch);
out_image:
	six_handle_release(&image);
out_table:
	six_domain_effect_exit(&effect);
	if (previous != NULL)
		six_launch_domain_free(previous);
	six_handle_table_drop(table);
	if (error == EBUSY)
		error = EAGAIN;
	else if (error == EEXIST)
		error = EALREADY;
	return (error);
}

int
sys_six_domain_create(struct thread *td, struct six_domain_create_args *uap)
{

	return (six_domain_publish(td, uap, NULL));
}

int
sys_six_domain_successor(struct thread *td,
    struct six_domain_successor_args *uap)
{
	struct six_domain_create_args create;
	struct six_domain_token predecessor;
	int error;

	error = copyin(uap->predecessor, &predecessor, sizeof(predecessor));
	if (error != 0)
		return (error);
	memset(&create, 0, sizeof(create));
	create.desc = uap->desc;
	create.size = uap->size;
	create.domain = uap->domain;
	return (six_domain_publish(td, &create, &predecessor));
}

static void
six_task_schedule(struct proc *child)
{
	struct thread *child_td;

	child_td = FIRST_THREAD_IN_PROC(child);
	thread_lock(child_td);
	TD_SET_CAN_RUN(child_td);
	sched_add(child_td, SRQ_BORING);
}

static void
six_task_abort(struct proc *child)
{

	PROC_LOCK(child);
	killproc(child, "SIX task clone rollback");
	PROC_UNLOCK(child);
	six_task_schedule(child);
}

static int six_task_fork(struct thread *, struct six_handle_table *,
    struct six_handle_table *, struct mac_six_effect_guard *,
    struct six_handle *);

int
sys_six_task_clone(struct thread *td, struct six_task_clone_args *uap)
{
	struct mac_six_effect_guard effect_guard;
	struct six_domain_effect domain_effect;
	struct six_handle_table *child_table, *parent_table;
	struct six_task_clone_desc desc;
	int error;

	if (uap->size != sizeof(desc))
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	if (error != 0)
		return (error);
	if (desc.stc_size != sizeof(desc) || desc.stc_flags != 0 ||
	    desc.stc_reserved[0] != 0 || desc.stc_reserved[1] != 0)
		return (EINVAL);
	error = six_handle_table_get(td->td_proc, &parent_table);
	if (error != 0)
		return (error);
	memset(&effect_guard, 0, sizeof(effect_guard));
	memset(&domain_effect, 0, sizeof(domain_effect));
	if (parent_table->sht_domain_control == NULL) {
		error = EAUTH;
		goto out_parent;
	}
	error = mac_six_effect_guard_enter(parent_table->sht_grant_set,
	    parent_table->sht_domain_generation,
	    parent_table->sht_policy_epoch, &effect_guard);
	if (error != 0)
		goto out_parent;
	/*
	 * The domain-level guard makes the clone visible to a concurrent
	 * policy advance or session teardown, which must wait for it or
	 * refuse to start.
	 */
	error = six_domain_effect_enter(parent_table->sht_domain_control,
	    parent_table->sht_domain_generation,
	    parent_table->sht_policy_epoch, &domain_effect);
	if (error != 0)
		goto out_parent;
	mtx_lock(&parent_table->sht_lock);
	if (!six_rights_subset(SIX_RIGHT_TASK_CLONE,
	    parent_table->sht_authority_ceiling))
		error = ENOTCAPABLE;
	else if (parent_table->sht_task_clones == UINT64_MAX)
		error = EOVERFLOW;
	else
		error = 0;
	mtx_unlock(&parent_table->sht_lock);
	if (error != 0)
		goto out_parent;
	error = six_handle_table_clone(parent_table, &desc, &child_table);
	if (error != 0)
		goto out_parent;
	error = six_task_fork(td, parent_table, child_table, &effect_guard,
	    uap->task);
out_parent:
	six_domain_effect_exit(&domain_effect);
	mac_six_effect_guard_exit(&effect_guard);
	six_handle_table_drop(parent_table);
	return (error);
}

/* The prepared child table is consumed on both success and failure. */
static int
six_task_fork(struct thread *td, struct six_handle_table *parent_table,
    struct six_handle_table *child_table,
    struct mac_six_effect_guard *child_guard, struct six_handle *user_task)
{
	struct six_handle task_handle;
	struct six_object *task_object;
	struct six_grant *task_grant;
	struct fork_req fr;
	struct proc *child;
	struct file *task_file;
	struct thread *child_td;
	struct ucred *child_cred, *oldcred;
	int error;

	error = six_task_alloc(parent_table, &task_object);
	if (error != 0) {
		six_handle_table_drop(child_table);
		return (error);
	}
	/*
	 * The task object retains the charge while a supervisor holds the
	 * descriptor.  The process takes its own reference after fork, since
	 * closing a descriptor can detach a child before it has exited.
	 */
	task_object->so_task_charge = child_table->sht_domain_charge;
	six_domain_charge_ref(task_object->so_task_charge);
	error = six_handle_grant_alloc(parent_table, task_object,
	    SIX_RIGHTS_TASK_ALL, &task_grant);
	if (error != 0) {
		six_object_drop(task_object);
		six_handle_table_drop(child_table);
		return (error);
	}
	memset(&fr, 0, sizeof(fr));
	task_file = NULL;
	child_cred = NULL;
	fr.fr_flags = RFCFDG | RFPROC | RFSTOPPED | RFPROCDESC;
	fr.fr_procp = &child;
	fr.fr_pd_fp = &task_file;
	fr.fr_six_domain = child_table->sht_domain_control;
	fr.fr_six_domain_generation = child_table->sht_domain_generation;
	fr.fr_six_policy_epoch = child_table->sht_policy_epoch;
	error = fork1(td, &fr);
	if (error != 0)
		goto out_grant;
	KASSERT(task_file != NULL && task_file->f_type == DTYPE_PROCDESC,
	    ("SIX task clone lost direct procdesc"));
	/* Descriptor detachment must not release a live process's charge. */
	PROC_LOCK(child);
	KASSERT(child->p_six_task_charge == NULL,
	    ("SIX child inherited process task accounting"));
	child->p_six_task_charge = child_table->sht_domain_charge;
	six_domain_charge_ref(child->p_six_task_charge);
	PROC_UNLOCK(child);
	mtx_lock(&task_object->so_lock);
	task_object->so_task_file = task_file;
	mtx_unlock(&task_object->so_lock);
	error = six_shadow_cred_alloc(child, &child_cred);
	if (error == 0)
		error = mac_six_cred_bind_domain(child_cred,
		    child_table->sht_domain_control,
		    child_table->sht_principal_object->so_id,
		    child_table->sht_domain_generation,
		    child_table->sht_policy_epoch, child_table->sht_personality,
		    child_table->sht_confinement_flags, child_guard);
	if (error != 0) {
		if (child_cred != NULL)
			crfree(child_cred);
		goto out_unpublished_child;
	}

	sx_xlock(&task_grant->sg_authority->sa_lock);
	PROC_LOCK(child);
	KASSERT(child->p_six_handles == NULL,
	    ("forked SIX task already has handles"));
	KASSERT(child->p_procdesc != NULL && child_table->sht_supervised_task,
	    ("forked SIX task lost managed supervision"));
	oldcred = child->p_ucred;
	proc_set_cred(child, child_cred);
	child_cred = NULL;
	child_td = FIRST_THREAD_IN_PROC(child);
	crcowfree(child_td);
	child_td->td_realucred = crcowget(child->p_ucred);
	child_td->td_ucred = child_td->td_realucred;
	error = six_handle_context_match(child_table, child->p_ucred);
	if (error == 0)
		error = six_task_procdesc_bind(task_grant, child);
	if (error == 0) {
		child->p_six_handles = child_table;
#ifdef SIX_DEVELOPMENT_NATIVE
		printf("SIX_S0_FORK_CONTEXT_OK inherited=exact "
		    "lifetime=held\n");
#endif
	}
	PROC_UNLOCK(child);
	crfree(oldcred);
	sx_xunlock(&task_grant->sg_authority->sa_lock);
	if (error != 0)
		goto out_unpublished_child;
	child_table = NULL;

	six_grant_hold(task_grant);
	sx_xlock(&task_grant->sg_authority->sa_lock);
	mtx_lock(&parent_table->sht_lock);
	error = six_handle_install_locked(parent_table, task_grant,
	    SIX_RIGHTS_TASK_ALL, &task_handle);
	mtx_unlock(&parent_table->sht_lock);
	sx_xunlock(&task_grant->sg_authority->sa_lock);
	if (error != 0) {
		six_grant_drop(task_grant);
		goto out_unpublished_child;
	}

	error = copyout(&task_handle, user_task, sizeof(task_handle));
	if (error != 0)
		goto out_child;
	mtx_lock(&parent_table->sht_lock);
	if (parent_table->sht_task_clones != UINT64_MAX)
		parent_table->sht_task_clones++;
	mtx_unlock(&parent_table->sht_lock);
	six_task_schedule(child);
	td->td_retval[0] = SIX_TASK_CLONE_PARENT;
	six_grant_drop(task_grant);
	six_object_drop(task_object);
	return (0);

out_child:
	six_task_abort(child);
	(void)six_handle_close_value(parent_table, &task_handle);
	six_grant_drop(task_grant);
	six_object_drop(task_object);
	return (error);
out_unpublished_child:
	six_task_abort(child);
	if (task_grant->sg_procdesc_registered) {
		mac_six_procdesc_grant_revoke_begin(
		    task_grant->sg_procdesc_grant);
		task_grant->sg_procdesc_registered = false;
		mac_six_procdesc_tag_revoke_begin(task_grant->sg_procdesc_tag);
		mac_six_procdesc_tag_revoke_drain(task_grant->sg_procdesc_tag);
	}
out_grant:
	six_grant_drop(task_grant);
	six_object_drop(task_object);
	if (child_table != NULL)
		six_handle_table_drop(child_table);
	return (error);
}

static int
six_launch_domain_get(struct six_handle_table *table,
    const struct six_domain_token *token, struct six_launch_domain **launchp)
{
	struct six_launch_domain *launch;
	int error;

	*launchp = NULL;
	if (!table->sht_kernel_launch_root ||
	    !table->sht_domain_controller_held ||
	    token->sdt_owner != table->sht_domain_object->so_id)
		return (ENOTCAPABLE);
	error = six_domain_controller_check(&table->sht_domain_controller,
	    SIX_DOMAIN_RIGHT_CREATE);
	if (error != 0)
		return (error);
	mtx_lock(&table->sht_lock);
	LIST_FOREACH(launch, &table->sht_launch_domains, sld_link)
		if (six_domain_id(launch->sld_domain) == token->sdt_domain) {
			refcount_acquire(&launch->sld_refs);
			break;
		}
	mtx_unlock(&table->sht_lock);
	if (launch == NULL)
		return (ESTALE);
	*launchp = launch;
	return (0);
}

static int
six_launch_domain_remove(struct six_handle_table *table,
    struct six_launch_domain *launch)
{
	struct six_domain_status status;
	struct six_launch_domain *entry;
	u_int class;
	int error;

	mtx_lock(&table->sht_lock);
	LIST_FOREACH(entry, &table->sht_launch_domains, sld_link)
		if (entry == launch)
			break;
	if (entry == NULL)
		error = ESTALE;
	else if (refcount_load(&launch->sld_refs) != 2)
		error = EBUSY;
	else {
		six_domain_snapshot(launch->sld_domain, &status);
		error = status.sds_state == SIX_DOMAIN_DEAD &&
		    status.sds_references == 2 && status.sds_active_effects == 0 &&
		    status.sds_pending_requests == 0 ? 0 : EBUSY;
		for (class = 0; error == 0 && class < SIX_DOMAIN_CHARGE_COUNT;
		    class++)
			if (status.sds_used[class] != 0)
				error = EBUSY;
	}
	if (error == 0)
		LIST_REMOVE(launch, sld_link);
	mtx_unlock(&table->sht_lock);
	if (error == 0)
		six_launch_domain_free(launch);
	return (error);
}

int
sys_six_domain_control(struct thread *td, struct six_domain_control_args *uap)
{
	struct six_domain_control_desc desc;
	struct six_domain_info info;
	struct six_domain_status status;
	struct six_launch_domain *launch;
	struct six_handle_table *table;
	struct mac_six_effect_guard guard;
	struct six_domain_effect effect;
	int error;

	CTASSERT(sizeof(desc) == SIX_DOMAIN_CONTROL_DESC_SIZE);
	if (uap->size != sizeof(desc))
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	if (error != 0)
		return (error);
	if (desc.sco_size != sizeof(desc) || desc.sco_reserved != 0 ||
	    desc.sco_operation > SIX_DOMAIN_CONTROL_RELEASE)
		return (EINVAL);
	if (desc.sco_operation == SIX_DOMAIN_CONTROL_QUERY) {
		if (uap->info == NULL || desc.sco_value != 0 ||
		    desc.sco_resource != 0)
			return (EINVAL);
	} else {
		if (uap->info != NULL)
			return (EINVAL);
		if (desc.sco_operation == SIX_DOMAIN_CONTROL_BUDGET) {
			if (desc.sco_resource >= SIX_DOMAIN_RESOURCE_COUNT)
				return (EINVAL);
		} else if (desc.sco_resource != 0 ||
		    (desc.sco_operation == SIX_DOMAIN_CONTROL_EPOCH ?
		    desc.sco_value == 0 : desc.sco_value != 0))
			return (EINVAL);
	}
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	launch = NULL;
	memset(&guard, 0, sizeof(guard));
	memset(&effect, 0, sizeof(effect));
	error = six_launch_domain_get(table, &desc.sco_domain, &launch);
	if (error != 0)
		goto out;
	error = mac_six_effect_guard_enter(table->sht_grant_set,
	    table->sht_domain_generation, table->sht_policy_epoch, &guard);
	if (error != 0)
		goto out;
	error = six_domain_effect_enter(table->sht_domain_control,
	    table->sht_domain_generation, table->sht_policy_epoch, &effect);
	if (error != 0)
		goto out;
	switch (desc.sco_operation) {
	case SIX_DOMAIN_CONTROL_QUERY:
		six_domain_snapshot(launch->sld_domain, &status);
		memset(&info, 0, sizeof(info));
		info.sdi_size = sizeof(info);
		info.sdi_state = status.sds_state;
		info.sdi_id = status.sds_id;
		info.sdi_generation = status.sds_generation;
		info.sdi_policy_epoch = status.sds_policy_epoch;
		memcpy(info.sdi_used, status.sds_used, sizeof(info.sdi_used));
		memcpy(info.sdi_limit, status.sds_limit, sizeof(info.sdi_limit));
		error = copyout(&info, uap->info, sizeof(info));
		break;
	case SIX_DOMAIN_CONTROL_BUDGET:
		error = six_domain_set_limit(&launch->sld_controller,
		    (enum six_domain_charge_class)desc.sco_resource, desc.sco_value);
		break;
	case SIX_DOMAIN_CONTROL_EPOCH:
		error = six_domain_advance_epoch(&launch->sld_controller,
		    desc.sco_value);
		break;
	case SIX_DOMAIN_CONTROL_TEARDOWN:
		error = six_domain_teardown(&launch->sld_controller);
		break;
	case SIX_DOMAIN_CONTROL_RELEASE:
		error = six_launch_domain_remove(table, launch);
		break;
	}
	if (error == EBUSY)
		error = EAGAIN;
out:
	six_domain_effect_exit(&effect);
	mac_six_effect_guard_exit(&guard);
	if (launch != NULL)
		six_launch_domain_free(launch);
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_domain_launch(struct thread *td, struct six_domain_launch_args *uap)
{
	struct six_domain_launch_desc desc;
	struct six_launch_domain *launch;
	struct six_handle_table *parent, *child;
	struct mac_six_effect_guard parent_guard, child_guard;
	struct six_domain_effect effect, owner_effect;
	struct six_domain_charge *handles, *memory;
	struct six_origin_guards *origins;
	struct six_grant *source, *grant;
	struct six_object *object;
	struct six_handle image;
	uint64_t rights;
	int error;

	CTASSERT(sizeof(desc) == SIX_DOMAIN_LAUNCH_DESC_SIZE);
	if (uap->size != sizeof(desc))
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	if (error != 0)
		return (error);
	if (desc.sdl_size != sizeof(desc) || desc.sdl_flags != 0)
		return (EINVAL);
	error = six_handle_table_get(td->td_proc, &parent);
	if (error != 0)
		return (error);
	launch = NULL;
	child = NULL;
	origins = NULL;
	memset(&parent_guard, 0, sizeof(parent_guard));
	memset(&child_guard, 0, sizeof(child_guard));
	memset(&effect, 0, sizeof(effect));
	memset(&owner_effect, 0, sizeof(owner_effect));
	if (!parent->sht_kernel_launch_root ||
	    !parent->sht_domain_controller_held ||
	    desc.sdl_domain.sdt_owner != parent->sht_domain_object->so_id) {
		error = ENOTCAPABLE;
		goto out;
	}
	error = mac_six_effect_guard_enter(parent->sht_grant_set,
	    parent->sht_domain_generation, parent->sht_policy_epoch,
	    &parent_guard);
	if (error != 0)
		goto out;
	error = six_domain_effect_enter(parent->sht_domain_control,
	    parent->sht_domain_generation, parent->sht_policy_epoch,
	    &owner_effect);
	if (error != 0)
		goto out;
	error = six_launch_domain_get(parent, &desc.sdl_domain, &launch);
	if (error != 0)
		goto out;
	error = six_domain_effect_enter(launch->sld_domain,
	    six_domain_generation(launch->sld_domain),
	    six_domain_policy_epoch(launch->sld_domain), &effect);
	if (error != 0)
		goto out;
	error = mac_six_effect_guard_enter(
	    six_domain_grant_set(launch->sld_domain), effect.sde_generation,
	    effect.sde_policy_epoch, &child_guard);
	if (error != 0)
		goto out;
	source = launch->sld_image;
	error = six_grant_origins_enter(parent, source, &origins);
	if (error != 0)
		goto out;
	sx_slock(&source->sg_authority->sa_lock);
	object = source->sg_authority->sa_object;
	rights = SIX_RIGHT_QUERY | SIX_RIGHT_TASK_REPLACE | SIX_RIGHT_SXI_LAUNCH;
	if (!six_grant_lineage_live(source))
		error = ECANCELED;
	else if (!six_rights_subset(rights, source->sg_rights))
		error = ENOTCAPABLE;
	else if (source->sg_depth >= SIX_GRANT_MAX_DEPTH)
		error = ELOOP;
	else if (object->so_sxi_policy_epoch != effect.sde_policy_epoch ||
	    object->so_sxi_policy_epoch != parent->sht_policy_epoch ||
	    !six_sxi_trust_epoch_valid(object->so_sxi_trust_epoch))
		error = EAUTH;
	else
		error = six_sxi_image_policy_check(td, object,
		    SIX_SXI_ENTRY_INACTIVE);
	if (error != 0)
		goto out_source;
	error = six_handle_table_alloc_domain(launch->sld_domain,
	    effect.sde_generation, effect.sde_policy_epoch, &child);
	if (error != 0)
		goto out_source;
	child->sht_domain_generation = effect.sde_generation;
	child->sht_policy_epoch = effect.sde_policy_epoch;
	child->sht_task_generation = 1;
	child->sht_supervised_task = true;
	child->sht_flags = parent->sht_flags;
	child->sht_confinement_flags = MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_NATIVE;
	child->sht_authority_ceiling = SIX_RIGHT_TASK_REPLACE |
	    SIX_RIGHT_SXI_LAUNCH | SIX_RIGHT_THREAD_CREATE;
	memcpy(child->sht_context, desc.sdl_context, sizeof(child->sht_context));
	child->sht_image_object = parent->sht_image_object;
	child->sht_principal_object = parent->sht_principal_object;
	child->sht_domain_object = launch->sld_identity;
	six_object_hold(child->sht_image_object);
	six_object_hold(child->sht_principal_object);
	six_object_hold(child->sht_domain_object);
	error = six_domain_charge_try_acquire(child->sht_domain_control,
	    SIX_DOMAIN_CHARGE_TASK, 1, child->sht_domain_generation,
	    &child->sht_domain_charge);
	if (error == 0)
		error = six_handle_install_object(child, child->sht_image_object,
		    SIX_RIGHT_QUERY, &child->sht_image);
	if (error == 0)
		error = six_handle_install_object(child, child->sht_principal_object,
		    SIX_RIGHTS_PRINCIPAL_SELF, &child->sht_principal);
	if (error == 0)
		error = six_handle_install_object(child, child->sht_domain_object,
		    SIX_RIGHTS_DOMAIN_SELF, &child->sht_domain);
	if (error != 0)
		goto out_source;
	error = six_domain_charge_try_acquire(child->sht_domain_control,
	    SIX_DOMAIN_CHARGE_HANDLE, 1, child->sht_domain_generation, &handles);
	if (error != 0)
		goto out_source;
	error = six_domain_charge_try_acquire(child->sht_domain_control,
	    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*grant),
	    child->sht_domain_generation, &memory);
	if (error != 0) {
		six_domain_charge_release(handles);
		goto out_source;
	}
	grant = six_grant_alloc_child(source, rights);
	grant->sg_handle_charge = handles;
	grant->sg_memory_charge = memory;
	grant->sg_origin = parent->sht_grant_set;
	grant->sg_origin_generation = parent->sht_domain_generation;
	grant->sg_origin_epoch = parent->sht_policy_epoch;
	mac_six_grant_set_hold(grant->sg_origin);
	mtx_lock(&child->sht_lock);
	error = six_handle_install_locked(child, grant, rights, &image);
	mtx_unlock(&child->sht_lock);
	if (error != 0)
		six_grant_drop(grant);
out_source:
	sx_sunlock(&source->sg_authority->sa_lock);
	if (error == 0)
		error = copyout(&image, uap->image, sizeof(image));
	if (error == 0) {
		error = six_task_fork(td, parent, child, &child_guard, uap->task);
		child = NULL;
	}
out:
	if (child != NULL)
		six_handle_table_drop(child);
	six_grant_origins_exit(origins);
	mac_six_effect_guard_exit(&child_guard);
	six_domain_effect_exit(&effect);
	six_domain_effect_exit(&owner_effect);
	mac_six_effect_guard_exit(&parent_guard);
	if (launch != NULL)
		six_launch_domain_free(launch);
	six_handle_table_drop(parent);
	return (error);
}

int
sys_six_task_wait(struct thread *td, struct six_task_wait_args *uap)
{
	struct six_consumed_handle consumed, wakeup;
	struct six_handle_table *table;
	struct six_task_wait_info info;
	struct six_handle task;
	struct six_wait_slot slot;
	struct six_waiter waiter;
	struct six_wait_link table_link, domain_link;
	struct six_domain_charge *request_charge;
	struct file *task_file;
	u_int i;
	bool failed, wakeup_active;
	int error, status;

	if (uap->size != sizeof(info))
		return (EINVAL);
	error = six_handle_copyin(uap->task, &task);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_handle_consume(table, &task, SIX_RIGHT_TASK_WAIT,
	    SIX_OBJECT_TASK, &consumed);
	if (error != 0)
		goto out_table;
	error = six_domain_charge_try_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_REQUEST, 1, table->sht_domain_generation,
	    &request_charge);
	if (error != 0)
		goto out_consumed;
	mtx_lock(&consumed.sch_object->so_lock);
	if (consumed.sch_object->so_task_reaped ||
	    consumed.sch_object->so_task_file == NULL ||
	    consumed.sch_grant->sg_procdesc_tag == NULL)
		error = ESTALE;
	else if (consumed.sch_object->so_task_waiting)
		error = EAGAIN;
	else {
		consumed.sch_object->so_task_waiting = true;
		task_file = consumed.sch_object->so_task_file;
		error = 0;
	}
	mtx_unlock(&consumed.sch_object->so_lock);
	if (error != 0)
		goto out_request;

	/* Subscribe before sampling; no effect guard survives a sleep. */
	six_handle_unlock(&consumed);
	wakeup_active = false;
	status = 0;
	memset(&slot, 0, sizeof(slot));
	slot.sws_grant = consumed.sch_grant;
	six_waiter_init(&waiter);
	six_wait_link(&table_link, &waiter, table);
	six_wait_link(&domain_link, &waiter, table->sht_grant_set);
	six_wait_link(&slot.sws_links[slot.sws_link_count++], &waiter,
	    consumed.sch_object);
	six_wait_link(&slot.sws_links[slot.sws_link_count++], &waiter,
	    consumed.sch_grant->sg_authority);
	six_wait_link(&slot.sws_links[slot.sws_link_count++], &waiter,
	    task_file->f_data);
	six_wait_link(&slot.sws_links[slot.sws_link_count++], &waiter,
	    consumed.sch_grant->sg_procdesc_tag);
	error = six_wait_origins_link(table, &waiter, &slot);
	while (error == 0) {
		six_waiter_prepare(&waiter);
		PROC_LOCK(td->td_proc);
		error = td->td_proc->p_six_handles == table ? 0 : ESTALE;
		PROC_UNLOCK(td->td_proc);
		if (error != 0)
			break;
		error = six_handle_consume(table, &task, SIX_RIGHT_TASK_WAIT,
		    SIX_OBJECT_TASK, &wakeup);
		if (error != 0)
			break;
		wakeup_active = true;
		if (wakeup.sch_grant != consumed.sch_grant)
			error = ESTALE;
		else
			error = kern_pdwait_native(td, task_file, &status,
			    wakeup.sch_grant->sg_procdesc_grant);
		if (error != EWOULDBLOCK)
			break;
		six_handle_release(&wakeup);
		wakeup_active = false;
		error = six_waiter_sleep(&waiter, 0);
	}
#ifdef SIX_DEVELOPMENT_NATIVE
	printf("SIX_TASK_WAIT_RESULT error=%d status=%d subscriptions=%u\n",
	    error, status, slot.sws_link_count);
#endif
	for (i = 0; i < slot.sws_link_count; i++)
		six_wait_unlink(&slot.sws_links[i]);
	for (i = 0; i < slot.sws_origin_count; i++)
		six_wait_unlink(&slot.sws_origins[i]);
	free(slot.sws_origins, M_SIX_HANDLE);
	six_domain_charge_release(slot.sws_origin_charge);
	six_wait_unlink(&table_link);
	six_wait_unlink(&domain_link);
	six_waiter_destroy(&waiter);
	mtx_lock(&consumed.sch_object->so_lock);
	consumed.sch_object->so_task_waiting = false;
	if (error == 0) {
		KASSERT(consumed.sch_object->so_task_file == task_file,
		    ("SIX task process descriptor changed during wait"));
		consumed.sch_object->so_task_file = NULL;
		consumed.sch_object->so_task_reaped = true;
		six_wait_notify(consumed.sch_object);
#ifdef SIX_DEVELOPMENT_NATIVE
		printf("SIX_S0_WAIT_GUARD_OK wait=notified "
		    "reap=guarded\n");
#endif
	}
	mtx_unlock(&consumed.sch_object->so_lock);
	if (wakeup_active)
		six_handle_release(&wakeup);
	if (error != 0)
		goto out_request;
	fdrop(task_file, td);

	failed = !WIFEXITED(status) || WEXITSTATUS(status) != 0;
	mtx_lock(&table->sht_lock);
	if (table->sht_task_waits != UINT64_MAX)
		table->sht_task_waits++;
	if (failed && table->sht_task_failures != UINT64_MAX)
		table->sht_task_failures++;
	mtx_unlock(&table->sht_lock);

	memset(&info, 0, sizeof(info));
	info.swi_size = sizeof(info);
	if (WIFEXITED(status)) {
		info.swi_reason = SIX_TASK_WAIT_EXITED;
		info.swi_status = WEXITSTATUS(status);
	} else if (WIFSIGNALED(status)) {
		info.swi_reason = SIX_TASK_WAIT_SIGNALED;
		info.swi_status = WTERMSIG(status);
	} else
		error = EINVAL;
	if (error == 0)
		error = copyout(&info, uap->info, sizeof(info));

out_request:
	six_domain_charge_release(request_charge);
out_consumed:
	six_handle_release(&consumed);
out_table:
	six_handle_table_drop(table);
	if (error == 0)
		td->td_retval[0] = 0;
	return (error);
}

int
sys_six_system_poweroff(struct thread *td,
    struct six_system_poweroff_args *uap)
{
	struct six_consumed_handle consumed;
	struct six_handle_table *table;
	struct six_handle power;
	uint64_t clones, context, failures, generation, waits;
#ifdef SIX_DEVELOPMENT_NATIVE
	uint64_t context_domain, context_domain_generation, context_mode;
	uint64_t context_principal, policy_epoch;
#endif
	bool atom;
#ifdef SIX_DEVELOPMENT_NATIVE
	bool fault_gate;
#endif
	int error;

	error = six_handle_copyin(uap->power, &power);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_handle_consume(table, &power, SIX_RIGHT_POWER_OFF,
	    SIX_OBJECT_POWER, &consumed);
	if (error != 0) {
		six_handle_table_drop(table);
		return (error);
	}
	mtx_lock(&table->sht_lock);
	generation = table->sht_task_generation;
	context = table->sht_context[0];
#ifdef SIX_DEVELOPMENT_NATIVE
	context_mode = table->sht_context[1];
	context_principal = table->sht_context[2];
	context_domain = table->sht_context[3];
	context_domain_generation = table->sht_context[4];
	policy_epoch = table->sht_policy_epoch;
#endif
	clones = table->sht_task_clones;
	waits = table->sht_task_waits;
	failures = table->sht_task_failures;
	mtx_unlock(&table->sht_lock);
	atom = context == SIX_TASK_CONTEXT_ATOM_MAGIC;
#ifdef SIX_DEVELOPMENT_NATIVE
	fault_gate = context == SIX_CONTEXT_FAULT_REQUEST_MAGIC &&
	    context_mode == 0;
#endif
	if (atom && (clones != 2 || waits != 2 || failures != 1)) {
		six_handle_release(&consumed);
		six_handle_table_drop(table);
		return (EACCES);
	}
#ifdef SIX_DEVELOPMENT_NATIVE
	if (fault_gate && (generation != 2 || clones != 3 || waits != 3 ||
	    failures != 3 ||
	    (table->sht_confinement_flags &
	    MAC_SIX_CONTEXT_LAUNCH_ROOT) == 0 ||
	    context_principal != table->sht_principal_object->so_id ||
	    context_domain != table->sht_domain_object->so_id ||
	    context_domain_generation != table->sht_domain_generation ||
	    policy_epoch == 0)) {
		six_handle_release(&consumed);
		six_handle_table_drop(table);
		return (EAUTH);
	}
#endif
	six_handle_table_drop(table);
	KASSERT(consumed.sch_effect_guard.meg_active,
	    ("SIX poweroff lost its effect guard"));
	sx_assert(&consumed.sch_authority->sa_lock, SA_SLOCKED);
#ifdef SIX_DEVELOPMENT_NATIVE
	printf("SIX_S0_POWEROFF_GUARD_OK authority=held domain=held\n");
	if (fault_gate)
		printf("SIX_S0_CONTEXT_FAULT_GATE_OK waits=3 signals=3 "
		    "parent=unchanged shared_identity=unchanged "
		    "domain_generation=%ju policy_epoch=%ju\n",
		    (uintmax_t)context_domain_generation,
		    (uintmax_t)policy_epoch);
	if (fault_gate)
		printf("SIX_NATIVE_CONTEXT_FAULT_OK generation=%ju clones=%ju "
		    "waits=%ju failures=%ju power=capability "
		    "personality=six_sysent\n", (uintmax_t)generation,
		    (uintmax_t)clones, (uintmax_t)waits, (uintmax_t)failures);
	else
#endif
	if (atom)
		printf("SIX_NATIVE_ATOM_OK generation=%ju clones=%ju waits=%ju "
		    "failures=%ju power=capability personality=six_sysent\n",
		    (uintmax_t)generation, (uintmax_t)clones,
		    (uintmax_t)waits, (uintmax_t)failures);
	else
		printf("SIX_NATIVE_ROOT_OK generation=%ju authority=handles "
		    "identity=preserved power=capability "
		    "personality=six_sysent\n", (uintmax_t)generation);
	/* Only the terminal kernel shutdown uses these credentials. */
	td->td_ucred = crhold(thread0.td_realucred);
	kern_reboot(RB_POWEROFF);
}

int
sys_six_task_replace(struct thread *td, struct six_task_replace_args *uap)
{
	struct six_consumed_handle consumed;
	struct six_handle_table *table;
	struct six_task_replace_desc desc;
	struct six_task_transition *transition;
	struct image_args args;
	struct six_handle image;
	struct vmspace *oldvmspace;
	struct vnode *vp;
	uint64_t generation;
	enum six_task_transition_kind kind;
	int error;

	if (uap->size != sizeof(desc))
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	if (error != 0)
		return (error);
	if (desc.str_size != sizeof(desc) || desc.str_flags != 0 ||
	    desc.str_expected_generation == 0 || desc.str_reserved[0] != 0 ||
	    desc.str_reserved[1] != 0)
		return (EINVAL);
	error = six_handle_copyin(uap->image, &image);
	if (error != 0)
		return (error);

	error = pre_execve(td, &oldvmspace);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		goto out_post;
	mtx_lock(&table->sht_lock);
	generation = table->sht_task_generation;
	mtx_unlock(&table->sht_lock);
	if (desc.str_expected_generation != generation) {
		error = ESTALE;
		goto out_table;
	}
	if (generation == UINT64_MAX) {
		error = EOVERFLOW;
		goto out_table;
	}
	if (!six_rights_subset(SIX_RIGHT_TASK_REPLACE,
	    table->sht_authority_ceiling)) {
		error = ENOTCAPABLE;
		goto out_table;
	}
	error = six_handle_consume(table, &image, SIX_RIGHT_TASK_REPLACE,
	    SIX_OBJECT_IMAGE, &consumed);
	if (error == ENOTTY)
		error = six_handle_consume(table, &image, SIX_RIGHT_TASK_REPLACE,
		    SIX_OBJECT_SXI_IMAGE, &consumed);
	if (error != 0)
		goto out_table;
	if (table->sht_sxi_launch &&
	    consumed.sch_object->so_type != SIX_OBJECT_SXI_IMAGE) {
		error = EAUTH;
		six_handle_release(&consumed);
		goto out_table;
	}
	if (consumed.sch_object->so_type == SIX_OBJECT_SXI_IMAGE) {
		if (!six_rights_subset(SIX_RIGHT_SXI_LAUNCH,
		    table->sht_authority_ceiling) ||
		    !six_rights_subset(SIX_RIGHT_SXI_LAUNCH,
		    consumed.sch_rights))
			error = EAUTH;
		else if (consumed.sch_object->so_sxi_policy_epoch !=
		    table->sht_policy_epoch ||
		    !six_sxi_trust_epoch_valid(
		    consumed.sch_object->so_sxi_trust_epoch))
			error = EAUTH;
		else
			error = six_sxi_image_policy_check(td, consumed.sch_object,
			    SIX_SXI_ENTRY_INACTIVE);
		if (error != 0) {
			six_handle_release(&consumed);
			goto out_table;
		}
	}
	kind = consumed.sch_object->so_type ==
	    SIX_OBJECT_SXI_IMAGE && consumed.sch_object->so_sxi_personality !=
	    SIX_PERSONALITY_NATIVE ? SIX_TASK_TRANSITION_COMPAT :
	    SIX_TASK_TRANSITION_REPLACE;
	error = six_task_transition_alloc(table, kind, &transition);
	if (error != 0) {
		six_handle_release(&consumed);
		goto out_table;
	}
	vp = consumed.sch_object->so_image_vp;
	vrefact(vp);
	transition->stt_sxi_launch =
	    consumed.sch_object->so_type == SIX_OBJECT_SXI_IMAGE;
	transition->stt_kernel_launch_root = transition->stt_sxi_launch ? false :
	    table->sht_kernel_launch_root;
	if (transition->stt_kind == SIX_TASK_TRANSITION_COMPAT) {
		transition->stt_personality =
		    consumed.sch_object->so_sxi_personality;
		transition->stt_authority_profile =
		    SIX_COMPAT_AUTHORITY_PROFILE_MANAGED;
		transition->stt_confinement_flags =
		    SIX_COMPAT_CONFINEMENT_MANAGED;
	}
	transition->stt_generation = generation + 1;
	transition->stt_previous = table;
	transition->stt_effect_grant = consumed.sch_grant;
	transition->stt_effect_authority = consumed.sch_authority;
	transition->stt_effect_guard = consumed.sch_effect_guard;
	transition->stt_origins = consumed.sch_origins;
	memset(&consumed, 0, sizeof(consumed));
	error = six_handle_snapshot_power(table,
	    &transition->stt_power_grant, &transition->stt_power_rights);
	if (error != 0) {
		vrele(vp);
		six_task_transition_free(transition);
		goto out_post;
	}
	memcpy(transition->stt_context, desc.str_context,
	    sizeof(transition->stt_context));
	memset(&args, 0, sizeof(args));
	args.exec_vp = vp;
	args.exec_vp_authorized = true;
	args.exec_data = transition;
	args.exec_data_free = six_task_transition_free;
	error = exec_alloc_args(&args);
	if (error == 0)
		error = exec_args_add_fname(&args, NULL, UIO_SYSSPACE);
	if (error == 0)
		error = exec_args_add_arg(&args, transition->stt_sxi_launch ?
		    transition->stt_effect_authority->sa_object->so_sxi_argv0 :
		    "six-task", UIO_SYSSPACE);
	if (error == 0)
		error = kern_execve(td, &args, NULL, oldvmspace);
	else
		exec_free_args(&args);
#ifdef SIX_DEVELOPMENT_NATIVE
	if (error != 0)
		printf("SIX_TASK_REPLACE_ERROR stage=exec error=%d "
		    "generation=%ju\n", error, (uintmax_t)generation);
#endif
	post_execve(td, error, oldvmspace);
	return (error);

out_table:
	six_handle_table_drop(table);
out_post:
#ifdef SIX_DEVELOPMENT_NATIVE
	printf("SIX_TASK_REPLACE_ERROR stage=prepare error=%d\n", error);
#endif
	post_execve(td, error, oldvmspace);
	return (error);
}

static int
six_compat_issuer_check(struct six_handle_table *table)
{
	int error;

	mtx_lock(&table->sht_lock);
	if (table->sht_personality != SIX_PERSONALITY_NATIVE ||
	    !table->sht_kernel_launch_root || table->sht_supervised_task ||
	    table->sht_confinement_flags != (MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_NATIVE | MAC_SIX_CONTEXT_LAUNCH_ROOT))
		error = ENOTCAPABLE;
	else
		error = 0;
	mtx_unlock(&table->sht_lock);
	return (error);
}

static int
six_sxi_issuer_check(struct six_handle_table *table)
{
	uint32_t flags;
	int error;

	mtx_lock(&table->sht_lock);
	flags = table->sht_confinement_flags;
	if (table->sht_personality != SIX_PERSONALITY_NATIVE ||
	    table->sht_sxi_launch ||
	    !six_rights_subset(SIX_RIGHT_TASK_REPLACE | SIX_RIGHT_SXI_LAUNCH,
	    table->sht_authority_ceiling) ||
	    (table->sht_kernel_launch_root ?
	    flags != (MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE |
	    MAC_SIX_CONTEXT_LAUNCH_ROOT) :
	    (!table->sht_supervised_task ||
	    flags != (MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE))))
		error = ENOTCAPABLE;
	else
		error = 0;
	mtx_unlock(&table->sht_lock);
	return (error);
}

static int
six_sxi_open(const char *path, enum uio_seg segflg, struct nameidata *nd)
{
	int error;

	NDINIT(nd, LOOKUP, FOLLOW | LOCKLEAF | NOMACCHECK | AUDITVNODE1,
	    segflg, path);
	error = namei(nd);
	if (error == 0)
		NDFREE_PNBUF(nd);
	else
		nd->ni_vp = NULL;
	return (error);
}

int
sys_six_sxi_image_admit(struct thread *td,
    struct six_sxi_image_admit_args *uap)
{
	struct mac_six_effect_guard effect_guard;
	struct six_sxi_admit_desc *desc;
	struct six_handle_table *table;
	struct six_handle image;
	struct six_object *object;
	struct nameidata admission_nd, entry_nd, manifest_nd, publisher_nd;
	struct vattr attr;
	ssize_t resid;
	uint8_t admission_digest[SIX_SXI_DIGEST_SIZE];
	const char *stage __unused;
	int error;

	if (uap->size != sizeof(image))
		return (EINVAL);
	stage = "table";
	desc = malloc(sizeof(*desc), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		goto out_desc;
	memset(&effect_guard, 0, sizeof(effect_guard));
	error = six_sxi_issuer_check(table);
	if (error == 0)
		error = mac_six_effect_guard_enter(table->sht_grant_set,
		    table->sht_domain_generation, table->sht_policy_epoch,
		    &effect_guard);
	if (error != 0)
		goto out_table;

	admission_nd.ni_vp = NULL;
	entry_nd.ni_vp = NULL;
	manifest_nd.ni_vp = NULL;
	publisher_nd.ni_vp = NULL;
	stage = "admission-open";
	error = six_sxi_open(uap->admission_path, UIO_USERSPACE, &admission_nd);
	if (error != 0)
		goto out_vnodes;
	stage = "admission-check";
	error = six_sxi_admit_file_check(td, admission_nd.ni_vp,
	    VERIEXEC_SIX_SXI_ADMISSION, NULL, SIX_SXI_ADMIT_DESC_SIZE, false,
	    &attr, admission_digest);
	if (error == 0 && attr.va_size != SIX_SXI_ADMIT_DESC_SIZE)
		error = EAUTH;
	resid = 0;
	if (error == 0) {
		stage = "admission-read";
		error = vn_rdwr(UIO_READ, admission_nd.ni_vp, desc,
		    sizeof(*desc), 0, UIO_SYSSPACE,
		    IO_NODELOCKED | IO_NOMACCHECK, td->td_ucred,
		    NOCRED, &resid, td);
	}
	VOP_UNLOCK(admission_nd.ni_vp);
	if (error != 0)
		goto out_vnodes;
	if (resid != 0) {
		error = EAUTH;
		goto out_vnodes;
	}
	stage = "descriptor";
	error = six_sxi_admit_desc_check(desc, table->sht_policy_epoch);
	if (error != 0)
		goto out_vnodes;

	stage = "entry-open";
	error = six_sxi_open(desc->sad_entry_path, UIO_SYSSPACE, &entry_nd);
	if (error != 0)
		goto out_vnodes;
	stage = "entry-check";
	error = six_sxi_admit_file_check(td, entry_nd.ni_vp,
	    VERIEXEC_SIX_LAUNCH_SXI, desc->sad_entry_digest, 0, false, &attr,
	    NULL);
	VOP_UNLOCK(entry_nd.ni_vp);
	if (error != 0)
		goto out_vnodes;
	stage = "manifest-open";
	error = six_sxi_open(desc->sad_manifest_path, UIO_SYSSPACE,
	    &manifest_nd);
	if (error != 0)
		goto out_vnodes;
	stage = "manifest-check";
	error = six_sxi_admit_file_check(td, manifest_nd.ni_vp,
	    VERIEXEC_SIX_SXI_MANIFEST, desc->sad_manifest_digest,
	    SIX_SXI_CONTROL_SIZE_MAX, false, &attr, NULL);
	VOP_UNLOCK(manifest_nd.ni_vp);
	if (error != 0)
		goto out_vnodes;
	stage = "publisher-open";
	error = six_sxi_open(desc->sad_publisher_path, UIO_SYSSPACE,
	    &publisher_nd);
	if (error != 0)
		goto out_vnodes;
	stage = "publisher-check";
	error = six_sxi_admit_file_check(td, publisher_nd.ni_vp,
	    VERIEXEC_SIX_SXI_PUBLISHER, desc->sad_publisher_digest,
	    SIX_SXI_CONTROL_SIZE_MAX, false, &attr, NULL);
	VOP_UNLOCK(publisher_nd.ni_vp);
	if (error != 0)
		goto out_vnodes;

	stage = "image-alloc";
	error = six_sxi_image_alloc(td, table, admission_nd.ni_vp, entry_nd.ni_vp,
	    manifest_nd.ni_vp, publisher_nd.ni_vp, desc, admission_digest,
	    &object);
	if (error != 0)
		goto out_vnodes;
	error = six_handle_install_object(table, object, SIX_RIGHTS_SXI_IMAGE,
	    &image);
	six_object_drop(object);
	if (error == 0) {
		error = copyout(&image, uap->image, sizeof(image));
		if (error != 0)
			(void)six_handle_close_value(table, &image);
	}
out_vnodes:
	if (publisher_nd.ni_vp != NULL)
		vrele(publisher_nd.ni_vp);
	if (manifest_nd.ni_vp != NULL)
		vrele(manifest_nd.ni_vp);
	if (entry_nd.ni_vp != NULL)
		vrele(entry_nd.ni_vp);
	if (admission_nd.ni_vp != NULL)
		vrele(admission_nd.ni_vp);
	mac_six_effect_guard_exit(&effect_guard);
out_table:
	six_handle_table_drop(table);
out_desc:
#ifdef SIX_DEVELOPMENT_NATIVE
	if (error != 0)
		printf("SIX_SXI_ADMIT_ERROR stage=%s error=%d\n", stage, error);
#endif
	explicit_bzero(desc, sizeof(*desc));
	free(desc, M_SIX_HANDLE);
	return (error);
}

static int
six_compat_image_policy_check(struct thread *td, struct vnode *vp,
    struct vattr *attr, bool text_active)
{
	const int required_state = VERIEXEC_STATE_ACTIVE |
	    VERIEXEC_STATE_LOCKED | VERIEXEC_STATE_ENFORCE;
	int error, flags;

	if (vp->v_type != VREG ||
	    (text_active ? vp->v_writecount >= 0 : vp->v_writecount != 0) ||
	    (mac_veriexec_in_state(required_state) & required_state) !=
	    required_state)
		return (EAUTH);
	error = VOP_GETATTR(vp, attr, td->td_ucred);
	if (error != 0)
		return (error);
	if ((attr->va_mode & (S_ISUID | S_ISGID)) != 0)
		return (EAUTH);
	error = mac_veriexec_metadata_fetch_fingerprint_status(vp, attr, td, 0,
	    IO_NOMACCHECK);
	if (error != 0 ||
	    mac_veriexec_get_fingerprint_status(vp) != FINGERPRINT_VALID)
		return (error != 0 ? error : EAUTH);
	error = mac_veriexec_metadata_get_file_flags(attr->va_fsid,
	    attr->va_fileid, attr->va_gen, &flags, 0);
	if (error != 0)
		return (error);
	if ((flags & VERIEXEC_SIX_COMPAT_IMAGE) == 0 ||
	    (flags & VERIEXEC_SIX_DEVELOPER_IMAGE) != 0)
		return (EAUTH);
	return (0);
}

int
sys_six_compat_image_admit(struct thread *td,
    struct six_compat_image_admit_args *uap)
{
	struct mac_six_effect_guard effect_guard;
	struct six_handle_table *table;
	struct six_handle image;
	struct six_object *object;
	struct nameidata nd;
	struct vattr attr;
	const char *stage __unused;
	int error;

	if (uap->size != sizeof(image))
		return (EINVAL);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	memset(&effect_guard, 0, sizeof(effect_guard));
	stage = "issuer";
	error = six_compat_issuer_check(table);
	if (error != 0)
		goto out_table;
	error = mac_six_effect_guard_enter(table->sht_grant_set,
	    table->sht_domain_generation, table->sht_policy_epoch,
	    &effect_guard);
	if (error != 0)
		goto out_table;
	/* Admission checks the signed vnode, not an application file grant. */
	stage = "lookup";
	NDINIT(&nd, LOOKUP, FOLLOW | LOCKLEAF | NOMACCHECK | AUDITVNODE1,
	    UIO_USERSPACE, uap->path);
	error = namei(&nd);
	if (error != 0)
		goto out_guard;
	NDFREE_PNBUF(&nd);
	stage = "policy";
	error = six_compat_image_policy_check(td, nd.ni_vp, &attr, false);
	if (error != 0)
		goto out_vnode;
	error = six_image_alloc(table, nd.ni_vp, &object);
	if (error != 0)
		goto out_vnode;
	stage = "install";
	error = six_handle_install_object(table, object,
	    SIX_RIGHTS_COMPAT_IMAGE, &image);
	six_object_drop(object);
	if (error == 0) {
		error = copyout(&image, uap->image, sizeof(image));
		if (error != 0)
			(void)six_handle_close_value(table, &image);
	}
out_vnode:
	vput(nd.ni_vp);
out_guard:
	mac_six_effect_guard_exit(&effect_guard);
out_table:
#ifdef SIX_DEVELOPMENT_NATIVE
	if (error != 0)
		printf("SIX_COMPAT_ADMIT_ERROR stage=%s error=%d\n", stage,
		    error);
#endif
	six_handle_table_drop(table);
	return (error);
}

static int
six_compat_ticket_desc_check(struct six_handle_table *table,
    const struct six_compat_ticket_desc *desc)
{
	uint64_t generation;
	int error;

	if (desc->sct_size != sizeof(*desc) || desc->sct_flags != 0 ||
	    desc->sct_expected_generation == 0 ||
	    (desc->sct_personality != SIX_PERSONALITY_BSD &&
	    desc->sct_personality != SIX_PERSONALITY_LINUX) ||
	    desc->sct_authority_profile !=
	    SIX_COMPAT_AUTHORITY_PROFILE_MANAGED ||
	    desc->sct_confinement_flags !=
	    SIX_COMPAT_CONFINEMENT_MANAGED ||
	    desc->sct_reserved0 != 0 || desc->sct_reserved[0] != 0 ||
	    desc->sct_reserved[1] != 0)
		return (EINVAL);
	error = six_compat_issuer_check(table);
	if (error != 0)
		return (error);
	mtx_lock(&table->sht_lock);
	generation = table->sht_task_generation;
	mtx_unlock(&table->sht_lock);
	if (desc->sct_expected_generation != generation)
		return (ESTALE);
	if (generation == UINT64_MAX)
		return (EOVERFLOW);
	return (0);
}

int
sys_six_compat_ticket_create(struct thread *td,
    struct six_compat_ticket_create_args *uap)
{
	struct six_compat_ticket_desc desc;
	struct six_consumed_handle consumed;
	struct six_handle_table *table;
	struct six_handle image, ticket;
	struct six_object *object;
	struct vattr attr;
	int error;

	if (uap->size != sizeof(desc))
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	if (error != 0)
		return (error);
	error = six_handle_copyin(uap->image, &image);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_compat_ticket_desc_check(table, &desc);
	if (error != 0)
		goto out_table;
	error = six_handle_consume(table, &image,
	    SIX_RIGHT_COMPAT_TICKET_CREATE, SIX_OBJECT_IMAGE, &consumed);
	if (error != 0)
		goto out_table;
	error = vn_lock(consumed.sch_object->so_image_vp, LK_SHARED | LK_RETRY);
	if (error == 0) {
		error = six_compat_image_policy_check(td,
		    consumed.sch_object->so_image_vp, &attr, false);
		VOP_UNLOCK(consumed.sch_object->so_image_vp);
	}
	if (error != 0) {
		six_handle_release(&consumed);
		goto out_table;
	}
	error = six_compat_ticket_alloc(table, consumed.sch_object, &desc, &object);
	if (error == 0) {
		error = six_handle_install_object(table, object,
		    SIX_RIGHTS_COMPAT_TICKET_ALL, &ticket);
		six_object_drop(object);
	}
	six_handle_release(&consumed);
	if (error == 0) {
		error = copyout(&ticket, uap->ticket, sizeof(ticket));
		if (error != 0)
			(void)six_handle_close_value(table, &ticket);
	}
out_table:
	six_handle_table_drop(table);
	return (error);
}

static int
six_compat_ticket_validate(struct six_handle_table *table,
    struct six_object *ticket, bool consume)
{
	uint64_t generation;
	int error;

	mtx_lock(&table->sht_lock);
	generation = table->sht_task_generation;
	mtx_unlock(&table->sht_lock);
	mtx_lock(&ticket->so_lock);
	if (generation == UINT64_MAX)
		error = EOVERFLOW;
	else if (ticket->so_ticket_consumed)
		error = EALREADY;
	else if (ticket->so_ticket_image == NULL ||
	    ticket->so_ticket_image->so_type != SIX_OBJECT_IMAGE ||
	    ticket->so_ticket_image->so_image_vp == NULL ||
	    ticket->so_ticket_principal != table->sht_principal_object ||
	    ticket->so_ticket_domain != table->sht_domain_object ||
	    ticket->so_ticket_grant_set != table->sht_grant_set ||
	    ticket->so_ticket_task_generation != generation ||
	    ticket->so_ticket_domain_generation !=
	    table->sht_domain_generation ||
	    ticket->so_ticket_policy_epoch != table->sht_policy_epoch ||
	    (ticket->so_ticket_personality != SIX_PERSONALITY_BSD &&
	    ticket->so_ticket_personality != SIX_PERSONALITY_LINUX) ||
	    ticket->so_ticket_authority_profile !=
	    SIX_COMPAT_AUTHORITY_PROFILE_MANAGED ||
	    ticket->so_ticket_confinement_flags !=
	    SIX_COMPAT_CONFINEMENT_MANAGED)
		error = ESTALE;
	else {
		if (consume)
			ticket->so_ticket_consumed = true;
		error = 0;
	}
	mtx_unlock(&ticket->so_lock);
	return (error);
}

static int
six_compat_ticket_validate_and_mark(struct six_handle_table *table,
    struct six_object *ticket)
{

	return (six_compat_ticket_validate(table, ticket, true));
}

static int
six_compat_ticket_consume(struct six_handle_table *table,
    struct six_consumed_handle *consumed,
    struct six_task_transition **transitionp, struct vnode **vpp)
{
	struct six_task_transition *transition;
	struct six_object *ticket;
	int error;

	*transitionp = NULL;
	*vpp = NULL;
	ticket = consumed->sch_object;
	error = six_compat_ticket_validate(table, ticket, false);
	if (error != 0)
		return (error);
	error = six_task_transition_alloc(table, SIX_TASK_TRANSITION_COMPAT,
	    &transition);
	if (error != 0)
		return (error);
	error = six_compat_ticket_validate_and_mark(table, ticket);
	if (error != 0) {
		six_task_transition_free(transition);
		return (error);
	}
	transition->stt_generation = ticket->so_ticket_task_generation + 1;
	transition->stt_previous = table;
	transition->stt_effect_grant = consumed->sch_grant;
	transition->stt_effect_authority = consumed->sch_authority;
	transition->stt_effect_guard = consumed->sch_effect_guard;
	transition->stt_origins = consumed->sch_origins;
	transition->stt_personality = ticket->so_ticket_personality;
	transition->stt_authority_profile =
	    ticket->so_ticket_authority_profile;
	transition->stt_confinement_flags =
	    ticket->so_ticket_confinement_flags;
	memset(consumed, 0, sizeof(*consumed));
	*vpp = ticket->so_ticket_image->so_image_vp;
	vrefact(*vpp);
	*transitionp = transition;
	return (0);
}

int
sys_six_compat_launch(struct thread *td,
    struct six_compat_launch_args *uap)
{
	struct six_consumed_handle consumed;
	struct six_handle_table *table;
	struct six_task_transition *transition;
	struct image_args args;
	struct six_handle ticket;
	struct vmspace *oldvmspace;
	struct vnode *vp;
	int error;

	error = six_handle_copyin(uap->ticket, &ticket);
	if (error != 0)
		return (error);
	error = pre_execve(td, &oldvmspace);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		goto out_post;
	mtx_lock(&table->sht_lock);
	if (!six_rights_subset(SIX_RIGHT_COMPAT_LAUNCH,
	    table->sht_authority_ceiling))
		error = ENOTCAPABLE;
	else
		error = 0;
	mtx_unlock(&table->sht_lock);
	if (error != 0)
		goto out_table;
	error = six_handle_consume(table, &ticket, SIX_RIGHT_COMPAT_LAUNCH,
	    SIX_OBJECT_COMPAT_TICKET, &consumed);
	if (error != 0)
		goto out_table;
	error = six_compat_ticket_consume(table, &consumed, &transition, &vp);
	if (error != 0) {
		six_handle_release(&consumed);
		goto out_table;
	}

	memset(&args, 0, sizeof(args));
	args.exec_vp = vp;
	args.exec_vp_authorized = true;
	args.exec_data = transition;
	args.exec_data_free = six_task_transition_free;
	error = exec_alloc_args(&args);
	if (error == 0)
		error = exec_args_add_fname(&args, NULL, UIO_SYSSPACE);
	if (error == 0)
		error = exec_args_add_arg(&args, "six-compat", UIO_SYSSPACE);
	if (error == 0)
		error = kern_execve(td, &args, NULL, oldvmspace);
	else
		exec_free_args(&args);
	post_execve(td, error, oldvmspace);
	return (error);

out_table:
	six_handle_table_drop(table);
out_post:
	post_execve(td, error, oldvmspace);
	return (error);
}

static int
six_developer_issuer_check(struct six_handle_table *table)
{
	int error;

	error = six_compat_issuer_check(table);
	if (error != 0)
		return (error);
	if (!table->sht_domain_controller_held ||
	    !six_rights_subset(SIX_RIGHT_DEVELOPER_SPAWN,
	    table->sht_authority_ceiling))
		return (ENOTCAPABLE);
	return (0);
}

static int
six_developer_image_policy_check(struct thread *td, struct vnode *vp,
    struct vattr *attr, bool text_active)
{
	const int state = VERIEXEC_STATE_ACTIVE | VERIEXEC_STATE_LOCKED |
	    VERIEXEC_STATE_ENFORCE;
	int error, flags;

	ASSERT_VOP_LOCKED(vp, "developer image admission");
	if (vp->v_type != VREG || (vp->v_mount->mnt_flag & MNT_RDONLY) == 0 ||
	    (vp->v_mount->mnt_flag & MNT_NOEXEC) != 0 ||
	    (text_active ? vp->v_writecount >= 0 : vp->v_writecount != 0) ||
	    (mac_veriexec_in_state(state) & state) != state)
		return (EAUTH);
	error = VOP_GETATTR(vp, attr, td->td_ucred);
	if (error != 0)
		return (error);
	if ((attr->va_mode & (S_ISUID | S_ISGID)) != 0)
		return (EAUTH);
	error = mac_veriexec_metadata_fetch_fingerprint_status(vp, attr, td, 0,
	    IO_NOMACCHECK);
	if (error != 0 ||
	    mac_veriexec_get_fingerprint_status(vp) != FINGERPRINT_VALID)
		return (error != 0 ? error : EAUTH);
	error = mac_veriexec_metadata_get_file_flags(attr->va_fsid,
	    attr->va_fileid, attr->va_gen, &flags, 0);
	if (error != 0)
		return (error);
	if ((flags & VERIEXEC_SIX_DEVELOPER_IMAGE) == 0 ||
	    (flags & (VERIEXEC_SIX_LAUNCH_ROOT | VERIEXEC_SIX_COMPAT_IMAGE |
	    VERIEXEC_SIX_LAUNCH_SXI | VERIEXEC_SIX_SXI_MANIFEST |
	    VERIEXEC_SIX_SXI_PUBLISHER | VERIEXEC_SIX_SXI_ADMISSION)) != 0)
		return (EAUTH);
	return (0);
}

int
six_developer_vnode_exec_check(struct thread *td, struct vnode *vp)
{
	struct vattr attr;
	int error;

	if (!mac_six_cred_developer(td->td_ucred))
		return (0);
	if (td->td_ucred->cr_uid != 0 && SV_CURPROC_ABI() == SV_ABI_LINUX &&
	    getenv_is_true("vfs.six.unverified_linux"))
		return (0);
	error = six_developer_image_policy_check(td, vp, &attr,
	    vp->v_writecount < 0);
	return (error == 0 ? 0 : EACCES);
}

int
sys_six_boot_linux_prepare(struct thread *td,
    struct six_boot_linux_prepare_args *uap)
{
	struct six_boot_linux_desc desc;
	struct six_handle_table *table;
	struct mac_six_effect_guard guard;
	struct six_domain_effect effect;
	uint64_t principal, domain;
	int error;

	if (uap->size != sizeof(desc))
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	if (error != 0)
		return (error);
	if (desc.sbl_size != sizeof(desc) || desc.sbl_flags != 0 ||
	    desc.sbl_expected_generation == 0)
		return (EINVAL);
	if (jailed(td->td_ucred))
		return (EAUTH);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	memset(&guard, 0, sizeof(guard));
	memset(&effect, 0, sizeof(effect));
	error = six_developer_issuer_check(table);
	if (error == 0)
		error = six_domain_effect_enter(table->sht_domain_control,
		    table->sht_domain_generation, table->sht_policy_epoch, &effect);
	if (error == 0)
		error = mac_six_effect_guard_enter(table->sht_grant_set,
		    table->sht_domain_generation, table->sht_policy_epoch, &guard);
	if (error != 0)
		goto out;
	mtx_lock(&table->sht_lock);
	if (desc.sbl_expected_generation != table->sht_task_generation)
		error = ESTALE;
	principal = table->sht_principal_object->so_id;
	domain = table->sht_domain_object->so_id;
	mtx_unlock(&table->sht_lock);
	PROC_LOCK(td->td_proc);
	if (td->td_proc->p_six_handles != table ||
	    (td->td_proc->p_flag & (P_WEXIT | P_SIX_TRANSITION)) != 0)
		error = ESTALE;
	PROC_UNLOCK(td->td_proc);
	if (error == 0)
		error = six_handle_context_verify(table, td->td_ucred);
	if (error == 0)
		error = six_boot_linux_mounts(principal, domain,
		    effect.sde_generation, effect.sde_policy_epoch, &guard);
#ifdef SIX_DEVELOPMENT_NATIVE
	if (error == 0)
		printf("SIX_BOOT_LINUX_PREPARE_OK volumes=9 noexec=1 nosuid=1 "
		    "temporary=bounded caller=native-launch-root\n");
	else
		printf("SIX_BOOT_LINUX_PREPARE_ERROR error=%d\n", error);
#endif
out:
	mac_six_effect_guard_exit(&guard);
	six_domain_effect_exit(&effect);
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_developer_image_admit(struct thread *td,
    struct six_developer_image_admit_args *uap)
{
	struct mac_six_effect_guard guard;
	struct six_handle_table *table;
	struct six_handle image;
	struct six_object *object;
	struct nameidata nd;
	struct vattr attr;
	const char *stage __unused;
	int error;

	if (uap->size != sizeof(image))
		return (EINVAL);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	memset(&guard, 0, sizeof(guard));
	stage = "issuer";
	error = six_developer_issuer_check(table);
	if (error == 0)
		error = mac_six_effect_guard_enter(table->sht_grant_set,
		    table->sht_domain_generation, table->sht_policy_epoch, &guard);
	if (error != 0)
		goto out;
	stage = "lookup";
	NDINIT(&nd, LOOKUP, FOLLOW | LOCKLEAF | NOMACCHECK | AUDITVNODE1,
	    UIO_USERSPACE, uap->path);
	error = namei(&nd);
	if (error != 0)
		goto out;
	NDFREE_PNBUF(&nd);
	stage = "policy";
	error = six_developer_image_policy_check(td, nd.ni_vp, &attr, false);
	if (error == 0) {
		stage = "install";
		error = six_image_alloc(table, nd.ni_vp, &object);
	}
	if (error == 0) {
		object->so_type = SIX_OBJECT_DEVELOPER_IMAGE;
		error = six_handle_install_object(table, object,
		    SIX_RIGHTS_DEVELOPER_IMAGE, &image);
		six_object_drop(object);
		if (error == 0) {
			error = copyout(&image, uap->image, sizeof(image));
			if (error != 0)
				(void)six_handle_close_value(table, &image);
		}
	}
	vput(nd.ni_vp);
out:
#ifdef SIX_DEVELOPMENT_NATIVE
	if (error != 0)
		printf("SIX_DEVELOPER_ADMIT_ERROR stage=%s error=%d\n",
		    stage, error);
#endif
	mac_six_effect_guard_exit(&guard);
	six_handle_table_drop(table);
	return (error);
}

static int
six_developer_ticket_desc_check(struct six_handle_table *table,
    const struct six_developer_ticket_desc *desc)
{
	u_int class;
	int error;

	if (desc->sdd_size != sizeof(*desc) ||
	    (desc->sdd_flags != SIX_DEVELOPER_UNCONFINED &&
	    desc->sdd_flags != (SIX_DEVELOPER_UNCONFINED |
	    SIX_DEVELOPER_SYSTEM)) ||
	    desc->sdd_expected_generation == 0 ||
	    ((desc->sdd_flags & SIX_DEVELOPER_SYSTEM) != 0 ?
	    desc->sdd_uid != 0 || desc->sdd_gid != 0 :
	    desc->sdd_uid == 0 || desc->sdd_gid == 0) ||
	    desc->sdd_uid == UINT32_MAX ||
	    desc->sdd_gid == UINT32_MAX || desc->sdd_reserved0 != 0 ||
	    desc->sdd_reserved != 0 ||
	    (desc->sdd_personality != SIX_PERSONALITY_BSD &&
	    desc->sdd_personality != SIX_PERSONALITY_LINUX))
		return (EINVAL);
	for (class = 0; class < SIX_DOMAIN_RESOURCE_COUNT; class++)
		if (desc->sdd_limits[class] == 0)
			return (EINVAL);
	error = six_developer_issuer_check(table);
	if (error != 0)
		return (error);
	if (desc->sdd_expected_generation != table->sht_task_generation)
		return (ESTALE);
	return (0);
}

int
sys_six_developer_ticket_create(struct thread *td,
    struct six_developer_ticket_create_args *uap)
{
	struct six_developer_ticket_desc desc;
	struct six_developer_ticket_info info;
	struct six_compat_ticket_desc binding;
	struct six_domain_config config;
	struct six_domain_effect effect;
	struct six_domain_charge *memory;
	struct six_consumed_handle image;
	struct six_handle image_handle;
	struct six_handle_table *table;
	struct six_launch_domain *launch;
	struct six_grant_set *grants;
	struct six_object *object;
	struct vattr attr;
	uint64_t principal;
	int error;

	if (uap->size != sizeof(desc))
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	if (error == 0)
		error = six_handle_copyin(uap->image, &image_handle);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	launch = NULL;
	memset(&image, 0, sizeof(image));
	memset(&effect, 0, sizeof(effect));
	error = six_developer_ticket_desc_check(table, &desc);
	if (error != 0)
		goto out;
	error = six_handle_consume(table, &image_handle, SIX_RIGHT_QUERY,
	    SIX_OBJECT_DEVELOPER_IMAGE, &image);
	if (error == 0)
		error = six_domain_effect_enter(table->sht_domain_control,
		    table->sht_domain_generation, table->sht_policy_epoch, &effect);
	if (error != 0)
		goto out;
	vn_lock(image.sch_object->so_image_vp, LK_SHARED | LK_RETRY);
	error = six_developer_image_policy_check(td,
	    image.sch_object->so_image_vp, &attr, false);
	VOP_UNLOCK(image.sch_object->so_image_vp);
	if (error != 0)
		goto out;
	principal = six_identity_id();
	if (principal == 0) {
		error = EOVERFLOW;
		goto out;
	}
	error = six_domain_charge_try_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*launch),
	    table->sht_domain_generation, &memory);
	if (error != 0)
		goto out;
	launch = malloc(sizeof(*launch), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	launch->sld_memory = memory;
	refcount_init(&launch->sld_refs, 1);
	error = six_identity_alloc_domain(table, SIX_OBJECT_DOMAIN, 1,
	    &launch->sld_identity);
	if (error != 0)
		goto out;
	error = mac_six_grant_set_alloc_owned(table->sht_domain_control,
	    table->sht_domain_generation, 1, table->sht_policy_epoch, &grants);
	if (error != 0)
		goto out;
	memset(&config, 0, sizeof(config));
	config.sdc_id = launch->sld_identity->so_id;
	config.sdc_generation = 1;
	config.sdc_policy_epoch = table->sht_policy_epoch;
	config.sdc_image_id = image.sch_object->so_id;
	config.sdc_grant_set = grants;
	memcpy(config.sdc_limits.sdl_limit, desc.sdd_limits,
	    sizeof(config.sdc_limits.sdl_limit));
	error = six_domain_create(&table->sht_domain_controller, &config,
	    &launch->sld_domain, &launch->sld_controller);
	mac_six_grant_set_drop(grants);
	if (error != 0)
		goto out;
	launch->sld_image = image.sch_grant;
	six_grant_hold(launch->sld_image);
	memset(&binding, 0, sizeof(binding));
	binding.sct_expected_generation = desc.sdd_expected_generation;
	binding.sct_personality = desc.sdd_personality;
	error = six_compat_ticket_alloc(table, image.sch_object, &binding, &object);
	if (error != 0)
		goto out;
	object->so_type = SIX_OBJECT_DEVELOPER_TICKET;
	object->so_developer_launch = launch;
	refcount_acquire(&launch->sld_refs);
	object->so_developer_principal = principal;
	object->so_developer_uid = desc.sdd_uid;
	object->so_developer_gid = desc.sdd_gid;
	object->so_ticket_confinement_flags = desc.sdd_flags;
	memset(&info, 0, sizeof(info));
	info.sdti_domain.sdt_owner = table->sht_domain_object->so_id;
	info.sdti_domain.sdt_domain = config.sdc_id;
	error = six_handle_install_object(table, object,
	    SIX_RIGHTS_DEVELOPER_TICKET, &info.sdti_ticket);
	six_object_drop(object);
	if (error != 0)
		goto out;
	error = copyout(&info, uap->info, sizeof(info));
	if (error != 0) {
		(void)six_handle_close_value(table, &info.sdti_ticket);
		goto out;
	}
	PROC_LOCK(td->td_proc);
	if (td->td_proc->p_six_handles != table ||
	    (td->td_proc->p_flag & (P_WEXIT | P_SIX_TRANSITION)) != 0)
		error = ESTALE;
	else {
		mtx_lock(&table->sht_lock);
		LIST_INSERT_HEAD(&table->sht_launch_domains, launch, sld_link);
		mtx_unlock(&table->sht_lock);
		launch = NULL;
	}
	PROC_UNLOCK(td->td_proc);
	if (error != 0)
		(void)six_handle_close_value(table, &info.sdti_ticket);
out:
	if (launch != NULL)
		six_launch_domain_free(launch);
	six_domain_effect_exit(&effect);
	if (image.sch_grant != NULL)
		six_handle_release(&image);
	six_handle_table_drop(table);
	return (error);
}

static int
six_developer_ticket_mark(struct six_handle_table *table,
    struct six_object *ticket)
{
	struct six_launch_domain *launch;
	int error;

	mtx_lock(&ticket->so_lock);
	launch = ticket->so_developer_launch;
	if (ticket->so_ticket_consumed)
		error = EALREADY;
	else if (ticket->so_type != SIX_OBJECT_DEVELOPER_TICKET ||
	    ticket->so_ticket_image == NULL ||
	    ticket->so_ticket_image->so_type != SIX_OBJECT_DEVELOPER_IMAGE ||
	    ticket->so_ticket_image->so_image_vp == NULL || launch == NULL ||
	    launch->sld_domain == NULL ||
	    launch->sld_image == NULL || launch->sld_image->sg_authority->sa_object !=
	    ticket->so_ticket_image ||
	    six_domain_grant_set(launch->sld_domain) == table->sht_grant_set ||
	    ticket->so_ticket_principal != table->sht_principal_object ||
	    ticket->so_ticket_domain != table->sht_domain_object ||
	    ticket->so_ticket_grant_set != table->sht_grant_set ||
	    ticket->so_ticket_task_generation != table->sht_task_generation ||
	    ticket->so_ticket_domain_generation != table->sht_domain_generation ||
	    ticket->so_ticket_policy_epoch != table->sht_policy_epoch ||
	    six_domain_generation(launch->sld_domain) != 1 ||
	    six_domain_policy_epoch(launch->sld_domain) !=
	    ticket->so_ticket_policy_epoch ||
	    (ticket->so_ticket_confinement_flags & SIX_DEVELOPER_UNCONFINED) == 0 ||
	    ticket->so_developer_principal == 0 ||
	    ((ticket->so_ticket_confinement_flags & SIX_DEVELOPER_SYSTEM) != 0 ?
	    ticket->so_developer_uid != 0 || ticket->so_developer_gid != 0 :
	    ticket->so_developer_uid == 0 || ticket->so_developer_gid == 0) ||
	    (ticket->so_ticket_personality != SIX_PERSONALITY_BSD &&
	    ticket->so_ticket_personality != SIX_PERSONALITY_LINUX))
		error = ESTALE;
	else {
		ticket->so_ticket_consumed = true;
		error = 0;
	}
	mtx_unlock(&ticket->so_lock);
	return (error);
}

/* The callout owns the argument storage through the publication handshake. */
static void
six_developer_exec_free(void *data __unused)
{
}

static int
six_developer_start_alloc(struct six_handle_table *table,
    struct six_developer_start **startp)
{
	struct six_developer_start *start;
	struct six_domain_charge *memory;
	int error;

	*startp = NULL;
	if (table->sht_domain_control == NULL)
		return (ENOTCAPABLE);
	error = six_domain_charge_try_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*start) +
	    (uint64_t)exec_map_entry_size, table->sht_domain_generation, &memory);
	if (error != 0)
		return (error);
	start = malloc(sizeof(*start), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	refcount_init(&start->sds_refs, 1);
	start->sds_memory_charge = memory;
	mtx_init(&start->sds_lock, "six developer start", NULL, MTX_DEF);
	cv_init(&start->sds_cv, "sixdev");
	*startp = start;
	return (0);
}

static void
six_developer_start_drop(struct six_developer_start *start)
{
	struct six_domain_charge *memory;

	if (!refcount_release(&start->sds_refs))
		return;
	exec_free_args(&start->sds_args);
	if (start->sds_vp != NULL)
		vrele(start->sds_vp);
	cv_destroy(&start->sds_cv);
	mtx_destroy(&start->sds_lock);
	memory = start->sds_memory_charge;
	free(start, M_SIX_HANDLE);
	six_domain_charge_release(memory);
}

void *
six_handle_exec_cookie(const struct image_args *args)
{

	return (args->exec_data_free == six_developer_exec_free ?
	    args->exec_data : NULL);
}

/* Fatal exec errors bypass the callout return after destroying its VM. */
void
six_handle_exec_abort(void *cookie, int error)
{
	struct six_developer_start *start;

	start = cookie;
	if (start == NULL)
		return;
	mtx_lock(&start->sds_lock);
	start->sds_error = error;
	start->sds_complete = true;
	start->sds_abort = true;
	cv_broadcast(&start->sds_cv);
	mtx_unlock(&start->sds_lock);
	six_developer_start_drop(start);
}

static int
six_developer_spawn_desc_check(const struct six_developer_spawn_desc *desc)
{

	if (desc->sds_size != sizeof(*desc) ||
	    desc->sds_flags != SIX_DEVELOPER_UNCONFINED ||
	    desc->sds_argc == 0 || desc->sds_argc > SIX_DEVELOPER_VECTOR_MAX ||
	    desc->sds_envc > SIX_DEVELOPER_VECTOR_MAX ||
	    desc->sds_strings == 0 || desc->sds_strings_size == 0 ||
	    desc->sds_strings_size > SIX_DEVELOPER_STRINGS_MAX ||
	    desc->sds_reserved != 0)
		return (EINVAL);
	return (0);
}

static int
six_developer_args(struct six_handle_table *table,
    struct six_developer_start *start,
    const struct six_developer_spawn_desc *desc)
{
	struct six_domain_charge *memory;
	char *strings, *entry, *end;
	uint32_t i, count;
	int error;

	error = six_developer_spawn_desc_check(desc);
	if (error != 0)
		return (error);
	error = six_domain_charge_try_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_MEMORY, desc->sds_strings_size,
	    table->sht_domain_generation, &memory);
	if (error != 0)
		return (error);
	strings = malloc(desc->sds_strings_size, M_SIX_HANDLE, M_WAITOK);
	error = copyin((const void *)(uintptr_t)desc->sds_strings, strings,
	    desc->sds_strings_size);
	if (error != 0)
		goto out;
	error = exec_alloc_args(&start->sds_args);
	if (error == 0)
		error = exec_args_add_fname(&start->sds_args, NULL, UIO_SYSSPACE);
	entry = strings;
	end = strings + desc->sds_strings_size;
	count = desc->sds_argc + desc->sds_envc;
	for (i = 0; error == 0 && i < count; i++) {
		if (entry == end || memchr(entry, '\0', end - entry) == NULL ||
		    (i == 0 && *entry == '\0')) {
			error = EINVAL;
			break;
		}
		if (i < desc->sds_argc)
			error = exec_args_add_arg(&start->sds_args, entry, UIO_SYSSPACE);
		else if (strchr(entry, '=') == NULL || *entry == '=')
			error = EINVAL;
		else
			error = exec_args_add_env(&start->sds_args, entry, UIO_SYSSPACE);
		entry += strlen(entry) + 1;
	}
	if (error == 0 && entry != end)
		error = EINVAL;
out:
	free(strings, M_SIX_HANDLE);
	six_domain_charge_release(memory);
	return (error);
}

static void
six_developer_start(void *arg)
{
	struct six_developer_start *start;
	struct thread *td;
	struct vmspace *oldvmspace;
	bool abort;
	int error;

	start = arg;
	td = curthread;
	mtx_lock(&start->sds_lock);
	abort = start->sds_abort;
	mtx_unlock(&start->sds_lock);
	if (abort) {
		six_developer_start_drop(start);
		exit1(td, 127, 0);
	}
	memset(td->td_frame, 0, sizeof(*td->td_frame));
	oldvmspace = td->td_proc->p_vmspace;
	error = kern_execve(td, &start->sds_args, NULL, oldvmspace);
	KASSERT(error != 0, ("developer exec did not return EJUSTRETURN"));
	if (error == EJUSTRETURN)
		exec_cleanup(td, oldvmspace);
	mtx_lock(&start->sds_lock);
	start->sds_error = error == EJUSTRETURN ? 0 : error;
	start->sds_complete = true;
	cv_broadcast(&start->sds_cv);
	while (!start->sds_released)
		cv_wait(&start->sds_cv, &start->sds_lock);
	abort = start->sds_abort || start->sds_error != 0;
	mtx_unlock(&start->sds_lock);
	six_developer_start_drop(start);
	if (abort)
		exit1(td, 127, 0);
}

int
sys_six_developer_spawn(struct thread *td,
    struct six_developer_spawn_args *uap)
{
	const uint64_t task_rights = SIX_RIGHT_QUERY | SIX_RIGHT_REVOKE |
	    SIX_RIGHT_TASK_WAIT;
	struct six_developer_spawn_desc desc;
	struct six_developer_start *start;
	struct six_consumed_handle consumed;
	struct six_domain_effect effect;
	struct mac_six_effect_guard guard;
	struct six_domain_charge *charge;
	struct six_handle_table *table;
	struct six_object *ticket, *task_object;
	struct six_grant *task_grant;
	struct six_handle task;
	struct fork_req fr;
	struct proc *child;
	struct thread *child_td;
	struct ucred *cred, *oldcred;
	struct file *fp;
	struct vattr attr;
	bool installed, scheduled;
	int error;

	if (uap->size != sizeof(desc))
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	start = NULL;
	charge = NULL;
	cred = NULL;
	task_grant = NULL;
	task_object = NULL;
	child = NULL;
	installed = scheduled = false;
	memset(&consumed, 0, sizeof(consumed));
	memset(&effect, 0, sizeof(effect));
	memset(&guard, 0, sizeof(guard));
	error = six_developer_issuer_check(table);
	if (error != 0)
		goto out;
	error = six_developer_spawn_desc_check(&desc);
	if (error == 0)
		error = six_developer_start_alloc(table, &start);
	if (error == 0)
		error = six_developer_args(table, start, &desc);
	if (error != 0)
		goto out;
	error = six_handle_consume(table, &desc.sds_ticket,
	    SIX_RIGHT_DEVELOPER_SPAWN, SIX_OBJECT_DEVELOPER_TICKET, &consumed);
	if (error != 0)
		goto out;
	ticket = consumed.sch_object;
	error = six_developer_ticket_mark(table, ticket);
	if (error == 0)
		error = six_domain_effect_enter(ticket->so_developer_launch->sld_domain,
		    1, ticket->so_ticket_policy_epoch, &effect);
	if (error == 0)
		error = mac_six_effect_guard_enter(six_domain_grant_set(
		    effect.sde_domain), effect.sde_generation,
		    effect.sde_policy_epoch, &guard);
	if (error != 0)
		goto out;
	start->sds_vp = ticket->so_ticket_image->so_image_vp;
	vrefact(start->sds_vp);
	vn_lock(start->sds_vp, LK_SHARED | LK_RETRY);
	error = six_developer_image_policy_check(td, start->sds_vp, &attr, false);
	VOP_UNLOCK(start->sds_vp);
	if (error != 0)
		goto out;
	cred = crdup(td->td_ucred);
	error = mac_six_developer_bind(cred, td->td_ucred, effect.sde_domain,
	    ticket->so_developer_principal, ticket->so_ticket_personality,
	    ticket->so_developer_uid, ticket->so_developer_gid,
	    (ticket->so_ticket_confinement_flags & SIX_DEVELOPER_SYSTEM) != 0);
	if (error == 0)
		error = six_domain_charge_try_acquire(effect.sde_domain,
		    SIX_DOMAIN_CHARGE_TASK, 1, effect.sde_generation, &charge);
	if (error != 0)
		goto out;
	start->sds_personality = ticket->so_ticket_personality;
	start->sds_args.exec_vp = start->sds_vp;
	vrefact(start->sds_args.exec_vp);
	start->sds_args.exec_vp_authorized = true;
	start->sds_args.exec_data = start;
	start->sds_args.exec_data_free = six_developer_exec_free;
	error = six_task_alloc(table, &task_object);
	if (error != 0)
		goto out;
	task_object->so_task_charge = charge;
	charge = NULL;
	error = six_handle_grant_alloc(table, task_object, task_rights,
	    &task_grant);
	if (error != 0)
		goto out;
	memset(&fr, 0, sizeof(fr));
	fp = NULL;
	fr.fr_flags = RFCFDG | RFPROC | RFSTOPPED | RFPROCDESC;
	fr.fr_procp = &child;
	fr.fr_pd_fp = &fp;
	fr.fr_six_domain = effect.sde_domain;
	fr.fr_six_domain_generation = effect.sde_generation;
	fr.fr_six_policy_epoch = effect.sde_policy_epoch;
	error = fork1(td, &fr);
	if (error != 0)
		goto out;
	refcount_acquire(&start->sds_refs);
	child_td = FIRST_THREAD_IN_PROC(child);
	cpu_fork_kthread_handler(child_td, six_developer_start, start);
	task_object->so_task_file = fp;
	sx_xlock(&task_grant->sg_authority->sa_lock);
	PROC_LOCK(child);
	KASSERT(child->p_six_handles == NULL && child->p_six_task_charge == NULL,
	    ("developer child inherited native authority"));
	child->p_six_task_charge = task_object->so_task_charge;
	six_domain_charge_ref(child->p_six_task_charge);
	oldcred = child->p_ucred;
	if (!proc_set_cred_enforce_proc_lim(child, cred)) {
		PROC_UNLOCK(child);
		sx_xunlock(&task_grant->sg_authority->sa_lock);
		error = EAGAIN;
		goto out;
	}
	cred = NULL;
	crcowfree(child_td);
	child_td->td_realucred = crcowget(child->p_ucred);
	child_td->td_ucred = child_td->td_realucred;
	error = six_task_procdesc_bind(task_grant, child);
	PROC_UNLOCK(child);
	crfree(oldcred);
	sx_xunlock(&task_grant->sg_authority->sa_lock);
	if (error != 0)
		goto out;
	six_task_schedule(child);
	scheduled = true;
	mtx_lock(&start->sds_lock);
	while (!start->sds_complete)
		cv_wait(&start->sds_cv, &start->sds_lock);
	error = start->sds_error;
	mtx_unlock(&start->sds_lock);
	if (error != 0)
		goto out;
	PROC_LOCK(td->td_proc);
	if (td->td_proc->p_six_handles != table ||
	    (td->td_proc->p_flag & (P_WEXIT | P_SIX_TRANSITION)) != 0)
		error = ESTALE;
	PROC_UNLOCK(td->td_proc);
	if (error != 0)
		goto out;
	six_grant_hold(task_grant);
	sx_xlock(&task_grant->sg_authority->sa_lock);
	mtx_lock(&table->sht_lock);
	error = six_handle_install_locked(table, task_grant, task_rights, &task);
	mtx_unlock(&table->sht_lock);
	sx_xunlock(&task_grant->sg_authority->sa_lock);
	if (error != 0) {
		six_grant_drop(task_grant);
		goto out;
	}
	installed = true;
	error = copyout(&task, uap->task, sizeof(task));
#ifdef SIX_DEVELOPMENT_NATIVE
	if (error == 0)
		printf("SIX_DEVELOPER_SPAWN_OK personality=%u unconfined=1 "
		    "identity=unprivileged native_pid1=retained\n",
		    start->sds_personality);
#endif
out:
	if (child != NULL) {
		mtx_lock(&start->sds_lock);
		start->sds_abort = error != 0;
		start->sds_released = true;
		cv_broadcast(&start->sds_cv);
		mtx_unlock(&start->sds_lock);
		if (!scheduled)
			six_task_schedule(child);
	}
	if (error != 0 && installed)
		(void)six_handle_close_value(table, &task);
	if (task_grant != NULL)
		six_grant_drop(task_grant);
	if (task_object != NULL)
		six_object_drop(task_object);
	if (cred != NULL)
		crfree(cred);
	six_domain_charge_release(charge);
	if (start != NULL)
		six_developer_start_drop(start);
	mac_six_effect_guard_exit(&guard);
	six_domain_effect_exit(&effect);
	if (consumed.sch_grant != NULL)
		six_handle_release(&consumed);
	six_handle_table_drop(table);
	return (error);
}

#ifdef SIX_DEVELOPMENT_NATIVE
static int
six_compat_launch_tests(void)
{
	struct six_compat_ticket_desc desc;
	struct six_handle_table *table;
	struct six_object image, ticket;
	struct sysentvec sv;
	int error;

	table = six_handle_table_alloc();
	table->sht_task_generation = 7;
	table->sht_kernel_launch_root = true;
	table->sht_confinement_flags = MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_NATIVE | MAC_SIX_CONTEXT_LAUNCH_ROOT;
	table->sht_principal_object =
	    six_identity_alloc(SIX_OBJECT_PRINCIPAL, 1);
	table->sht_domain_object =
	    six_identity_alloc(SIX_OBJECT_DOMAIN,
	    table->sht_domain_generation);
	if (table->sht_principal_object == NULL ||
	    table->sht_domain_object == NULL) {
		error = EOVERFLOW;
		goto out;
	}
	memset(&desc, 0, sizeof(desc));
	desc.sct_size = sizeof(desc);
	desc.sct_expected_generation = table->sht_task_generation;
	desc.sct_personality = SIX_PERSONALITY_BSD;
	desc.sct_authority_profile =
	    SIX_COMPAT_AUTHORITY_PROFILE_MANAGED;
	desc.sct_confinement_flags = SIX_COMPAT_CONFINEMENT_MANAGED;
	error = six_compat_ticket_desc_check(table, &desc);
	if (error != 0)
		goto out;
	desc.sct_personality = SIX_PERSONALITY_NATIVE;
	if (six_compat_ticket_desc_check(table, &desc) != EINVAL) {
		error = EIO;
		goto out;
	}
	desc.sct_personality = SIX_PERSONALITY_LINUX;
	desc.sct_expected_generation++;
	if (six_compat_ticket_desc_check(table, &desc) != ESTALE) {
		error = EIO;
		goto out;
	}
	desc.sct_expected_generation--;
	desc.sct_authority_profile = 0;
	if (six_compat_ticket_desc_check(table, &desc) != EINVAL) {
		error = EIO;
		goto out;
	}
	desc.sct_authority_profile =
	    SIX_COMPAT_AUTHORITY_PROFILE_MANAGED;
	desc.sct_confinement_flags = 0;
	if (six_compat_ticket_desc_check(table, &desc) != EINVAL) {
		error = EIO;
		goto out;
	}
	desc.sct_confinement_flags = SIX_COMPAT_CONFINEMENT_MANAGED;
	table->sht_supervised_task = true;
	if (six_compat_ticket_desc_check(table, &desc) != ENOTCAPABLE) {
		error = EIO;
		goto out;
	}
	table->sht_supervised_task = false;
	table->sht_kernel_launch_root = false;
	if (six_compat_ticket_desc_check(table, &desc) != ENOTCAPABLE) {
		error = EIO;
		goto out;
	}
	table->sht_kernel_launch_root = true;
	table->sht_task_generation = UINT64_MAX;
	desc.sct_expected_generation = UINT64_MAX;
	if (six_compat_ticket_desc_check(table, &desc) != EOVERFLOW) {
		error = EIO;
		goto out;
	}
	table->sht_task_generation = 7;
	desc.sct_expected_generation = 7;

	memset(&sv, 0, sizeof(sv));
	sv.sv_flags = SV_ABI_FREEBSD;
	if (six_compat_personality(&sv) != SIX_PERSONALITY_BSD) {
		error = EIO;
		goto out;
	}
	sv.sv_flags = SV_ABI_LINUX;
	if (six_compat_personality(&sv) != SIX_PERSONALITY_LINUX) {
		error = EIO;
		goto out;
	}
	sv.sv_flags = SV_ABI_SIX;
	if (six_compat_personality(&sv) != 0) {
		error = EIO;
		goto out;
	}

	memset(&image, 0, sizeof(image));
	image.so_type = SIX_OBJECT_IMAGE;
	image.so_image_vp = (struct vnode *)(uintptr_t)1;
	memset(&ticket, 0, sizeof(ticket));
	mtx_init(&ticket.so_lock, "six compat test", NULL, MTX_DEF);
	ticket.so_type = SIX_OBJECT_COMPAT_TICKET;
	ticket.so_ticket_image = &image;
	ticket.so_ticket_principal = table->sht_principal_object;
	ticket.so_ticket_domain = table->sht_domain_object;
	ticket.so_ticket_grant_set = table->sht_grant_set;
	ticket.so_ticket_task_generation = table->sht_task_generation;
	ticket.so_ticket_domain_generation = table->sht_domain_generation;
	ticket.so_ticket_policy_epoch = table->sht_policy_epoch;
	ticket.so_ticket_personality = SIX_PERSONALITY_LINUX;
	ticket.so_ticket_authority_profile =
	    SIX_COMPAT_AUTHORITY_PROFILE_MANAGED;
	ticket.so_ticket_confinement_flags =
	    SIX_COMPAT_CONFINEMENT_MANAGED;
	if (six_compat_ticket_validate(table, &ticket, false) != 0 ||
	    ticket.so_ticket_consumed) {
		error = EIO;
		goto out_ticket;
	}
	if (six_compat_ticket_validate_and_mark(table, &ticket) != 0 ||
	    six_compat_ticket_validate_and_mark(table, &ticket) != EALREADY) {
		error = EIO;
		goto out_ticket;
	}
	ticket.so_ticket_consumed = false;
	ticket.so_ticket_domain_generation++;
	if (six_compat_ticket_validate_and_mark(table, &ticket) != ESTALE ||
	    ticket.so_ticket_consumed) {
		error = EIO;
		goto out_ticket;
	}
	ticket.so_ticket_domain_generation--;
	ticket.so_ticket_principal = table->sht_domain_object;
	if (six_compat_ticket_validate_and_mark(table, &ticket) != ESTALE ||
	    ticket.so_ticket_consumed) {
		error = EIO;
		goto out_ticket;
	}
	ticket.so_ticket_principal = table->sht_principal_object;
	ticket.so_ticket_domain = table->sht_principal_object;
	if (six_compat_ticket_validate_and_mark(table, &ticket) != ESTALE ||
	    ticket.so_ticket_consumed) {
		error = EIO;
		goto out_ticket;
	}
	ticket.so_ticket_domain = table->sht_domain_object;
	ticket.so_ticket_image = NULL;
	if (six_compat_ticket_validate_and_mark(table, &ticket) != ESTALE ||
	    ticket.so_ticket_consumed) {
		error = EIO;
		goto out_ticket;
	}
	ticket.so_ticket_image = &image;
	ticket.so_ticket_personality = SIX_PERSONALITY_NATIVE;
	if (six_compat_ticket_validate_and_mark(table, &ticket) != ESTALE ||
	    ticket.so_ticket_consumed) {
		error = EIO;
		goto out_ticket;
	}
	ticket.so_ticket_personality = SIX_PERSONALITY_LINUX;
	ticket.so_ticket_authority_profile = 0;
	if (six_compat_ticket_validate_and_mark(table, &ticket) != ESTALE ||
	    ticket.so_ticket_consumed) {
		error = EIO;
		goto out_ticket;
	}
	ticket.so_ticket_authority_profile =
	    SIX_COMPAT_AUTHORITY_PROFILE_MANAGED;
	ticket.so_ticket_confinement_flags = 0;
	if (six_compat_ticket_validate_and_mark(table, &ticket) != ESTALE ||
	    ticket.so_ticket_consumed) {
		error = EIO;
		goto out_ticket;
	}
	ticket.so_ticket_confinement_flags =
	    SIX_COMPAT_CONFINEMENT_MANAGED;
	ticket.so_ticket_policy_epoch++;
	if (six_compat_ticket_validate_and_mark(table, &ticket) != ESTALE ||
	    ticket.so_ticket_consumed) {
		error = EIO;
		goto out_ticket;
	}
	ticket.so_ticket_policy_epoch--;
	ticket.so_ticket_task_generation++;
	if (six_compat_ticket_validate_and_mark(table, &ticket) != ESTALE ||
	    ticket.so_ticket_consumed) {
		error = EIO;
		goto out_ticket;
	}
	ticket.so_ticket_task_generation--;
	ticket.so_ticket_grant_set =
	    (struct six_grant_set *)(uintptr_t)1;
	if (six_compat_ticket_validate_and_mark(table, &ticket) != ESTALE ||
	    ticket.so_ticket_consumed) {
		error = EIO;
		goto out_ticket;
	}
	error = 0;
out_ticket:
	mtx_destroy(&ticket.so_lock);
out:
	six_handle_table_drop(table);
	return (error);
}

static void
six_compat_launch_test_main(void)
{
	int error;

	error = six_compat_launch_tests();
	if (error == 0) {
		printf("SIX_S3_COMPAT_TICKET_OK single_use=1 "
		    "personality=bound image=bound principal=bound "
		    "domain_generation=bound profile=bound\n");
		printf("SIX_S3_COMPAT_NEGATIVE_OK replay=1 stale=10 "
		    "native=1 profile=2 confinement=2 "
		    "unapproved_issuer=2 overflow=1\n");
		atomic_store_rel_int(&six_compat_launch_status, 1);
	} else {
		printf("SIX_S3_COMPAT_TICKET_FAIL error=%d\n", error);
		atomic_store_rel_int(&six_compat_launch_status, 2);
	}
	kproc_exit(0);
}

static struct kproc_desc six_compat_launch_test_kp = {
	.arg0 = "six_compat_launch",
	.func = six_compat_launch_test_main,
};
SYSINIT(six_compat_launch, SI_SUB_KTHREAD_INIT, SI_ORDER_ANY, kproc_start,
    &six_compat_launch_test_kp);
#endif

#if defined(SIX_DEVELOPMENT_NATIVE) && defined(COMPAT_LINUX)
static volatile u_int six_linux_policy_status;

static int
six_linux_policy_status_sysctl(SYSCTL_HANDLER_ARGS)
{
	int status;

	status = atomic_load_acq_int(&six_linux_policy_status);
	return (sysctl_handle_int(oidp, &status, 0, req));
}
SYSCTL_PROC(_debug_six, OID_AUTO, linux_policy_status,
    CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    six_linux_policy_status_sysctl, "I",
    "Linux personality syscall deny-set test status");

/*
 * Table-driven check of the Linux personality deny-set.  Each row is a Linux
 * system-call number with representative register arguments and the decision
 * six_linux_policy_arg_decision() must return for a confined process.  The
 * allowed rows are the positive control: they prove the policy does not
 * over-deny the ordinary calls (read/write/futex/thread-clone/...) that a
 * confined Linux workload still relies on, while the EPERM rows prove every
 * escape-hatch call is refused.  The paired unconfined control -- the same
 * probes run under a Linux personality with no shadow credential, where the
 * calls instead reach the Linuxulator -- lives in tools/six/linux-abi.
 *
 * Raw ioctl request numbers are used for the ioctl rows to avoid pulling the
 * Linuxulator ioctl header into this file: 0x5401 is LINUX_TCGETS (on the
 * allowlist), 0xc0406400 is DRM_IOCTL_VERSION, 0x40086200 is
 * DMA_BUF_IOCTL_SYNC, 0x8912 is SIOCGIFCONF (network configuration, denied)
 * and 0xae01 is KVM_CREATE_VM (denied).
 */
struct six_linux_policy_case {
	u_int		slc_code;
	uint64_t	slc_arg0;
	uint64_t	slc_arg1;
	int		slc_expected;
	const char	*slc_name;
};

static const struct six_linux_policy_case six_linux_policy_cases[] = {
	/* Positive control: ordinary calls remain allowed. */
	{ LINUX_SYS_read,			0, 0, 0, "read" },
	{ LINUX_SYS_linux_write,		0, 0, 0, "write" },
	{ LINUX_SYS_linux_getpid,		0, 0, 0, "getpid" },
	{ LINUX_SYS_linux_openat,		0, 0, 0, "openat" },
	{ LINUX_SYS_linux_sys_futex,		0, 0, 0, "futex" },
	{ LINUX_SYS_linux_epoll_create1,	0, 0, 0, "epoll_create1" },
	{ LINUX_SYS_linux_clone,
	    LINUX_CLONE_VM | LINUX_CLONE_FS | LINUX_CLONE_FILES |
	    LINUX_CLONE_SIGHAND | LINUX_CLONE_THREAD, 0, 0, "clone-thread" },
	{ LINUX_SYS_linux_prctl,		LINUX_PR_SET_NAME, 0, 0,
	    "prctl-name" },
	{ LINUX_SYS_linux_ioctl,		0, 0x5401 /* TCGETS */, 0,
	    "ioctl-tcgets" },
	{ LINUX_SYS_linux_ioctl,		0, 0xc0406400, 0,
	    "ioctl-drm-version" },
	{ LINUX_SYS_linux_ioctl,		0, 0x40086200, 0,
	    "ioctl-dmabuf-sync" },

	/* Local sockets carry Wayland and D-Bus; the MAC policy gates them. */
	{ LINUX_SYS_linux_socket,		1, 1, 0, "socket-unix" },
	{ LINUX_SYS_linux_socketpair,		1, 1, 0, "socketpair-unix" },
	{ LINUX_SYS_linux_connect,		0, 0, 0, "connect" },
	{ LINUX_SYS_linux_accept,		0, 0, 0, "accept" },
	{ LINUX_SYS_linux_sendto,		0, 0, 0, "sendto" },
	{ LINUX_SYS_linux_recvfrom,		0, 0, 0, "recvfrom" },
	{ LINUX_SYS_linux_sendmsg,		0, 0, 0, "sendmsg" },
	{ LINUX_SYS_linux_recvmsg,		0, 0, 0, "recvmsg" },
	{ LINUX_SYS_linux_shutdown,		0, 0, 0, "shutdown" },
	{ LINUX_SYS_linux_bind,			0, 0, 0, "bind" },
	{ LINUX_SYS_linux_listen,		0, 0, 0, "listen" },
	{ LINUX_SYS_linux_getsockname,		0, 0, 0, "getsockname" },
	{ LINUX_SYS_linux_getpeername,		0, 0, 0, "getpeername" },
	{ LINUX_SYS_linux_setsockopt,		0, 0, 0, "setsockopt" },
	{ LINUX_SYS_linux_getsockopt,		0, 0, 0, "getsockopt" },
	{ LINUX_SYS_linux_accept4,		0, 0, 0, "accept4" },
	{ LINUX_SYS_linux_recvmmsg,		0, 0, 0, "recvmmsg" },
	{ LINUX_SYS_linux_sendmmsg,		0, 0, 0, "sendmmsg" },

	/* Deny-set: network families are owned by a native SIX service. */
	{ LINUX_SYS_linux_socket,		2, 1, EPERM, "socket-inet" },
	{ LINUX_SYS_linux_socket,		10, 1, EPERM, "socket-inet6" },
	{ LINUX_SYS_linux_socket,		16, 3, EPERM, "socket-netlink" },
	{ LINUX_SYS_linux_socket,		17, 3, EPERM, "socket-packet" },
	{ LINUX_SYS_linux_socketpair,		2, 1, EPERM, "socketpair-inet" },

	/* Deny-set: namespaces and confinement escape. */
	{ LINUX_SYS_linux_unshare,		0, 0, EPERM, "unshare" },
	{ LINUX_SYS_linux_setns,		0, 0, EPERM, "setns" },
	{ LINUX_SYS_linux_clone,	LINUX_CLONE_NEWNET, 0, EPERM,
	    "clone-newnet" },
	{ LINUX_SYS_linux_clone,	LINUX_CLONE_NEWUSER, 0, EPERM,
	    "clone-newuser" },
	{ LINUX_SYS_linux_clone,	LINUX_CLONE_NEWNS, 0, EPERM,
	    "clone-newns" },
	/* Deny-set: syscall filtering and eBPF. */
	{ LINUX_SYS_linux_seccomp,		0, 0, EPERM, "seccomp" },
	{ LINUX_SYS_linux_prctl,	LINUX_PR_SET_SECCOMP, 0, EPERM,
	    "prctl-seccomp" },
	{ LINUX_SYS_linux_bpf,			0, 0, EPERM, "bpf" },
	/* Deny-set: filesystem topology. */
	{ LINUX_SYS_linux_mount,		0, 0, EPERM, "mount" },
	{ LINUX_SYS_linux_umount,		0, 0, EPERM, "umount2" },
	{ LINUX_SYS_linux_pivot_root,		0, 0, EPERM, "pivot_root" },
	{ LINUX_SYS_chroot,			0, 0, EPERM, "chroot" },
	/* Deny-set: kernel image and module control. */
	{ LINUX_SYS_linux_kexec_load,		0, 0, EPERM, "kexec_load" },
	{ LINUX_SYS_linux_kexec_file_load,	0, 0, EPERM,
	    "kexec_file_load" },
	{ LINUX_SYS_linux_init_module,		0, 0, EPERM, "init_module" },
	{ LINUX_SYS_linux_finit_module,		0, 0, EPERM, "finit_module" },
	{ LINUX_SYS_linux_delete_module,	0, 0, EPERM, "delete_module" },
	/* Deny-set: cross-process inspection and handoff. */
	{ LINUX_SYS_linux_ptrace,		0, 0, EPERM, "ptrace" },
	{ LINUX_SYS_linux_process_vm_readv,	0, 0, EPERM,
	    "process_vm_readv" },
	{ LINUX_SYS_linux_process_vm_writev,	0, 0, EPERM,
	    "process_vm_writev" },
	{ LINUX_SYS_linux_userfaultfd,		0, 0, EPERM, "userfaultfd" },
	{ LINUX_SYS_linux_io_uring_setup,	0, 0, EPERM, "io_uring_setup" },
	/* Deny-set: ioctl off the allowlist. */
	{ LINUX_SYS_linux_ioctl,	0, 0x8912 /* SIOCGIFCONF */, EPERM,
	    "ioctl-siocgifconf" },
	{ LINUX_SYS_linux_ioctl,	0, 0xae01 /* KVM_CREATE_VM */, EPERM,
	    "ioctl-kvm" },
};

static int
six_linux_policy_tests(u_int *allowed, u_int *denied)
{
	const struct six_linux_policy_case *c;
	u_int nallow, ndeny;
	size_t i;
	int decision;

	nallow = ndeny = 0;
	for (i = 0; i < nitems(six_linux_policy_cases); i++) {
		c = &six_linux_policy_cases[i];
		decision = six_linux_policy_arg_decision(c->slc_code,
		    c->slc_arg0, c->slc_arg1);
		if (decision != c->slc_expected) {
			printf("SIX_L2_LINUX_POLICY_FAIL case=%s code=%u "
			    "expected=%d got=%d\n", c->slc_name, c->slc_code,
			    c->slc_expected, decision);
			return (EIO);
		}
		if (c->slc_expected == 0)
			nallow++;
		else
			ndeny++;
	}
	*allowed = nallow;
	*denied = ndeny;
	return (0);
}

static void
six_linux_policy_test_main(void)
{
	u_int allowed, denied;
	int error;

	allowed = denied = 0;
	error = six_linux_policy_tests(&allowed, &denied);
	if (error == 0) {
		printf("SIX_L2_LINUX_POLICY_OK allowed=%u denied=%u\n",
		    allowed, denied);
		atomic_store_rel_int(&six_linux_policy_status, 1);
	} else {
		printf("SIX_L2_LINUX_POLICY_FAIL error=%d\n", error);
		atomic_store_rel_int(&six_linux_policy_status, 2);
	}
	kproc_exit(0);
}

static struct kproc_desc six_linux_policy_test_kp = {
	.arg0 = "six_linux_policy",
	.func = six_linux_policy_test_main,
};
SYSINIT(six_linux_policy, SI_SUB_KTHREAD_INIT, SI_ORDER_ANY, kproc_start,
    &six_linux_policy_test_kp);
#endif

int
sys_six_event_create(struct thread *td, struct six_event_create_args *uap)
{
	struct six_handle_table *table;
	struct six_handle handle;
	int error;

	if (uap->size != sizeof(handle) || uap->rights == 0 ||
	    !six_rights_subset(uap->rights, SIX_RIGHTS_EVENT_ALL))
		return (EINVAL);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	mtx_lock(&table->sht_lock);
	error = table->sht_authority_ceiling == 0 ? ENOTCAPABLE : 0;
	mtx_unlock(&table->sht_lock);
	if (error == 0)
		error = six_event_create_value(table, uap->initial, uap->rights,
		    &handle);
	if (error == 0) {
		error = copyout(&handle, uap->handle, sizeof(handle));
		if (error != 0)
			(void)six_handle_close_value(table, &handle);
	}
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_handle_query(struct thread *td, struct six_handle_query_args *uap)
{
	struct six_handle_table *table;
	struct six_handle_info info;
	struct six_handle handle;
	int error;

	if (uap->size != sizeof(info))
		return (EINVAL);
	error = six_handle_copyin(uap->handle, &handle);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_handle_query_value(table, &handle, &info);
	if (error == 0)
		error = copyout(&info, uap->info, sizeof(info));
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_handle_derive(struct thread *td, struct six_handle_derive_args *uap)
{
	struct six_handle_table *table;
	struct six_handle handle, new_handle;
	int error;

	if (uap->size != sizeof(new_handle) || uap->rights == 0)
		return (EINVAL);
	error = six_handle_copyin(uap->handle, &handle);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_handle_derive_value(table, &handle, uap->rights,
	    &new_handle);
	if (error == 0) {
		error = copyout(&new_handle, uap->derived, sizeof(new_handle));
		if (error != 0)
			(void)six_handle_close_value(table, &new_handle);
	}
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_handle_restrict(struct thread *td,
    struct six_handle_restrict_args *uap)
{
	struct six_handle_table *table;
	struct six_handle handle;
	int error;

	if (!six_rights_subset(uap->rights,
	    SIX_RIGHTS_EVENT_ALL | SIX_RIGHTS_IMAGE_ALL |
	    SIX_RIGHTS_TASK_ALL | SIX_RIGHTS_POWER_ALL |
	    SIX_RIGHTS_SEAL_ALL |
	    SIX_RIGHTS_COMPAT_TICKET_ALL | SIX_RIGHTS_SXI_IMAGE |
	    SIX_RIGHTS_FILE_SEALED | SIX_RIGHTS_FILE_STATE |
	    SIX_RIGHTS_CONNECTION | SIX_RIGHTS_LISTENER |
	    SIX_RIGHTS_PORTAL_REQUEST | SIX_RIGHTS_PORTAL_RESPONSE |
	    SIX_RIGHTS_DEVICE | SIX_RIGHTS_CLOCK | SIX_RIGHTS_RANDOM |
	    SIX_RIGHTS_TIMER | SIX_RIGHTS_CHANNEL_SEND |
	    SIX_RIGHTS_CHANNEL_RECEIVE | SIX_RIGHTS_MEMORY |
	    SIX_RIGHTS_THREAD | SIX_RIGHTS_RESOLUTION))
		return (EINVAL);
	error = six_handle_copyin(uap->handle, &handle);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_handle_restrict_value(table, &handle, uap->rights);
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_handle_revoke(struct thread *td,
    struct six_handle_revoke_args *uap)
{
	struct six_handle_table *table;
	struct six_handle handle;
	int error;

	error = six_handle_copyin(uap->handle, &handle);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_handle_revoke_value(table, &handle);
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_event_signal(struct thread *td, struct six_event_signal_args *uap)
{
	struct six_handle_table *table;
	struct six_handle handle;
	int error;

	if (uap->value == 0)
		return (EINVAL);
	error = six_handle_copyin(uap->handle, &handle);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_event_signal_value(table, &handle, uap->value);
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_event_take(struct thread *td, struct six_event_take_args *uap)
{
	struct six_handle_table *table;
	struct six_handle handle;
	int error;

	if (uap->value == 0)
		return (EINVAL);
	error = six_handle_copyin(uap->handle, &handle);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_event_take_value(table, &handle, uap->value);
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_handle_close(struct thread *td, struct six_handle_close_args *uap)
{
	struct six_handle_table *table;
	struct six_handle handle;
	int error;

	error = six_handle_copyin(uap->handle, &handle);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_handle_close_value(table, &handle);
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_image_seal(struct thread *td, struct six_image_seal_args *uap)
{
	struct six_handle_table *table;
	struct six_handle image, seal;
	int error;

	if (uap->size != sizeof(seal))
		return (EINVAL);
	error = six_handle_copyin(uap->image, &image);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_image_seal_value(td, table, &image, &seal);
	if (error == 0) {
		error = copyout(&seal, uap->seal, sizeof(seal));
		if (error != 0)
			(void)six_handle_close_value(table, &seal);
	}
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_seal_consume(struct thread *td, struct six_seal_consume_args *uap)
{
	struct six_seal_consumption consumption;
	struct six_handle_table *table;
	struct six_seal_info info;
	struct six_handle seal;
	int error;

	if (uap->size != sizeof(info))
		return (EINVAL);
	error = six_handle_copyin(uap->seal, &seal);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_seal_consume_value(td, table, &seal, &info,
	    &consumption);
	if (error == 0)
		error = six_seal_consume_handoff(&consumption, &info,
		    uap->info, copyout);
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_file_from_seal(struct thread *td,
    struct six_file_from_seal_args *uap)
{
	struct six_handle_table *table;
	struct six_handle file, seal;
	int error;

	if (uap->size != sizeof(file))
		return (EINVAL);
	error = six_handle_copyin(uap->seal, &seal);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_file_from_seal_value(td, table, &seal, uap->rights, &file);
	if (error == 0) {
		error = copyout(&file, uap->file, sizeof(file));
		if (error != 0)
			(void)six_handle_close_value(table, &file);
	}
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_file_read(struct thread *td, struct six_file_read_args *uap)
{
	struct six_handle_table *table;
	struct six_file_io_desc io;
	struct six_handle file;
	int error;

	if (uap->size != sizeof(io))
		return (EINVAL);
	error = copyin(uap->io, &io, sizeof(io));
	if (error != 0)
		return (error);
	if (io.sfi_size != sizeof(io) || io.sfi_flags != 0 ||
	    io.sfi_actual != 0 || io.sfi_reserved[0] != 0 ||
	    io.sfi_reserved[1] != 0 || io.sfi_reserved[2] != 0)
		return (EINVAL);
	error = six_handle_copyin(uap->file, &file);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_file_read_value(td, table, &file, io.sfi_offset,
	    (void *)(uintptr_t)io.sfi_buffer, io.sfi_length, &io.sfi_actual);
	if (error == 0)
		error = copyout(&io, uap->io, sizeof(io));
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_state_freeze(struct thread *td, struct six_state_freeze_args *uap)
{
	struct six_state_freeze_desc desc;
	struct six_state_receipt receipt;
	struct six_consumed_handle consumed;
	struct six_resource_guard resource_guard;
	struct six_handle_table *table;
	struct six_state_record *record;
	struct mount *mp;
	struct vattr attr;
	struct six_handle state;
	uint8_t digest[SIX_SXI_DIGEST_SIZE];
	bool text_set;
	int error;

	if (uap->size != sizeof(desc) || uap->receipt_size != sizeof(receipt))
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	if (error == 0)
		error = six_handle_copyin(uap->state, &state);
	if (error != 0)
		return (error);
	if (desc.sfd_size != sizeof(desc) || desc.sfd_flags != 0 ||
	    desc.sfd_expected_revision == 0 ||
	    !six_state_bytes_present(desc.sfd_transaction_id,
	    sizeof(desc.sfd_transaction_id)) || desc.sfd_reserved[0] != 0 ||
	    desc.sfd_reserved[1] != 0)
		return (EINVAL);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_compat_issuer_check(table);
	if (error != 0)
		goto out_table;
	error = six_handle_consume(table, &state, SIX_RIGHT_FILE_MUTATE,
	    SIX_OBJECT_STATE, &consumed);
	if (error != 0)
		goto out_table;
	if (!consumed.sch_object->so_state_controller ||
	    consumed.sch_object->so_state_record == NULL) {
		error = ENOTCAPABLE;
		goto out_consumed;
	}
	error = six_resource_guard_enter(consumed.sch_object->so_resource_tag,
	    consumed.sch_object->so_resource_grant, td->td_ucred,
	    SIX_RIGHT_FILE_MUTATE, &resource_guard);
	if (error != 0)
		goto out_consumed;
	record = consumed.sch_object->so_state_record;
	sx_xlock(&record->ssr_lock);
	if (record->ssr_phase == SIX_STATE_PHASE_FROZEN &&
	    record->ssr_revision > 1 && desc.sfd_expected_revision ==
	    record->ssr_revision - 1 && memcmp(desc.sfd_transaction_id,
	    record->ssr_transaction_id, sizeof(desc.sfd_transaction_id)) == 0) {
		six_state_receipt_fill_locked(record, SIX_STATE_RECEIPT_FROZEN,
		    &receipt);
		error = 0;
		goto out_record;
	}
	if (record->ssr_phase != SIX_STATE_PHASE_ACTIVE) {
		error = EBUSY;
		goto out_record;
	}
	if (record->ssr_revision != desc.sfd_expected_revision) {
		error = ESTALE;
		goto out_record;
	}
	if (record->ssr_revision == UINT64_MAX) {
		error = EOVERFLOW;
		goto out_record;
	}
	six_resource_grant_revoke_descendants(record->ssr_root_grant);
	mp = NULL;
	text_set = false;
	error = vn_start_write(record->ssr_vp, &mp, V_WAIT | V_PCATCH);
	if (error != 0)
		goto out_record;
	vn_lock(record->ssr_vp, vn_lktype_write(mp, record->ssr_vp) |
	    LK_RETRY);
	error = VOP_SET_TEXT(record->ssr_vp);
	if (error == 0) {
		text_set = true;
		vnode_pager_clean_async(record->ssr_vp);
		error = VOP_FSYNC(record->ssr_vp, MNT_WAIT, td);
	}
	if (error == 0)
		error = VOP_GETATTR(record->ssr_vp, &attr, td->td_ucred);
	if (error == 0 && !six_state_vnode_match(record, &attr))
		error = ESTALE;
	if (error == 0)
		error = six_state_hash_locked(td, table, record->ssr_vp,
		    attr.va_size, digest);
	if (error != 0 && text_set) {
		(void)VOP_UNSET_TEXT(record->ssr_vp);
		text_set = false;
	}
	VOP_UNLOCK(record->ssr_vp);
	vn_finished_write(mp);
	if (error != 0)
		goto out_record;
	record->ssr_write_sealed = true;
	record->ssr_file_size = attr.va_size;
	record->ssr_mtime_seconds = attr.va_mtime.tv_sec;
	record->ssr_mtime_nanoseconds = attr.va_mtime.tv_nsec;
	record->ssr_phase = SIX_STATE_PHASE_FROZEN;
	record->ssr_revision++;
	memcpy(record->ssr_transaction_id, desc.sfd_transaction_id,
	    sizeof(record->ssr_transaction_id));
	memcpy(record->ssr_digest, digest, sizeof(record->ssr_digest));
	six_state_receipt_fill_locked(record, SIX_STATE_RECEIPT_FROZEN,
	    &receipt);
out_record:
	if (error == 0)
		error = copyout(&receipt, uap->receipt, sizeof(receipt));
	sx_xunlock(&record->ssr_lock);
	six_resource_guard_exit(&resource_guard);
out_consumed:
	six_handle_release(&consumed);
out_table:
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_state_activate(struct thread *td,
    struct six_state_activate_args *uap)
{
	struct six_state_activate_desc desc;
	struct six_state_receipt receipt;
	struct six_consumed_handle image, state;
	struct six_resource_guard resource_guard;
	struct six_handle_table *table;
	struct six_state_record *record;
	struct vattr attr;
	struct six_handle state_handle;
	uint8_t digest[SIX_SXI_DIGEST_SIZE];
	int error;

	if (uap->size != sizeof(desc) || uap->receipt_size != sizeof(receipt))
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	if (error == 0)
		error = six_handle_copyin(uap->state, &state_handle);
	if (error != 0)
		return (error);
	if (desc.sad_size != sizeof(desc) || desc.sad_flags != 0 ||
	    desc.sad_expected_revision == 0 ||
	    !six_state_bytes_present(desc.sad_transaction_id,
	    sizeof(desc.sad_transaction_id)))
		return (EINVAL);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_compat_issuer_check(table);
	if (error != 0)
		goto out_table;
	error = six_handle_consume(table, &state_handle,
	    SIX_RIGHT_FILE_MUTATE, SIX_OBJECT_STATE, &state);
	if (error != 0)
		goto out_table;
	if (!state.sch_object->so_state_controller ||
	    state.sch_object->so_state_record == NULL) {
		error = ENOTCAPABLE;
		goto out_state;
	}
	error = six_handle_consume(table, &desc.sad_image, SIX_RIGHT_QUERY,
	    SIX_OBJECT_SXI_IMAGE, &image);
	if (error != 0)
		goto out_state;
	if (image.sch_object->so_sxi_application_id[0] == '\0') {
		error = EAUTH;
		goto out_image;
	}
	if (image.sch_object->so_sxi_policy_epoch != table->sht_policy_epoch ||
	    !six_sxi_trust_epoch_valid(image.sch_object->so_sxi_trust_epoch)) {
		error = EAUTH;
		goto out_image;
	}
	error = six_sxi_image_policy_check(td, image.sch_object,
	    SIX_SXI_ENTRY_READONLY);
	if (error != 0)
		goto out_image;
	error = six_resource_guard_enter(state.sch_object->so_resource_tag,
	    state.sch_object->so_resource_grant, td->td_ucred,
	    SIX_RIGHT_FILE_MUTATE, &resource_guard);
	if (error != 0)
		goto out_image;
	record = state.sch_object->so_state_record;
	sx_xlock(&record->ssr_lock);
	if (record->ssr_phase == SIX_STATE_PHASE_ACTIVE &&
	    record->ssr_revision > 1 && desc.sad_expected_revision ==
	    record->ssr_revision - 1 && memcmp(desc.sad_transaction_id,
	    record->ssr_transaction_id, sizeof(desc.sad_transaction_id)) == 0 &&
	    memcmp(record->ssr_application_id,
	    image.sch_object->so_sxi_application_id,
	    sizeof(record->ssr_application_id)) == 0 &&
	    memcmp(record->ssr_release_id, image.sch_object->so_sxi_release_id,
	    sizeof(record->ssr_release_id)) == 0) {
		six_state_receipt_fill_locked(record, SIX_STATE_RECEIPT_ACTIVE,
		    &receipt);
		error = 0;
		goto out_record;
	}
	if (record->ssr_phase != SIX_STATE_PHASE_FROZEN ||
	    !record->ssr_write_sealed) {
		error = EBUSY;
		goto out_record;
	}
	if (record->ssr_revision != desc.sad_expected_revision ||
	    memcmp(desc.sad_transaction_id, record->ssr_transaction_id,
	    sizeof(desc.sad_transaction_id)) != 0) {
		error = ESTALE;
		goto out_record;
	}
	if (record->ssr_revision == UINT64_MAX) {
		error = EOVERFLOW;
		goto out_record;
	}
	vn_lock(record->ssr_vp, LK_EXCLUSIVE | LK_RETRY);
	error = VOP_GETATTR(record->ssr_vp, &attr, td->td_ucred);
	if (error == 0 && (!six_state_vnode_match(record, &attr) ||
	    attr.va_size != record->ssr_file_size ||
	    attr.va_mtime.tv_sec != record->ssr_mtime_seconds ||
	    attr.va_mtime.tv_nsec != record->ssr_mtime_nanoseconds))
		error = ESTALE;
	if (error == 0)
		error = six_state_hash_locked(td, table, record->ssr_vp,
		    attr.va_size, digest);
	if (error == 0 && memcmp(digest, record->ssr_digest,
	    sizeof(digest)) != 0)
		error = EAUTH;
	if (error == 0)
		error = VOP_UNSET_TEXT(record->ssr_vp);
	VOP_UNLOCK(record->ssr_vp);
	if (error != 0)
		goto out_record;
	record->ssr_write_sealed = false;
	record->ssr_phase = SIX_STATE_PHASE_ACTIVE;
	record->ssr_revision++;
	memcpy(record->ssr_application_id,
	    image.sch_object->so_sxi_application_id,
	    sizeof(record->ssr_application_id));
	memcpy(record->ssr_release_id, image.sch_object->so_sxi_release_id,
	    sizeof(record->ssr_release_id));
	six_state_receipt_fill_locked(record, SIX_STATE_RECEIPT_ACTIVE,
	    &receipt);
out_record:
	if (error == 0)
		error = copyout(&receipt, uap->receipt, sizeof(receipt));
	sx_xunlock(&record->ssr_lock);
	six_resource_guard_exit(&resource_guard);
out_image:
	six_handle_release(&image);
out_state:
	six_handle_release(&state);
out_table:
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_state_grant(struct thread *td, struct six_state_grant_args *uap)
{
	struct mac_six_effect_guard target_effect;
	struct six_state_grant_desc desc;
	struct six_consumed_handle state;
	struct six_resource_guard resource_guard;
	struct six_handle_table *table, *target_table;
	struct six_task_target target;
	struct six_state_record *record;
	struct six_grant *grant;
	struct six_object *object, *target_image;
	struct six_handle handle, state_handle;
	struct ucred *cred;
	int error;

	if (uap->size != sizeof(desc))
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	if (error == 0)
		error = six_handle_copyin(uap->state, &state_handle);
	if (error != 0)
		return (error);
	if (desc.sgd_size != sizeof(desc) || desc.sgd_flags != 0 ||
	    desc.sgd_rights == 0 || desc.sgd_expected_revision == 0 ||
	    (desc.sgd_rights & (SIX_RIGHT_FILE_READ | SIX_RIGHT_FILE_WRITE |
	    SIX_RIGHT_FILE_MAP | SIX_RIGHT_FILE_STAT)) == 0 ||
	    (desc.sgd_rights & SIX_RIGHT_FILE_MUTATE) != 0 ||
	    !six_rights_subset(desc.sgd_rights, SIX_RIGHTS_FILE_STATE) ||
	    desc.sgd_reserved[0] != 0 || desc.sgd_reserved[1] != 0 ||
	    desc.sgd_reserved[2] != 0)
		return (EINVAL);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_compat_issuer_check(table);
	if (error != 0)
		goto out_table;
	error = six_task_target_acquire(td, table, &desc.sgd_target,
	    SIX_RIGHT_TASK_IMPORT, MAC_SIX_PROCDESC_OBSERVE, &target);
	if (error != 0)
		goto out_table;
	error = six_handle_consume(table, &state_handle,
	    SIX_RIGHT_FILE_MUTATE, SIX_OBJECT_STATE, &state);
	if (error != 0)
		goto out_target;
	if (!state.sch_object->so_state_controller ||
	    state.sch_object->so_state_record == NULL) {
		error = ENOTCAPABLE;
		goto out_state;
	}
	error = six_resource_guard_enter(state.sch_object->so_resource_tag,
	    state.sch_object->so_resource_grant, td->td_ucred,
	    SIX_RIGHT_FILE_MUTATE, &resource_guard);
	if (error != 0)
		goto out_state;
	error = six_handle_table_get(target.stt_proc, &target_table);
	if (error != 0)
		goto out_resource;
	target_image = target_table->sht_image_object;
	if (target_image == NULL || target_image->so_type !=
	    SIX_OBJECT_SXI_IMAGE) {
		error = EAUTH;
		goto out_target_table;
	}
	if (target_image->so_sxi_policy_epoch !=
	    target_table->sht_policy_epoch ||
	    !six_sxi_trust_epoch_valid(target_image->so_sxi_trust_epoch)) {
		error = EAUTH;
		goto out_target_table;
	}
	record = state.sch_object->so_state_record;
	sx_slock(&record->ssr_lock);
	if (record->ssr_phase != SIX_STATE_PHASE_ACTIVE) {
		error = EBUSY;
		goto out_record;
	}
	if (record->ssr_revision != desc.sgd_expected_revision) {
		error = ESTALE;
		goto out_record;
	}
	if (record->ssr_application_id[0] == '\0' ||
	    memcmp(record->ssr_application_id,
	    target_image->so_sxi_application_id,
	    sizeof(record->ssr_application_id)) != 0 ||
	    memcmp(record->ssr_release_id, target_image->so_sxi_release_id,
	    sizeof(record->ssr_release_id)) != 0) {
		error = ENOTCAPABLE;
		goto out_record;
	}
	PROC_LOCK(target.stt_proc);
	if (target.stt_proc->p_six_handles != target_table ||
	    (target.stt_proc->p_flag & (P_WEXIT | P_SIX_TRANSITION)) != 0) {
		cred = NULL;
		error = ESTALE;
	} else {
		cred = crhold(target.stt_proc->p_ucred);
	}
	PROC_UNLOCK(target.stt_proc);
	if (error != 0)
		goto out_record;
	error = six_handle_context_verify(target_table, cred);
	if (error != 0)
		goto out_cred;
	error = mac_six_effect_guard_enter(target_table->sht_grant_set,
	    target_table->sht_domain_generation, target_table->sht_policy_epoch,
	    &target_effect);
	if (error != 0)
		goto out_cred;
	error = six_state_child_alloc(record, target_table, cred,
	    desc.sgd_rights, &object);
	if (error == 0) {
		error = six_handle_grant_alloc(target_table, object,
		    desc.sgd_rights, &grant);
		six_object_drop(object);
		if (error == 0) {
			PROC_LOCK(target.stt_proc);
			mtx_lock(&target_table->sht_lock);
			if (target.stt_proc->p_six_handles != target_table ||
			    target.stt_proc->p_ucred != cred ||
			    (target.stt_proc->p_flag &
			    (P_WEXIT | P_SIX_TRANSITION)) != 0)
				error = ESTALE;
			else
				error = six_handle_install_locked(target_table,
				    grant, desc.sgd_rights, &handle);
			mtx_unlock(&target_table->sht_lock);
			PROC_UNLOCK(target.stt_proc);
			if (error != 0)
				six_grant_drop(grant);
		}
	}
	if (error == 0) {
		error = copyout(&handle, uap->handle, sizeof(handle));
		if (error != 0)
			(void)six_handle_close_value(target_table, &handle);
	}
	mac_six_effect_guard_exit(&target_effect);
out_cred:
	crfree(cred);
out_record:
	sx_sunlock(&record->ssr_lock);
out_target_table:
	six_resource_guard_exit(&resource_guard);
	six_handle_table_drop(target_table);
	goto out_state;
out_resource:
	six_resource_guard_exit(&resource_guard);
out_state:
	six_handle_release(&state);
out_target:
	six_task_target_release(&target);
out_table:
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_state_admit(struct thread *td, struct six_state_admit_args *uap)
{
	struct mac_six_effect_guard effect_guard;
	struct six_handle_table *table;
	struct six_handle state;
	struct six_object *object;
	struct six_grant *grant;
	struct nameidata nd;
	struct vattr attr;
	fingerprint_status_t fingerprint_status;
	const char *stage;
	bool locked, reserved;
	int error;

	if (uap->size != sizeof(state) || uap->rights == 0 ||
	    (uap->rights & (SIX_RIGHT_FILE_READ | SIX_RIGHT_FILE_WRITE |
	    SIX_RIGHT_FILE_MAP | SIX_RIGHT_FILE_STAT |
	    SIX_RIGHT_FILE_MUTATE)) == 0 ||
	    !six_rights_subset(uap->rights, SIX_RIGHTS_FILE_STATE))
		return (EINVAL);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	stage = "issuer";
	memset(&effect_guard, 0, sizeof(effect_guard));
	error = six_compat_issuer_check(table);
	if (error == 0) {
		stage = "guard";
		error = mac_six_effect_guard_enter(table->sht_grant_set,
		    table->sht_domain_generation, table->sht_policy_epoch,
		    &effect_guard);
	}
	if (error != 0)
		goto out_table;
	stage = "lookup";

	nd.ni_vp = NULL;
	object = NULL;
	grant = NULL;
	locked = false;
	reserved = false;
	NDINIT(&nd, LOOKUP, NOFOLLOW | LOCKLEAF | AUDITVNODE1,
	    UIO_USERSPACE, uap->path);
	error = namei(&nd);
	if (error != 0)
		goto out_guard;
	NDFREE_PNBUF(&nd);
	locked = true;
	if (nd.ni_vp->v_type != VREG)
		error = EINVAL;
	else
		error = VOP_GETATTR(nd.ni_vp, &attr, td->td_ucred);
	fingerprint_status = error == 0 ?
	    mac_veriexec_get_fingerprint_status(nd.ni_vp) : FINGERPRINT_INVALID;
	if (error == 0)
		stage = "fingerprint";
	if (error == 0 && (VOP_IS_TEXT(nd.ni_vp) ||
	    fingerprint_status == FINGERPRINT_VALID ||
	    fingerprint_status == FINGERPRINT_INDIRECT ||
	    fingerprint_status == FINGERPRINT_FILE))
		error = EAUTH;
	if (error == 0 && (attr.va_fsid == 0 || attr.va_fileid == 0 ||
	    attr.va_gen == 0 || attr.va_size < 0))
		error = EOPNOTSUPP;
	if (error == 0) {
		stage = "alloc";
		error = six_state_alloc(td, table, nd.ni_vp, &attr,
		    uap->rights, &object);
	}
	if (error == 0)
		error = six_handle_grant_alloc(table, object, uap->rights, &grant);
	if (error == 0) {
		mtx_lock(&table->sht_lock);
		error = six_handle_reserve_locked(table, &state);
		mtx_unlock(&table->sht_lock);
		reserved = error == 0;
	}
	if (error == 0) {
		stage = "persist";
		error = mac_six_vnode_resource_persist(nd.ni_vp,
		    object->so_resource_tag);
	}
	if (error == 0) {
		mtx_lock(&table->sht_lock);
		six_handle_publish_locked(table, grant, uap->rights, &state);
		mtx_unlock(&table->sht_lock);
		reserved = false;
		grant = NULL;
	}
	VOP_UNLOCK(nd.ni_vp);
	locked = false;
	if (error != 0)
		goto out_vnode;
	error = copyout(&state, uap->state, sizeof(state));
	if (error != 0)
		(void)six_handle_close_value(table, &state);
out_vnode:
	if (locked)
		VOP_UNLOCK(nd.ni_vp);
	if (reserved) {
		mtx_lock(&table->sht_lock);
		table->sht_entries[state.sh_slot].she_reserved = false;
		mtx_unlock(&table->sht_lock);
	}
	if (grant != NULL)
		six_grant_drop(grant);
	if (object != NULL)
		six_object_drop(object);
	if (nd.ni_vp != NULL)
		vrele(nd.ni_vp);
out_guard:
	mac_six_effect_guard_exit(&effect_guard);
out_table:
#ifdef SIX_DEVELOPMENT_NATIVE
	if (error != 0)
		printf("SIX_STATE_ADMIT_ERROR stage=%s error=%d\n", stage,
		    error);
#else
	(void)stage;
#endif
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_file_write(struct thread *td, struct six_file_write_args *uap)
{
	struct six_handle_table *table;
	struct six_file_io_desc io;
	struct six_handle state;
	int error;

	if (uap->size != sizeof(io))
		return (EINVAL);
	error = copyin(uap->io, &io, sizeof(io));
	if (error != 0)
		return (error);
	if (io.sfi_size != sizeof(io) || io.sfi_flags != 0 ||
	    io.sfi_actual != 0 || io.sfi_reserved[0] != 0 ||
	    io.sfi_reserved[1] != 0 || io.sfi_reserved[2] != 0)
		return (EINVAL);
	error = six_handle_copyin(uap->state, &state);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_file_write_value(td, table, &state, io.sfi_offset,
	    (const void *)(uintptr_t)io.sfi_buffer, io.sfi_length,
	    &io.sfi_actual);
	if (error == 0)
		error = copyout(&io, uap->io, sizeof(io));
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_file_stat(struct thread *td, struct six_file_stat_args *uap)
{
	struct six_handle_table *table;
	struct six_file_info info;
	struct six_handle file;
	int error;

	if (uap->size != sizeof(info))
		return (EINVAL);
	error = six_handle_copyin(uap->file, &file);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_file_stat_value(td, table, &file, &info);
	if (error == 0)
		error = copyout(&info, uap->info, sizeof(info));
	six_handle_table_drop(table);
	return (error);
}

static int
six_network_io_copyin(struct six_network_io_desc *io, const void *source,
    uint32_t size)
{
	int error;

	if (size != sizeof(*io))
		return (EINVAL);
	error = copyin(source, io, sizeof(*io));
	if (error != 0)
		return (error);
	if (io->sni_size != sizeof(*io) || io->sni_flags != 0 ||
	    io->sni_actual != 0 || io->sni_reserved[0] != 0 ||
	    io->sni_reserved[1] != 0 || io->sni_length > SIX_NETWORK_IO_SIZE_MAX)
		return (EINVAL);
	return (0);
}

int
sys_six_connection_send(struct thread *td,
    struct six_connection_send_args *uap)
{
	struct six_handle_table *table;
	struct six_network_io_desc io;
	struct six_handle connection;
	int error;

	error = six_network_io_copyin(&io, uap->io, uap->size);
	if (error == 0)
		error = six_handle_copyin(uap->connection, &connection);
	if (error == 0)
		error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_connection_io_value(td, table, &connection,
	    (void *)(uintptr_t)io.sni_buffer, io.sni_length, &io.sni_actual,
	    true);
	if (error == 0)
		error = copyout(&io, uap->io, sizeof(io));
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_connection_receive(struct thread *td,
    struct six_connection_receive_args *uap)
{
	struct six_handle_table *table;
	struct six_network_io_desc io;
	struct six_handle connection;
	int error;

	error = six_network_io_copyin(&io, uap->io, uap->size);
	if (error == 0)
		error = six_handle_copyin(uap->connection, &connection);
	if (error == 0)
		error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_connection_io_value(td, table, &connection,
	    (void *)(uintptr_t)io.sni_buffer, io.sni_length, &io.sni_actual,
	    false);
	if (error == 0)
		error = copyout(&io, uap->io, sizeof(io));
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_network_endpoint_query(struct thread *td,
    struct six_network_endpoint_query_args *uap)
{
	struct six_consumed_handle consumed;
	struct six_resource_guard resource_guard;
	struct six_handle_table *table;
	struct six_endpoint_policy endpoint;
	struct six_handle network;
	int error;

	if (uap->size != sizeof(endpoint))
		return (EINVAL);
	error = six_handle_copyin(uap->network, &network);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	memset(&consumed, 0, sizeof(consumed));
	error = six_handle_consume(table, &network, SIX_RIGHT_NETWORK_ENDPOINT,
	    0, &consumed);
	if (error == 0 && consumed.sch_object->so_type !=
	    SIX_OBJECT_CONNECTION && consumed.sch_object->so_type !=
	    SIX_OBJECT_LISTENER)
		error = ENOTTY;
	if (error == 0)
		error = six_resource_guard_enter(
		    consumed.sch_object->so_resource_tag,
		    consumed.sch_object->so_resource_grant, td->td_ucred,
		    MAC_SIX_RESOURCE_STAT, &resource_guard);
	if (error == 0) {
		endpoint = consumed.sch_object->so_endpoint;
		error = copyout(&endpoint, uap->endpoint, sizeof(endpoint));
		six_resource_guard_exit(&resource_guard);
	}
	if (consumed.sch_object != NULL)
		six_handle_release(&consumed);
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_listener_accept(struct thread *td,
    struct six_listener_accept_args *uap)
{
	struct six_consumed_handle consumed;
	struct six_resource_guard resource_guard;
	struct six_handle_table *table;
	struct six_endpoint_policy endpoint;
	struct six_handle connection, listener;
	struct sockaddr_storage peer;
	struct socket *head, *so;
	struct file *fp;
	int error;

	if (uap->size != sizeof(connection))
		return (EINVAL);
	error = six_handle_copyin(uap->listener, &listener);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	memset(&consumed, 0, sizeof(consumed));
	error = six_handle_consume(table, &listener, SIX_RIGHT_NETWORK_ACCEPT,
	    SIX_OBJECT_LISTENER, &consumed);
	if (error != 0)
		goto out_table;
	head = consumed.sch_object->so_network_file->f_data;
	error = six_endpoint_socket_check(head,
	    &consumed.sch_object->so_endpoint, true);
	if (error == 0)
		error = six_resource_guard_enter(
		    consumed.sch_object->so_resource_tag,
		    consumed.sch_object->so_resource_grant, td->td_ucred,
		    MAC_SIX_RESOURCE_ACCEPT, &resource_guard);
	if (error != 0)
		goto out_consumed;
	error = mac_socket_check_accept(td->td_ucred, head);
	if (error != 0)
		goto out_guard;
	SOCK_LOCK(head);
	if (!SOLISTENING(head)) {
		SOCK_UNLOCK(head);
		error = EINVAL;
		goto out_guard;
	}
	error = solisten_dequeue(head, &so, 0);
	if (error != 0)
		goto out_guard;
	error = falloc_noinstall(td, &fp);
	if (error != 0) {
		(void)soclose(so);
		goto out_guard;
	}
	memset(&peer, 0, sizeof(peer));
	peer.ss_len = sizeof(peer);
	error = soaccept(so, (struct sockaddr *)&peer);
	if (error == 0)
		finit(fp, FREAD | FWRITE, DTYPE_SOCKET, so, &socketops);
	else {
		(void)soclose(so);
		fdrop(fp, td);
		goto out_guard;
	}
	error = six_endpoint_socket_export(so, SIX_ENDPOINT_DIRECTION_INGRESS,
	    &endpoint);
	if (error == 0)
		error = six_network_install(table, td->td_ucred, fp, &endpoint,
		    false, SIX_RIGHTS_CONNECTION, &connection);
	fdrop(fp, td);
	if (error == 0) {
		error = copyout(&connection, uap->connection, sizeof(connection));
		if (error != 0)
			(void)six_handle_close_value(table, &connection);
	}
out_guard:
	six_resource_guard_exit(&resource_guard);
out_consumed:
	six_handle_release(&consumed);
out_table:
	six_handle_table_drop(table);
	return (error);
}

static void
six_task_target_release(struct six_task_target *target)
{

	PRELE(target->stt_proc);
	mac_six_procdesc_guard_exit(&target->stt_guard);
	fdrop(target->stt_file, curthread);
	six_handle_release(&target->stt_handle);
}

static int
six_task_target_acquire(struct thread *td, struct six_handle_table *table,
    const struct six_handle *task, uint64_t right, uint32_t procdesc_right,
    struct six_task_target *target)
{
	struct six_object *object;
	struct procdesc *pd;
	int error;

	memset(target, 0, sizeof(*target));
	error = six_handle_consume(table, task, right, SIX_OBJECT_TASK,
	    &target->stt_handle);
	if (error != 0)
		return (error);
	object = target->stt_handle.sch_object;
	mtx_lock(&object->so_lock);
	target->stt_file = object->so_task_file;
	if (target->stt_file == NULL || !fhold(target->stt_file))
		error = ESTALE;
	mtx_unlock(&object->so_lock);
	if (error != 0)
		goto out_handle;
	pd = target->stt_file->f_data;
	sx_slock(&proctree_lock);
	if (pd->pd_proc == NULL)
		error = ESRCH;
	else {
		PROC_LOCK(pd->pd_proc);
		if ((pd->pd_proc->p_flag & P_WEXIT) != 0)
			error = ESRCH;
		else {
			error = mac_six_procdesc_capability_enter(pd->pd_six_tag,
			    target->stt_handle.sch_grant->sg_procdesc_grant,
			    td->td_ucred, procdesc_right, &target->stt_guard);
			if (error == 0) {
				target->stt_proc = pd->pd_proc;
				_PHOLD(target->stt_proc);
			}
		}
		PROC_UNLOCK(pd->pd_proc);
	}
	sx_sunlock(&proctree_lock);
	if (error == 0)
		return (0);
	fdrop(target->stt_file, td);
out_handle:
	six_handle_release(&target->stt_handle);
	return (error);
}

static int
six_broker_session_acquire(struct six_handle_table *table,
    struct six_portal_session **sessionp)
{
	struct six_portal_session *session;
	int error;

	*sessionp = NULL;
	mtx_lock(&table->sht_lock);
	session = table->sht_portal_session;
	if (table->sht_personality != SIX_PERSONALITY_NATIVE ||
	    table->sht_kernel_launch_root ||
	    (table->sht_authority_ceiling & SIX_RIGHT_BROKER_IMPORT) == 0 ||
	    session == NULL)
		error = ENOTCAPABLE;
	else {
		six_portal_session_hold(session);
		*sessionp = session;
		error = 0;
	}
	mtx_unlock(&table->sht_lock);
	return (error);
}

static int
six_broker_source_check(struct proc *source)
{
	struct mac_six_subject_token subject;
	struct ucred *cred;
	int error;

	PROC_LOCK(source);
	cred = crhold(source->p_ucred);
	PROC_UNLOCK(source);
	error = mac_six_subject_token(cred, &subject);
	crfree(cred);
	if (error != 0)
		return (error);
	if ((subject.mst_personality != SIX_PERSONALITY_BSD &&
	    subject.mst_personality != SIX_PERSONALITY_LINUX) ||
	    subject.mst_confinement_flags != (MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_COMPAT))
		return (EAUTH);
	return (0);
}

static int
six_broker_response_check(struct thread *td,
    struct six_handle_table *broker, struct six_portal_session *expected,
    struct proc *target, const struct six_handle *response_handle)
{
	struct six_handle_table *table;
	struct six_consumed_handle consumed;
	struct six_portal_session *session;
	struct six_portal_context context;
	struct six_portal_guard guard;
	uint64_t table_id, task_generation;
	int error;

	error = six_handle_table_get(target, &table);
	if (error != 0)
		return (error);
	error = six_handle_consume(table, response_handle,
	    SIX_RIGHT_PORTAL_TAKE, SIX_OBJECT_PORTAL_RESPONSE, &consumed);
	if (error != 0)
		goto out_table;
	mtx_lock(&consumed.sch_object->so_lock);
	session = consumed.sch_object->so_portal_session;
	context = consumed.sch_object->so_portal_context;
	if (session != NULL)
		six_portal_session_hold(session);
	mtx_unlock(&consumed.sch_object->so_lock);
	if (session == NULL || session != expected)
		error = ENOTCAPABLE;
	else {
		mtx_lock(&broker->sht_lock);
		table_id = broker->sht_id;
		task_generation = broker->sht_task_generation;
		mtx_unlock(&broker->sht_lock);
		error = six_portal_broker_enter(session, td->td_ucred, table_id,
		    task_generation, &context, &guard);
		if (error == 0)
			six_portal_session_exit(&guard);
	}
	if (session != NULL)
		six_portal_session_drop(session);
	six_handle_release(&consumed);
out_table:
	six_handle_table_drop(table);
	return (error);
}

static void
six_target_handle_discard(struct proc *target,
    const struct six_handle *handle)
{
	struct six_handle_table *table;

	if (six_handle_table_get(target, &table) != 0)
		return;
	(void)six_handle_close_value(table, handle);
	six_handle_table_drop(table);
}

static int
six_wait_probe(struct thread *td, struct six_handle_table *table,
    struct six_wait_slot *slot,
    uint64_t *value, uint64_t *deadline)
{
	struct six_consumed_handle consumed;
	struct six_object *object;
	struct six_authority *clock;
	struct six_origin_guards *origins;
	struct mac_six_effect_guard effect;
	struct six_portal_session *session;
	struct six_portal_context context;
	struct six_portal_guard portal_guard;
	struct mac_six_procdesc_guard task_guard;
	struct procdesc *pd;
	struct timespec ts;
	uint64_t now, rights;
	size_t bytes;
	u_int count;
	int error;

	*value = 0;
	*deadline = 0;
	object = slot->sws_grant->sg_authority->sa_object;
	switch (object->so_type) {
	case SIX_OBJECT_EVENT:
		rights = SIX_RIGHT_EVENT_WAIT;
		break;
	case SIX_OBJECT_TIMER:
		rights = SIX_RIGHT_TIMER_TAKE;
		break;
	case SIX_OBJECT_PORTAL_REQUEST:
		rights = SIX_RIGHT_PORTAL_COLLECT;
		break;
	case SIX_OBJECT_TASK:
		rights = SIX_RIGHT_TASK_WAIT;
		break;
	case SIX_OBJECT_CHANNEL_SEND:
		rights = SIX_RIGHT_CHANNEL_SEND;
		break;
	case SIX_OBJECT_CHANNEL_RECEIVE:
		rights = SIX_RIGHT_CHANNEL_RECEIVE;
		break;
	default:
		return (ENOTTY);
	}
	error = six_handle_consume(table, &slot->sws_entry.swe_handle, rights,
	    object->so_type, &consumed);
	if (error != 0)
		return (error);
	if (consumed.sch_grant != slot->sws_grant) {
		error = ESTALE;
		goto out;
	}
	if (object->so_type == SIX_OBJECT_CHANNEL_SEND ||
	    object->so_type == SIX_OBJECT_CHANNEL_RECEIVE) {
		if (object->so_type == SIX_OBJECT_CHANNEL_SEND)
			error = six_channel_space(object->so_channel,
			    table->sht_domain_control, table->sht_domain_generation,
			    slot->sws_entry.swe_value, &count);
		else
			error = six_channel_pending(object->so_channel,
			    table->sht_domain_control, table->sht_domain_generation,
			    &count, &bytes);
		if (error == 0)
			*value = count;
		goto out;
	}
	if (object->so_type == SIX_OBJECT_EVENT) {
		mtx_lock(&object->so_lock);
		if (object->so_event_value >= slot->sws_entry.swe_value)
			*value = object->so_event_value;
		mtx_unlock(&object->so_lock);
		goto out;
	}
	if (object->so_type == SIX_OBJECT_TASK) {
		mtx_lock(&object->so_lock);
		if (object->so_task_reaped ||
		    object->so_task_file != slot->sws_task_file)
			error = ESTALE;
		mtx_unlock(&object->so_lock);
		if (error != 0)
			goto out;
		pd = slot->sws_task_file->f_data;
		error = mac_six_procdesc_capability_enter(pd->pd_six_tag,
		    consumed.sch_grant->sg_procdesc_grant, td->td_ucred,
		    MAC_SIX_PROCDESC_OBSERVE, &task_guard);
		if (error == 0) {
			PROCDESC_LOCK(pd);
			if ((pd->pd_flags & PDF_EXITED) != 0)
				*value = 1;
			PROCDESC_UNLOCK(pd);
			mac_six_procdesc_guard_exit(&task_guard);
		}
		goto out;
	}
	if (object->so_type == SIX_OBJECT_PORTAL_REQUEST) {
		if (object->so_portal_principal_id !=
		    table->sht_principal_object->so_id ||
		    object->so_portal_domain_id != table->sht_domain_object->so_id ||
		    object->so_portal_domain_generation !=
		    table->sht_domain_generation ||
		    object->so_portal_policy_epoch != table->sht_policy_epoch) {
			error = ESTALE;
			goto out;
		}
		mtx_lock(&object->so_lock);
		session = object->so_portal_session;
		context = object->so_portal_context;
		/* Binding is one-shot; the pinned request owns the session. */
		if (session != NULL && slot->sws_link_count == 2) {
			six_wait_link(&slot->sws_links[2],
			    slot->sws_links[0].swl_waiter, session);
			six_wait_link(&slot->sws_links[3],
			    slot->sws_links[0].swl_waiter,
			    six_portal_session_grant_set(session));
			slot->sws_link_count = 4;
		}
		mtx_unlock(&object->so_lock);
		if (session == NULL)
			goto out;
		error = six_portal_session_enter(session, &context, &portal_guard);
		if (error != 0)
			goto out;
		mtx_lock(&object->so_lock);
		if (object->so_portal_taken)
			error = EALREADY;
		else if (object->so_portal_completed)
			*value = 1;
		mtx_unlock(&object->so_lock);
		six_portal_session_exit(&portal_guard);
		goto out;
	}
	error = mac_six_effect_guard_enter(object->so_timer_creator,
	    object->so_timer_domain_generation, object->so_timer_policy_epoch,
	    &effect);
	if (error != 0)
		goto out;
	error = six_grant_origins_enter(table, object->so_timer_clock, &origins);
	if (error != 0) {
		mac_six_effect_guard_exit(&effect);
		goto out;
	}
	clock = object->so_timer_clock->sg_authority;
	sx_slock(&clock->sa_lock);
	if (!six_grant_lineage_live(object->so_timer_clock))
		error = ECANCELED;
	else {
		nanouptime(&ts);
		if (ts.tv_sec < 0 || (uint64_t)ts.tv_sec >
		    (INT64_MAX - (uint64_t)ts.tv_nsec) / UINT64_C(1000000000))
			error = EOVERFLOW;
		else {
			now = (uint64_t)ts.tv_sec * UINT64_C(1000000000) + ts.tv_nsec;
			mtx_lock(&object->so_lock);
			if (object->so_timer_armed) {
				if (now >= object->so_timer_deadline)
					*value = object->so_timer_interval == 0 ? 1 :
					    1 + (now - object->so_timer_deadline) /
					    object->so_timer_interval;
				else
					*deadline = object->so_timer_deadline;
			}
			mtx_unlock(&object->so_lock);
		}
	}
	sx_sunlock(&clock->sa_lock);
	six_grant_origins_exit(origins);
	mac_six_effect_guard_exit(&effect);
out:
	six_handle_release(&consumed);
	return (error);
}

static int
six_wait_origins_link(struct six_handle_table *table,
    struct six_waiter *waiter, struct six_wait_slot *slot)
{
	struct six_grant *roots[2], *grant;
	struct six_object *object;
	size_t size;
	u_int count, i;
	int error;

	roots[0] = slot->sws_grant;
	object = roots[0]->sg_authority->sa_object;
	roots[1] = object->so_type == SIX_OBJECT_TIMER ?
	    object->so_timer_clock : NULL;
	count = 0;
	for (i = 0; i < nitems(roots); i++)
		for (grant = roots[i]; grant != NULL; grant = grant->sg_parent)
			if (grant->sg_origin != NULL)
				count++;
	if (count == 0)
		return (0);
	size = count * sizeof(slot->sws_origins[0]);
	error = six_domain_charge_try_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_MEMORY, size, table->sht_domain_generation,
	    &slot->sws_origin_charge);
	if (error != 0)
		return (error);
	slot->sws_origins = malloc(size, M_SIX_HANDLE, M_NOWAIT | M_ZERO);
	if (slot->sws_origins == NULL) {
		six_domain_charge_release(slot->sws_origin_charge);
		slot->sws_origin_charge = NULL;
		return (ENOMEM);
	}
	/* The pinned grant owns both chains until all links are removed. */
	for (i = 0; i < nitems(roots); i++) {
		for (grant = roots[i]; grant != NULL; grant = grant->sg_parent) {
			if (grant->sg_origin == NULL)
				continue;
			six_wait_link(&slot->sws_origins[slot->sws_origin_count++],
			    waiter, grant->sg_origin);
		}
	}
	return (0);
}

int
sys_six_wait_many(struct thread *td, struct six_wait_many_args *uap)
{
	struct six_wait_entry entries[SIX_WAIT_MAX_ENTRIES];
	struct six_wait_result result;
	struct six_wait_request *request;
	struct six_wait_slot *slot;
	struct six_handle_table *table;
	struct six_domain_charge *memory_charge, *request_charge;
	struct six_object *object;
	struct six_handle cancel;
	struct timespec ts;
	sbintime_t sleep_deadline;
	uint64_t value, deadline, next;
	u_int i, j, slots, count;
	bool ready;
	int error;

	if (uap->count == 0 || uap->count > SIX_WAIT_MAX_ENTRIES)
		return (EINVAL);
	error = copyin(uap->entries, entries, uap->count * sizeof(entries[0]));
	if (error != 0)
		return (error);
	if (uap->cancel != NULL) {
		error = six_handle_copyin(uap->cancel, &cancel);
		if (error != 0)
			return (error);
	}
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_domain_charge_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_REQUEST, 1, table->sht_domain_generation,
	    &request_charge);
	if (error != 0)
		goto out_table;
	error = six_domain_charge_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*request), table->sht_domain_generation,
	    &memory_charge);
	if (error != 0)
		goto out_request_charge;
	request = malloc(sizeof(*request), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	six_waiter_init(&request->swr_waiter);
	six_wait_link(&request->swr_links[0], &request->swr_waiter, table);
	six_wait_link(&request->swr_links[1], &request->swr_waiter,
	    table->sht_grant_set);
	slots = 0;
	count = uap->count + (uap->cancel != NULL);
	for (i = 0; i < count; i++) {
		slot = &request->swr_slots[i];
		if (i < uap->count)
			slot->sws_entry = entries[i];
		else {
			slot->sws_entry.swe_handle = cancel;
			slot->sws_entry.swe_value = 1;
		}
		error = six_handle_pin(table, &slot->sws_entry.swe_handle,
		    &slot->sws_grant);
		if (error != 0)
			goto out_links;
		slots++;
		object = slot->sws_grant->sg_authority->sa_object;
		if ((object->so_type != SIX_OBJECT_EVENT &&
		    object->so_type != SIX_OBJECT_TIMER &&
		    object->so_type != SIX_OBJECT_PORTAL_REQUEST &&
		    object->so_type != SIX_OBJECT_TASK &&
		    object->so_type != SIX_OBJECT_CHANNEL_SEND &&
		    object->so_type != SIX_OBJECT_CHANNEL_RECEIVE) ||
		    (i == uap->count && object->so_type != SIX_OBJECT_EVENT)) {
			error = ENOTTY;
			goto out_links;
		}
		if ((object->so_type == SIX_OBJECT_EVENT &&
		    slot->sws_entry.swe_value == 0) ||
		    (object->so_type != SIX_OBJECT_EVENT &&
		    object->so_type != SIX_OBJECT_CHANNEL_SEND &&
		    slot->sws_entry.swe_value != 0) ||
		    (object->so_type == SIX_OBJECT_CHANNEL_SEND &&
		    slot->sws_entry.swe_value > SIX_CHANNEL_DATA_MAX)) {
			error = EINVAL;
			goto out_links;
		}
		six_wait_link(&slot->sws_links[0], &request->swr_waiter, object);
		six_wait_link(&slot->sws_links[1], &request->swr_waiter,
		    slot->sws_grant->sg_authority);
		slot->sws_link_count = 2;
		if (object->so_channel != NULL) {
			six_channel_wait_link(object->so_channel,
			    &request->swr_waiter, &slot->sws_links[2]);
			slot->sws_link_count = 5;
		}
		error = six_wait_origins_link(table, &request->swr_waiter, slot);
		if (error != 0)
			goto out_links;
		if (object->so_type == SIX_OBJECT_TIMER) {
			six_wait_link(&slot->sws_links[2], &request->swr_waiter,
			    object->so_timer_clock->sg_authority);
			six_wait_link(&slot->sws_links[3], &request->swr_waiter,
			    object->so_timer_creator);
			slot->sws_link_count = 4;
		}
		if (object->so_type == SIX_OBJECT_TASK) {
			mtx_lock(&object->so_lock);
			if (object->so_task_reaped || object->so_task_file == NULL ||
			    slot->sws_grant->sg_procdesc_tag == NULL)
				error = ESTALE;
			else if (!fhold(object->so_task_file))
				error = ESTALE;
			else
				slot->sws_task_file = object->so_task_file;
			mtx_unlock(&object->so_lock);
			if (error != 0)
				goto out_links;
			six_wait_link(&slot->sws_links[2], &request->swr_waiter,
			    slot->sws_task_file->f_data);
			six_wait_link(&slot->sws_links[3], &request->swr_waiter,
			    slot->sws_grant->sg_procdesc_tag);
			slot->sws_link_count = 4;
		}
	}
	for (;;) {
		six_waiter_prepare(&request->swr_waiter);
		PROC_LOCK(td->td_proc);
		error = td->td_proc->p_six_handles == table ? 0 : ESTALE;
		PROC_UNLOCK(td->td_proc);
		if (error != 0)
			break;
		if (uap->cancel != NULL) {
			error = six_wait_probe(td, table,
			    &request->swr_slots[uap->count], &value, &deadline);
			if (error != 0)
				break;
			if (value != 0) {
				error = EINTR;
				break;
			}
		}
		ready = false;
		next = 0;
		memset(&result, 0, sizeof(result));
		for (i = 0; i < uap->count; i++) {
			slot = &request->swr_slots[i];
			error = six_wait_probe(td, table, slot, &value, &deadline);
			if (error != 0)
				break;
			if (!ready && value != 0) {
				ready = true;
				result.swr_index = i;
				result.swr_value = value;
				result.swr_tag = slot->sws_entry.swe_tag;
			}
			if (deadline != 0 && (next == 0 || deadline < next))
				next = deadline;
		}
		if (error != 0)
			break;
		if (ready) {
			error = copyout(&result, uap->result, sizeof(result));
			break;
		}
		sleep_deadline = 0;
		if (next != 0) {
			ts.tv_sec = next / UINT64_C(1000000000);
			ts.tv_nsec = next % UINT64_C(1000000000);
			if (ts.tv_sec > (SBT_MAX >> 32)) {
				error = EOVERFLOW;
				break;
			}
			sleep_deadline = tstosbt(ts);
		}
		error = six_waiter_sleep(&request->swr_waiter, sleep_deadline);
		if (error != 0 && error != EWOULDBLOCK)
			break;
	}
out_links:
	for (i = 0; i < slots; i++) {
		slot = &request->swr_slots[i];
		for (j = 0; j < slot->sws_link_count; j++)
			six_wait_unlink(&slot->sws_links[j]);
		for (j = 0; j < slot->sws_origin_count; j++)
			six_wait_unlink(&slot->sws_origins[j]);
		free(slot->sws_origins, M_SIX_HANDLE);
		six_domain_charge_release(slot->sws_origin_charge);
		if (slot->sws_task_file != NULL)
			fdrop(slot->sws_task_file, td);
		six_grant_drop(slot->sws_grant);
	}
	six_wait_unlink(&request->swr_links[0]);
	six_wait_unlink(&request->swr_links[1]);
	six_waiter_destroy(&request->swr_waiter);
	free(request, M_SIX_HANDLE);
	six_domain_charge_release(memory_charge);
out_request_charge:
	six_domain_charge_release(request_charge);
out_table:
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_timer_create(struct thread *td, struct six_timer_create_args *uap)
{
	struct six_handle_table *table;
	struct six_consumed_handle clock;
	struct six_domain_charge *handle_charge, *memory_charge;
	struct six_object *object;
	struct six_grant *grant;
	struct six_handle handle, timer;
	int error;

	if (uap->size != sizeof(timer) || uap->rights == 0 ||
	    !six_rights_subset(uap->rights, SIX_RIGHTS_TIMER))
		return (EINVAL);
	error = six_handle_copyin(uap->clock, &handle);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_handle_consume(table, &handle,
	    SIX_RIGHT_CLOCK_READ | SIX_RIGHT_DERIVE, SIX_OBJECT_CLOCK, &clock);
	if (error != 0)
		goto out_table;
	if (clock.sch_object->so_clock_kind != SIX_CLOCK_MONOTONIC) {
		error = EINVAL;
		goto out_clock;
	}
	error = six_domain_charge_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_HANDLE, 1, table->sht_domain_generation,
	    &handle_charge);
	if (error != 0)
		goto out_clock;
	error = six_domain_charge_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*object) + sizeof(*grant) +
	    sizeof(struct six_authority), table->sht_domain_generation,
	    &memory_charge);
	if (error != 0) {
		six_domain_charge_release(handle_charge);
		goto out_clock;
	}
	object = malloc(sizeof(*object), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	refcount_init(&object->so_refs, 1);
	object->so_id = six_random_id();
	object->so_type = SIX_OBJECT_TIMER;
	object->so_timer_clock = clock.sch_grant;
	six_grant_hold(object->so_timer_clock);
	object->so_timer_creator = table->sht_grant_set;
	mac_six_grant_set_hold(object->so_timer_creator);
	object->so_timer_domain_generation = table->sht_domain_generation;
	object->so_timer_policy_epoch = table->sht_policy_epoch;
	mtx_init(&object->so_lock, "six timer", NULL, MTX_DEF);
	grant = six_grant_alloc_root(object, uap->rights);
	grant->sg_handle_charge = handle_charge;
	grant->sg_memory_charge = memory_charge;
	mtx_lock(&table->sht_lock);
	error = six_handle_install_locked(table, grant, uap->rights, &timer);
	mtx_unlock(&table->sht_lock);
	if (error != 0)
		six_grant_drop(grant);
	else {
		error = copyout(&timer, uap->timer, sizeof(timer));
		if (error != 0)
			(void)six_handle_close_value(table, &timer);
	}
out_clock:
	six_handle_release(&clock);
out_table:
	six_handle_table_drop(table);
	return (error);
}

static int
six_timer_operate(struct thread *td, const struct six_handle *user_timer,
    const struct six_timer_arm_desc *desc, struct six_timer_info *user_info)
{
	struct six_handle_table *table;
	struct six_consumed_handle timer;
	struct mac_six_effect_guard effect;
	struct six_authority *clock_authority;
	struct six_origin_guards *origins;
	struct six_object *object;
	struct six_timer_info info;
	struct six_handle handle;
	struct timespec ts;
	uint64_t now, deadline, interval, count;
	int error;

	error = six_handle_copyin(user_timer, &handle);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_handle_consume(table, &handle, desc != NULL ?
	    SIX_RIGHT_TIMER_ARM : SIX_RIGHT_TIMER_TAKE, SIX_OBJECT_TIMER, &timer);
	if (error != 0)
		goto out_table;
	object = timer.sch_object;
	error = mac_six_effect_guard_enter(object->so_timer_creator,
	    object->so_timer_domain_generation, object->so_timer_policy_epoch,
	    &effect);
	if (error != 0)
		goto out_timer;
	error = six_grant_origins_enter(table, object->so_timer_clock, &origins);
	if (error != 0)
		goto out_effect;
	clock_authority = object->so_timer_clock->sg_authority;
	sx_slock(&clock_authority->sa_lock);
	if (!six_grant_lineage_live(object->so_timer_clock)) {
		error = ECANCELED;
		goto out_clock;
	}
	nanouptime(&ts);
	if (ts.tv_sec < 0 || (uint64_t)ts.tv_sec >
	    (INT64_MAX - (uint64_t)ts.tv_nsec) / UINT64_C(1000000000)) {
		error = EOVERFLOW;
		goto out_clock;
	}
	now = (uint64_t)ts.tv_sec * UINT64_C(1000000000) + ts.tv_nsec;
	memset(&info, 0, sizeof(info));
	info.sti_size = sizeof(info);
	mtx_lock(&object->so_lock);
	if (desc != NULL) {
		deadline = desc->sta_deadline_ns;
		if ((desc->sta_flags & SIX_TIMER_DISARM) != 0) {
			object->so_timer_armed = false;
			object->so_timer_deadline = 0;
			object->so_timer_interval = 0;
		} else {
			if ((desc->sta_flags & SIX_TIMER_ABSOLUTE) == 0) {
				if (deadline > INT64_MAX - now)
					error = EOVERFLOW;
				else
					deadline += now;
			}
			if (error == 0) {
				object->so_timer_deadline = deadline;
				object->so_timer_interval = desc->sta_interval_ns;
				object->so_timer_armed = true;
			}
		}
	} else if (!object->so_timer_armed || now < object->so_timer_deadline)
		error = EAGAIN;
	else {
		deadline = object->so_timer_deadline;
		interval = object->so_timer_interval;
		count = interval == 0 ? 1 : 1 + (now - deadline) / interval;
		info.sti_expirations = count;
		if (interval == 0 || count > (INT64_MAX - deadline) / interval) {
			object->so_timer_armed = false;
			object->so_timer_deadline = 0;
			info.sti_flags = SIX_TIMER_INFO_DISARMED;
			if (interval != 0)
				info.sti_flags |= SIX_TIMER_INFO_OVERFLOW;
		} else {
			object->so_timer_deadline = deadline + count * interval;
			info.sti_next_ns = object->so_timer_deadline;
		}
	}
	if (error == 0 && desc != NULL)
		six_wait_notify(object);
	mtx_unlock(&object->so_lock);
	if (error == 0 && desc == NULL)
		error = copyout(&info, user_info, sizeof(info));
out_clock:
	sx_sunlock(&clock_authority->sa_lock);
	six_grant_origins_exit(origins);
out_effect:
	mac_six_effect_guard_exit(&effect);
out_timer:
	six_handle_release(&timer);
out_table:
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_timer_arm(struct thread *td, struct six_timer_arm_args *uap)
{
	struct six_timer_arm_desc desc;
	int error;

	if (uap->size != sizeof(desc))
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	if (error != 0)
		return (error);
	if (desc.sta_size != sizeof(desc) || desc.sta_reserved != 0 ||
	    (desc.sta_flags & ~(SIX_TIMER_ABSOLUTE | SIX_TIMER_DISARM)) != 0 ||
	    desc.sta_deadline_ns > INT64_MAX || desc.sta_interval_ns > INT64_MAX)
		return (EINVAL);
	if ((desc.sta_flags & SIX_TIMER_DISARM) != 0 &&
	    (desc.sta_flags != SIX_TIMER_DISARM || desc.sta_deadline_ns != 0 ||
	    desc.sta_interval_ns != 0))
		return (EINVAL);
	return (six_timer_operate(td, uap->timer, &desc, NULL));
}

int
sys_six_timer_take(struct thread *td, struct six_timer_take_args *uap)
{

	if (uap->size != sizeof(struct six_timer_info))
		return (EINVAL);
	return (six_timer_operate(td, uap->timer, NULL, uap->info));
}

static int
six_clock_random_create(struct thread *td, uint32_t type, uint32_t kind,
    uint64_t rights, struct six_handle *user_handle, uint32_t size)
{
	struct six_handle_table *table;
	struct six_domain_charge *handle_charge, *memory_charge;
	struct six_domain_effect domain_effect;
	struct mac_six_effect_guard effect;
	struct six_object *object;
	struct six_grant *grant;
	struct six_handle handle;
	uint64_t allowed;
	int error;

	allowed = type == SIX_OBJECT_CLOCK ? SIX_RIGHTS_CLOCK : SIX_RIGHTS_RANDOM;
	if (size != sizeof(handle) || rights == 0 ||
	    !six_rights_subset(rights, allowed))
		return (EINVAL);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	if (!table->sht_kernel_launch_root ||
	    !table->sht_domain_controller_held) {
		error = ENOTCAPABLE;
		goto out_table;
	}
	error = six_domain_controller_check(&table->sht_domain_controller,
	    SIX_DOMAIN_RIGHT_POLICY_EPOCH);
	if (error != 0)
		goto out_table;
	error = six_domain_effect_enter(table->sht_domain_control,
	    table->sht_domain_generation, table->sht_policy_epoch, &domain_effect);
	if (error != 0)
		goto out_table;
	error = mac_six_effect_guard_enter(table->sht_grant_set,
	    table->sht_domain_generation, table->sht_policy_epoch, &effect);
	if (error != 0)
		goto out_domain;
	error = six_domain_charge_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_HANDLE, 1, table->sht_domain_generation,
	    &handle_charge);
	if (error != 0)
		goto out_effect;
	error = six_domain_charge_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*object) + sizeof(*grant) +
	    sizeof(struct six_authority), table->sht_domain_generation,
	    &memory_charge);
	if (error != 0) {
		six_domain_charge_release(handle_charge);
		goto out_effect;
	}
	object = malloc(sizeof(*object), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	refcount_init(&object->so_refs, 1);
	object->so_id = six_random_id();
	object->so_type = type;
	object->so_clock_kind = kind;
	mtx_init(&object->so_lock, "six clock/random", NULL, MTX_DEF);
	grant = six_grant_alloc_root(object, rights);
	grant->sg_handle_charge = handle_charge;
	grant->sg_memory_charge = memory_charge;
	mtx_lock(&table->sht_lock);
	error = six_handle_install_locked(table, grant, rights, &handle);
	mtx_unlock(&table->sht_lock);
	if (error != 0)
		six_grant_drop(grant);
	else {
		error = copyout(&handle, user_handle, sizeof(handle));
		if (error != 0)
			(void)six_handle_close_value(table, &handle);
	}
out_effect:
	mac_six_effect_guard_exit(&effect);
out_domain:
	six_domain_effect_exit(&domain_effect);
out_table:
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_clock_create(struct thread *td, struct six_clock_create_args *uap)
{

	if (uap->kind != SIX_CLOCK_MONOTONIC && uap->kind != SIX_CLOCK_CIVIL)
		return (EINVAL);
	return (six_clock_random_create(td, SIX_OBJECT_CLOCK, uap->kind,
	    uap->rights, uap->clock, uap->size));
}

int
sys_six_clock_read(struct thread *td, struct six_clock_read_args *uap)
{
	struct six_handle_table *table;
	struct six_consumed_handle consumed;
	struct six_clock_info info;
	struct six_handle handle;
	struct timespec ts;
	int error;

	if (uap->size != sizeof(info))
		return (EINVAL);
	error = six_handle_copyin(uap->clock, &handle);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_handle_consume(table, &handle, SIX_RIGHT_CLOCK_READ,
	    SIX_OBJECT_CLOCK, &consumed);
	if (error == 0) {
		memset(&info, 0, sizeof(info));
		info.sci_size = sizeof(info);
		info.sci_kind = consumed.sch_object->so_clock_kind;
		if (info.sci_kind == SIX_CLOCK_MONOTONIC)
			nanouptime(&ts);
		else
			nanotime(&ts);
		info.sci_seconds = ts.tv_sec;
		info.sci_nanoseconds = ts.tv_nsec;
		error = copyout(&info, uap->info, sizeof(info));
		six_handle_release(&consumed);
	}
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_random_create(struct thread *td, struct six_random_create_args *uap)
{

	return (six_clock_random_create(td, SIX_OBJECT_RANDOM, 0, uap->rights,
	    uap->random, uap->size));
}

int
sys_six_random_read(struct thread *td, struct six_random_read_args *uap)
{
	struct six_handle_table *table;
	struct six_consumed_handle consumed;
	struct six_handle handle;
	struct iovec iov;
	struct uio uio;
	uint8_t buffer[SIX_RANDOM_SIZE_MAX];
	int error;

	if (uap->size == 0 || uap->size > sizeof(buffer))
		return (EINVAL);
	error = six_handle_copyin(uap->random, &handle);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_handle_consume(table, &handle, SIX_RIGHT_RANDOM_READ,
	    SIX_OBJECT_RANDOM, &consumed);
	if (error == 0) {
		memset(&uio, 0, sizeof(uio));
		iov.iov_base = buffer;
		iov.iov_len = uap->size;
		uio.uio_iov = &iov;
		uio.uio_iovcnt = 1;
		uio.uio_resid = uap->size;
		uio.uio_segflg = UIO_SYSSPACE;
		uio.uio_rw = UIO_READ;
		uio.uio_td = td;
		error = read_random_uio(&uio, true);
		if (error == 0 && uio.uio_resid != 0)
			error = EIO;
		if (error == 0)
			error = copyout(buffer, uap->buffer, uap->size);
		explicit_bzero(buffer, sizeof(buffer));
		six_handle_release(&consumed);
	}
	six_handle_table_drop(table);
	return (error);
}

static int
six_channel_endpoint_alloc(struct six_handle_table *table,
    struct six_channel *channel, bool send, struct six_grant **grantp)
{
	struct six_domain_charge *handles, *memory;
	struct six_object *object;
	struct six_grant *grant;
	uint64_t rights;
	int error;

	*grantp = NULL;
	error = six_domain_charge_try_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_HANDLE, 1, table->sht_domain_generation, &handles);
	if (error != 0)
		return (error);
	error = six_domain_charge_try_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*object) + sizeof(*grant) +
	    sizeof(struct six_authority), table->sht_domain_generation, &memory);
	if (error != 0) {
		six_domain_charge_release(handles);
		return (error);
	}
	object = malloc(sizeof(*object), M_SIX_HANDLE, M_NOWAIT | M_ZERO);
	if (object == NULL) {
		six_domain_charge_release(memory);
		six_domain_charge_release(handles);
		return (ENOMEM);
	}
	refcount_init(&object->so_refs, 1);
	object->so_id = six_random_id();
	object->so_type = send ? SIX_OBJECT_CHANNEL_SEND :
	    SIX_OBJECT_CHANNEL_RECEIVE;
	object->so_channel = channel;
	six_channel_hold(channel);
	mtx_init(&object->so_lock, "six channel endpoint", NULL, MTX_DEF);
	rights = send ? SIX_RIGHTS_CHANNEL_SEND : SIX_RIGHTS_CHANNEL_RECEIVE;
	grant = six_grant_alloc_root(object, rights);
	grant->sg_handle_charge = handles;
	grant->sg_memory_charge = memory;
	*grantp = grant;
	return (0);
}

int
sys_six_channel_create(struct thread *td, struct six_channel_create_args *uap)
{
	struct six_handle_table *table, *receiver;
	struct six_task_target target;
	struct mac_six_effect_guard effect, receiver_effect;
	struct six_channel_desc desc;
	struct six_channel_pair pair;
	struct six_channel *channel;
	struct six_grant *send, *receive;
	bool remote, send_installed, receive_installed;
	int error;

	if (uap->size != sizeof(desc))
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	if (error != 0)
		return (error);
	if (desc.scd_size != sizeof(desc) || desc.scd_flags != 0 ||
	    desc.scd_messages == 0 || desc.scd_messages > SIX_CHANNEL_MAX_MESSAGES ||
	    desc.scd_bytes == 0 || desc.scd_bytes > SIX_CHANNEL_MAX_BYTES)
		return (EINVAL);
	remote = desc.scd_receiver.sh_table != 0 ||
	    desc.scd_receiver.sh_slot != 0 || desc.scd_receiver.sh_generation != 0;
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	receiver = table;
	if (remote) {
		if (!table->sht_kernel_launch_root ||
		    !table->sht_domain_controller_held) {
			error = ENOTCAPABLE;
			goto out_table;
		}
		error = six_domain_controller_check(&table->sht_domain_controller,
		    SIX_DOMAIN_RIGHT_POLICY_EPOCH);
		if (error != 0)
			goto out_table;
		error = six_task_target_acquire(td, table, &desc.scd_receiver,
		    SIX_RIGHT_TASK_SEND, MAC_SIX_PROCDESC_OBSERVE, &target);
		if (error != 0)
			goto out_table;
		error = six_handle_table_get(target.stt_proc, &receiver);
		if (error != 0)
			goto out_target;
	}
	error = mac_six_effect_guard_enter(table->sht_grant_set,
	    table->sht_domain_generation, table->sht_policy_epoch, &effect);
	if (error != 0)
		goto out_receiver;
	error = mac_six_effect_guard_enter(receiver->sht_grant_set,
	    receiver->sht_domain_generation, receiver->sht_policy_epoch,
	    &receiver_effect);
	if (error != 0)
		goto out_effect;
	error = six_channel_create(receiver->sht_domain_control,
	    receiver->sht_domain_generation, table->sht_domain_control,
	    table->sht_domain_generation, desc.scd_messages, desc.scd_bytes,
	    &channel);
	if (error != 0)
		goto out_receiver_effect;
	error = six_channel_endpoint_alloc(table, channel, true, &send);
	if (error != 0)
		goto out_channel;
	error = six_channel_endpoint_alloc(table, channel, false, &receive);
	if (error != 0) {
		six_grant_drop(send);
		goto out_channel;
	}
	memset(&pair, 0, sizeof(pair));
	send_installed = receive_installed = false;
	if (remote)
		PROC_LOCK(target.stt_proc);
	mtx_lock(&table->sht_lock);
	if (remote && (target.stt_proc->p_six_handles != receiver ||
	    (target.stt_proc->p_flag & (P_WEXIT | P_SIX_TRANSITION)) != 0))
		error = ESTALE;
	else {
		error = six_handle_install_locked(table, send,
		    SIX_RIGHTS_CHANNEL_SEND, &pair.scp_send);
		if (error == 0) {
			send_installed = true;
			error = six_handle_install_locked(table, receive,
			    SIX_RIGHTS_CHANNEL_RECEIVE, &pair.scp_receive);
			receive_installed = error == 0;
		}
	}
	mtx_unlock(&table->sht_lock);
	if (remote)
		PROC_UNLOCK(target.stt_proc);
	if (error == 0)
		error = copyout(&pair, uap->pair, sizeof(pair));
	if (!send_installed)
		six_grant_drop(send);
	else if (error != 0)
		(void)six_handle_close_value(table, &pair.scp_send);
	if (!receive_installed)
		six_grant_drop(receive);
	else if (error != 0)
		(void)six_handle_close_value(table, &pair.scp_receive);
out_channel:
	six_channel_publish(channel);
	six_channel_drop(channel);
out_receiver_effect:
	mac_six_effect_guard_exit(&receiver_effect);
out_effect:
	mac_six_effect_guard_exit(&effect);
out_receiver:
	if (remote)
		six_handle_table_drop(receiver);
out_target:
	if (remote)
		six_task_target_release(&target);
out_table:
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_channel_send(struct thread *td, struct six_channel_send_args *uap)
{
	struct six_handle_table *table;
	struct six_consumed_handle consumed;
	struct six_domain_charge *memory;
	struct six_handle endpoint;
	void *buffer;
	int error;

	if (uap->size > SIX_CHANNEL_DATA_MAX)
		return (EINVAL);
	error = six_handle_copyin(uap->endpoint, &endpoint);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_handle_consume(table, &endpoint, SIX_RIGHT_CHANNEL_SEND,
	    SIX_OBJECT_CHANNEL_SEND, &consumed);
	if (error != 0)
		goto out_table;
	memory = NULL;
	buffer = NULL;
	if (uap->size != 0) {
		error = six_domain_charge_try_acquire(table->sht_domain_control,
		    SIX_DOMAIN_CHARGE_MEMORY, uap->size,
		    table->sht_domain_generation, &memory);
		if (error != 0)
			goto out_handle;
		buffer = malloc(uap->size, M_SIX_HANDLE, M_NOWAIT);
		if (buffer == NULL) {
			error = ENOMEM;
			goto out_buffer;
		}
		error = copyin(uap->buffer, buffer, uap->size);
		if (error != 0)
			goto out_buffer;
	}
	error = six_channel_send(consumed.sch_object->so_channel,
	    table->sht_domain_control, table->sht_domain_generation,
	    buffer, uap->size, uap->tag, NULL, NULL, NULL);
out_buffer:
	free(buffer, M_SIX_HANDLE);
	six_domain_charge_release(memory);
out_handle:
	six_handle_release(&consumed);
out_table:
	six_handle_table_drop(table);
	return (error);
}

static void
six_channel_transfer_drop(void *arg)
{
	struct six_channel_transfer *transfer;
	struct six_domain_charge *memory;

	transfer = arg;
	if (transfer->sct_grant != NULL)
		six_grant_drop_ref(transfer->sct_grant, false);
	memory = transfer->sct_memory;
	free(transfer, M_SIX_HANDLE);
	six_domain_charge_release(memory);
}

int
sys_six_channel_send_handle(struct thread *td,
    struct six_channel_send_handle_args *uap)
{
	struct six_handle_table *table;
	struct six_consumed_handle endpoint, source;
	struct six_channel_handle_desc desc;
	struct six_channel_transfer *transfer;
	struct six_domain_charge *handles, *memory, *record, *buffer_charge;
	struct six_channel *channel, *target;
	struct six_handle handle;
	struct six_grant *grant;
	void *buffer;
	int error;

	if (uap->size > SIX_CHANNEL_DATA_MAX)
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	if (error != 0)
		return (error);
	if (desc.sch_size != sizeof(desc) || desc.sch_flags != 0 ||
	    desc.sch_rights == 0)
		return (EINVAL);
	error = six_handle_copyin(uap->endpoint, &handle);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_handle_consume(table, &handle, SIX_RIGHT_CHANNEL_SEND,
	    SIX_OBJECT_CHANNEL_SEND, &endpoint);
	if (error != 0)
		goto out_table;
	error = six_handle_consume_flags(table, &desc.sch_handle, SIX_RIGHT_DERIVE,
	    0, &source, false);
	if (error != 0)
		goto out_endpoint;
	if (!six_rights_subset(desc.sch_rights, source.sch_rights)) {
		error = ENOTCAPABLE;
		goto out_source;
	}
	if (source.sch_grant->sg_depth >= SIX_GRANT_MAX_DEPTH) {
		error = ELOOP;
		goto out_source;
	}
	channel = endpoint.sch_object->so_channel;
	error = six_channel_charge(channel, table->sht_domain_control,
	    table->sht_domain_generation, SIX_DOMAIN_CHARGE_HANDLE, 1, &handles);
	if (error != 0)
		goto out_source;
	error = six_channel_charge(channel, table->sht_domain_control,
	    table->sht_domain_generation, SIX_DOMAIN_CHARGE_MEMORY,
	    sizeof(*grant), &memory);
	if (error != 0) {
		six_domain_charge_release(handles);
		goto out_source;
	}
	error = six_channel_charge(channel, table->sht_domain_control,
	    table->sht_domain_generation, SIX_DOMAIN_CHARGE_MEMORY,
	    sizeof(*transfer), &record);
	if (error != 0)
		goto out_grant_charges;
	transfer = malloc(sizeof(*transfer), M_SIX_HANDLE, M_NOWAIT | M_ZERO);
	if (transfer == NULL) {
		six_domain_charge_release(record);
		error = ENOMEM;
		goto out_grant_charges;
	}
	grant = six_grant_alloc_child(source.sch_grant, desc.sch_rights);
	grant->sg_handle_charge = handles;
	grant->sg_memory_charge = memory;
	grant->sg_origin = table->sht_grant_set;
	grant->sg_origin_generation = table->sht_domain_generation;
	grant->sg_origin_epoch = table->sht_policy_epoch;
	mac_six_grant_set_hold(grant->sg_origin);
	transfer->sct_grant = grant;
	transfer->sct_memory = record;
	target = source.sch_object->so_type == SIX_OBJECT_CHANNEL_RECEIVE ?
	    source.sch_object->so_channel : NULL;
	/* The consumed source remains a root until the queue owns the child. */
	if (target != NULL)
		six_channel_root_drop(target);
	buffer = NULL;
	buffer_charge = NULL;
	if (uap->size != 0) {
		error = six_domain_charge_try_acquire(table->sht_domain_control,
		    SIX_DOMAIN_CHARGE_MEMORY, uap->size,
		    table->sht_domain_generation, &buffer_charge);
		if (error != 0)
			goto out_transfer;
		buffer = malloc(uap->size, M_SIX_HANDLE, M_NOWAIT);
		if (buffer == NULL) {
			error = ENOMEM;
			goto out_buffer;
		}
		error = copyin(uap->buffer, buffer, uap->size);
		if (error != 0)
			goto out_buffer;
	}
	error = six_channel_send(channel, table->sht_domain_control,
	    table->sht_domain_generation, buffer, uap->size, desc.sch_tag,
	    transfer, six_channel_transfer_drop, target);
	if (error == 0)
		transfer = NULL;
out_buffer:
	free(buffer, M_SIX_HANDLE);
	six_domain_charge_release(buffer_charge);
out_transfer:
	if (transfer != NULL)
		six_channel_transfer_drop(transfer);
	goto out_source;
out_grant_charges:
	six_domain_charge_release(memory);
	six_domain_charge_release(handles);
out_source:
	six_handle_release(&source);
out_endpoint:
	six_handle_release(&endpoint);
out_table:
	six_handle_table_drop(table);
	return (error);
}

static int
six_channel_receive_value(struct thread *td,
    const struct six_handle *user_endpoint, void *buffer, uint32_t capacity,
    void *user_info, bool with_handle)
{
	struct six_handle_table *table;
	struct six_consumed_handle consumed;
	struct six_channel_message *message;
	struct six_channel_info info;
	struct six_channel_handle_info handle_info;
	struct six_channel_transfer *transfer;
	struct six_origin_guards *origins;
	struct six_authority *authority;
	struct six_grant *grant;
	struct six_channel *target;
	struct six_handle endpoint;
	size_t needed;
	bool installed, locked;
	int error;

	if (capacity > SIX_CHANNEL_DATA_MAX)
		return (EINVAL);
	error = six_handle_copyin(user_endpoint, &endpoint);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_handle_consume(table, &endpoint, SIX_RIGHT_CHANNEL_RECEIVE,
	    SIX_OBJECT_CHANNEL_RECEIVE, &consumed);
	if (error != 0)
		goto out_table;
	memset(&info, 0, sizeof(info));
	info.sci_size = sizeof(info);
	memset(&handle_info, 0, sizeof(handle_info));
	handle_info.sch_size = sizeof(handle_info);
	installed = false;
	origins = NULL;
	authority = NULL;
	locked = false;
	error = six_channel_take(consumed.sch_object->so_channel,
	    table->sht_domain_control, table->sht_domain_generation,
	    capacity, &message, &needed);
	if (error == EMSGSIZE) {
		info.sci_data_size = needed;
		handle_info.sch_data_size = needed;
		if (copyout(with_handle ? (void *)&handle_info : (void *)&info,
		    user_info, with_handle ? sizeof(handle_info) : sizeof(info)) != 0)
			error = EFAULT;
	} else if (error == 0) {
		transfer = message->scm_attachment;
		if (transfer != NULL && !with_handle) {
			(void)six_channel_message_requeue(message);
			error = ENOTTY;
			goto out_handle;
		}
		if (transfer != NULL) {
			grant = transfer->sct_grant;
			error = six_grant_origins_enter(table, grant, &origins);
			if (error != 0)
				goto finish_message;
			authority = grant->sg_authority;
			if (authority != consumed.sch_authority) {
				locked = sx_try_slock(&authority->sa_lock);
				if (!locked) {
					error = EAGAIN;
					goto finish_message;
				}
			}
			if (!six_grant_lineage_live(grant)) {
				error = ECANCELED;
				goto finish_message;
			}
			target = authority->sa_object->so_type ==
			    SIX_OBJECT_CHANNEL_RECEIVE ?
			    authority->sa_object->so_channel : NULL;
			if (target != NULL)
				six_channel_root_hold(target);
			mtx_lock(&table->sht_lock);
			error = six_handle_install_locked(table, grant,
			    grant->sg_rights, &handle_info.sch_handle);
			mtx_unlock(&table->sht_lock);
			if (error != 0) {
				if (target != NULL)
					six_channel_root_drop(target);
				goto finish_message;
			}
			transfer->sct_grant = NULL;
			installed = true;
			handle_info.sch_flags = SIX_CHANNEL_INFO_HANDLE;
		}
		info.sci_data_size = message->scm_size;
		info.sci_tag = message->scm_tag;
		handle_info.sch_data_size = message->scm_size;
		handle_info.sch_tag = message->scm_tag;
		if (message->scm_size != 0)
			error = copyout(message->scm_data, buffer,
			    message->scm_size);
		if (error == 0)
			error = copyout(with_handle ? (void *)&handle_info : (void *)&info,
			    user_info, with_handle ? sizeof(handle_info) : sizeof(info));
finish_message:
		if (locked)
			sx_sunlock(&authority->sa_lock);
		six_grant_origins_exit(origins);
		if (!installed && (error == EFAULT || error == EAGAIN ||
		    error == EMFILE || error == ENOMEM || error == EDQUOT))
			(void)six_channel_message_requeue(message);
		else
			six_channel_message_drop(message);
	}
out_handle:
	six_handle_release(&consumed);
	if (installed && error != 0)
		(void)six_handle_close_value(table, &handle_info.sch_handle);
out_table:
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_channel_receive(struct thread *td, struct six_channel_receive_args *uap)
{

	return (six_channel_receive_value(td, uap->endpoint, uap->buffer,
	    uap->capacity, uap->info, false));
}

int
sys_six_channel_receive_handle(struct thread *td,
    struct six_channel_receive_handle_args *uap)
{

	return (six_channel_receive_value(td, uap->endpoint, uap->buffer,
	    uap->capacity, uap->info, true));
}

int
sys_six_handle_send(struct thread *td, struct six_handle_send_args *uap)
{
	struct six_handle_table *table, *receiver;
	struct six_task_target target;
	struct six_consumed_handle source;
	struct six_handle_message_desc desc;
	struct six_handle_message *message;
	struct six_domain_charge *ipc_charge, *memory_charge;
	struct six_domain_charge *handle_charge, *grant_memory_charge;
	struct mac_six_effect_guard effect;
	struct six_handle task;
	int error;

	if (uap->size != sizeof(desc))
		return (EINVAL);
	error = copyin(uap->message, &desc, sizeof(desc));
	if (error != 0)
		return (error);
	if (desc.sms_size != sizeof(desc) || desc.sms_rights == 0 ||
	    desc.sms_data_size > sizeof(desc.sms_data))
		return (EINVAL);
	error = six_handle_copyin(uap->task, &task);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_task_target_acquire(td, table, &task, SIX_RIGHT_TASK_SEND,
	    MAC_SIX_PROCDESC_OBSERVE, &target);
	if (error != 0)
		goto out_table;
	error = six_handle_table_get(target.stt_proc, &receiver);
	if (error != 0)
		goto out_target;
	error = six_handle_consume(table, &desc.sms_handle, SIX_RIGHT_DERIVE,
	    0, &source);
	if (error != 0)
		goto out_receiver;
	if (!six_rights_subset(desc.sms_rights, source.sch_rights)) {
		error = ENOTCAPABLE;
		goto out_source;
	}
	if (source.sch_grant->sg_depth >= SIX_GRANT_MAX_DEPTH) {
		error = ELOOP;
		goto out_source;
	}
	error = mac_six_effect_guard_enter(receiver->sht_grant_set,
	    receiver->sht_domain_generation, receiver->sht_policy_epoch, &effect);
	if (error != 0)
		goto out_source;
	error = six_domain_charge_acquire(receiver->sht_domain_control,
	    SIX_DOMAIN_CHARGE_IPC, 1, receiver->sht_domain_generation, &ipc_charge);
	if (error != 0)
		goto out_effect;
	error = six_domain_charge_acquire(receiver->sht_domain_control,
	    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*message),
	    receiver->sht_domain_generation, &memory_charge);
	if (error != 0) {
		six_domain_charge_release(ipc_charge);
		goto out_effect;
	}
	error = six_domain_charge_acquire(receiver->sht_domain_control,
	    SIX_DOMAIN_CHARGE_HANDLE, 1, receiver->sht_domain_generation,
	    &handle_charge);
	if (error != 0)
		goto out_message_charges;
	error = six_domain_charge_acquire(receiver->sht_domain_control,
	    SIX_DOMAIN_CHARGE_MEMORY, sizeof(struct six_grant),
	    receiver->sht_domain_generation, &grant_memory_charge);
	if (error != 0) {
		six_domain_charge_release(handle_charge);
		goto out_message_charges;
	}
	message = malloc(sizeof(*message), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	message->shm_grant = six_grant_alloc_child(source.sch_grant,
	    desc.sms_rights);
	message->shm_grant->sg_handle_charge = handle_charge;
	message->shm_grant->sg_memory_charge = grant_memory_charge;
	message->shm_grant->sg_origin = table->sht_grant_set;
	message->shm_grant->sg_origin_generation = table->sht_domain_generation;
	message->shm_grant->sg_origin_epoch = table->sht_policy_epoch;
	mac_six_grant_set_hold(message->shm_grant->sg_origin);
	message->shm_ipc_charge = ipc_charge;
	message->shm_memory_charge = memory_charge;
	message->shm_sender = table->sht_grant_set;
	mac_six_grant_set_hold(message->shm_sender);
	message->shm_info.smi_size = sizeof(message->shm_info);
	message->shm_info.smi_data_size = desc.sms_data_size;
	message->shm_info.smi_tag = desc.sms_tag;
	message->shm_info.smi_principal_id = table->sht_principal_object->so_id;
	message->shm_info.smi_domain_id = table->sht_domain_object->so_id;
	message->shm_info.smi_domain_generation = table->sht_domain_generation;
	message->shm_info.smi_policy_epoch = table->sht_policy_epoch;
	message->shm_info.smi_task_generation = table->sht_task_generation;
	message->shm_info.smi_table_id = table->sht_id;
	memcpy(message->shm_info.smi_data, desc.sms_data, desc.sms_data_size);
	PROC_LOCK(target.stt_proc);
	mtx_lock(&receiver->sht_lock);
	if (target.stt_proc->p_six_handles != receiver ||
	    (target.stt_proc->p_flag & (P_WEXIT | P_SIX_TRANSITION)) != 0 ||
	    receiver->sht_mailbox_closed)
		error = ESTALE;
	else if (receiver->sht_message_count >= SIX_HANDLE_MESSAGE_LIMIT)
		error = EAGAIN;
	else {
		TAILQ_INSERT_TAIL(&receiver->sht_messages, message, shm_link);
		receiver->sht_message_count++;
		wakeup(&receiver->sht_messages);
		message = NULL;
	}
	mtx_unlock(&receiver->sht_lock);
	PROC_UNLOCK(target.stt_proc);
	if (message != NULL)
		six_handle_message_drop(message);
	goto out_effect;
out_message_charges:
	six_domain_charge_release(memory_charge);
	six_domain_charge_release(ipc_charge);
out_effect:
	mac_six_effect_guard_exit(&effect);
out_source:
	six_handle_release(&source);
out_receiver:
	six_handle_table_drop(receiver);
out_target:
	six_task_target_release(&target);
out_table:
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_handle_receive(struct thread *td, struct six_handle_receive_args *uap)
{
	struct six_handle_table *table;
	struct six_handle_message *message;
	struct six_handle_message_info info;
	struct six_authority *authority;
	struct mac_six_effect_guard receiver_effect;
	struct six_origin_guards *origins;
	bool installed;
	int error;

	if (uap->size != sizeof(info))
		return (EINVAL);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = mac_six_effect_guard_enter(table->sht_grant_set,
	    table->sht_domain_generation, table->sht_policy_epoch, &receiver_effect);
	if (error != 0)
		goto out_table;
	mtx_lock(&table->sht_lock);
	message = TAILQ_FIRST(&table->sht_messages);
	if (table->sht_mailbox_closed)
		error = ECANCELED;
	else if (message == NULL)
		error = EAGAIN;
	else
		TAILQ_REMOVE(&table->sht_messages, message, shm_link);
	mtx_unlock(&table->sht_lock);
	if (error != 0)
		goto out_receiver;
	installed = false;
	error = six_grant_origins_enter(table, message->shm_grant, &origins);
	if (error == 0) {
		authority = message->shm_grant->sg_authority;
		sx_xlock(&authority->sa_lock);
		mtx_lock(&table->sht_lock);
		if (table->sht_mailbox_closed ||
		    !six_grant_lineage_live(message->shm_grant))
			error = ECANCELED;
		else {
			info = message->shm_info;
			error = six_handle_install_locked(table, message->shm_grant,
			    message->shm_grant->sg_rights, &info.smi_handle);
			if (error == 0) {
				message->shm_grant = NULL;
				installed = true;
			}
		}
		mtx_unlock(&table->sht_lock);
		sx_xunlock(&authority->sa_lock);
		six_grant_origins_exit(origins);
	}
	mtx_lock(&table->sht_lock);
	if ((error == EMFILE || error == ENOMEM) && !table->sht_mailbox_closed) {
		TAILQ_INSERT_HEAD(&table->sht_messages, message, shm_link);
		message = NULL;
	} else
		table->sht_message_count--;
	mtx_unlock(&table->sht_lock);
	if (message != NULL)
		six_handle_message_drop(message);
	if (installed) {
		error = copyout(&info, uap->message, sizeof(info));
		if (error != 0)
			(void)six_handle_close_value(table, &info.smi_handle);
	}
out_receiver:
	mac_six_effect_guard_exit(&receiver_effect);
out_table:
	six_handle_table_drop(table);
	return (error);
}

static int
six_portal_broker_register_value(struct six_handle_table *controller,
    struct proc *target, uint64_t seat, uint64_t session_id)
{
	struct six_handle_table *table;
	struct six_portal_session *session;
	struct ucred *cred;
	int error;

	error = six_handle_table_get(target, &table);
	if (error != 0)
		return (error);
	if (!table->sht_sxi_launch ||
	    table->sht_personality != SIX_PERSONALITY_NATIVE) {
		error = ENOTCAPABLE;
		goto out_table;
	}
	PROC_LOCK(target);
	cred = crhold(target->p_ucred);
	PROC_UNLOCK(target);
	error = six_handle_context_verify(table, cred);
	if (error == 0)
		error = six_portal_session_create(&controller->sht_domain_controller,
		    cred, table->sht_id, table->sht_task_generation, seat,
		    session_id, &session);
	crfree(cred);
	if (error != 0)
		goto out_table;
	PROC_LOCK(target);
	if (target->p_six_handles != table ||
	    (target->p_flag & (P_WEXIT | P_SIX_TRANSITION)) != 0)
		error = ESTALE;
	else {
		mtx_lock(&table->sht_lock);
		if (table->sht_portal_session != NULL)
			error = EALREADY;
		else {
			table->sht_portal_session = session;
			table->sht_authority_ceiling |= SIX_RIGHT_BROKER_IMPORT;
			session = NULL;
		}
		mtx_unlock(&table->sht_lock);
	}
	PROC_UNLOCK(target);
	if (session != NULL)
		six_portal_session_drop(session);
out_table:
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_portal_broker_register(struct thread *td,
    struct six_portal_broker_register_args *uap)
{
	struct six_handle_table *table;
	struct six_task_target target;
	struct six_handle task;
	int error;

	if (uap->seat == 0 || uap->session == 0)
		return (EINVAL);
	error = six_handle_copyin(uap->task, &task);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	if (!table->sht_kernel_launch_root ||
	    !table->sht_domain_controller_held) {
		error = ENOTCAPABLE;
		goto out_table;
	}
	error = six_task_target_acquire(td, table, &task, SIX_RIGHT_REVOKE,
	    MAC_SIX_PROCDESC_CONTROL, &target);
	if (error == 0) {
		error = six_portal_broker_register_value(table, target.stt_proc,
		    uap->seat, uap->session);
		six_task_target_release(&target);
	}
out_table:
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_portal_session_update(struct thread *td,
    struct six_portal_session_update_args *uap)
{
	struct six_handle_table *table;
	struct six_portal_session *session;
	int error;

	if ((uap->flags & ~SIX_PORTAL_SESSION_LOCKED) != 0)
		return (EINVAL);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	mtx_lock(&table->sht_lock);
	session = table->sht_portal_session;
	if (session != NULL)
		six_portal_session_hold(session);
	mtx_unlock(&table->sht_lock);
	if (session == NULL)
		error = ENOTCAPABLE;
	else {
		error = six_portal_session_update(session, td->td_ucred,
		    table->sht_id, table->sht_task_generation, uap->focus,
		    (uap->flags & SIX_PORTAL_SESSION_LOCKED) != 0);
		six_portal_session_drop(session);
	}
	six_handle_table_drop(table);
	return (error);
}

static void
six_portal_prompt_snapshot(struct six_object *request,
    struct six_portal_prompt_info *info)
{
	struct six_portal_response_info *identity;

	mtx_assert(&request->so_lock, MA_OWNED);
	memset(info, 0, sizeof(*info));
	info->spp_size = sizeof(*info);
	identity = &info->spp_request;
	identity->spi_size = sizeof(*identity);
	identity->spi_operation = request->so_portal_operation;
	identity->spi_requested_rights = request->so_portal_requested_rights;
	identity->spi_nonce = request->so_portal_nonce;
	identity->spi_principal_id = request->so_portal_principal_id;
	identity->spi_domain_id = request->so_portal_domain_id;
	identity->spi_domain_generation = request->so_portal_domain_generation;
	identity->spi_policy_epoch = request->so_portal_policy_epoch;
	memcpy(identity->spi_scope_hash, request->so_portal_scope_hash,
	    sizeof(identity->spi_scope_hash));
	info->spp_seat = request->so_portal_context.spc_seat;
	info->spp_session = request->so_portal_context.spc_session;
	info->spp_focus = request->so_portal_context.spc_focus;
	info->spp_generation = request->so_portal_context.spc_generation;
}

static bool
six_portal_scope_present(const uint8_t *scope)
{
	uint8_t value;
	u_int i;

	value = 0;
	for (i = 0; i < SIX_PORTAL_SCOPE_HASH_SIZE; i++)
		value |= scope[i];
	return (value != 0);
}

static bool
six_portal_operation_valid(uint32_t operation)
{

	return (operation >= SIX_PORTAL_OPERATION_FILE_SELECT &&
	    operation <= SIX_PORTAL_OPERATION_NAME_RESOLVE);
}

static int
six_portal_response_alloc(struct six_handle_table *table,
    struct six_object **responsep)
{
	struct six_object *response;
	int error;

	error = six_object_alloc_domain(table, &response);
	if (error != 0)
		return (error);
	response->so_type = SIX_OBJECT_PORTAL_RESPONSE;
	mtx_init(&response->so_lock, "six portal response", NULL, MTX_DEF);
	*responsep = response;
	return (0);
}

static int
six_portal_completion_check_locked(struct six_handle_table *table,
    struct six_object *request, uint64_t nonce, uint64_t granted_rights)
{

	mtx_assert(&request->so_lock, MA_OWNED);
	if (request->so_portal_completed ||
	    request->so_portal_request.sdr_domain == NULL)
		return (EALREADY);
	if (request->so_portal_nonce != nonce)
		return (ESTALE);
	if (!six_rights_subset(granted_rights,
	    request->so_portal_requested_rights))
		return (ENOTCAPABLE);
	if (request->so_portal_domain_generation !=
	    table->sht_domain_generation || request->so_portal_policy_epoch !=
	    table->sht_policy_epoch)
		return (ESTALE);
	return (0);
}

static int
six_portal_complete_table(struct six_handle_table *table,
    const struct six_handle *request_handle, uint64_t nonce,
    uint32_t decision, uint64_t granted_rights)
{
	struct six_consumed_handle consumed;
	struct six_object *request, *response;
	struct six_domain *domain;
	int error;

	if (table == NULL || request_handle == NULL ||
	    nonce == 0 ||
	    (decision != SIX_PORTAL_DECISION_ALLOW &&
	    decision != SIX_PORTAL_DECISION_DENY) ||
	    (decision == SIX_PORTAL_DECISION_DENY && granted_rights != 0))
		return (EINVAL);
	error = six_handle_consume(table, request_handle, 0,
	    SIX_OBJECT_PORTAL_REQUEST, &consumed);
	if (error != 0)
		return (error);
	request = consumed.sch_object;
	mtx_lock(&request->so_lock);
	error = six_portal_completion_check_locked(table, request, nonce,
	    granted_rights);
	mtx_unlock(&request->so_lock);
	if (error != 0)
		goto out_consumed;
	/* Admit storage outside the lock, then recheck before consuming nonce. */
	error = six_portal_response_alloc(table, &response);
	if (error != 0)
		goto out_consumed;
	mtx_lock(&request->so_lock);
	error = six_portal_completion_check_locked(table, request, nonce,
	    granted_rights);
	if (error != 0)
		goto out_request;
	domain = request->so_portal_request.sdr_domain;
	error = six_domain_request_complete(domain,
	    &request->so_portal_request);
	if (error != 0)
		goto out_request;
	response->so_portal_principal_id = request->so_portal_principal_id;
	response->so_portal_domain_id = request->so_portal_domain_id;
	response->so_portal_domain_generation =
	    request->so_portal_domain_generation;
	response->so_portal_policy_epoch = request->so_portal_policy_epoch;
	response->so_portal_requested_rights =
	    request->so_portal_requested_rights;
	response->so_portal_granted_rights = granted_rights;
	response->so_portal_nonce = request->so_portal_nonce;
	response->so_portal_operation = request->so_portal_operation;
	response->so_portal_decision = decision;
	response->so_portal_session = request->so_portal_session;
	response->so_portal_context = request->so_portal_context;
#ifdef SIX_DEVELOPMENT_NATIVE
	response->so_portal_test_unbound = request->so_portal_test_unbound;
#endif
	if (response->so_portal_session != NULL)
		six_portal_session_hold(response->so_portal_session);
	memcpy(response->so_portal_scope_hash, request->so_portal_scope_hash,
	    sizeof(response->so_portal_scope_hash));
	request->so_portal_completed = true;
	request->so_portal_response = response;
	six_wait_notify(request);
	response = NULL;
	printf("SIX_PORTAL_AUDIT class=portal operation=%u decision=%u "
	    "epoch=%ju subject=%016jx domain=%016jx\n",
	    request->so_portal_operation, decision,
	    (uintmax_t)request->so_portal_policy_epoch,
	    (uintmax_t)request->so_portal_principal_id,
	    (uintmax_t)request->so_portal_domain_id);
out_request:
	mtx_unlock(&request->so_lock);
	if (response != NULL)
		six_object_drop(response);
out_consumed:
	six_handle_release(&consumed);
	return (error);
}

int
six_portal_complete(struct proc *requester,
    const struct six_handle *request_handle,
    const struct six_portal_decision_desc *decision)
{
	struct six_handle_table *table, *broker;
	struct six_consumed_handle consumed;
	struct six_portal_session *session;
	struct six_portal_context context;
	struct six_portal_guard guard;
	struct six_portal_prompt_info shown;
	int error;

	if (requester == NULL || decision == NULL || decision->spd_reserved != 0)
		return (EINVAL);
	error = six_handle_table_get(requester, &table);
	if (error != 0)
		return (error);
	error = six_handle_table_get(curthread->td_proc, &broker);
	if (error != 0)
		goto out_table;
	error = six_handle_consume(table, request_handle, 0,
	    SIX_OBJECT_PORTAL_REQUEST, &consumed);
	if (error != 0)
		goto out_broker;
	mtx_lock(&consumed.sch_object->so_lock);
	session = consumed.sch_object->so_portal_session;
	context = consumed.sch_object->so_portal_context;
	six_portal_prompt_snapshot(consumed.sch_object, &shown);
	if (session != NULL)
		six_portal_session_hold(session);
	mtx_unlock(&consumed.sch_object->so_lock);
	six_handle_release(&consumed);
	if (session == NULL) {
		error = ENOTCAPABLE;
		goto out_broker;
	}
	if (memcmp(&shown, &decision->spd_prompt, sizeof(shown)) != 0) {
		error = ESTALE;
		goto out_session;
	}
	error = six_portal_broker_enter(session, curthread->td_ucred,
	    broker->sht_id, broker->sht_task_generation, &context, &guard);
	if (error == 0) {
		error = six_portal_complete_table(table, request_handle,
		    shown.spp_request.spi_nonce, decision->spd_decision,
		    decision->spd_granted_rights);
		six_portal_session_exit(&guard);
	}
out_session:
	six_portal_session_drop(session);
out_broker:
	six_handle_table_drop(broker);
out_table:
	six_handle_table_drop(table);
	return (error);
}

int
six_portal_request_bind(struct thread *td, struct proc *requester,
    const struct six_handle *request_handle, struct six_portal_session *session,
    struct six_portal_context *context)
{
	struct six_handle_table *controller, *table;
	struct six_consumed_handle consumed;
	struct six_portal_guard guard;
	struct six_domain_effect effect;
	struct six_portal_context snapshot;
	struct ucred *cred;
	int error;

	if (requester == NULL || request_handle == NULL || session == NULL ||
	    context == NULL)
		return (EINVAL);
	error = six_handle_table_get(td->td_proc, &controller);
	if (error != 0)
		return (error);
	if (!controller->sht_kernel_launch_root ||
	    !controller->sht_domain_controller_held) {
		error = ENOTCAPABLE;
		goto out_controller;
	}
	error = six_domain_controller_check(&controller->sht_domain_controller,
	    SIX_DOMAIN_RIGHT_POLICY_EPOCH);
	if (error != 0)
		goto out_controller;
	error = six_domain_effect_enter(controller->sht_domain_control,
	    controller->sht_domain_generation, controller->sht_policy_epoch,
	    &effect);
	if (error != 0)
		goto out_controller;
	error = six_handle_table_get(requester, &table);
	if (error != 0)
		goto out_effect;
	PROC_LOCK(requester);
	cred = crhold(requester->p_ucred);
	PROC_UNLOCK(requester);
	error = six_handle_context_verify(table, cred);
	if (error == 0)
		error = six_portal_session_requester_check(session, cred);
	crfree(cred);
	if (error != 0)
		goto out_table;
	error = six_portal_session_snapshot(session, &snapshot);
	if (error != 0)
		goto out_table;
	error = six_portal_session_enter(session, &snapshot, &guard);
	if (error != 0)
		goto out_table;
	error = six_handle_consume(table, request_handle, 0,
	    SIX_OBJECT_PORTAL_REQUEST, &consumed);
	if (error == 0) {
		mtx_lock(&consumed.sch_object->so_lock);
		if (consumed.sch_object->so_portal_session != NULL ||
		    consumed.sch_object->so_portal_completed)
			error = EALREADY;
		else {
			six_portal_session_hold(session);
			consumed.sch_object->so_portal_session = session;
			six_wait_notify(consumed.sch_object);
			consumed.sch_object->so_portal_context = snapshot;
			*context = snapshot;
		}
		mtx_unlock(&consumed.sch_object->so_lock);
		six_handle_release(&consumed);
	}
	six_portal_session_exit(&guard);
out_table:
	six_handle_table_drop(table);
out_effect:
	six_domain_effect_exit(&effect);
out_controller:
	six_handle_table_drop(controller);
	return (error);
}

int
sys_six_portal_request_route(struct thread *td,
    struct six_portal_request_route_args *uap)
{
	struct six_handle_table *table, *broker_table;
	struct six_task_target requester, broker;
	struct six_handle task, request, broker_task;
	struct six_portal_session *session;
	struct six_portal_context context;
	int error;

	error = six_handle_copyin(uap->task, &task);
	if (error == 0)
		error = six_handle_copyin(uap->request, &request);
	if (error == 0)
		error = six_handle_copyin(uap->broker, &broker_task);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	if (!table->sht_kernel_launch_root ||
	    !table->sht_domain_controller_held) {
		error = ENOTCAPABLE;
		goto out_table;
	}
	error = six_task_target_acquire(td, table, &task, SIX_RIGHT_REVOKE,
	    MAC_SIX_PROCDESC_CONTROL, &requester);
	if (error != 0)
		goto out_table;
	error = six_task_target_acquire(td, table, &broker_task,
	    SIX_RIGHT_REVOKE, MAC_SIX_PROCDESC_CONTROL, &broker);
	if (error != 0)
		goto out_requester;
	error = six_handle_table_get(broker.stt_proc, &broker_table);
	if (error != 0)
		goto out_broker;
	mtx_lock(&broker_table->sht_lock);
	session = broker_table->sht_portal_session;
	if (session != NULL)
		six_portal_session_hold(session);
	mtx_unlock(&broker_table->sht_lock);
	if (session == NULL)
		error = ENOTCAPABLE;
	else {
		error = six_portal_request_bind(td, requester.stt_proc, &request,
		    session, &context);
		six_portal_session_drop(session);
	}
	six_handle_table_drop(broker_table);
out_broker:
	six_task_target_release(&broker);
out_requester:
	six_task_target_release(&requester);
out_table:
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_portal_prompt_read(struct thread *td,
    struct six_portal_prompt_read_args *uap)
{
	struct six_handle_table *table, *requester_table;
	struct six_task_target requester;
	struct six_consumed_handle consumed;
	struct six_portal_prompt_info info;
	struct six_portal_context context;
	struct six_portal_session *session;
	struct six_portal_guard guard;
	struct six_handle task, request;
	int error;

	if (uap->size != sizeof(info))
		return (EINVAL);
	error = six_handle_copyin(uap->task, &task);
	if (error == 0)
		error = six_handle_copyin(uap->request, &request);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_task_target_acquire(td, table, &task, SIX_RIGHT_TASK_PORTAL,
	    MAC_SIX_PROCDESC_OBSERVE, &requester);
	if (error != 0)
		goto out_table;
	error = six_handle_table_get(requester.stt_proc, &requester_table);
	if (error != 0)
		goto out_requester;
	error = six_handle_consume(requester_table, &request, SIX_RIGHT_QUERY,
	    SIX_OBJECT_PORTAL_REQUEST, &consumed);
	if (error != 0)
		goto out_requester_table;
	mtx_lock(&consumed.sch_object->so_lock);
	session = consumed.sch_object->so_portal_session;
	context = consumed.sch_object->so_portal_context;
	if (session != NULL)
		six_portal_session_hold(session);
	mtx_unlock(&consumed.sch_object->so_lock);
	error = six_portal_broker_enter(session, td->td_ucred, table->sht_id,
	    table->sht_task_generation, &context, &guard);
	if (error == 0) {
		mtx_lock(&consumed.sch_object->so_lock);
		if (consumed.sch_object->so_portal_completed)
			error = EALREADY;
		else
			six_portal_prompt_snapshot(consumed.sch_object, &info);
		mtx_unlock(&consumed.sch_object->so_lock);
		if (error == 0)
			error = copyout(&info, uap->info, sizeof(info));
		six_portal_session_exit(&guard);
	}
	if (session != NULL)
		six_portal_session_drop(session);
	six_handle_release(&consumed);
out_requester_table:
	six_handle_table_drop(requester_table);
out_requester:
	six_task_target_release(&requester);
out_table:
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_portal_prompt_resolve(struct thread *td,
    struct six_portal_prompt_resolve_args *uap)
{
	struct six_handle_table *table;
	struct six_task_target requester;
	struct six_portal_decision_desc decision;
	struct six_handle task, request;
	int error;

	if (uap->size != sizeof(decision))
		return (EINVAL);
	error = copyin(uap->decision, &decision, sizeof(decision));
	if (error != 0)
		return (error);
	if (decision.spd_reserved != 0 ||
	    decision.spd_prompt.spp_size != sizeof(decision.spd_prompt) ||
	    (decision.spd_decision != SIX_PORTAL_DECISION_ALLOW &&
	    decision.spd_decision != SIX_PORTAL_DECISION_DENY))
		return (EINVAL);
	error = six_handle_copyin(uap->task, &task);
	if (error == 0)
		error = six_handle_copyin(uap->request, &request);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_task_target_acquire(td, table, &task, SIX_RIGHT_TASK_PORTAL,
	    MAC_SIX_PROCDESC_OBSERVE, &requester);
	if (error == 0) {
		error = six_portal_complete(requester.stt_proc, &request, &decision);
		six_task_target_release(&requester);
	}
	six_handle_table_drop(table);
	return (error);
}

/*
 * The session lock precedes the request lock, as it does during completion.
 * Development fixtures may construct an unbound request inside the kernel.
 */
static int
six_portal_object_enter(struct six_object *object,
    struct six_portal_guard *guard)
{
	struct six_portal_session *session;
	struct six_portal_context context;
	int error;

	mtx_lock(&object->so_lock);
	session = object->so_portal_session;
	context = object->so_portal_context;
	if (session != NULL)
		six_portal_session_hold(session);
	mtx_unlock(&object->so_lock);
	memset(guard, 0, sizeof(*guard));
	if (session == NULL) {
#ifdef SIX_DEVELOPMENT_NATIVE
		if (object->so_portal_test_unbound)
			return (0);
#endif
		return (ENOTCAPABLE);
	}
	error = six_portal_session_enter(session, &context, guard);
	six_portal_session_drop(session);
	return (error);
}

static int
six_portal_collect_value(struct six_handle_table *table,
    const struct six_handle *request_handle, struct six_handle *response_handle)
{
	struct six_consumed_handle consumed;
	struct six_handle_entry *entry;
	struct six_object *request, *response;
	struct six_grant *entry_grant, *response_grant;
	struct six_domain_charge *handles, *memory;
	struct six_portal_guard guard;
	int error;

	memset(response_handle, 0, sizeof(*response_handle));
	error = six_handle_consume(table, request_handle, SIX_RIGHT_PORTAL_COLLECT,
	    SIX_OBJECT_PORTAL_REQUEST, &consumed);
	if (error != 0)
		return (error);
	request = consumed.sch_object;
	response = NULL;
	mtx_lock(&request->so_lock);
	if (request->so_portal_taken)
		error = EALREADY;
	else if (!request->so_portal_completed)
		error = EAGAIN;
	else {
		response = request->so_portal_response;
		six_object_hold(response);
	}
	mtx_unlock(&request->so_lock);
	if (error != 0)
		goto out_consumed;

	error = six_portal_object_enter(response, &guard);
	if (error != 0) {
		six_object_drop(response);
		goto out_consumed;
	}
	handles = consumed.sch_grant->sg_handle_charge;
	if (handles == NULL ||
	    six_domain_charge_domain(handles) != table->sht_domain_control ||
	    six_domain_charge_class(handles) != SIX_DOMAIN_CHARGE_HANDLE ||
	    six_domain_charge_amount(handles) != 1) {
		error = EAUTH;
		goto out_response;
	}
	error = six_domain_charge_try_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_MEMORY,
	    sizeof(*response_grant) + sizeof(struct six_authority),
	    table->sht_domain_generation, &memory);
	if (error != 0)
		goto out_response;
	/* Same slot, new authority: retain its existing handle reservation. */
	six_domain_charge_ref(handles);
	response_grant = six_grant_alloc_root(response,
	    SIX_RIGHTS_PORTAL_RESPONSE);
	response_grant->sg_handle_charge = handles;
	response_grant->sg_memory_charge = memory;
	response = NULL;
	entry_grant = NULL;
	mtx_lock(&request->so_lock);
	if (request->so_portal_taken)
		error = EALREADY;
	else if (request->so_portal_principal_id !=
	    table->sht_principal_object->so_id ||
	    request->so_portal_domain_id != table->sht_domain_object->so_id ||
	    request->so_portal_domain_generation !=
	    table->sht_domain_generation || request->so_portal_policy_epoch !=
	    table->sht_policy_epoch)
		error = ESTALE;
	else {
		mtx_lock(&table->sht_lock);
		error = six_handle_validate_locked(table, request_handle, &entry);
		if (error == 0 && entry->she_grant != consumed.sch_grant)
			error = ESTALE;
		if (error == 0) {
			entry_grant = entry->she_grant;
			entry->she_grant = response_grant;
			entry->she_rights = SIX_RIGHTS_PORTAL_RESPONSE;
			entry->she_generation++;
			if (entry->she_generation == 0)
				entry->she_generation++;
			response_handle->sh_table = table->sht_id;
			response_handle->sh_slot = request_handle->sh_slot;
			response_handle->sh_generation = entry->she_generation;
			response_grant = NULL;
			request->so_portal_taken = true;
			six_wait_notify(request);
			six_wait_notify(table);
		}
		mtx_unlock(&table->sht_lock);
	}
	mtx_unlock(&request->so_lock);
	if (response_grant != NULL)
		six_grant_drop(response_grant);
	if (entry_grant != NULL)
		six_grant_drop(entry_grant);
out_response:
	if (response != NULL)
		six_object_drop(response);
	six_portal_session_exit(&guard);
out_consumed:
	six_handle_release(&consumed);
	return (error);
}

static uint64_t
six_device_class_right(uint64_t device_class)
{

	switch (device_class) {
	case SIX_DEVICE_CLASS_GPU_RENDER:
		return (SIX_RIGHT_GPU_RENDER);
	case SIX_DEVICE_CLASS_INPUT:
		return (SIX_RIGHT_RAW_INPUT);
	case SIX_DEVICE_CLASS_CAMERA:
		return (SIX_RIGHT_CAMERA);
	case SIX_DEVICE_CLASS_MICROPHONE:
		return (SIX_RIGHT_MICROPHONE);
	case SIX_DEVICE_CLASS_RAW_STORAGE:
		return (SIX_RIGHT_RAW_STORAGE);
	case SIX_DEVICE_CLASS_DISPLAY_CAPTURE:
		return (SIX_RIGHT_DISPLAY_CAPTURE);
	default:
		return (0);
	}
}

static uint32_t
six_device_portal_operation(uint64_t device_class)
{

	switch (device_class) {
	case SIX_DEVICE_CLASS_INPUT:
		return (SIX_PORTAL_OPERATION_INPUT);
	case SIX_DEVICE_CLASS_CAMERA:
	case SIX_DEVICE_CLASS_DISPLAY_CAPTURE:
		return (SIX_PORTAL_OPERATION_CAPTURE);
	default:
		return (SIX_PORTAL_OPERATION_DEVICE);
	}
}

static int
six_portal_authorize_value(struct six_handle_table *table,
    const struct six_handle *response_handle, uint32_t operation,
    uint64_t rights, const uint8_t *scope_hash,
    struct six_portal_guard *guardp)
{
	struct six_consumed_handle consumed;
	struct six_object *response;
	struct six_portal_guard guard;
	int error;

	if (scope_hash == NULL || !six_portal_scope_present(scope_hash))
		return (EINVAL);
	error = six_handle_consume(table, response_handle,
	    SIX_RIGHT_PORTAL_TAKE, SIX_OBJECT_PORTAL_RESPONSE, &consumed);
	if (error != 0)
		return (error);
	response = consumed.sch_object;
	error = six_portal_object_enter(response, &guard);
	if (error != 0) {
		six_handle_release(&consumed);
		return (error);
	}
	mtx_lock(&response->so_lock);
	if (response->so_portal_taken)
		error = EALREADY;
	else if (response->so_portal_decision != SIX_PORTAL_DECISION_ALLOW ||
	    response->so_portal_operation != operation ||
	    !six_rights_subset(rights, response->so_portal_granted_rights) ||
	    memcmp(scope_hash, response->so_portal_scope_hash,
	    SIX_PORTAL_SCOPE_HASH_SIZE) != 0)
		error = ENOTCAPABLE;
	else if (response->so_portal_principal_id !=
	    table->sht_principal_object->so_id ||
	    response->so_portal_domain_id != table->sht_domain_object->so_id ||
	    response->so_portal_domain_generation !=
	    table->sht_domain_generation || response->so_portal_policy_epoch !=
	    table->sht_policy_epoch)
		error = ESTALE;
	else {
		response->so_portal_taken = true;
		error = 0;
	}
	mtx_unlock(&response->so_lock);
	six_handle_release(&consumed);
	if (error == 0)
		(void)six_handle_close_value(table, response_handle);
	if (error == 0 && guardp != NULL)
		*guardp = guard;
	else
		six_portal_session_exit(&guard);
	return (error);
}

static int
six_resolution_import_portal(struct proc *target, struct file *fp,
    const struct six_handle *portal_response, const uint8_t *name_hash,
    uint64_t rights, struct six_resolution_info *info)
{
	struct six_endpoint_policy endpoint;
	struct six_handle handle;
	struct six_handle_table *table;
	struct six_object *object;
	struct six_portal_guard portal_guard;
	uint64_t epoch;
	int error;

	if (target == NULL || fp == NULL || portal_response == NULL ||
	    name_hash == NULL || info == NULL || fp->f_type != DTYPE_SOCKET ||
	    fp->f_data == NULL || !six_portal_scope_present(name_hash) ||
	    !six_rights_subset(rights, SIX_RIGHTS_RESOLUTION) ||
	    (rights & SIX_RIGHT_RESOLUTION_USE) == 0)
		return (EINVAL);
	error = six_endpoint_socket_export(fp->f_data,
	    SIX_ENDPOINT_DIRECTION_EGRESS, &endpoint);
	if (error != 0)
		return (error);
	epoch = six_resolution_epoch();
	if (epoch == 0)
		return (EOVERFLOW);
	memcpy(endpoint.sep_name_hash, name_hash,
	    sizeof(endpoint.sep_name_hash));
	endpoint.sep_dns_epoch = epoch;
	error = six_endpoint_policy_check(&endpoint, false);
	if (error != 0)
		return (error);
	error = six_handle_table_get(target, &table);
	if (error != 0)
		return (error);
	memset(&portal_guard, 0, sizeof(portal_guard));
	error = six_portal_authorize_value(table, portal_response,
	    SIX_PORTAL_OPERATION_NAME_RESOLVE, rights,
	    name_hash, &portal_guard);
	if (error != 0)
		goto out_table;
	if (!fhold(fp)) {
		error = EBADF;
		goto out_guard;
	}
	object = malloc(sizeof(*object), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	refcount_init(&object->so_refs, 1);
	object->so_id = six_random_id();
	object->so_type = SIX_OBJECT_RESOLUTION;
	object->so_network_file = fp;
	object->so_endpoint = endpoint;
	mtx_init(&object->so_lock, "six resolution", NULL, MTX_DEF);
	error = six_handle_install_object(table, object, rights,
	    &handle);
	six_object_drop(object);
	if (error == 0) {
		memset(info, 0, sizeof(*info));
		info->sri_size = sizeof(*info);
		info->sri_handle = handle;
		info->sri_endpoint = endpoint;
		six_network_scope_hash(&endpoint, info->sri_scope_hash);
	}
out_guard:
	six_portal_session_exit(&portal_guard);
out_table:
	six_handle_table_drop(table);
	return (error);
}

static int
six_network_handle_import_portal(struct proc *target, struct file *fp,
    const struct six_endpoint_policy *endpoint, bool listener,
    const struct six_handle *resolution_handle,
    const struct six_handle *portal_response, const uint8_t *scope_hash,
    uint64_t rights, struct six_handle *handle)
{
	struct six_consumed_handle resolution;
	struct six_handle_table *table;
	struct six_object *resolution_object;
	struct six_portal_guard portal_guard;
	struct socket *so;
	struct ucred *cred;
	uint8_t actual_scope[SIX_PORTAL_SCOPE_HASH_SIZE];
	bool named, resolution_present, resolution_reserved, resolution_taken;
	int error;

	if (target == NULL || fp == NULL || endpoint == NULL ||
	    resolution_handle == NULL || portal_response == NULL ||
	    scope_hash == NULL || handle == NULL ||
	    fp->f_type != DTYPE_SOCKET || fp->f_data == NULL)
		return (EINVAL);
	named = six_endpoint_name_present(endpoint);
	resolution_reserved = false;
	resolution_present = resolution_handle->sh_table != 0 ||
	    resolution_handle->sh_slot != 0 ||
	    resolution_handle->sh_generation != 0;
	if (named != resolution_present || (listener && named))
		return (EINVAL);
	six_network_scope_hash(endpoint, actual_scope);
	if (memcmp(scope_hash, actual_scope, sizeof(actual_scope)) != 0)
		return (ENOTCAPABLE);
	error = six_handle_table_get(target, &table);
	if (error != 0)
		return (error);
	memset(&resolution, 0, sizeof(resolution));
	resolution_object = NULL;
	if (named) {
		error = six_handle_consume(table, resolution_handle,
		    SIX_RIGHT_RESOLUTION_USE, SIX_OBJECT_RESOLUTION, &resolution);
		if (error != 0)
			goto out_table;
		resolution_object = resolution.sch_object;
		mtx_lock(&resolution_object->so_lock);
		resolution_taken = resolution_object->so_resolution_taken;
		mtx_unlock(&resolution_object->so_lock);
		if (resolution_taken ||
		    resolution_object->so_network_file != fp ||
		    memcmp(&resolution_object->so_endpoint, endpoint,
		    sizeof(*endpoint)) != 0) {
			error = resolution_taken ? EALREADY : ENOTCAPABLE;
			goto out_resolution;
		}
	}
	memset(&portal_guard, 0, sizeof(portal_guard));
	error = six_portal_authorize_value(table, portal_response,
	    SIX_PORTAL_OPERATION_NETWORK, rights, actual_scope, &portal_guard);
	if (error != 0)
		goto out_resolution;
	if (named) {
		mtx_lock(&resolution_object->so_lock);
		if (resolution_object->so_resolution_taken)
			error = EALREADY;
		else
			resolution_object->so_resolution_taken = true;
		mtx_unlock(&resolution_object->so_lock);
		if (error != 0)
			goto out_guard;
		resolution_reserved = true;
	}
	PROC_LOCK(target);
	cred = crhold(target->p_ucred);
	PROC_UNLOCK(target);
	so = fp->f_data;
	error = six_endpoint_socket_check(so, endpoint, listener);
	if (error == 0)
		error = mac_six_resource_label_import(so->so_label, cred,
		    SIX_RESOURCE_NETWORK);
	if (error == 0)
		error = six_network_install(table, cred, fp, endpoint, listener,
		    rights, handle);
	crfree(cred);
out_guard:
	if (resolution_reserved && error != 0) {
		mtx_lock(&resolution_object->so_lock);
		resolution_object->so_resolution_taken = false;
		mtx_unlock(&resolution_object->so_lock);
	}
	six_portal_session_exit(&portal_guard);
out_resolution:
	if (resolution.sch_grant != NULL) {
		six_handle_release(&resolution);
		if (error == 0)
			(void)six_handle_close_value(table, resolution_handle);
	}
out_table:
	six_handle_table_drop(table);
	return (error);
}

int
six_device_handle_import(struct proc *target, struct file *fp,
    const struct six_handle *portal_response, const uint8_t *scope_hash,
    uint64_t rights, struct six_handle *handle)
{
	struct six_device_backend *device_backend;
	struct six_device_binding *device_binding;
	struct six_handle_table *table;
	struct six_resource_grant *resource_grant;
	struct six_resource_guard resource_guard;
	struct six_resource_key key;
	struct six_resource_tag *resource_tag;
	struct six_object *object;
	struct six_portal_guard portal_guard;
	struct ucred *cred;
	uint8_t actual_scope[SIX_PORTAL_SCOPE_HASH_SIZE];
	uint64_t class_right, context, instance, resource_rights;
	uint32_t backend_class;
	uint32_t operation;
	bool dma_context;
	int error;

	if (target == NULL || fp == NULL || portal_response == NULL ||
	    scope_hash == NULL || handle == NULL || fp->f_type != DTYPE_VNODE ||
	    fp->f_vnode == NULL || fp->f_vnode->v_type != VCHR ||
	    !six_rights_subset(rights, SIX_RIGHTS_DEVICE) ||
	    (rights & SIX_RIGHTS_DEVICE_OPERATIONS) == 0)
		return (EINVAL);
	resource_tag = NULL;
	resource_grant = NULL;
	device_backend = NULL;
	device_binding = NULL;
	context = 0;
	dma_context = false;
	memset(&portal_guard, 0, sizeof(portal_guard));
	error = mac_six_vnode_resource_hold(fp->f_vnode, SIX_RESOURCE_DEVICE,
	    &resource_tag);
	if (error != 0)
		error = mac_six_vnode_resource_hold(fp->f_vnode,
		    SIX_RESOURCE_DISPLAY, &resource_tag);
	if (error != 0)
		return (error);
	error = six_resource_tag_key(resource_tag, &key);
	class_right = error == 0 ? six_device_class_right(key.srk_scope) : 0;
	if (error != 0 || class_right == 0 ||
	    (rights & SIX_RIGHTS_DEVICE_CLASSES) != class_right) {
		six_resource_tag_drop(resource_tag);
		return (EACCES);
	}
	if (!fhold(fp)) {
		six_resource_tag_drop(resource_tag);
		return (EBADF);
	}
	error = six_handle_table_get(target, &table);
	if (error != 0)
		goto fail_file;
	error = six_device_backend_hold(fp->f_vnode->v_rdev,
	    (uint32_t)key.srk_scope, &device_backend);
	if (error != 0)
		goto fail_table;
	error = six_device_backend_identity(device_backend, &instance,
	    &backend_class);
	if (error != 0 || backend_class != key.srk_scope)
		goto fail_table;
	six_device_scope_hash(&key, instance, actual_scope);
	if (memcmp(scope_hash, actual_scope, sizeof(actual_scope)) != 0) {
		error = ENOTCAPABLE;
		goto fail_table;
	}
	operation = six_device_portal_operation(key.srk_scope);
	error = six_portal_authorize_value(table, portal_response, operation,
	    rights, actual_scope, &portal_guard);
	if (error != 0)
		goto fail_table;
	if ((rights & SIX_RIGHT_DEVICE_DMA) != 0) {
		error = six_device_dma_context_begin(device_backend,
		    table->sht_domain_control, table->sht_domain_generation,
		    &context);
		if (error != 0) {
			six_device_backend_drop(device_backend);
			device_backend = NULL;
			goto fail_table;
		}
		dma_context = true;
	}
	PROC_LOCK(target);
	cred = crhold(target->p_ucred);
	PROC_UNLOCK(target);
	resource_rights = rights & (SIX_RIGHTS_DEVICE_OPERATIONS |
	    SIX_RIGHTS_DEVICE_CLASSES);
	error = six_resource_grant_alloc_domain(resource_tag, NULL, cred,
	    resource_rights, table->sht_domain_control, &resource_grant);
	if (error == 0) {
		error = six_resource_guard_enter(resource_tag, resource_grant, cred,
		    resource_rights, &resource_guard);
		if (error == 0) {
			if (dma_context)
				error = six_device_dma_context_bind(device_backend,
				    table->sht_domain_control,
				    table->sht_domain_generation, context,
				    &resource_guard);
			else
				error = six_device_binding_alloc(device_backend,
				    table->sht_domain_control,
				    table->sht_domain_generation, &resource_guard,
				    &device_binding);
			six_resource_guard_exit(&resource_guard);
		}
	}
	crfree(cred);
	if (error != 0)
		goto fail_table;
	error = six_object_alloc_domain(table, &object);
	if (error != 0)
		goto fail_table;
	object->so_generation = table->sht_domain_generation;
	object->so_type = key.srk_class == SIX_RESOURCE_DISPLAY ?
	    SIX_OBJECT_DISPLAY : SIX_OBJECT_DEVICE;
	object->so_resource_tag = resource_tag;
	object->so_resource_grant = resource_grant;
	object->so_device_file = fp;
	object->so_device_backend = device_backend;
	object->so_device_binding = device_binding;
	object->so_device_context = context;
	object->so_device_dma = dma_context;
	if (device_backend != NULL) {
		object->so_device_domain = table->sht_domain_control;
		six_domain_hold(object->so_device_domain);
	}
	mtx_init(&object->so_lock, "six device", NULL, MTX_DEF);
	error = six_handle_install_object(table, object, rights, handle);
	six_portal_session_exit(&portal_guard);
	six_object_drop(object);
	six_handle_table_drop(table);
	return (error);

fail_table:
	six_portal_session_exit(&portal_guard);
	six_device_binding_revoke(device_binding);
	six_device_binding_drop(device_binding);
	if (device_backend != NULL && dma_context) {
		(void)six_device_backend_revoke(device_backend,
		    table->sht_domain_control, table->sht_domain_generation,
		    context);
	}
	if (device_backend != NULL)
		six_device_backend_drop(device_backend);
	six_resource_grant_drop(resource_grant);
	six_handle_table_drop(table);
fail_file:
	fdrop(fp, curthread);
	six_resource_tag_drop(resource_tag);
	return (error);
}

static int
six_device_io_value(struct thread *td, struct six_handle_table *table,
    const struct six_handle *handle, struct six_device_io_desc *io, bool write)
{
	struct six_consumed_handle consumed;
	struct six_domain_charge *memory_charge;
	struct six_resource_guard guard;
	struct six_object *object;
	void *buffer;
	size_t actual;
	uint64_t right;
	int error;

	if (io->sdi_size != sizeof(*io) || io->sdi_flags != 0 ||
	    io->sdi_length == 0 || io->sdi_length > SIX_DEVICE_IO_SIZE_MAX ||
	    io->sdi_actual != 0 || io->sdi_reserved != 0)
		return (EINVAL);
	right = write ? SIX_RIGHT_DEVICE_WRITE : SIX_RIGHT_DEVICE_READ;
	error = six_handle_consume(table, handle, right, 0, &consumed);
	if (error != 0)
		return (error);
	object = consumed.sch_object;
	if ((object->so_type != SIX_OBJECT_DEVICE &&
	    object->so_type != SIX_OBJECT_DISPLAY) ||
	    object->so_device_backend == NULL) {
		error = ENOTTY;
		goto out_consumed;
	}
	error = six_domain_charge_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_MEMORY, io->sdi_length,
	    table->sht_domain_generation, &memory_charge);
	if (error != 0)
		goto out_consumed;
	buffer = malloc(io->sdi_length, M_SIX_HANDLE, M_WAITOK);
	if (write) {
		error = copyin((const void *)(uintptr_t)io->sdi_buffer, buffer,
		    io->sdi_length);
		if (error != 0)
			goto out_buffer;
	}
	error = six_resource_guard_enter(object->so_resource_tag,
	    object->so_resource_grant, td->td_ucred, right, &guard);
	if (error != 0)
		goto out_buffer;
	actual = 0;
	if (write)
		error = six_device_backend_write(object->so_device_backend,
		    object->so_device_binding, &guard, object->so_device_context,
		    io->sdi_offset, buffer, io->sdi_length, &actual);
	else
		error = six_device_backend_read(object->so_device_backend,
		    object->so_device_binding, &guard, object->so_device_context,
		    io->sdi_offset, buffer, io->sdi_length, &actual);
	six_resource_guard_exit(&guard);
	if (error == 0 && !write)
		error = copyout(buffer, (void *)(uintptr_t)io->sdi_buffer, actual);
	if (error == 0)
		io->sdi_actual = actual;
out_buffer:
	free(buffer, M_SIX_HANDLE);
	six_domain_charge_release(memory_charge);
out_consumed:
	six_handle_release(&consumed);
	return (error);
}

int
sys_six_device_read(struct thread *td, struct six_device_read_args *uap)
{
	struct six_device_io_desc io;
	struct six_handle_table *table;
	struct six_handle device;
	int error;

	CTASSERT(sizeof(io) == SIX_DEVICE_IO_DESC_SIZE);
	if (uap->size != sizeof(io))
		return (EINVAL);
	error = copyin(uap->io, &io, sizeof(io));
	if (error == 0)
		error = six_handle_copyin(uap->device, &device);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_device_io_value(td, table, &device, &io, false);
	if (error == 0)
		error = copyout(&io, uap->io, sizeof(io));
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_device_write(struct thread *td, struct six_device_write_args *uap)
{
	struct six_device_io_desc io;
	struct six_handle_table *table;
	struct six_handle device;
	int error;

	CTASSERT(sizeof(io) == SIX_DEVICE_IO_DESC_SIZE);
	if (uap->size != sizeof(io))
		return (EINVAL);
	error = copyin(uap->io, &io, sizeof(io));
	if (error == 0)
		error = six_handle_copyin(uap->device, &device);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_device_io_value(td, table, &device, &io, true);
	if (error == 0)
		error = copyout(&io, uap->io, sizeof(io));
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_device_control(struct thread *td,
    struct six_device_control_args *uap)
{
	struct six_device_control_desc control;
	struct six_consumed_handle consumed;
	struct six_domain_charge *memory_charge;
	struct six_handle_table *table;
	struct six_resource_guard guard;
	struct six_handle device;
	struct six_object *object;
	void *input, *output;
	size_t actual;
	uint64_t allocation;
	int error;

	CTASSERT(sizeof(control) == SIX_DEVICE_CONTROL_DESC_SIZE);
	if (uap->size != sizeof(control))
		return (EINVAL);
	error = copyin(uap->control, &control, sizeof(control));
	if (error == 0)
		error = six_handle_copyin(uap->device, &device);
	if (error != 0)
		return (error);
	if (control.sdc_size != sizeof(control) || control.sdc_flags != 0 ||
	    control.sdc_command == 0 ||
	    control.sdc_input_length > SIX_DEVICE_CONTROL_SIZE_MAX ||
	    control.sdc_output_capacity > SIX_DEVICE_CONTROL_SIZE_MAX ||
	    control.sdc_output_actual != 0 || control.sdc_reserved != 0 ||
	    (control.sdc_input_length != 0 && control.sdc_input == 0) ||
	    (control.sdc_output_capacity != 0 && control.sdc_output == 0) ||
	    control.sdc_input_length > UINT64_MAX - control.sdc_output_capacity)
		return (EINVAL);
	allocation = control.sdc_input_length + control.sdc_output_capacity;
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_handle_consume(table, &device, SIX_RIGHT_DEVICE_IOCTL, 0,
	    &consumed);
	if (error != 0)
		goto out_table;
	object = consumed.sch_object;
	if ((object->so_type != SIX_OBJECT_DEVICE &&
	    object->so_type != SIX_OBJECT_DISPLAY) ||
	    object->so_device_backend == NULL) {
		error = ENOTTY;
		goto out_consumed;
	}
	memory_charge = NULL;
	if (allocation != 0) {
		error = six_domain_charge_acquire(table->sht_domain_control,
		    SIX_DOMAIN_CHARGE_MEMORY, allocation,
		    table->sht_domain_generation, &memory_charge);
		if (error != 0)
			goto out_consumed;
	}
	input = control.sdc_input_length == 0 ? NULL :
	    malloc(control.sdc_input_length, M_SIX_HANDLE, M_WAITOK);
	output = control.sdc_output_capacity == 0 ? NULL :
	    malloc(control.sdc_output_capacity, M_SIX_HANDLE, M_WAITOK | M_ZERO);
	if (control.sdc_input_length != 0)
		error = copyin((const void *)(uintptr_t)control.sdc_input, input,
		    control.sdc_input_length);
	if (error == 0)
		error = six_resource_guard_enter(object->so_resource_tag,
		    object->so_resource_grant, td->td_ucred,
		    SIX_RIGHT_DEVICE_IOCTL, &guard);
	if (error == 0) {
		actual = control.sdc_output_capacity;
		error = six_device_backend_control(object->so_device_backend,
		    object->so_device_binding, &guard, object->so_device_context,
		    control.sdc_command, input,
		    control.sdc_input_length, output, &actual);
		six_resource_guard_exit(&guard);
		if (error == 0 && actual != 0)
			error = copyout(output,
			    (void *)(uintptr_t)control.sdc_output, actual);
		if (error == 0)
			control.sdc_output_actual = actual;
	}
	free(output, M_SIX_HANDLE);
	free(input, M_SIX_HANDLE);
	six_domain_charge_release(memory_charge);
	if (error == 0)
		error = copyout(&control, uap->control, sizeof(control));
out_consumed:
	six_handle_release(&consumed);
out_table:
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_device_poll(struct thread *td, struct six_device_poll_args *uap)
{
	struct six_device_poll_info info;
	struct six_consumed_handle consumed;
	struct six_handle_table *table;
	struct six_resource_guard guard;
	struct six_handle device;
	struct six_object *object;
	int error, ready;

	CTASSERT(sizeof(info) == SIX_DEVICE_POLL_INFO_SIZE);
	if (uap->size != sizeof(info))
		return (EINVAL);
	error = copyin(uap->info, &info, sizeof(info));
	if (error == 0)
		error = six_handle_copyin(uap->device, &device);
	if (error != 0)
		return (error);
	if (info.sdp_size != sizeof(info) || info.sdp_events == 0 ||
	    (info.sdp_events & ~SIX_DEVICE_POLL_ALL) != 0 ||
	    info.sdp_ready != 0 || info.sdp_reserved != 0)
		return (EINVAL);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_handle_consume(table, &device, SIX_RIGHT_DEVICE_POLL, 0,
	    &consumed);
	if (error != 0)
		goto out_table;
	object = consumed.sch_object;
	if ((object->so_type != SIX_OBJECT_DEVICE &&
	    object->so_type != SIX_OBJECT_DISPLAY) ||
	    object->so_device_backend == NULL) {
		error = ENOTTY;
		goto out_consumed;
	}
	error = six_resource_guard_enter(object->so_resource_tag,
	    object->so_resource_grant, td->td_ucred, SIX_RIGHT_DEVICE_POLL,
	    &guard);
	if (error == 0) {
		ready = 0;
		error = six_device_backend_poll(object->so_device_backend,
		    object->so_device_binding, &guard, object->so_device_context,
		    info.sdp_events, &ready);
		six_resource_guard_exit(&guard);
		if (error == 0) {
			info.sdp_ready = ready;
			error = copyout(&info, uap->info, sizeof(info));
		}
	}
out_consumed:
	six_handle_release(&consumed);
out_table:
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_device_map(struct thread *td, struct six_device_map_args *uap)
{
	struct six_device_map_desc desc;
	struct six_consumed_handle consumed;
	struct six_handle_table *table;
	struct six_resource_guard guard;
	struct six_handle device;
	struct six_object *object;
	vm_object_t memory_object;
	vm_offset_t address;
	vm_ooffset_t object_offset;
	vm_prot_t maxprot, prot;
	uint64_t rights;
	int error;

	CTASSERT(sizeof(desc) == SIX_DEVICE_MAP_DESC_SIZE);
	if (uap->size != sizeof(desc))
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	if (error == 0)
		error = six_handle_copyin(uap->device, &device);
	if (error != 0)
		return (error);
	if (desc.sdm_size != sizeof(desc) || desc.sdm_flags != 0 ||
	    desc.sdm_length == 0 || (desc.sdm_offset & PAGE_MASK) != 0 ||
	    (desc.sdm_length & PAGE_MASK) != 0 ||
	    (desc.sdm_hint & PAGE_MASK) != 0 || desc.sdm_reserved0 != 0 ||
	    desc.sdm_reserved != 0 ||
	    (desc.sdm_protection & ~SIX_MEMORY_PROT_ALL) != 0 ||
	    (desc.sdm_protection & SIX_MEMORY_PROT_EXEC) != 0)
		return (EINVAL);
	rights = SIX_RIGHT_DEVICE_MAP;
	prot = VM_PROT_NONE;
	if ((desc.sdm_protection & SIX_MEMORY_PROT_READ) != 0) {
		rights |= SIX_RIGHT_DEVICE_READ;
		prot |= VM_PROT_READ;
	}
	if ((desc.sdm_protection & SIX_MEMORY_PROT_WRITE) != 0) {
		rights |= SIX_RIGHT_DEVICE_WRITE;
		prot |= VM_PROT_WRITE;
	}
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_handle_consume(table, &device, rights, 0, &consumed);
	if (error != 0)
		goto out_table;
	object = consumed.sch_object;
	if ((object->so_type != SIX_OBJECT_DEVICE &&
	    object->so_type != SIX_OBJECT_DISPLAY) ||
	    object->so_device_backend == NULL) {
		error = ENOTTY;
		goto out_consumed;
	}
	error = six_resource_guard_enter(object->so_resource_tag,
	    object->so_resource_grant, td->td_ucred, rights, &guard);
	if (error != 0)
		goto out_consumed;
	memory_object = NULL;
	object_offset = 0;
	error = six_device_backend_map(object->so_device_backend,
	    object->so_device_binding, &guard, object->so_device_context,
	    desc.sdm_offset, desc.sdm_length,
	    desc.sdm_protection, &memory_object, &object_offset);
	if (error == 0 && ((object_offset & PAGE_MASK) != 0 ||
	    object_offset > UINT64_MAX - desc.sdm_length ||
	    OFF_TO_IDX(object_offset + desc.sdm_length) > memory_object->size)) {
		vm_object_deallocate(memory_object);
		memory_object = NULL;
		error = EINVAL;
	}
	if (error == 0) {
		maxprot = VM_PROT_NONE;
		if ((consumed.sch_rights & SIX_RIGHT_DEVICE_READ) != 0)
			maxprot |= VM_PROT_READ;
		if ((consumed.sch_rights & SIX_RIGHT_DEVICE_WRITE) != 0)
			maxprot |= VM_PROT_WRITE;
		address = desc.sdm_hint;
		error = vm_mmap_object_six(&td->td_proc->p_vmspace->vm_map,
		    &address, desc.sdm_length, prot, maxprot, MAP_SHARED,
		    memory_object, object_offset, FALSE, td,
		    object->so_resource_grant);
		if (error != 0)
			vm_object_deallocate(memory_object);
		else {
			error = copyout(&address, uap->address, sizeof(address));
			if (error != 0)
				(void)vm_map_remove_six(
				    &td->td_proc->p_vmspace->vm_map, address,
				    address + desc.sdm_length,
				    object->so_resource_grant);
		}
	}
	six_resource_guard_exit(&guard);
out_consumed:
	six_handle_release(&consumed);
out_table:
	six_handle_table_drop(table);
	return (error);
}

static int
six_broker_session_enter_current(struct thread *td,
    struct six_handle_table *table, struct six_portal_session *session,
    struct six_portal_guard *guard)
{
	struct six_portal_context context;
	uint64_t table_id, task_generation;
	int error;

	error = six_portal_session_snapshot(session, &context);
	if (error != 0)
		return (error);
	mtx_lock(&table->sht_lock);
	table_id = table->sht_id;
	task_generation = table->sht_task_generation;
	mtx_unlock(&table->sht_lock);
	return (six_portal_broker_enter(session, td->td_ucred, table_id,
	    task_generation, &context, guard));
}

int
sys_six_broker_device_scope(struct thread *td,
    struct six_broker_device_scope_args *uap)
{
	struct six_device_scope_info info;
	struct six_handle_table *table;
	struct six_portal_session *session;
	struct six_portal_guard portal_guard;
	struct six_task_target source;
	struct six_handle source_task;
	struct file *fp;
	int error;

	if (uap->size != sizeof(info) || uap->fd < 0)
		return (EINVAL);
	error = six_handle_copyin(uap->source, &source_task);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	session = NULL;
	fp = NULL;
	error = six_broker_session_acquire(table, &session);
	if (error == 0)
		error = six_broker_session_enter_current(td, table, session,
		    &portal_guard);
	if (error != 0)
		goto out_session;
	error = six_task_target_acquire(td, table, &source_task,
	    SIX_RIGHT_TASK_IMPORT, MAC_SIX_PROCDESC_OBSERVE, &source);
	if (error != 0)
		goto out_guard;
	error = six_broker_source_check(source.stt_proc);
	if (error == 0)
		error = fget_remote(td, source.stt_proc, uap->fd, &fp);
	if (error == 0)
		error = six_device_scope_value(fp, &info);
	if (error == 0)
		error = copyout(&info, uap->info, sizeof(info));
	if (fp != NULL)
		fdrop(fp, td);
	six_task_target_release(&source);
out_guard:
	six_portal_session_exit(&portal_guard);
out_session:
	if (session != NULL)
		six_portal_session_drop(session);
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_broker_network_scope(struct thread *td,
    struct six_broker_network_scope_args *uap)
{
	struct six_network_scope_info info;
	struct six_handle_table *table;
	struct six_portal_session *session;
	struct six_portal_guard portal_guard;
	struct six_task_target source;
	struct six_handle source_task;
	struct file *fp;
	int error;

	if (uap->size != sizeof(info) || uap->fd < 0 || uap->listener > 1)
		return (EINVAL);
	error = six_handle_copyin(uap->source, &source_task);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	session = NULL;
	fp = NULL;
	error = six_broker_session_acquire(table, &session);
	if (error == 0)
		error = six_broker_session_enter_current(td, table, session,
		    &portal_guard);
	if (error != 0)
		goto out_session;
	error = six_task_target_acquire(td, table, &source_task,
	    SIX_RIGHT_TASK_IMPORT, MAC_SIX_PROCDESC_OBSERVE, &source);
	if (error != 0)
		goto out_guard;
	error = six_broker_source_check(source.stt_proc);
	if (error == 0)
		error = fget_remote(td, source.stt_proc, uap->fd, &fp);
	if (error == 0)
		error = six_network_scope_value(fp, uap->listener != 0, &info);
	if (error == 0)
		error = copyout(&info, uap->info, sizeof(info));
	if (fp != NULL)
		fdrop(fp, td);
	six_task_target_release(&source);
out_guard:
	six_portal_session_exit(&portal_guard);
out_session:
	if (session != NULL)
		six_portal_session_drop(session);
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_broker_device_import(struct thread *td,
    struct six_broker_device_import_args *uap)
{
	struct six_device_import_desc desc;
	struct six_device_scope_info scope;
	struct six_handle_table *table;
	struct six_portal_session *session;
	struct six_task_target source, target;
	struct six_handle handle;
	struct file *fp;
	int error;

	if (uap->size != sizeof(desc))
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	if (error != 0)
		return (error);
	if (desc.sdi_size != sizeof(desc) || desc.sdi_flags != 0 ||
	    desc.sdi_source_fd < 0 || desc.sdi_reserved0 != 0 ||
	    desc.sdi_rights == 0 ||
	    !six_rights_subset(desc.sdi_rights, SIX_RIGHTS_DEVICE) ||
	    (desc.sdi_rights & SIX_RIGHTS_DEVICE_OPERATIONS) == 0 ||
	    desc.sdi_reserved[0] != 0 || desc.sdi_reserved[1] != 0)
		return (EINVAL);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	session = NULL;
	fp = NULL;
	error = six_broker_session_acquire(table, &session);
	if (error != 0)
		goto out_table;
	error = six_task_target_acquire(td, table, &desc.sdi_source_task,
	    SIX_RIGHT_TASK_IMPORT, MAC_SIX_PROCDESC_OBSERVE, &source);
	if (error != 0)
		goto out_session;
	error = six_task_target_acquire(td, table, &desc.sdi_target_task,
	    SIX_RIGHT_TASK_PORTAL, MAC_SIX_PROCDESC_OBSERVE, &target);
	if (error != 0)
		goto out_source;
	error = six_broker_source_check(source.stt_proc);
	if (error == 0)
		error = fget_remote(td, source.stt_proc, desc.sdi_source_fd, &fp);
	if (error == 0)
		error = six_device_scope_value(fp, &scope);
	if (error == 0 && memcmp(scope.sds_scope_hash, desc.sdi_scope_hash,
	    sizeof(scope.sds_scope_hash)) != 0)
		error = ENOTCAPABLE;
	if (error == 0)
		error = six_broker_response_check(td, table, session,
		    target.stt_proc, &desc.sdi_response);
	if (error == 0)
		error = six_device_handle_import(target.stt_proc, fp,
		    &desc.sdi_response, desc.sdi_scope_hash, desc.sdi_rights,
		    &handle);
	if (error == 0) {
		error = copyout(&handle, uap->handle, sizeof(handle));
		if (error != 0)
			six_target_handle_discard(target.stt_proc, &handle);
	}
	if (fp != NULL)
		fdrop(fp, td);
	six_task_target_release(&target);
out_source:
	six_task_target_release(&source);
out_session:
	six_portal_session_drop(session);
out_table:
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_broker_network_import(struct thread *td,
    struct six_broker_network_import_args *uap)
{
	struct six_network_import_desc desc;
	struct six_network_scope_info scope;
	struct six_handle_table *table;
	struct six_portal_session *session;
	struct six_task_target source, target;
	struct six_handle handle;
	struct file *fp;
	uint64_t allowed;
	bool named, resolution_present;
	int error;

	if (uap->size != sizeof(desc))
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	if (error != 0)
		return (error);
	allowed = desc.sni_listener != 0 ? SIX_RIGHTS_LISTENER :
	    SIX_RIGHTS_CONNECTION;
	named = six_endpoint_name_present(&desc.sni_endpoint);
	resolution_present = desc.sni_resolution.sh_table != 0 ||
	    desc.sni_resolution.sh_slot != 0 ||
	    desc.sni_resolution.sh_generation != 0;
	if (desc.sni_size != sizeof(desc) || desc.sni_flags != 0 ||
	    desc.sni_source_fd < 0 || desc.sni_listener > 1 ||
	    desc.sni_rights == 0 ||
	    !six_rights_subset(desc.sni_rights, allowed) ||
	    (desc.sni_listener != 0 &&
	    (desc.sni_rights & SIX_RIGHT_NETWORK_ACCEPT) == 0) ||
	    (desc.sni_listener == 0 &&
	    (desc.sni_rights & (SIX_RIGHT_NETWORK_SEND |
	    SIX_RIGHT_NETWORK_RECEIVE)) == 0) ||
	    named != resolution_present || (desc.sni_listener != 0 && named))
		return (EINVAL);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	session = NULL;
	fp = NULL;
	error = six_broker_session_acquire(table, &session);
	if (error != 0)
		goto out_table;
	error = six_task_target_acquire(td, table, &desc.sni_source_task,
	    SIX_RIGHT_TASK_IMPORT, MAC_SIX_PROCDESC_OBSERVE, &source);
	if (error != 0)
		goto out_session;
	error = six_task_target_acquire(td, table, &desc.sni_target_task,
	    SIX_RIGHT_TASK_PORTAL, MAC_SIX_PROCDESC_OBSERVE, &target);
	if (error != 0)
		goto out_source;
	error = six_broker_source_check(source.stt_proc);
	if (error == 0)
		error = fget_remote(td, source.stt_proc, desc.sni_source_fd, &fp);
	if (error == 0)
		error = six_network_scope_value(fp, desc.sni_listener != 0,
		    &scope);
	if (error == 0 && named) {
		memcpy(scope.sns_endpoint.sep_name_hash,
		    desc.sni_endpoint.sep_name_hash,
		    sizeof(scope.sns_endpoint.sep_name_hash));
		scope.sns_endpoint.sep_dns_epoch =
		    desc.sni_endpoint.sep_dns_epoch;
		error = six_endpoint_policy_check(&scope.sns_endpoint, false);
		if (error == 0)
			six_network_scope_hash(&scope.sns_endpoint,
			    scope.sns_scope_hash);
	}
	if (error == 0 && (memcmp(&scope.sns_endpoint, &desc.sni_endpoint,
	    sizeof(scope.sns_endpoint)) != 0 ||
	    memcmp(scope.sns_scope_hash, desc.sni_scope_hash,
	    sizeof(scope.sns_scope_hash)) != 0))
		error = ENOTCAPABLE;
	if (error == 0)
		error = six_broker_response_check(td, table, session,
		    target.stt_proc, &desc.sni_response);
	if (error == 0)
		error = six_network_handle_import_portal(target.stt_proc, fp,
		    &desc.sni_endpoint, desc.sni_listener != 0,
		    &desc.sni_resolution,
		    &desc.sni_response, desc.sni_scope_hash, desc.sni_rights,
		    &handle);
	if (error == 0) {
		error = copyout(&handle, uap->handle, sizeof(handle));
		if (error != 0)
			six_target_handle_discard(target.stt_proc, &handle);
	}
	if (fp != NULL)
		fdrop(fp, td);
	six_task_target_release(&target);
out_source:
	six_task_target_release(&source);
out_session:
	six_portal_session_drop(session);
out_table:
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_broker_resolution_import(struct thread *td,
    struct six_broker_resolution_import_args *uap)
{
	struct six_resolution_import_desc desc;
	struct six_resolution_info info;
	struct six_handle_table *table;
	struct six_portal_session *session;
	struct six_task_target source, target;
	struct file *fp;
	int error;

	if (uap->size != sizeof(desc) || uap->info_size != sizeof(info))
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	if (error != 0)
		return (error);
	if (desc.sri_size != sizeof(desc) || desc.sri_flags != 0 ||
	    desc.sri_source_fd < 0 || desc.sri_reserved0 != 0 ||
	    !six_rights_subset(desc.sri_rights, SIX_RIGHTS_RESOLUTION) ||
	    (desc.sri_rights & SIX_RIGHT_RESOLUTION_USE) == 0 ||
	    !six_portal_scope_present(desc.sri_name_hash) ||
	    desc.sri_reserved[0] != 0 || desc.sri_reserved[1] != 0)
		return (EINVAL);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	session = NULL;
	fp = NULL;
	error = six_broker_session_acquire(table, &session);
	if (error != 0)
		goto out_table;
	error = six_task_target_acquire(td, table, &desc.sri_source_task,
	    SIX_RIGHT_TASK_IMPORT, MAC_SIX_PROCDESC_OBSERVE, &source);
	if (error != 0)
		goto out_session;
	error = six_task_target_acquire(td, table, &desc.sri_target_task,
	    SIX_RIGHT_TASK_PORTAL, MAC_SIX_PROCDESC_OBSERVE, &target);
	if (error != 0)
		goto out_source;
	error = six_broker_source_check(source.stt_proc);
	if (error == 0)
		error = fget_remote(td, source.stt_proc, desc.sri_source_fd, &fp);
	if (error == 0)
		error = six_broker_response_check(td, table, session,
		    target.stt_proc, &desc.sri_response);
	if (error == 0)
		error = six_resolution_import_portal(target.stt_proc, fp,
		    &desc.sri_response, desc.sri_name_hash, desc.sri_rights,
		    &info);
	if (error == 0) {
		error = copyout(&info, uap->info, sizeof(info));
		if (error != 0)
			six_target_handle_discard(target.stt_proc,
			    &info.sri_handle);
	}
	if (fp != NULL)
		fdrop(fp, td);
	six_task_target_release(&target);
out_source:
	six_task_target_release(&source);
out_session:
	six_portal_session_drop(session);
out_table:
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_portal_request_create(struct thread *td,
    struct six_portal_request_create_args *uap)
{
	const uint64_t grantable = SIX_RIGHTS_FILE_SEALED |
	    SIX_RIGHTS_FILE_STATE | SIX_RIGHTS_CONNECTION |
	    SIX_RIGHTS_LISTENER | SIX_RIGHTS_DEVICE | SIX_RIGHTS_RESOLUTION;
	struct mac_six_subject_token subject;
	struct six_portal_request_desc desc;
	struct six_handle_table *table;
	struct six_object *object;
	struct six_handle request;
	int error;

	if (uap->size != sizeof(desc))
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	if (error != 0)
		return (error);
	if (desc.spr_size != sizeof(desc) || desc.spr_flags != 0 ||
	    !six_portal_operation_valid(desc.spr_operation) ||
	    desc.spr_reserved0 != 0 ||
	    desc.spr_requested_rights == 0 ||
	    !six_rights_subset(desc.spr_requested_rights, grantable) ||
	    !six_portal_scope_present(desc.spr_scope_hash) ||
	    desc.spr_reserved[0] != 0 || desc.spr_reserved[1] != 0 ||
	    desc.spr_reserved[2] != 0)
		return (EINVAL);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = mac_six_subject_token(td->td_ucred, &subject);
	if (error != 0)
		goto out_table;
	if (table->sht_domain_control == NULL ||
	    table->sht_principal_object == NULL ||
	    table->sht_domain_object == NULL ||
	    subject.mst_principal_id != table->sht_principal_object->so_id ||
	    subject.mst_domain_id != table->sht_domain_object->so_id ||
	    subject.mst_domain_generation != table->sht_domain_generation ||
	    subject.mst_policy_epoch != table->sht_policy_epoch) {
		error = EAUTH;
		goto out_table;
	}
	error = six_object_alloc_domain(table, &object);
	if (error != 0)
		goto out_table;
	object->so_type = SIX_OBJECT_PORTAL_REQUEST;
	object->so_portal_principal_id = subject.mst_principal_id;
	object->so_portal_domain_id = subject.mst_domain_id;
	object->so_portal_domain_generation = subject.mst_domain_generation;
	object->so_portal_policy_epoch = subject.mst_policy_epoch;
	object->so_portal_requested_rights = desc.spr_requested_rights;
	object->so_portal_operation = desc.spr_operation;
	memcpy(object->so_portal_scope_hash, desc.spr_scope_hash,
	    sizeof(object->so_portal_scope_hash));
	mtx_init(&object->so_lock, "six portal request", NULL, MTX_DEF);
	error = six_domain_request_begin(table->sht_domain_control,
	    table->sht_domain_generation, table->sht_policy_epoch,
	    &object->so_portal_request);
	if (error != 0) {
		six_object_drop(object);
		goto out_table;
	}
	object->so_portal_nonce = object->so_portal_request.sdr_nonce;
	error = six_handle_install_object(table, object,
	    SIX_RIGHTS_PORTAL_REQUEST, &request);
	six_object_drop(object);
	if (error == 0) {
		error = copyout(&request, uap->request, sizeof(request));
		if (error != 0)
			(void)six_handle_close_value(table, &request);
	}
out_table:
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_portal_response_collect(struct thread *td,
    struct six_portal_response_collect_args *uap)
{
	struct six_handle_table *table;
	struct six_handle request, response;
	int error;

	if (uap->size != sizeof(response))
		return (EINVAL);
	error = six_handle_copyin(uap->request, &request);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_portal_collect_value(table, &request, &response);
	if (error == 0) {
		error = copyout(&response, uap->response, sizeof(response));
		if (error != 0)
			(void)six_handle_close_value(table, &response);
	}
	six_handle_table_drop(table);
	return (error);
}

int
sys_six_portal_response_take(struct thread *td,
    struct six_portal_response_take_args *uap)
{
	struct mac_six_subject_token subject;
	struct six_portal_response_info info;
	struct six_consumed_handle consumed;
	struct six_handle_table *table;
	struct six_handle response;
	struct six_object *object;
	struct six_portal_guard guard;
	int error;

	if (uap->size != sizeof(info))
		return (EINVAL);
	error = six_handle_copyin(uap->response, &response);
	if (error != 0)
		return (error);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	error = six_handle_consume(table, &response, SIX_RIGHT_PORTAL_TAKE,
	    SIX_OBJECT_PORTAL_RESPONSE, &consumed);
	if (error != 0)
		goto out_table;
	object = consumed.sch_object;
	error = six_portal_object_enter(object, &guard);
	if (error != 0)
		goto out_consumed;
	error = mac_six_subject_token(td->td_ucred, &subject);
	mtx_lock(&object->so_lock);
	if (error == 0 && (object->so_portal_taken ||
	    subject.mst_principal_id != object->so_portal_principal_id ||
	    subject.mst_domain_id != object->so_portal_domain_id ||
	    subject.mst_domain_generation !=
	    object->so_portal_domain_generation ||
	    subject.mst_policy_epoch != object->so_portal_policy_epoch))
		error = object->so_portal_taken ? EALREADY : ESTALE;
	if (error == 0) {
		object->so_portal_taken = true;
		memset(&info, 0, sizeof(info));
		info.spi_size = sizeof(info);
		info.spi_decision = object->so_portal_decision;
		info.spi_operation = object->so_portal_operation;
		info.spi_requested_rights = object->so_portal_requested_rights;
		info.spi_granted_rights = object->so_portal_granted_rights;
		info.spi_nonce = object->so_portal_nonce;
		info.spi_principal_id = object->so_portal_principal_id;
		info.spi_domain_id = object->so_portal_domain_id;
		info.spi_domain_generation =
		    object->so_portal_domain_generation;
		info.spi_policy_epoch = object->so_portal_policy_epoch;
		memcpy(info.spi_scope_hash, object->so_portal_scope_hash,
		    sizeof(info.spi_scope_hash));
	}
	mtx_unlock(&object->so_lock);
	six_portal_session_exit(&guard);
out_consumed:
	six_handle_release(&consumed);
	if (error == 0)
		error = copyout(&info, uap->info, sizeof(info));
	if (error == 0 || error == EFAULT)
		(void)six_handle_close_value(table, &response);
out_table:
	six_handle_table_drop(table);
	return (error);
}

#ifdef SIX_DEVELOPMENT_NATIVE
enum six_handle_test_operation {
	SIX_HANDLE_TEST_SIGNAL = 1,
	SIX_HANDLE_TEST_REVOKE,
	SIX_HANDLE_TEST_RESTRICT,
	SIX_HANDLE_TEST_DERIVE,
	SIX_HANDLE_TEST_DOMAIN_REVOKE,
};

struct six_handle_test_work {
	struct six_handle_test_gate *shtw_gate;
	struct six_handle_table *shtw_table;
	struct six_handle shtw_handle;
	struct six_handle shtw_derived;
	enum six_handle_test_operation shtw_operation;
	uint64_t	shtw_value;
	uint64_t	shtw_rights;
	int		shtw_error;
	bool		shtw_created;
	bool		shtw_done;
};

static void
six_handle_test_gate_init(struct six_handle_test_gate *gate,
    struct six_handle_table *table, enum six_handle_test_point target)
{

	memset(gate, 0, sizeof(*gate));
	mtx_init(&gate->shtg_lock, "six handle test", NULL, MTX_DEF);
	cv_init(&gate->shtg_cv, "six handle test");
	cv_init(&gate->shtg_drain_cv, "six handle test drain");
	gate->shtg_table = table;
	gate->shtg_target = target;
	mtx_lock(&six_handle_test_registry_lock);
	KASSERT(six_handle_test_gate == NULL,
	    ("SIX handle test gate already active"));
	six_handle_test_gate = gate;
	mtx_unlock(&six_handle_test_registry_lock);
}

static int
six_handle_test_wait(struct six_handle_test_gate *gate, bool *condition)
{
	int error;

	error = 0;
	mtx_lock(&gate->shtg_lock);
	while (!*condition) {
		error = cv_timedwait(&gate->shtg_cv, &gate->shtg_lock,
		    5 * hz);
		if (error != 0)
			break;
	}
	mtx_unlock(&gate->shtg_lock);
	return (error == EWOULDBLOCK ? ETIMEDOUT : error);
}

static int
six_handle_test_wait_xlock(struct six_handle_test_gate *gate,
    enum six_handle_test_point point)
{
	int error;

	error = 0;
	mtx_lock(&gate->shtg_lock);
	while (gate->shtg_order[point] == 0) {
		error = cv_timedwait(&gate->shtg_cv, &gate->shtg_lock,
		    5 * hz);
		if (error != 0)
			break;
	}
	if (error == 0 && !gate->shtg_xlock_blocked[point])
		error = EIO;
	mtx_unlock(&gate->shtg_lock);
	return (error == EWOULDBLOCK ? ETIMEDOUT : error);
}

static bool
six_handle_test_done(struct six_handle_test_work *work)
{
	bool done;

	mtx_lock(&work->shtw_gate->shtg_lock);
	done = work->shtw_done;
	mtx_unlock(&work->shtw_gate->shtg_lock);
	return (done);
}

static void
six_handle_test_release(struct six_handle_test_gate *gate)
{

	mtx_lock(&gate->shtg_lock);
	gate->shtg_release = true;
	cv_broadcast(&gate->shtg_cv);
	mtx_unlock(&gate->shtg_lock);
}

static int
six_handle_test_gate_stop(struct six_handle_test_gate *gate,
    struct six_handle_test_work *first,
    struct six_handle_test_work *second)
{
	int error;

	six_handle_test_release(gate);
	error = 0;
	if (first != NULL && first->shtw_created)
		error = six_handle_test_wait(gate, &first->shtw_done);
	if (error == 0 && second != NULL && second->shtw_created)
		error = six_handle_test_wait(gate, &second->shtw_done);
	if (error != 0)
		panic("SIX authority race worker timeout");
	mtx_lock(&six_handle_test_registry_lock);
	KASSERT(six_handle_test_gate == gate,
	    ("SIX handle test gate changed during test"));
	six_handle_test_gate = NULL;
	while (gate->shtg_readers != 0)
		cv_wait(&gate->shtg_drain_cv, &six_handle_test_registry_lock);
	mtx_unlock(&six_handle_test_registry_lock);
	cv_destroy(&gate->shtg_drain_cv);
	cv_destroy(&gate->shtg_cv);
	mtx_destroy(&gate->shtg_lock);
	return (0);
}

static void
six_handle_test_worker(void *arg)
{
	struct six_handle_test_work *work;
	int error;

	work = arg;
	switch (work->shtw_operation) {
	case SIX_HANDLE_TEST_SIGNAL:
		error = six_event_signal_value(work->shtw_table,
		    &work->shtw_handle, work->shtw_value);
		break;
	case SIX_HANDLE_TEST_REVOKE:
		error = six_handle_revoke_value(work->shtw_table,
		    &work->shtw_handle);
		break;
	case SIX_HANDLE_TEST_RESTRICT:
		error = six_handle_restrict_value(work->shtw_table,
		    &work->shtw_handle, work->shtw_rights);
		break;
	case SIX_HANDLE_TEST_DERIVE:
		error = six_handle_derive_value(work->shtw_table,
		    &work->shtw_handle, work->shtw_rights,
		    &work->shtw_derived);
		break;
	case SIX_HANDLE_TEST_DOMAIN_REVOKE:
		error = mac_six_grant_set_revoke(
		    work->shtw_table->sht_grant_set);
		break;
	default:
		error = EINVAL;
		break;
	}

	mtx_lock(&work->shtw_gate->shtg_lock);
	work->shtw_error = error;
	work->shtw_done = true;
	cv_broadcast(&work->shtw_gate->shtg_cv);
	mtx_unlock(&work->shtw_gate->shtg_lock);
	kthread_exit();
}

static int
six_handle_test_work_start(struct six_handle_test_work *work,
    struct six_handle_test_gate *gate, struct six_handle_table *table,
    enum six_handle_test_operation operation,
    const struct six_handle *handle, uint64_t value, uint64_t rights)
{
	int error;

	memset(work, 0, sizeof(*work));
	work->shtw_gate = gate;
	work->shtw_table = table;
	work->shtw_operation = operation;
	work->shtw_handle = *handle;
	work->shtw_value = value;
	work->shtw_rights = rights;
	error = kthread_add(six_handle_test_worker, work, curproc, NULL, 0, 0,
	    "six authority race");
	if (error == 0)
		work->shtw_created = true;
	return (error);
}

static int
six_handle_test_exclusive_blocked(struct six_handle_table *table,
    const struct six_handle *handle)
{
	struct six_handle_entry *entry;
	struct six_authority *authority;
	int error;

	mtx_lock(&table->sht_lock);
	error = six_handle_validate_locked(table, handle, &entry);
	if (error == 0) {
		authority = entry->she_grant->sg_authority;
		six_authority_hold(authority);
	} else {
		authority = NULL;
	}
	mtx_unlock(&table->sht_lock);
	if (error != 0)
		return (error);
	if (sx_try_xlock(&authority->sa_lock) != 0) {
		sx_xunlock(&authority->sa_lock);
		error = EBUSY;
	}
	six_authority_drop(authority);
	return (error);
}

static int
six_handle_test_table_alloc(struct six_handle_table **tablep)
{
	struct six_domain_config config;
	struct six_handle_table *table;

	*tablep = NULL;
	table = six_handle_table_alloc();
	memset(&config, 0, sizeof(config));
	config.sdc_id = six_random_id();
	config.sdc_generation = table->sht_domain_generation;
	config.sdc_policy_epoch = table->sht_policy_epoch;
	config.sdc_image_id = six_random_id();
	config.sdc_grant_set = table->sht_grant_set;
	six_domain_limits_default(&config.sdc_limits);
	table->sht_domain_control = six_domain_alloc(&config);
	if (table->sht_domain_control == NULL) {
		six_handle_table_drop(table);
		return (ENOMEM);
	}
	*tablep = table;
	return (0);
}

static int
six_task_transition_accounting_tests(void)
{
	struct six_domain_controller controller;
	struct six_domain_status status;
	struct six_task_transition *transition, *denied;
	struct six_handle_table *table;
	struct six_domain *domain;
	uint64_t memory;
	int error, admit_error;

	memset(&controller, 0, sizeof(controller));
	transition = NULL;
	denied = NULL;
	error = six_handle_test_table_alloc(&table);
	if (error != 0)
		return (error);
	domain = table->sht_domain_control;
	error = six_domain_controller_bind(domain, SIX_DOMAIN_RIGHTS_CONTROLLER,
	    &controller);
	if (error == 0)
		error = six_domain_set_limit(&controller, SIX_DOMAIN_CHARGE_MEMORY, 0);
	if (error != 0)
		goto out;
	admit_error = six_task_transition_alloc(table,
	    SIX_TASK_TRANSITION_BOOTSTRAP, &denied);
	if (admit_error != EINVAL || denied != NULL) {
		error = EIO;
		goto out;
	}
	admit_error = six_task_transition_alloc(table,
	    SIX_TASK_TRANSITION_REPLACE, &denied);
	if (admit_error != EDQUOT || denied != NULL) {
		error = EIO;
		goto out;
	}
	memory = sizeof(*transition) + (uint64_t)exec_map_entry_size;
	error = six_domain_set_limit(&controller, SIX_DOMAIN_CHARGE_MEMORY,
	    memory - 1);
	if (error != 0)
		goto out;
	admit_error = six_task_transition_alloc(table,
	    SIX_TASK_TRANSITION_COMPAT, &denied);
	if (admit_error != EDQUOT || denied != NULL) {
		error = EIO;
		goto out;
	}
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != 0) {
		error = EIO;
		goto out;
	}
	error = six_domain_set_limit(&controller, SIX_DOMAIN_CHARGE_MEMORY,
	    memory);
	if (error == 0)
		error = six_task_transition_alloc(table, SIX_TASK_TRANSITION_REPLACE,
		    &transition);
	if (error != 0)
		goto out;
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != memory) {
		error = EIO;
		goto out;
	}
	admit_error = six_task_transition_alloc(table,
	    SIX_TASK_TRANSITION_COMPAT, &denied);
	if (admit_error != EDQUOT || denied != NULL) {
		error = EIO;
		goto out;
	}
	six_task_transition_free(transition);
	transition = NULL;
	error = six_task_transition_alloc(table, SIX_TASK_TRANSITION_COMPAT,
	    &transition);
	if (error != 0)
		goto out;
	/* The prepared record retains its quota after the caller drops its table. */
	six_handle_table_drop(table);
	table = NULL;
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != memory) {
		error = EIO;
		goto out;
	}
	six_task_transition_free(transition);
	transition = NULL;
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != 0) {
		error = EIO;
		goto out;
	}
	admit_error = six_handle_table_alloc_domain(NULL, status.sds_generation,
	    status.sds_policy_epoch, &table);
	if (admit_error != EAUTH || table != NULL) {
		error = EIO;
		goto out;
	}
	admit_error = six_handle_table_alloc_domain(domain,
	    status.sds_generation + 1, status.sds_policy_epoch, &table);
	if (admit_error != ESTALE || table != NULL) {
		error = EIO;
		goto out;
	}
	error = six_domain_set_limit(&controller, SIX_DOMAIN_CHARGE_MEMORY,
	    sizeof(*table) - 1);
	if (error != 0)
		goto out;
	admit_error = six_handle_table_alloc_domain(domain, status.sds_generation,
	    status.sds_policy_epoch, &table);
	if (admit_error != EDQUOT || table != NULL) {
		error = EIO;
		goto out;
	}
	error = six_domain_set_limit(&controller, SIX_DOMAIN_CHARGE_MEMORY,
	    sizeof(*table));
	if (error == 0)
		error = six_handle_table_alloc_domain(domain, status.sds_generation,
		    status.sds_policy_epoch, &table);
	if (error != 0)
		goto out;
	refcount_acquire(&table->sht_refs);
	six_handle_table_drop(table);
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != sizeof(*table) ||
	    table->sht_grant_set != six_domain_grant_set(domain)) {
		error = EIO;
		goto out;
	}
	six_handle_table_drop(table);
	table = NULL;
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != 0)
		error = EIO;
out:
	six_task_transition_free(denied);
	six_task_transition_free(transition);
	if (table != NULL)
		six_handle_table_drop(table);
	six_domain_controller_release(&controller);
	return (error);
}

static int
six_thread_state_accounting_tests(void)
{
	struct six_domain_controller controller;
	struct six_domain_status status;
	struct six_handle_table *table;
	struct six_domain_charge *task_charge;
	struct six_thread_state *state;
	struct six_object *object;
	struct six_handle handle;
	struct thread thread;
	int error, admit_error;

	memset(&controller, 0, sizeof(controller));
	memset(&thread, 0, sizeof(thread));
	task_charge = NULL;
	state = NULL;
	object = NULL;
	error = six_handle_test_table_alloc(&table);
	if (error != 0)
		return (error);
	error = six_domain_controller_bind(table->sht_domain_control,
	    SIX_DOMAIN_RIGHTS_CONTROLLER, &controller);
	if (error != 0)
		goto out;
	error = six_domain_charge_acquire(table->sht_domain_control,
	    SIX_DOMAIN_CHARGE_TASK, 1, table->sht_domain_generation,
	    &task_charge);
	if (error == 0)
		error = six_domain_set_limit(&controller, SIX_DOMAIN_CHARGE_MEMORY, 0);
	if (error != 0)
		goto out;
	admit_error = six_thread_state_alloc(table, task_charge, &state);
	if (admit_error == 0)
		task_charge = NULL;
	if (admit_error != EDQUOT || state != NULL) {
		error = EIO;
		goto out;
	}
	six_domain_snapshot(table->sht_domain_control, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != 0 ||
	    status.sds_used[SIX_DOMAIN_CHARGE_TASK] != 1) {
		error = EIO;
		goto out;
	}
	error = six_domain_set_limit(&controller, SIX_DOMAIN_CHARGE_MEMORY,
	    sizeof(*state));
	if (error == 0)
		error = six_thread_state_alloc(table, task_charge, &state);
	if (error != 0)
		goto out;
	task_charge = NULL;
	/* Retain only the reference a live thread would own. */
	six_thread_state_hold(state);
	thread.td_six_thread = state;
	six_thread_state_drop(state);
	state = NULL;
	six_domain_snapshot(table->sht_domain_control, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] !=
	    sizeof(struct six_thread_state) ||
	    status.sds_used[SIX_DOMAIN_CHARGE_TASK] != 1) {
		error = EIO;
		goto out;
	}
	six_thread_dtor(NULL, &thread);
	six_domain_snapshot(table->sht_domain_control, &status);
	if (thread.td_six_thread != NULL ||
	    status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != 0 ||
	    status.sds_used[SIX_DOMAIN_CHARGE_TASK] != 0) {
		error = EIO;
		goto out;
	}
	error = six_domain_set_limit(&controller, SIX_DOMAIN_CHARGE_MEMORY,
	    sizeof(*state) + sizeof(*object) + sizeof(struct six_grant) +
	    sizeof(struct six_authority));
	if (error == 0)
		error = six_domain_charge_acquire(table->sht_domain_control,
		    SIX_DOMAIN_CHARGE_TASK, 1, table->sht_domain_generation,
		    &task_charge);
	if (error == 0)
		error = six_thread_state_alloc(table, task_charge, &state);
	if (error != 0)
		goto out;
	task_charge = NULL;
	error = six_object_alloc_domain(table, &object);
	if (error != 0)
		goto out;
	object->so_type = SIX_OBJECT_THREAD;
	object->so_thread_state = state;
	six_thread_state_hold(state);
	mtx_init(&object->so_lock, "six thread test", NULL, MTX_DEF);
	error = six_handle_install_object(table, object, SIX_RIGHTS_THREAD,
	    &handle);
	six_object_drop(object);
	object = NULL;
	if (error != 0)
		goto out;
	/* Close publication before initialization takes its thread reference. */
	error = six_handle_close_value(table, &handle);
	if (error != 0)
		goto out;
	six_domain_snapshot(table->sht_domain_control, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != sizeof(*state) ||
	    status.sds_used[SIX_DOMAIN_CHARGE_TASK] != 1 ||
	    status.sds_used[SIX_DOMAIN_CHARGE_HANDLE] != 0) {
		error = EIO;
		goto out;
	}
	/* Exit returns TASK while a joiner still retains the record. */
	six_thread_state_hold(state);
	thread.td_six_thread = state;
	six_thread_dtor(NULL, &thread);
	six_domain_snapshot(table->sht_domain_control, &status);
	if (!state->sts_exited || thread.td_six_thread != NULL ||
	    status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != sizeof(*state) ||
	    status.sds_used[SIX_DOMAIN_CHARGE_TASK] != 0) {
		error = EIO;
		goto out;
	}
	six_thread_state_drop(state);
	state = NULL;
	six_domain_snapshot(table->sht_domain_control, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != 0 ||
	    status.sds_used[SIX_DOMAIN_CHARGE_TASK] != 0)
		error = EIO;
out:
	if (thread.td_six_thread != NULL)
		six_thread_dtor(NULL, &thread);
	if (object != NULL)
		six_object_drop(object);
	if (state != NULL)
		six_thread_state_drop(state);
	six_domain_charge_release(task_charge);
	six_domain_controller_release(&controller);
	six_handle_table_drop(table);
	return (error);
}

static int
six_handle_test_close_reuse(void)
{
	struct six_handle_test_gate gate;
	struct six_handle_test_work signal;
	struct six_handle_table *table;
	struct six_handle replacement, root;
	int error, stop_error;

	error = six_handle_test_table_alloc(&table);
	if (error != 0)
		return (error);
	memset(&signal, 0, sizeof(signal));
	error = six_event_create_value(table, 0, SIX_RIGHTS_EVENT_ALL, &root);
	if (error != 0)
		goto out;
	six_handle_test_gate_init(&gate, table,
	    SIX_HANDLE_TEST_CONSUME_PINNED);
	error = six_handle_test_work_start(&signal, &gate, table,
	    SIX_HANDLE_TEST_SIGNAL, &root, 1, 0);
	if (error == 0)
		error = six_handle_test_wait(&gate, &gate.shtg_reached);
	if (error == 0)
		error = six_handle_close_value(table, &root);
	if (error == 0)
		error = six_event_create_value(table, 0, SIX_RIGHT_EVENT_WAIT,
		    &replacement);
	stop_error = six_handle_test_gate_stop(&gate, &signal, NULL);
	if (stop_error != 0)
		return (stop_error);
	if (error == 0 && (signal.shtw_error != ESTALE ||
	    replacement.sh_slot != root.sh_slot ||
	    replacement.sh_generation == root.sh_generation ||
	    six_event_take_value(table, &replacement, 1) != EAGAIN))
		error = EIO;
out:
	six_handle_table_drop(table);
	return (error);
}

static int
six_handle_test_revoke_drain(void)
{
	const uint64_t child_rights = SIX_RIGHT_QUERY | SIX_RIGHT_REVOKE |
	    SIX_RIGHT_EVENT_SIGNAL;
	struct six_handle_test_gate gate;
	struct six_handle_test_work revoke, signal;
	struct six_handle_table *table;
	struct six_handle child, root;
	int error, stop_error;

	error = six_handle_test_table_alloc(&table);
	if (error != 0)
		return (error);
	memset(&revoke, 0, sizeof(revoke));
	error = six_event_create_value(table, 0, SIX_RIGHTS_EVENT_ALL, &root);
	if (error != 0)
		goto out;
	error = six_handle_derive_value(table, &root, child_rights, &child);
	if (error != 0)
		goto out;
	six_handle_test_gate_init(&gate, table,
	    SIX_HANDLE_TEST_CONSUME_ACTIVE);
	error = six_handle_test_work_start(&signal, &gate, table,
	    SIX_HANDLE_TEST_SIGNAL, &child, 1, 0);
	if (error == 0)
		error = six_handle_test_wait(&gate, &gate.shtg_reached);
	if (error == 0)
		error = six_handle_test_exclusive_blocked(table, &child);
	if (error == 0)
		error = six_handle_test_work_start(&revoke, &gate, table,
		    SIX_HANDLE_TEST_REVOKE, &child, 0, 0);
	if (error == 0)
		error = six_handle_test_wait_xlock(&gate,
		    SIX_HANDLE_TEST_REVOKE_XLOCK);
	if (error == 0 && six_handle_test_done(&revoke))
		error = EIO;
	stop_error = six_handle_test_gate_stop(&gate, &signal, &revoke);
	if (stop_error != 0)
		return (stop_error);
	if (error == 0 && (signal.shtw_error != 0 ||
	    revoke.shtw_error != 0 ||
	    gate.shtg_order[SIX_HANDLE_TEST_REVOKE_XLOCK] == 0 ||
	    gate.shtg_order[SIX_HANDLE_TEST_EVENT_EFFECT] == 0 ||
	    gate.shtg_order[SIX_HANDLE_TEST_REVOKE_COMMIT] == 0 ||
	    gate.shtg_order[SIX_HANDLE_TEST_REVOKE_XLOCK] >=
	    gate.shtg_order[SIX_HANDLE_TEST_EVENT_EFFECT] ||
	    gate.shtg_order[SIX_HANDLE_TEST_EVENT_EFFECT] >=
	    gate.shtg_order[SIX_HANDLE_TEST_REVOKE_COMMIT] ||
	    six_event_signal_value(table, &child, 1) != ECANCELED ||
	    six_event_take_value(table, &root, 1) != 0))
		error = EIO;
out:
	six_handle_table_drop(table);
	return (error);
}

static int
six_handle_test_restrict_drain(void)
{
	struct six_handle_test_gate gate;
	struct six_handle_test_work restrict_work, signal;
	struct six_handle_table *table;
	struct six_handle observer, root;
	int error, stop_error;

	error = six_handle_test_table_alloc(&table);
	if (error != 0)
		return (error);
	memset(&restrict_work, 0, sizeof(restrict_work));
	error = six_event_create_value(table, 0, SIX_RIGHTS_EVENT_ALL, &root);
	if (error != 0)
		goto out;
	error = six_handle_derive_value(table, &root, SIX_RIGHT_EVENT_WAIT,
	    &observer);
	if (error != 0)
		goto out;
	six_handle_test_gate_init(&gate, table,
	    SIX_HANDLE_TEST_CONSUME_ACTIVE);
	error = six_handle_test_work_start(&signal, &gate, table,
	    SIX_HANDLE_TEST_SIGNAL, &root, 1, 0);
	if (error == 0)
		error = six_handle_test_wait(&gate, &gate.shtg_reached);
	if (error == 0)
		error = six_handle_test_exclusive_blocked(table, &root);
	if (error == 0) {
		error = six_handle_test_work_start(&restrict_work, &gate, table,
		    SIX_HANDLE_TEST_RESTRICT, &root, 0, SIX_RIGHT_QUERY);
	}
	if (error == 0)
		error = six_handle_test_wait_xlock(&gate,
		    SIX_HANDLE_TEST_RESTRICT_XLOCK);
	if (error == 0 && six_handle_test_done(&restrict_work))
		error = EIO;
	stop_error = six_handle_test_gate_stop(&gate, &signal, &restrict_work);
	if (stop_error != 0)
		return (stop_error);
	if (error == 0 && (signal.shtw_error != 0 ||
	    restrict_work.shtw_error != 0 ||
	    gate.shtg_order[SIX_HANDLE_TEST_RESTRICT_XLOCK] == 0 ||
	    gate.shtg_order[SIX_HANDLE_TEST_EVENT_EFFECT] == 0 ||
	    gate.shtg_order[SIX_HANDLE_TEST_RESTRICT_COMMIT] == 0 ||
	    gate.shtg_order[SIX_HANDLE_TEST_RESTRICT_XLOCK] >=
	    gate.shtg_order[SIX_HANDLE_TEST_EVENT_EFFECT] ||
	    gate.shtg_order[SIX_HANDLE_TEST_EVENT_EFFECT] >=
	    gate.shtg_order[SIX_HANDLE_TEST_RESTRICT_COMMIT] ||
	    six_event_signal_value(table, &root, 1) != ENOTCAPABLE ||
	    six_event_take_value(table, &observer, 1) != 0))
		error = EIO;
out:
	six_handle_table_drop(table);
	return (error);
}

static int
six_handle_test_derive_revoke(void)
{
	const uint64_t derived_rights = SIX_RIGHT_QUERY |
	    SIX_RIGHT_EVENT_SIGNAL;
	struct six_handle_test_gate gate;
	struct six_handle_test_work derive, revoke;
	struct six_handle_table *table;
	struct six_handle_info info;
	struct six_handle root;
	int error, stop_error;

	error = six_handle_test_table_alloc(&table);
	if (error != 0)
		return (error);
	error = six_event_create_value(table, 0, SIX_RIGHTS_EVENT_ALL, &root);
	if (error != 0)
		goto first_out;
	six_handle_test_gate_init(&gate, table,
	    SIX_HANDLE_TEST_DERIVE_PINNED);
	error = six_handle_test_work_start(&derive, &gate, table,
	    SIX_HANDLE_TEST_DERIVE, &root, 0, derived_rights);
	if (error == 0)
		error = six_handle_test_wait(&gate, &gate.shtg_reached);
	if (error == 0)
		error = six_handle_revoke_value(table, &root);
	stop_error = six_handle_test_gate_stop(&gate, &derive, NULL);
	if (stop_error != 0)
		return (stop_error);
	if (error == 0 && (derive.shtw_error != ECANCELED ||
	    derive.shtw_derived.sh_table != 0 ||
	    gate.shtg_order[SIX_HANDLE_TEST_DERIVE_COMMIT] != 0 ||
	    gate.shtg_order[SIX_HANDLE_TEST_REVOKE_COMMIT] == 0))
		error = EIO;
first_out:
	six_handle_table_drop(table);
	if (error != 0)
		return (error);

	error = six_handle_test_table_alloc(&table);
	if (error != 0)
		return (error);
	memset(&revoke, 0, sizeof(revoke));
	error = six_event_create_value(table, 0, SIX_RIGHTS_EVENT_ALL, &root);
	if (error != 0)
		goto second_out;
	six_handle_test_gate_init(&gate, table,
	    SIX_HANDLE_TEST_DERIVE_INSTALLED);
	error = six_handle_test_work_start(&derive, &gate, table,
	    SIX_HANDLE_TEST_DERIVE, &root, 0, derived_rights);
	if (error == 0)
		error = six_handle_test_wait(&gate, &gate.shtg_reached);
	if (error == 0)
		error = six_handle_test_exclusive_blocked(table, &root);
	if (error == 0)
		error = six_handle_test_work_start(&revoke, &gate, table,
		    SIX_HANDLE_TEST_REVOKE, &root, 0, 0);
	if (error == 0)
		error = six_handle_test_wait_xlock(&gate,
		    SIX_HANDLE_TEST_REVOKE_XLOCK);
	if (error == 0 && six_handle_test_done(&revoke))
		error = EIO;
	stop_error = six_handle_test_gate_stop(&gate, &derive, &revoke);
	if (stop_error != 0)
		return (stop_error);
	if (error == 0 && (derive.shtw_error != 0 ||
	    revoke.shtw_error != 0 ||
	    gate.shtg_order[SIX_HANDLE_TEST_DERIVE_COMMIT] == 0 ||
	    gate.shtg_order[SIX_HANDLE_TEST_REVOKE_XLOCK] == 0 ||
	    gate.shtg_order[SIX_HANDLE_TEST_REVOKE_COMMIT] == 0 ||
	    gate.shtg_order[SIX_HANDLE_TEST_DERIVE_COMMIT] >=
	    gate.shtg_order[SIX_HANDLE_TEST_REVOKE_XLOCK] ||
	    gate.shtg_order[SIX_HANDLE_TEST_REVOKE_XLOCK] >=
	    gate.shtg_order[SIX_HANDLE_TEST_REVOKE_COMMIT] ||
	    six_handle_query_value(table, &derive.shtw_derived, &info) !=
	    ECANCELED))
		error = EIO;
second_out:
	six_handle_table_drop(table);
	return (error);
}

static int
six_handle_test_effect_guard_revoke(void)
{
	struct mac_six_effect_guard rejected;
	struct six_handle_test_gate gate;
	struct six_handle_test_work revoke, signal;
	struct six_handle_table *table;
	struct six_handle created, derived, root;
	enum mac_six_grant_set_state state;
	u_int active_effects;
	int admit_error, error, i, stop_error;

	error = six_handle_test_table_alloc(&table);
	if (error != 0)
		return (error);
	memset(&signal, 0, sizeof(signal));
	memset(&revoke, 0, sizeof(revoke));
	error = six_event_create_value(table, 0, SIX_RIGHTS_EVENT_ALL, &root);
	if (error != 0)
		goto out;
	six_handle_test_gate_init(&gate, table,
	    SIX_HANDLE_TEST_CONSUME_ACTIVE);
	error = six_handle_test_work_start(&signal, &gate, table,
	    SIX_HANDLE_TEST_SIGNAL, &root, 1, 0);
	if (error == 0)
		error = six_handle_test_wait(&gate, &gate.shtg_reached);
	if (error == 0) {
		mac_six_grant_set_snapshot(table->sht_grant_set, &state,
		    &active_effects);
		if (state != MAC_SIX_GRANT_SET_ACTIVE || active_effects != 1)
			error = EIO;
	}
	if (error == 0)
		error = six_handle_test_work_start(&revoke, &gate, table,
		    SIX_HANDLE_TEST_DOMAIN_REVOKE, &root, 0, 0);
	if (error == 0) {
		for (i = 0; i < 5 * hz; i++) {
			mac_six_grant_set_snapshot(table->sht_grant_set,
			    &state, NULL);
			if (state == MAC_SIX_GRANT_SET_REVOKING)
				break;
			pause("sixgrv", 1);
		}
		if (state != MAC_SIX_GRANT_SET_REVOKING ||
		    six_handle_test_done(&revoke))
			error = EIO;
	}
	if (error == 0) {
		admit_error = mac_six_effect_guard_enter(table->sht_grant_set,
		    table->sht_domain_generation, table->sht_policy_epoch,
		    &rejected);
		if (admit_error == 0) {
			mac_six_effect_guard_exit(&rejected);
			error = EIO;
		} else if (admit_error != ECANCELED ||
		    six_event_create_value(table, 0, SIX_RIGHTS_EVENT_ALL,
		    &created) != ECANCELED ||
		    six_handle_derive_value(table, &root,
		    SIX_RIGHT_QUERY | SIX_RIGHT_EVENT_SIGNAL,
		    &derived) != ECANCELED ||
		    six_handle_restrict_value(table, &root,
		    SIX_RIGHT_QUERY) != ECANCELED ||
		    six_handle_revoke_value(table, &root) != ECANCELED)
			error = EIO;
	}
	stop_error = six_handle_test_gate_stop(&gate, &signal, &revoke);
	if (stop_error != 0)
		return (stop_error);
	mac_six_grant_set_snapshot(table->sht_grant_set, &state,
	    &active_effects);
	if (error == 0 && (signal.shtw_error != 0 ||
	    revoke.shtw_error != 0 || state != MAC_SIX_GRANT_SET_DEAD ||
	    active_effects != 0 ||
	    six_event_signal_value(table, &root, 1) != ECANCELED))
		error = EIO;
out:
	six_handle_table_drop(table);
	return (error);
}

struct six_handle_test_seal_handoff {
	struct six_handle_test_gate *sht_gate;
	struct six_handle_test_work *sht_revoke;
	struct six_handle_table *sht_table;
	const struct six_handle *sht_source;
	struct six_seal_info sht_info;
};

static int
six_handle_test_seal_handoff_copy(const void *source, void *destination,
    size_t length)
{
	struct six_handle_test_seal_handoff *handoff;
	int error;

	handoff = destination;
	if (source != &handoff->sht_info || length != sizeof(handoff->sht_info))
		return (EINVAL);
	error = six_handle_test_work_start(handoff->sht_revoke,
	    handoff->sht_gate, handoff->sht_table, SIX_HANDLE_TEST_REVOKE,
	    handoff->sht_source, 0, 0);
	if (error == 0)
		error = six_handle_test_wait_xlock(handoff->sht_gate,
		    SIX_HANDLE_TEST_REVOKE_XLOCK);
	if (error == 0 && six_handle_test_done(handoff->sht_revoke))
		error = EIO;
	return (error);
}

static int
six_handle_test_seal_handoff_revoke(void)
{
	struct six_handle_test_gate gate;
	struct six_handle_test_seal_handoff handoff;
	struct six_handle_test_work revoke;
	struct six_seal_consumption consumption;
	struct six_handle_table *table;
	struct six_authority *source_authority;
	struct six_grant *source_grant;
	struct six_object seal;
	struct six_handle root;
	int error, stop_error;

	error = six_handle_test_table_alloc(&table);
	if (error != 0)
		return (error);
	source_authority = NULL;
	source_grant = NULL;
	memset(&consumption, 0, sizeof(consumption));
	memset(&handoff, 0, sizeof(handoff));
	memset(&revoke, 0, sizeof(revoke));
	memset(&seal, 0, sizeof(seal));
	error = six_event_create_value(table, 0, SIX_RIGHTS_EVENT_ALL, &root);
	if (error != 0)
		goto out;
	error = six_handle_pin(table, &root, &source_grant);
	if (error != 0)
		goto out;
	seal.so_seal_source_grant = source_grant;
	if (!six_seal_source_lock(&seal, &source_authority)) {
		error = EIO;
		goto out;
	}
	consumption.ssc_source_authority = source_authority;
	source_authority = NULL;
	six_handle_test_gate_init(&gate, table,
	    SIX_HANDLE_TEST_CONSUME_ACTIVE);
	handoff.sht_gate = &gate;
	handoff.sht_revoke = &revoke;
	handoff.sht_table = table;
	handoff.sht_source = &root;
	handoff.sht_info.si_size = sizeof(handoff.sht_info);
	error = six_seal_consume_handoff(&consumption, &handoff.sht_info,
	    &handoff, six_handle_test_seal_handoff_copy);
	stop_error = six_handle_test_gate_stop(&gate, &revoke, NULL);
	if (stop_error != 0) {
		error = stop_error;
		goto out;
	}
	if (error == 0 && (revoke.shtw_error != 0 ||
	    six_seal_source_lock(&seal, &source_authority)))
		error = EIO;
out:
	if (source_authority != NULL)
		sx_sunlock(&source_authority->sa_lock);
	six_seal_consumption_release(&consumption);
	if (source_grant != NULL)
		six_grant_drop(source_grant);
	six_handle_table_drop(table);
	return (error);
}

/*
 * Exercise the task-charge boundaries that only exist inside the kernel: the
 * charge a clone takes before its child exists, the transfer an exec commit
 * performs, and the release an exit performs through the table teardown path.
 */
static int
six_handle_domain_control_tests(void)
{
	struct six_domain_controller application;
	struct six_domain_config config;
	struct six_domain_status status;
	struct six_handle_table *next, *previous;
	struct six_domain_charge *refused;
	struct six_domain *domain;
	int error;

	previous = six_handle_table_alloc();
	next = six_handle_table_alloc();
	memset(&config, 0, sizeof(config));
	config.sdc_id = six_random_id();
	config.sdc_generation = previous->sht_domain_generation;
	config.sdc_policy_epoch = previous->sht_policy_epoch;
	config.sdc_image_id = six_random_id();
	config.sdc_grant_set = previous->sht_grant_set;
	six_domain_limits_default(&config.sdc_limits);
	config.sdc_limits.sdl_limit[SIX_DOMAIN_CHARGE_TASK] = 1;
	domain = six_domain_alloc(&config);
	if (domain == NULL) {
		six_handle_table_drop(previous);
		six_handle_table_drop(next);
		return (EIO);
	}
	previous->sht_domain_control = domain;
	six_domain_hold(domain);
	next->sht_domain_control = domain;
	six_domain_hold(domain);

	error = six_domain_charge_acquire(domain, SIX_DOMAIN_CHARGE_TASK, 1,
	    previous->sht_domain_generation, &previous->sht_domain_charge);
	if (error != 0)
		goto out;
	refused = NULL;
	if (six_domain_charge_acquire(domain, SIX_DOMAIN_CHARGE_TASK, 1,
	    previous->sht_domain_generation, &refused) != EDQUOT ||
	    six_domain_charge_acquire(domain, SIX_DOMAIN_CHARGE_TASK, 1,
	    previous->sht_domain_generation + 1, &refused) != ESTALE ||
	    refused != NULL) {
		error = EIO;
		goto out;
	}

	/* A table without a controller cannot drive the domain. */
	memset(&application, 0, sizeof(application));
	if (six_domain_advance_epoch(&application, 2) != EPERM ||
	    six_domain_teardown(&application) != EPERM ||
	    six_domain_set_limit(&application, SIX_DOMAIN_CHARGE_TASK,
	    64) != EPERM) {
		error = EIO;
		goto out;
	}

	if (six_domain_controller_bind(domain, SIX_DOMAIN_RIGHTS_CONTROLLER,
	    &previous->sht_domain_controller) != 0) {
		error = EIO;
		goto out;
	}
	previous->sht_domain_controller_held = true;

	/* The exec commit moves the charge and the controller, not both. */
	six_handle_domain_transfer(previous, next);
	six_domain_snapshot(domain, &status);
	if (previous->sht_domain_charge != NULL ||
	    previous->sht_domain_controller_held ||
	    next->sht_domain_charge == NULL ||
	    !next->sht_domain_controller_held ||
	    status.sds_used[SIX_DOMAIN_CHARGE_TASK] != 1 ||
	    six_domain_advance_epoch(&next->sht_domain_controller, 2) != 0) {
		error = EIO;
		goto out;
	}

	/* Dropping the replaced table returns nothing to the budget. */
	six_handle_table_drop(previous);
	previous = NULL;
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_TASK] != 1) {
		error = EIO;
		goto out;
	}

	/* The exit path is the only thing that returns the slot. */
	six_handle_table_drop(next);
	next = NULL;
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_TASK] != 0 ||
	    status.sds_references != 1 || status.sds_controller_bound)
		error = EIO;
out:
	if (previous != NULL)
		six_handle_table_drop(previous);
	if (next != NULL)
		six_handle_table_drop(next);
	six_domain_drop(domain);
	return (error);
}

static int
six_portal_test_request(struct six_handle_table *table, uint32_t operation,
    uint64_t rights, const uint8_t *scope_hash, struct six_handle *handle,
    uint64_t *noncep)
{
	struct six_object *object;
	int error;

	error = six_object_alloc_domain(table, &object);
	if (error != 0)
		return (error);
	object->so_type = SIX_OBJECT_PORTAL_REQUEST;
	object->so_portal_principal_id = table->sht_principal_object->so_id;
	object->so_portal_domain_id = table->sht_domain_object->so_id;
	object->so_portal_domain_generation = table->sht_domain_generation;
	object->so_portal_policy_epoch = table->sht_policy_epoch;
	object->so_portal_requested_rights = rights;
	object->so_portal_operation = operation;
	memcpy(object->so_portal_scope_hash, scope_hash,
	    SIX_PORTAL_SCOPE_HASH_SIZE);
	mtx_init(&object->so_lock, "six portal test", NULL, MTX_DEF);
	object->so_portal_test_unbound = true;
	error = six_domain_request_begin(table->sht_domain_control,
	    table->sht_domain_generation, table->sht_policy_epoch,
	    &object->so_portal_request);
	if (error != 0) {
		six_object_drop(object);
		return (error);
	}
	object->so_portal_nonce = object->so_portal_request.sdr_nonce;
	*noncep = object->so_portal_nonce;
	error = six_handle_install_object(table, object,
	    SIX_RIGHTS_PORTAL_REQUEST, handle);
	six_object_drop(object);
	return (error);
}

static int
six_portal_accounting_tests(struct six_handle_table *table, uint64_t rights,
    const uint8_t *scope)
{
	struct six_domain_status initial, status;
	struct six_domain_controller *controller;
	struct six_domain *domain;
	struct six_handle request, response;
	struct six_grant *retained;
	uint64_t nonce, request_memory, response_memory, grant_memory;
	int error;

	domain = table->sht_domain_control;
	controller = &table->sht_domain_controller;
	retained = NULL;
	six_domain_snapshot(domain, &initial);
	if (initial.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != 0 ||
	    initial.sds_used[SIX_DOMAIN_CHARGE_HANDLE] != 0 ||
	    initial.sds_used[SIX_DOMAIN_CHARGE_REQUEST] != 0 ||
	    initial.sds_pending_requests != 0)
		return (EIO);
	error = six_domain_controller_bind(domain, SIX_DOMAIN_RIGHTS_CONTROLLER,
	    controller);
	if (error != 0)
		return (error);
	table->sht_domain_controller_held = true;
	error = six_domain_set_limit(controller, SIX_DOMAIN_CHARGE_MEMORY, 0);
	if (error != 0)
		goto out;
	if (six_portal_test_request(table, SIX_PORTAL_OPERATION_INPUT, rights,
	    scope, &request, &nonce) != EDQUOT) {
		error = EIO;
		goto out;
	}
	error = six_domain_set_limit(controller, SIX_DOMAIN_CHARGE_MEMORY,
	    initial.sds_limit[SIX_DOMAIN_CHARGE_MEMORY]);
	if (error == 0)
		error = six_domain_set_limit(controller, SIX_DOMAIN_CHARGE_HANDLE, 0);
	if (error != 0)
		goto out;
	if (six_portal_test_request(table, SIX_PORTAL_OPERATION_INPUT, rights,
	    scope, &request, &nonce) != EDQUOT) {
		error = EIO;
		goto out;
	}
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != 0 ||
	    status.sds_used[SIX_DOMAIN_CHARGE_HANDLE] != 0 ||
	    status.sds_used[SIX_DOMAIN_CHARGE_REQUEST] != 0 ||
	    status.sds_pending_requests != 0) {
		error = EIO;
		goto out;
	}
	error = six_domain_set_limit(controller, SIX_DOMAIN_CHARGE_HANDLE, 1);
	if (error == 0)
		error = six_domain_set_limit(controller, SIX_DOMAIN_CHARGE_MEMORY,
		    sizeof(struct six_object));
	if (error != 0)
		goto out;
	if (six_portal_test_request(table, SIX_PORTAL_OPERATION_INPUT, rights,
	    scope, &request, &nonce) != EDQUOT) {
		error = EIO;
		goto out;
	}
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != 0 ||
	    status.sds_used[SIX_DOMAIN_CHARGE_HANDLE] != 0 ||
	    status.sds_used[SIX_DOMAIN_CHARGE_REQUEST] != 0 ||
	    status.sds_pending_requests != 0) {
		error = EIO;
		goto out;
	}
	error = six_domain_set_limit(controller, SIX_DOMAIN_CHARGE_MEMORY,
	    initial.sds_limit[SIX_DOMAIN_CHARGE_MEMORY]);
	if (error == 0)
		error = six_domain_set_limit(controller, SIX_DOMAIN_CHARGE_REQUEST, 0);
	if (error != 0)
		goto out;
	if (six_portal_test_request(table, SIX_PORTAL_OPERATION_INPUT, rights,
	    scope, &request, &nonce) != EDQUOT) {
		error = EIO;
		goto out;
	}
	error = six_domain_set_limit(controller, SIX_DOMAIN_CHARGE_REQUEST, 1);
	if (error == 0)
		error = six_portal_test_request(table, SIX_PORTAL_OPERATION_INPUT,
		    rights, scope, &request, &nonce);
	if (error != 0)
		goto out;
	grant_memory = sizeof(struct six_grant) + sizeof(struct six_authority);
	request_memory = sizeof(struct six_object) + grant_memory;
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != request_memory ||
	    status.sds_used[SIX_DOMAIN_CHARGE_HANDLE] != 1 ||
	    status.sds_used[SIX_DOMAIN_CHARGE_REQUEST] != 1 ||
	    status.sds_pending_requests != 1) {
		error = EIO;
		goto out;
	}
	error = six_domain_set_limit(controller, SIX_DOMAIN_CHARGE_MEMORY,
	    request_memory);
	if (error != 0)
		goto out;
	if (six_portal_complete_table(table, &request, nonce + 1,
	    SIX_PORTAL_DECISION_ALLOW, rights) != ESTALE ||
	    six_portal_complete_table(table, &request, nonce,
	    SIX_PORTAL_DECISION_ALLOW, rights | SIX_RIGHT_DEVICE_WRITE) !=
	    ENOTCAPABLE ||
	    six_portal_complete_table(table, &request, nonce,
	    SIX_PORTAL_DECISION_ALLOW, rights) != EDQUOT) {
		error = EIO;
		goto out;
	}
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != request_memory ||
	    status.sds_used[SIX_DOMAIN_CHARGE_REQUEST] != 1 ||
	    status.sds_pending_requests != 1) {
		error = EIO;
		goto out;
	}
	response_memory = request_memory + sizeof(struct six_object);
	error = six_domain_set_limit(controller, SIX_DOMAIN_CHARGE_MEMORY,
	    response_memory);
	if (error == 0)
		error = six_portal_complete_table(table, &request, nonce,
		    SIX_PORTAL_DECISION_ALLOW, rights);
	if (error != 0)
		goto out;
	if (six_portal_collect_value(table, &request, &response) != EDQUOT) {
		error = EIO;
		goto out;
	}
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != response_memory ||
	    status.sds_used[SIX_DOMAIN_CHARGE_HANDLE] != 1 ||
	    status.sds_used[SIX_DOMAIN_CHARGE_REQUEST] != 0 ||
	    status.sds_pending_requests != 0) {
		error = EIO;
		goto out;
	}
	error = six_handle_pin(table, &request, &retained);
	if (error == 0)
		error = six_domain_set_limit(controller, SIX_DOMAIN_CHARGE_MEMORY,
		    response_memory + grant_memory);
	if (error == 0)
		error = six_portal_collect_value(table, &request, &response);
	if (error != 0)
		goto out;
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] !=
	    response_memory + grant_memory ||
	    status.sds_used[SIX_DOMAIN_CHARGE_HANDLE] != 1 ||
	    response.sh_slot != request.sh_slot ||
	    response.sh_generation == request.sh_generation) {
		error = EIO;
		goto out;
	}
	error = six_handle_close_value(table, &response);
	if (error != 0)
		goto out;
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != response_memory ||
	    status.sds_used[SIX_DOMAIN_CHARGE_HANDLE] != 1) {
		error = EIO;
		goto out;
	}
	six_grant_drop(retained);
	retained = NULL;
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != 0 ||
	    status.sds_used[SIX_DOMAIN_CHARGE_HANDLE] != 0 ||
	    status.sds_used[SIX_DOMAIN_CHARGE_REQUEST] != 0 ||
	    status.sds_pending_requests != 0) {
		error = EIO;
		goto out;
	}
	error = six_domain_set_limit(controller, SIX_DOMAIN_CHARGE_MEMORY,
	    initial.sds_limit[SIX_DOMAIN_CHARGE_MEMORY]);
	if (error == 0)
		error = six_domain_set_limit(controller, SIX_DOMAIN_CHARGE_HANDLE,
		    initial.sds_limit[SIX_DOMAIN_CHARGE_HANDLE]);
	if (error == 0)
		error = six_domain_set_limit(controller, SIX_DOMAIN_CHARGE_REQUEST,
		    initial.sds_limit[SIX_DOMAIN_CHARGE_REQUEST]);
out:
	if (retained != NULL)
		six_grant_drop(retained);
	return (error);
}

static int
six_portal_kernel_tests(void)
{
	struct six_domain_config config;
	struct six_handle request, response, stale_request;
	struct six_handle_table *cross, *table;
	struct six_domain *domain;
	uint8_t scope[SIX_PORTAL_SCOPE_HASH_SIZE];
	uint8_t wrong_scope[SIX_PORTAL_SCOPE_HASH_SIZE];
	uint64_t nonce, stale_nonce;
	uint64_t rights;
	int error, replay_error;

	table = six_handle_table_alloc();
	cross = six_handle_table_alloc();
	table->sht_principal_object =
	    six_identity_alloc(SIX_OBJECT_PRINCIPAL, 1);
	table->sht_domain_object = six_identity_alloc(SIX_OBJECT_DOMAIN,
	    table->sht_domain_generation);
	if (table->sht_principal_object == NULL ||
	    table->sht_domain_object == NULL) {
		six_handle_table_drop(cross);
		six_handle_table_drop(table);
		return (EOVERFLOW);
	}
	memset(&config, 0, sizeof(config));
	config.sdc_id = table->sht_domain_object->so_id;
	config.sdc_generation = table->sht_domain_generation;
	config.sdc_policy_epoch = table->sht_policy_epoch;
	config.sdc_image_id = six_random_id();
	config.sdc_grant_set = table->sht_grant_set;
	six_domain_limits_default(&config.sdc_limits);
	domain = six_domain_alloc(&config);
	if (domain == NULL) {
		six_handle_table_drop(cross);
		six_handle_table_drop(table);
		return (ENOMEM);
	}
	table->sht_domain_control = domain;
	memset(scope, 0x5a, sizeof(scope));
	memset(wrong_scope, 0xa5, sizeof(wrong_scope));
	rights = SIX_RIGHT_DEVICE_READ | SIX_RIGHT_DEVICE_IOCTL |
	    SIX_RIGHT_RAW_INPUT | SIX_RIGHT_QUERY | SIX_RIGHT_REVOKE;
	error = six_portal_accounting_tests(table, rights, scope);
	if (error == 0)
		error = six_portal_test_request(table, SIX_PORTAL_OPERATION_INPUT,
		    rights, scope, &request, &nonce);
	if (error == 0 && six_portal_collect_value(table, &request,
	    &response) != EAGAIN)
		error = EIO;
	if (error == 0 && six_portal_complete_table(table, &request, nonce + 1,
	    SIX_PORTAL_DECISION_ALLOW, rights) != ESTALE)
		error = EIO;
	if (error == 0 && six_portal_complete_table(table, &request, nonce,
	    SIX_PORTAL_DECISION_ALLOW, rights | SIX_RIGHT_DEVICE_WRITE) !=
	    ENOTCAPABLE)
		error = EIO;
	if (error == 0)
		error = six_portal_complete_table(table, &request, nonce,
		    SIX_PORTAL_DECISION_ALLOW, rights);
	if (error == 0 && six_portal_complete_table(table, &request, nonce,
	    SIX_PORTAL_DECISION_ALLOW, rights) != EALREADY)
		error = EIO;
	if (error == 0)
		error = six_portal_collect_value(table, &request, &response);
	if (error == 0 && six_portal_complete_table(table, &request, nonce,
	    SIX_PORTAL_DECISION_ALLOW, rights) != ESTALE)
		error = EIO;
	if (error == 0 && six_portal_authorize_value(cross, &response,
	    SIX_PORTAL_OPERATION_INPUT, rights, scope, NULL) != EBADF)
		error = EIO;
	if (error == 0 && six_portal_authorize_value(table, &response,
	    SIX_PORTAL_OPERATION_INPUT, rights, wrong_scope, NULL) != ENOTCAPABLE)
		error = EIO;
	if (error == 0)
		error = six_portal_authorize_value(table, &response,
		    SIX_PORTAL_OPERATION_INPUT, rights, scope, NULL);
	if (error == 0) {
		replay_error = six_portal_authorize_value(table, &response,
		    SIX_PORTAL_OPERATION_INPUT, rights, scope, NULL);
		if (replay_error != EBADF && replay_error != ESTALE)
			error = EIO;
	}
	if (error == 0)
		error = six_portal_test_request(table, SIX_PORTAL_OPERATION_DEVICE,
		    SIX_RIGHT_DEVICE_READ | SIX_RIGHT_GPU_RENDER, scope,
		    &stale_request, &stale_nonce);
	if (error == 0) {
		table->sht_policy_epoch++;
		if (six_portal_complete_table(table, &stale_request, stale_nonce,
		    SIX_PORTAL_DECISION_DENY, 0) != ESTALE)
			error = EIO;
		table->sht_policy_epoch--;
		(void)six_handle_close_value(table, &stale_request);
	}
	six_handle_table_drop(cross);
	six_handle_table_drop(table);
	return (error);
}

static int
six_handle_authority_race_tests(void)
{
	int error;

	error = six_handle_test_close_reuse();
	if (error == 0)
		error = six_handle_test_revoke_drain();
	if (error == 0)
		error = six_handle_test_restrict_drain();
	if (error == 0)
		error = six_handle_test_derive_revoke();
	if (error == 0)
		error = six_handle_test_effect_guard_revoke();
	if (error == 0)
		error = six_handle_test_seal_handoff_revoke();
	return (error);
}

static void
six_handle_authority_race_main(void)
{
	int error;

	error = six_task_transition_accounting_tests();
	if (error == 0)
		error = six_thread_state_accounting_tests();
	if (error == 0)
		error = six_handle_domain_control_tests();
	if (error == 0) {
		printf("SIX_S2_DOMAIN_KERNEL_OK charge=1 budget=1 stale=1 "
		    "unauthorized=3 transfer=1 exit_release=1\n");
		atomic_store_rel_int(&six_domain_control_status, 1);
	} else {
		printf("SIX_S2_DOMAIN_KERNEL_FAIL error=%d\n", error);
		atomic_store_rel_int(&six_domain_control_status, 2);
	}

	error = six_portal_kernel_tests();
	if (error == 0)
		printf("SIX_S8_PORTAL_OK identity=kernel nonce=kernel one_shot=1 "
		    "rights=subset scope=bound stale=denied cross_domain=denied "
		    "audit=sanitized\n");
	else
		printf("SIX_S8_PORTAL_FAIL error=%d\n", error);

	error = six_handle_authority_race_tests();
	if (error == 0) {
		printf("SIX_EFFECT_GUARD_OK domain_revoke=1 active_drain=1 "
		    "new_ops=denied post_return=denied\n");
		printf("SIX_AUTHORITY_RACE_OK close_reuse=1 revoke_drain=1 "
		    "restrict_consume=1 derive_revoke=2\n");
		atomic_store_rel_int(&six_authority_race_status, 1);
	} else {
		printf("SIX_AUTHORITY_RACE_FAIL error=%d\n", error);
		atomic_store_rel_int(&six_authority_race_status, 2);
	}
	kproc_exit(0);
}

static struct kproc_desc six_handle_authority_race_kp = {
	.arg0 = "six_authority_race",
	.func = six_handle_authority_race_main,
};
SYSINIT(six_handle_authority_race, SI_SUB_KTHREAD_INIT, SI_ORDER_ANY,
    kproc_start, &six_handle_authority_race_kp);
#endif
