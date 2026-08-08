/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include "opt_six.h"

#include <sys/condvar.h>
#include <sys/param.h>
#include <sys/conf.h>
#include <sys/errno.h>
#include <sys/event.h>
#include <sys/file.h>
#include <sys/fcntl.h>
#include <sys/filedesc.h>
#include <sys/imgact.h>
#include <sys/kernel.h>
#include <sys/kthread.h>
#include <sys/libkern.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/namei.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/procdesc.h>
#include <sys/refcount.h>
#include <sys/reboot.h>
#include <sys/resourcevar.h>
#include <sys/sched.h>
#include <sys/signalvar.h>
#include <sys/six_abi.h>
#include <sys/stat.h>
#include <sys/sx.h>
#include <sys/sysent.h>
#include <sys/sysctl.h>
#include <sys/syscallsubr.h>
#include <sys/systm.h>
#include <sys/ucred.h>
#include <sys/uio.h>
#include <sys/unistd.h>
#include <sys/vnode.h>
#include <sys/wait.h>

#include <machine/atomic.h>

#include <security/mac_veriexec/mac_veriexec.h>
#include <security/mac_veriexec/mac_veriexec_internal.h>
#include <security/mac_six/mac_six.h>
#include <security/mac_six/six_domain.h>

#include <six/six_handle.h>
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
    SIX_RIGHTS_DOMAIN_SELF | SIX_RIGHTS_POWER_ALL)) == 0,
    "MTS domain control rights overlap the public SIX right namespace");

#define	SIX_HANDLE_SLOT_COUNT	256
#define	SIX_GRANT_MAX_DEPTH	64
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

struct six_object {
	u_int		so_refs;
	uint64_t	so_id;
	uint64_t	so_generation;
	uint32_t	so_type;
	struct mtx	so_lock;
	uint64_t	so_event_value;
	struct vnode	*so_image_vp;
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
	struct mac_six_procdesc_tag *so_procdesc_tag;
	struct file	*so_task_file;
	struct six_object *so_ticket_image;
	struct six_object *so_ticket_principal;
	struct six_object *so_ticket_domain;
	struct six_grant_set *so_ticket_grant_set;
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
	struct six_domain_controller sht_domain_controller;
	uint64_t	sht_context[SIX_TASK_CONTEXT_WORDS];
	bool		sht_domain_controller_held;
	bool		sht_kernel_launch_root;
	bool		sht_sxi_launch;
	bool		sht_supervised_task;
	struct six_handle_entry sht_entries[SIX_HANDLE_SLOT_COUNT];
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
	uint64_t	sch_rights;
};

struct six_seal_consumption {
	struct six_consumed_handle ssc_seal;
	struct six_authority *ssc_source_authority;
};

typedef int (*six_seal_handoff_t)(const void *, void *, size_t);

static void	six_object_hold(struct six_object *);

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

static void	six_handle_table_drop(struct six_handle_table *);
static int	six_compat_image_policy_check(struct thread *, struct vnode *,
	    struct vattr *, bool);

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
six_handle_table_alloc(void)
{
	struct six_handle_table *table;
	uint32_t slot;

	table = malloc(sizeof(*table), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	refcount_init(&table->sht_refs, 1);
	mtx_init(&table->sht_lock, "six handles", NULL, MTX_DEF);
	table->sht_id = six_random_id();
	table->sht_grant_set = mac_six_grant_set_alloc(1, 1);
	KASSERT(table->sht_grant_set != NULL,
	    ("failed to allocate SIX grant set"));
	table->sht_domain_generation = 1;
	table->sht_policy_epoch = 1;
	table->sht_personality = SIX_PERSONALITY_NATIVE;
	for (slot = 0; slot < SIX_HANDLE_SLOT_COUNT; slot++)
		table->sht_entries[slot].she_generation = 1;
	return (table);
}

static void	six_grant_hold(struct six_grant *);
static void	six_grant_drop(struct six_grant *);

static struct six_object *
six_image_alloc(struct vnode *vp)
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

static struct six_object *
six_seal_alloc(struct vnode *vp, const struct vattr *va,
    const struct mac_veriexec_file_info *file_info,
    const struct six_handle_table *table, struct six_grant *source_grant)
{
	struct six_object *object;

	object = malloc(sizeof(*object), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	refcount_init(&object->so_refs, 1);
	object->so_id = six_random_id();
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
	return (object);
}

static struct six_object *
six_event_alloc(uint64_t initial)
{
	struct six_object *object;

	object = malloc(sizeof(*object), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	refcount_init(&object->so_refs, 1);
	object->so_id = six_random_id();
	object->so_type = SIX_OBJECT_EVENT;
	object->so_event_value = initial;
	mtx_init(&object->so_lock, "six event", NULL, MTX_DEF);
	return (object);
}

static struct six_object *
six_identity_alloc(uint32_t type, uint64_t generation)
{
	struct six_object *object;

	KASSERT(type == SIX_OBJECT_PRINCIPAL || type == SIX_OBJECT_DOMAIN,
	    ("invalid SIX identity object type %u", type));
	KASSERT(generation != 0, ("invalid SIX identity generation"));
	object = malloc(sizeof(*object), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	refcount_init(&object->so_refs, 1);
	object->so_id = six_random_id();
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

static struct six_object *
six_task_alloc(void)
{
	struct six_object *object;

	object = malloc(sizeof(*object), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	refcount_init(&object->so_refs, 1);
	object->so_id = six_random_id();
	object->so_type = SIX_OBJECT_TASK;
	mtx_init(&object->so_lock, "six task", NULL, MTX_DEF);
	return (object);
}

static struct six_object *
six_compat_ticket_alloc(struct six_handle_table *table,
    struct six_object *image, const struct six_compat_ticket_desc *desc)
{
	struct six_object *object;

	object = malloc(sizeof(*object), M_SIX_HANDLE, M_WAITOK | M_ZERO);
	refcount_init(&object->so_refs, 1);
	object->so_id = six_random_id();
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
	return (object);
}

static uint32_t
six_task_procdesc_rights(uint64_t rights)
{
	uint32_t procdesc_rights;

	procdesc_rights = 0;
	if ((rights & SIX_RIGHT_TASK_WAIT) != 0)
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
	error = mac_six_procdesc_tag_alloc(p->p_ucred, &tag);
	if (error != 0)
		return (error);
	rights = six_task_procdesc_rights(grant->sg_rights);
	error = mac_six_procdesc_grant_alloc(tag, NULL, rights,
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
six_object_drop(struct six_object *object)
{
	struct mac_six_procdesc_tag *procdesc_tag;
	struct six_domain_charge *charge;
	struct file *task_file;

	if (!refcount_release(&object->so_refs))
		return;
	if (object->so_type == SIX_OBJECT_IMAGE ||
	    object->so_type == SIX_OBJECT_SEAL)
		vrele(object->so_image_vp);
	if (object->so_seal_source_grant != NULL)
		six_grant_drop(object->so_seal_source_grant);
	if (object->so_type == SIX_OBJECT_COMPAT_TICKET) {
		six_object_drop(object->so_ticket_image);
		six_object_drop(object->so_ticket_principal);
		six_object_drop(object->so_ticket_domain);
		mac_six_grant_set_drop(object->so_ticket_grant_set);
	}
	procdesc_tag = object->so_procdesc_tag;
	object->so_procdesc_tag = NULL;
	task_file = object->so_task_file;
	object->so_task_file = NULL;
	charge = object->so_task_charge;
	object->so_task_charge = NULL;
	if (task_file != NULL && procdesc_tag != NULL)
		(void)mac_six_procdesc_close_arm(procdesc_tag, curthread);
	if (task_file != NULL)
		fdrop(task_file, curthread);
	if (procdesc_tag != NULL)
		mac_six_procdesc_close_disarm(procdesc_tag, curthread);
	mac_six_procdesc_tag_drop(procdesc_tag);
	/*
	 * Dropping the process descriptor reaps the task and frees its
	 * address space, so the domain charge is released only afterwards.
	 */
	if (charge != NULL)
		six_domain_charge_release(charge);
	mtx_destroy(&object->so_lock);
	free(object, M_SIX_HANDLE);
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
	return (grant);
}

static void
six_grant_hold(struct six_grant *grant)
{

	refcount_acquire(&grant->sg_refs);
}

static void
six_grant_drop(struct six_grant *grant)
{
	struct six_authority *authority;
	struct mac_six_procdesc_grant *procdesc_grant;
	struct mac_six_procdesc_tag *procdesc_tag;
	struct six_grant *parent;

	if (!refcount_release(&grant->sg_refs))
		return;
	KASSERT(!grant->sg_procdesc_registered,
	    ("destroying registered SIX procdesc grant"));
	authority = grant->sg_authority;
	procdesc_grant = grant->sg_procdesc_grant;
	procdesc_tag = grant->sg_procdesc_tag;
	parent = grant->sg_parent;
	free(grant, M_SIX_HANDLE);
	mac_six_procdesc_grant_drop(procdesc_grant);
	mac_six_procdesc_tag_drop(procdesc_tag);
	if (parent != NULL)
		six_grant_drop(parent);
	six_authority_drop(authority);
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
	six_grant_hold(parent);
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
 * runs, because the only caller is the MTS pager's pgo_alloc (vm/six_mts_pager.c),
 * which binds the domain once in the mmap/exec context of the mapping process.
 * It is never called on the fault path, where PROC_LOCK cannot be taken under
 * the vm_object write lock (the exact reason the pager binds at alloc time and
 * never resolves a domain per fault).  The returned reference must be released
 * with six_domain_drop().
 */
struct six_domain *
six_handle_domain_borrow(struct proc *p, uint64_t *generationp)
{
	struct six_handle_table *table;
	struct six_domain *domain;

	if (SV_PROC_ABI(p) != SV_ABI_SIX)
		return (NULL);
	PROC_LOCK(p);
	table = p->p_six_handles;
	if (table == NULL || table->sht_domain_control == NULL) {
		PROC_UNLOCK(p);
		return (NULL);
	}
	domain = table->sht_domain_control;
	six_domain_hold(domain);
	if (generationp != NULL)
		*generationp = table->sht_domain_generation;
	PROC_UNLOCK(p);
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
six_handle_install_locked(struct six_handle_table *table,
    struct six_grant *grant, uint64_t rights, struct six_handle *handle)
{
	struct six_handle_entry *entry;
	uint32_t procdesc_rights;
	uint32_t slot;
	int error;

	mtx_assert(&table->sht_lock, MA_OWNED);
	for (slot = 0; slot < SIX_HANDLE_SLOT_COUNT; slot++) {
		entry = &table->sht_entries[slot];
		if (entry->she_grant == NULL && entry->she_generation != 0)
			break;
	}
	if (slot == SIX_HANDLE_SLOT_COUNT)
		return (EMFILE);
	if (grant->sg_procdesc_tag != NULL &&
	    !grant->sg_procdesc_registered) {
		KASSERT(!grant->sg_procdesc_registered,
		    ("installing registered SIX procdesc grant"));
		KASSERT(grant->sg_parent != NULL,
		    ("installing unbound root SIX procdesc grant"));
		procdesc_rights = six_task_procdesc_rights(rights);
		error = mac_six_procdesc_grant_alloc(grant->sg_procdesc_tag,
		    grant->sg_parent->sg_procdesc_grant, procdesc_rights,
		    &grant->sg_procdesc_grant);
		if (error != 0)
			return (error);
		grant->sg_procdesc_registered = true;
	} else if (grant->sg_procdesc_tag != NULL) {
		KASSERT(grant->sg_procdesc_root && grant->sg_parent == NULL,
		    ("installing pre-bound non-root SIX procdesc grant"));
		if (!six_grant_lineage_live(grant))
			return (ECANCELED);
	}
	entry->she_grant = grant;
	entry->she_rights = rights;
	handle->sh_table = table->sht_id;
	handle->sh_slot = slot;
	handle->sh_generation = entry->she_generation;
	return (0);
}

static int
six_handle_install_object(struct six_handle_table *table,
    struct six_object *object, uint64_t rights, struct six_handle *handle)
{
	struct six_grant *grant;
	int error;

	six_object_hold(object);
	grant = six_grant_alloc_root(object, rights);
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
	uint64_t rights;
	bool close_authorized;
	bool drain_procdesc;
	int error;

	error = six_handle_pin(table, handle, &grant);
	if (error != 0)
		return (error);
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
			mac_six_procdesc_grant_unregister_begin(
			    grant->sg_procdesc_grant, close_authorized);
			grant->sg_procdesc_registered = false;
			drain_procdesc = true;
		}
		entry_grant = entry->she_grant;
		entry->she_grant = NULL;
		entry->she_rights = 0;
		entry->she_generation++;
	} else {
		entry_grant = NULL;
	}
	mtx_unlock(&table->sht_lock);
	sx_xunlock(&authority->sa_lock);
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
six_handle_consume(struct six_handle_table *table,
    const struct six_handle *handle,
    uint64_t required, uint32_t type, struct six_consumed_handle *consumed)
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
	if (error != 0) {
		six_grant_drop(grant);
		return (error);
	}
	SIX_HANDLE_TEST_PAUSE(table, SIX_HANDLE_TEST_CONSUME_PINNED);
	authority = grant->sg_authority;
	sx_slock(&authority->sa_lock);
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

static void
six_handle_unlock(struct six_consumed_handle *consumed)
{

	KASSERT(consumed->sch_authority != NULL,
	    ("SIX consumed handle is not locked"));
	sx_sunlock(&consumed->sch_authority->sa_lock);
	consumed->sch_authority = NULL;
	mac_six_effect_guard_exit(&consumed->sch_effect_guard);
}

static void
six_handle_release(struct six_consumed_handle *consumed)
{

	if (consumed->sch_authority != NULL)
		sx_sunlock(&consumed->sch_authority->sa_lock);
	mac_six_effect_guard_exit(&consumed->sch_effect_guard);
	six_grant_drop(consumed->sch_grant);
}

static void
six_handle_table_drop(struct six_handle_table *table)
{
	struct six_authority *authority;
	struct six_grant *grant;
	uint64_t rights;
	bool close_authorized;
	uint32_t slot;

	if (!refcount_release(&table->sht_refs))
		return;
	for (slot = 0; slot < SIX_HANDLE_SLOT_COUNT; slot++) {
		grant = table->sht_entries[slot].she_grant;
		if (grant != NULL) {
			authority = grant->sg_authority;
			sx_xlock(&authority->sa_lock);
			rights = table->sht_entries[slot].she_rights &
			    grant->sg_rights &
			    six_object_rights(authority->sa_object);
			close_authorized = six_grant_lineage_live(grant) &&
			    six_rights_subset(SIX_RIGHT_REVOKE, rights);
			if (grant->sg_procdesc_registered) {
				mac_six_procdesc_grant_unregister_begin(
				    grant->sg_procdesc_grant,
				    close_authorized);
				grant->sg_procdesc_registered = false;
			}
			sx_xunlock(&authority->sa_lock);
			mac_six_procdesc_grant_drain(
			    grant->sg_procdesc_grant);
			six_grant_drop(grant);
		}
	}
	if (table->sht_image_object != NULL)
		six_object_drop(table->sht_image_object);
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
	free(table, M_SIX_HANDLE);
}

static void
six_handle_table_destroy(struct proc *p)
{
	struct six_handle_table *table;

	PROC_LOCK(p);
	table = p->p_six_handles;
	p->p_six_handles = NULL;
	PROC_UNLOCK(p);
	if (table != NULL)
		six_handle_table_drop(table);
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
	transition->stt_magic = 0;
	free(transition, M_SIX_HANDLE);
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

int
six_handle_exec_activate(struct image_params *imgp,
    const struct sysentvec *sv, bool has_interp)
{
	struct six_object *ticket;
	struct six_task_transition *transition;
	uint32_t personality;
	int error;

	if (imgp->args->exec_data_free != six_task_transition_free) {
		if (mac_six_cred_managed(curthread->td_ucred))
			return (EAUTH);
		return (0);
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
	    transition->stt_previous == NULL || ticket == NULL ||
	    ticket->so_type != SIX_OBJECT_COMPAT_TICKET ||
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
	struct six_task_transition *transition;
	uint32_t personality;

	if (imgp->args->exec_data_free != six_task_transition_free) {
		if (mac_six_cred_managed(curthread->td_ucred))
			return (EAUTH);
		return (0);
	}
	transition = imgp->args->exec_data;
	if (!six_task_transition_valid(transition) ||
	    !transition->stt_activated || imgp->interpreted || sv == NULL)
		return (EAUTH);
	if (transition->stt_kind == SIX_TASK_TRANSITION_COMPAT) {
		personality = six_compat_personality(sv);
		if (personality == 0 ||
		    personality != transition->stt_personality)
			return (EPROTONOSUPPORT);
	} else if ((sv->sv_flags & SV_ABI_MASK) != SV_ABI_SIX)
		return (EAUTH);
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
	    mac_veriexec_get_fingerprint_status(imgp->vp) != FINGERPRINT_VALID)
		return (EAUTH);
	error = mac_veriexec_metadata_get_file_flags(imgp->attr->va_fsid,
	    imgp->attr->va_fileid, imgp->attr->va_gen, &flags, 0);
	if (error != 0)
		return (error);
	if ((flags & VERIEXEC_SIX_LAUNCH_ROOT) == 0)
		return (EAUTH);
#ifdef SIX_TPM
	/*
	 * Measured-boot verifier: the kernel must extend PCR 11 with the
	 * achieved launch state and then unseal the SIX secret under a
	 * policy bound to PCR 7, 8, 9, 11.  If the TPM refuses to release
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
	    ticket->so_type != SIX_OBJECT_COMPAT_TICKET ||
	    ticket->so_ticket_image == NULL))
		return (EACCES);
	table = six_handle_table_alloc();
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
	if (compatibility) {
		table->sht_image_object = ticket->so_ticket_image;
		six_object_hold(table->sht_image_object);
	} else {
		table->sht_image_object = six_image_alloc(imgp->vp);
	}
	if (transition->stt_kind == SIX_TASK_TRANSITION_BOOTSTRAP) {
		domain_generation = table->sht_domain_generation;
		table->sht_principal_object =
		    six_identity_alloc(SIX_OBJECT_PRINCIPAL, 1);
		table->sht_domain_object = six_identity_alloc(SIX_OBJECT_DOMAIN,
		    domain_generation);
		table->sht_power_object = six_power_alloc();
		table->sht_authority_ceiling = SIX_RIGHT_TASK_REPLACE |
		    SIX_RIGHT_TASK_CLONE | SIX_RIGHT_COMPAT_LAUNCH;
		error = six_handle_domain_bootstrap(table);
		if (error != 0) {
			six_handle_table_drop(table);
			return (error);
		}
	} else {
		mac_six_grant_set_drop(table->sht_grant_set);
		table->sht_grant_set =
		    transition->stt_previous->sht_grant_set;
		mac_six_grant_set_hold(table->sht_grant_set);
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
		table->sht_domain_control =
		    transition->stt_previous->sht_domain_control;
		if (table->sht_domain_control == NULL) {
			six_handle_table_drop(table);
			return (ESTALE);
		}
		six_domain_hold(table->sht_domain_control);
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
	if (table->sht_sxi_launch)
		table->sht_confinement_flags |= MAC_SIX_CONTEXT_LAUNCH_SXI;
	image_rights = compatibility ? SIX_RIGHT_QUERY :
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
		error = mac_six_cred_bind_guarded(transition->stt_shadow_cred,
		    table->sht_grant_set, bind_principal_id,
		    table->sht_domain_object->so_id,
		    table->sht_domain_generation,
		    table->sht_policy_epoch, table->sht_personality,
		    table->sht_confinement_flags,
		    &transition->stt_effect_guard);
	else if (error == 0 && bind_context)
		error = mac_six_cred_bind(transition->stt_shadow_cred,
		    table->sht_grant_set, bind_principal_id,
		    table->sht_domain_object->so_id,
		    table->sht_domain_generation,
		    table->sht_policy_epoch, table->sht_personality,
		    table->sht_confinement_flags);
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
		if (transition->stt_kind == SIX_TASK_TRANSITION_REPLACE)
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

	if (imgp->args->exec_data_free != six_task_transition_free)
		return (0);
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
	struct six_grant *grant;
	int error;

	if (rights == 0 || !six_rights_subset(rights, SIX_RIGHTS_EVENT_ALL))
		return (EINVAL);
	error = mac_six_effect_guard_enter(table->sht_grant_set,
	    table->sht_domain_generation, table->sht_policy_epoch,
	    &effect_guard);
	if (error != 0)
		return (error);
	object = six_event_alloc(initial);
	grant = six_grant_alloc_root(object, rights);
	mtx_lock(&table->sht_lock);
	error = six_handle_install_locked(table, grant, rights, handle);
	mtx_unlock(&table->sht_lock);
	if (error != 0)
		six_grant_drop(grant);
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
	struct six_grant *grant;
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
		object = six_seal_alloc(vp, &va, file_info, table,
		    consumed.sch_grant);
	else
		object = NULL;
	if (locked)
		VOP_UNLOCK(vp);
	if (error == 0) {
		grant = six_grant_alloc_root(object, SIX_RIGHTS_SEAL_ALL);
		mtx_lock(&table->sht_lock);
		error = six_handle_install_locked(table, grant,
		    SIX_RIGHTS_SEAL_ALL, seal);
		mtx_unlock(&table->sht_lock);
		if (error != 0)
			six_grant_drop(grant);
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
six_seal_consume_value(struct thread *td, struct six_handle_table *table,
    const struct six_handle *seal, struct six_seal_info *info,
    struct six_seal_consumption *consumption)
{
	struct mac_veriexec_file_info *file_info;
	struct six_object *object;
	struct vattr va;
	struct vnode *vp;
	int error;

	memset(consumption, 0, sizeof(*consumption));
	error = six_handle_consume(table, seal, SIX_RIGHT_SEAL_CONSUME,
	    SIX_OBJECT_SEAL, &consumption->ssc_seal);
	if (error != 0)
		return (error);
	object = consumption->ssc_seal.sch_object;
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
	vp = object->so_image_vp;
	error = vn_lock(vp, LK_SHARED | LK_RETRY);
	if (error != 0)
		goto out;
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
	uint64_t rights;
	int error;

	error = six_handle_pin(parent, handle, &parent_grant);
	if (error != 0)
		return (error);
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

	if (parent->sht_domain_control == NULL)
		return (EAUTH);
	child = six_handle_table_alloc();
	mac_six_grant_set_drop(child->sht_grant_set);
	child->sht_grant_set = parent->sht_grant_set;
	mac_six_grant_set_hold(child->sht_grant_set);
	child->sht_domain_control = parent->sht_domain_control;
	six_domain_hold(child->sht_domain_control);
	child->sht_task_generation = 1;
	child->sht_authority_ceiling = SIX_RIGHT_TASK_REPLACE;
	child->sht_supervised_task = true;
	memcpy(child->sht_context, desc->stc_context,
	    sizeof(child->sht_context));

	mtx_lock(&parent->sht_lock);
	child->sht_flags = parent->sht_flags;
	child->sht_domain_generation = parent->sht_domain_generation;
	child->sht_policy_epoch = parent->sht_policy_epoch;
	child->sht_confinement_flags = parent->sht_confinement_flags;
	child->sht_personality = parent->sht_personality;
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
	uint64_t rights;
	uint32_t new_procdesc_rights;
	bool drain_procdesc;
	int error;

	if (!six_rights_subset(requested,
	    SIX_RIGHTS_EVENT_ALL | SIX_RIGHTS_IMAGE_ALL |
	    SIX_RIGHTS_TASK_ALL | SIX_RIGHTS_POWER_ALL |
	    SIX_RIGHTS_SEAL_ALL |
	    SIX_RIGHTS_COMPAT_TICKET_ALL))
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
				SIX_HANDLE_TEST_PAUSE(table,
				    SIX_HANDLE_TEST_RESTRICT_COMMIT);
			}
		}
	}
	mtx_unlock(&table->sht_lock);
	sx_xunlock(&authority->sa_lock);
	if (drain_procdesc)
		mac_six_procdesc_grant_drain(grant->sg_procdesc_grant);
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
	uint64_t rights;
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
	authority = grant->sg_authority;
	drain_procdesc_grant = false;
	drain_procdesc_tag = false;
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
		else {
			grant->sg_revoked = true;
			grant->sg_generation++;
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
			SIX_HANDLE_TEST_PAUSE(table,
			    SIX_HANDLE_TEST_REVOKE_COMMIT);
		}
	}
	mtx_unlock(&table->sht_lock);
	sx_xunlock(&authority->sa_lock);
	if (drain_procdesc_tag)
		mac_six_procdesc_tag_revoke_drain(grant->sg_procdesc_tag);
	else if (drain_procdesc_grant)
		mac_six_procdesc_grant_drain(grant->sg_procdesc_grant);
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

int
sys_six_task_clone(struct thread *td, struct six_task_clone_args *uap)
{
	struct mac_six_effect_guard effect_guard;
	struct six_domain_effect domain_effect;
	struct six_handle_table *child_table, *parent_table;
	struct six_task_clone_desc desc;
	struct six_handle task_handle;
	struct six_object *task_object;
	struct six_grant *task_grant;
	struct fork_req fr;
	struct proc *child;
	struct file *task_file;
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

	task_object = six_task_alloc();
	six_object_hold(task_object);
	/*
	 * The task object holds a second reference to the child charge so
	 * that the budget slot is returned only once the process descriptor
	 * is gone, that is after the child is reaped and its address space
	 * is freed.
	 */
	task_object->so_task_charge = child_table->sht_domain_charge;
	six_domain_charge_ref(task_object->so_task_charge);
	task_grant = six_grant_alloc_root(task_object, SIX_RIGHTS_TASK_ALL);
	memset(&fr, 0, sizeof(fr));
	task_file = NULL;
	fr.fr_flags = RFCFDG | RFPROC | RFSTOPPED | RFPROCDESC;
	fr.fr_procp = &child;
	fr.fr_pd_fp = &task_file;
	error = fork1(td, &fr);
	if (error != 0)
		goto out_grant;
	KASSERT(task_file != NULL && task_file->f_type == DTYPE_PROCDESC,
	    ("SIX task clone lost direct procdesc"));
	mtx_lock(&task_object->so_lock);
	task_object->so_task_file = task_file;
	mtx_unlock(&task_object->so_lock);

	sx_xlock(&task_grant->sg_authority->sa_lock);
	PROC_LOCK(child);
	KASSERT(child->p_six_handles == NULL,
	    ("forked SIX task already has handles"));
	KASSERT(child->p_procdesc != NULL && child_table->sht_supervised_task,
	    ("forked SIX task lost managed supervision"));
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

	error = copyout(&task_handle, uap->task, sizeof(task_handle));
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
	six_domain_effect_exit(&domain_effect);
	mac_six_effect_guard_exit(&effect_guard);
	six_handle_table_drop(parent_table);
	return (0);

out_child:
	six_task_abort(child);
	(void)six_handle_close_value(parent_table, &task_handle);
	six_grant_drop(task_grant);
	six_object_drop(task_object);
	goto out_parent;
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
out_parent:
	six_domain_effect_exit(&domain_effect);
	mac_six_effect_guard_exit(&effect_guard);
	six_handle_table_drop(parent_table);
	return (error);
}

int
sys_six_task_wait(struct thread *td, struct six_task_wait_args *uap)
{
	struct six_consumed_handle consumed, wakeup;
	struct six_handle_table *table;
	struct six_task_wait_info info;
	struct six_handle task;
	struct file *task_file;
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
	mtx_lock(&consumed.sch_object->so_lock);
	if (consumed.sch_object->so_task_reaped ||
	    consumed.sch_object->so_task_file == NULL)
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
		goto out_consumed;

	/* Recheck authority before consuming the wakeup result. */
	six_handle_unlock(&consumed);
	wakeup_active = false;
	status = 0;
	error = kern_pdwait_file(td, task_file, &status, WEXITED | WNOWAIT,
	    NULL, NULL, consumed.sch_grant->sg_procdesc_grant);
	if (error == 0) {
		error = six_handle_consume(table, &task, SIX_RIGHT_TASK_WAIT,
		    SIX_OBJECT_TASK, &wakeup);
		if (error == 0) {
			wakeup_active = true;
			if (wakeup.sch_object != consumed.sch_object)
				error = ESTALE;
		}
	}
	if (error == 0) {
		KASSERT(wakeup_active && wakeup.sch_effect_guard.meg_active,
		    ("SIX task reap lost its effect guard"));
		sx_assert(&wakeup.sch_authority->sa_lock, SA_SLOCKED);
		error = kern_pdwait_file(td, task_file, &status, WEXITED, NULL,
		    NULL, wakeup.sch_grant->sg_procdesc_grant);
	}
	mtx_lock(&consumed.sch_object->so_lock);
	consumed.sch_object->so_task_waiting = false;
	if (error == 0) {
		KASSERT(consumed.sch_object->so_task_file == task_file,
		    ("SIX task process descriptor changed during wait"));
		consumed.sch_object->so_task_file = NULL;
		consumed.sch_object->so_task_reaped = true;
#ifdef SIX_DEVELOPMENT_NATIVE
		printf("SIX_S0_WAIT_GUARD_OK observation=nonreaping "
		    "reap=guarded\n");
#endif
	}
	mtx_unlock(&consumed.sch_object->so_lock);
	if (wakeup_active)
		six_handle_release(&wakeup);
	if (error != 0)
		goto out_consumed;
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
	int error;

	if (uap->size != sizeof(desc))
		return (EINVAL);
	error = copyin(uap->desc, &desc, sizeof(desc));
	if (error != 0)
		return (error);
	if (desc.str_size != sizeof(desc) ||
	    (desc.str_flags & ~SIX_TASK_REPLACE_FLAG_SXI_LAUNCH) != 0 ||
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
	if (error != 0)
		goto out_table;
	vp = consumed.sch_object->so_image_vp;
	vrefact(vp);

	transition = malloc(sizeof(*transition), M_SIX_HANDLE,
	    M_WAITOK | M_ZERO);
	transition->stt_magic = SIX_TASK_TRANSITION_MAGIC;
	transition->stt_kind = SIX_TASK_TRANSITION_REPLACE;
	transition->stt_kernel_launch_root =
	    table->sht_kernel_launch_root;
	transition->stt_sxi_launch =
	    (desc.str_flags & SIX_TASK_REPLACE_FLAG_SXI_LAUNCH) != 0;
	transition->stt_generation = generation + 1;
	transition->stt_previous = table;
	transition->stt_effect_grant = consumed.sch_grant;
	transition->stt_effect_authority = consumed.sch_authority;
	transition->stt_effect_guard = consumed.sch_effect_guard;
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
		error = exec_args_add_arg(&args, "six-task", UIO_SYSSPACE);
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
	error = mac_veriexec_metadata_fetch_fingerprint_status(vp, attr, td, 0);
	if (error != 0 ||
	    mac_veriexec_get_fingerprint_status(vp) != FINGERPRINT_VALID)
		return (error != 0 ? error : EAUTH);
	error = mac_veriexec_metadata_get_file_flags(attr->va_fsid,
	    attr->va_fileid, attr->va_gen, &flags, 0);
	if (error != 0)
		return (error);
	if ((flags & VERIEXEC_SIX_COMPAT_IMAGE) == 0)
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
	struct six_grant *grant;
	struct nameidata nd;
	struct vattr attr;
	int error;

	if (uap->size != sizeof(image))
		return (EINVAL);
	error = six_handle_table_get(td->td_proc, &table);
	if (error != 0)
		return (error);
	memset(&effect_guard, 0, sizeof(effect_guard));
	error = six_compat_issuer_check(table);
	if (error != 0)
		goto out_table;
	error = mac_six_effect_guard_enter(table->sht_grant_set,
	    table->sht_domain_generation, table->sht_policy_epoch,
	    &effect_guard);
	if (error != 0)
		goto out_table;
	NDINIT(&nd, LOOKUP, FOLLOW | LOCKLEAF | AUDITVNODE1, UIO_USERSPACE,
	    uap->path);
	error = namei(&nd);
	if (error != 0)
		goto out_guard;
	NDFREE_PNBUF(&nd);
	error = six_compat_image_policy_check(td, nd.ni_vp, &attr, false);
	if (error != 0)
		goto out_vnode;
	object = six_image_alloc(nd.ni_vp);
	grant = six_grant_alloc_root(object, SIX_RIGHTS_COMPAT_IMAGE);
	mtx_lock(&table->sht_lock);
	error = six_handle_install_locked(table, grant,
	    SIX_RIGHTS_COMPAT_IMAGE, &image);
	mtx_unlock(&table->sht_lock);
	if (error != 0)
		six_grant_drop(grant);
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
	struct six_grant *grant;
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
	object = six_compat_ticket_alloc(table, consumed.sch_object, &desc);
	grant = six_grant_alloc_root(object, SIX_RIGHTS_COMPAT_TICKET_ALL);
	mtx_lock(&table->sht_lock);
	error = six_handle_install_locked(table, grant,
	    SIX_RIGHTS_COMPAT_TICKET_ALL, &ticket);
	mtx_unlock(&table->sht_lock);
	if (error != 0)
		six_grant_drop(grant);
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
six_compat_ticket_validate_and_mark(struct six_handle_table *table,
    struct six_object *ticket)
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
		ticket->so_ticket_consumed = true;
		error = 0;
	}
	mtx_unlock(&ticket->so_lock);
	return (error);
}

static int
six_compat_ticket_consume(struct six_handle_table *table,
    struct six_consumed_handle *consumed,
    struct six_task_transition **transitionp, struct vnode **vpp)
{
	struct six_task_transition *transition;
	struct six_object *ticket;
	uint64_t generation;
	int error;

	ticket = consumed->sch_object;
	mtx_lock(&table->sht_lock);
	generation = table->sht_task_generation;
	mtx_unlock(&table->sht_lock);
	error = six_compat_ticket_validate_and_mark(table, ticket);
	if (error != 0)
		return (error);

	transition = malloc(sizeof(*transition), M_SIX_HANDLE,
	    M_WAITOK | M_ZERO);
	transition->stt_magic = SIX_TASK_TRANSITION_MAGIC;
	transition->stt_kind = SIX_TASK_TRANSITION_COMPAT;
	transition->stt_generation = generation + 1;
	transition->stt_previous = table;
	transition->stt_effect_grant = consumed->sch_grant;
	transition->stt_effect_authority = consumed->sch_authority;
	transition->stt_effect_guard = consumed->sch_effect_guard;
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
 * allowlist) and 0x8912 is SIOCGIFCONF (network configuration, denied).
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
	    SIX_RIGHTS_COMPAT_TICKET_ALL))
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
six_handle_test_close_reuse(void)
{
	struct six_handle_test_gate gate;
	struct six_handle_test_work signal;
	struct six_handle_table *table;
	struct six_handle replacement, root;
	int error, stop_error;

	table = six_handle_table_alloc();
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

	table = six_handle_table_alloc();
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

	table = six_handle_table_alloc();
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

	table = six_handle_table_alloc();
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

	table = six_handle_table_alloc();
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

	table = six_handle_table_alloc();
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

	table = six_handle_table_alloc();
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

	error = six_handle_domain_control_tests();
	if (error == 0) {
		printf("SIX_S2_DOMAIN_KERNEL_OK charge=1 budget=1 stale=1 "
		    "unauthorized=3 transfer=1 exit_release=1\n");
		atomic_store_rel_int(&six_domain_control_status, 1);
	} else {
		printf("SIX_S2_DOMAIN_KERNEL_FAIL error=%d\n", error);
		atomic_store_rel_int(&six_domain_control_status, 2);
	}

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
