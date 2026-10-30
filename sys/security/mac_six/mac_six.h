/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _SECURITY_MAC_SIX_MAC_SIX_H_
#define	_SECURITY_MAC_SIX_MAC_SIX_H_

#include <sys/types.h>

#define	MAC_SIX_CONTEXT_MANAGED		0x00000001
#define	MAC_SIX_CONTEXT_NATIVE		0x00000002
#define	MAC_SIX_CONTEXT_LAUNCH_ROOT	0x00000004
#define	MAC_SIX_CONTEXT_COMPAT		0x00000008
#define	MAC_SIX_CONTEXT_LAUNCH_SXI	0x00000010
#define	MAC_SIX_CONTEXT_DEVELOPER	0x00000020
#define	MAC_SIX_CONTEXT_SYSTEM		0x00000040
#define	MAC_SIX_CONTEXT_FLAGS_ALL	(MAC_SIX_CONTEXT_MANAGED | \
					 MAC_SIX_CONTEXT_NATIVE | \
					 MAC_SIX_CONTEXT_LAUNCH_ROOT | \
					 MAC_SIX_CONTEXT_COMPAT | \
					 MAC_SIX_CONTEXT_LAUNCH_SXI | \
					 MAC_SIX_CONTEXT_DEVELOPER | \
					 MAC_SIX_CONTEXT_SYSTEM)

#define	MAC_SIX_PROCDESC_OBSERVE	0x00000001
#define	MAC_SIX_PROCDESC_CONTROL	0x00000002
#define	MAC_SIX_PROCDESC_RIGHTS_ALL	(MAC_SIX_PROCDESC_OBSERVE | \
					 MAC_SIX_PROCDESC_CONTROL)

#define	MAC_SIX_RESOURCE_READ		UINT64_C(0x0001)
#define	MAC_SIX_RESOURCE_WRITE		UINT64_C(0x0002)
#define	MAC_SIX_RESOURCE_POLL		UINT64_C(0x0004)
#define	MAC_SIX_RESOURCE_STAT		UINT64_C(0x0008)
#define	MAC_SIX_RESOURCE_CONTROL	UINT64_C(0x0010)
#define	MAC_SIX_RESOURCE_ACCEPT	UINT64_C(0x0020)
#define	MAC_SIX_RESOURCE_DELIVER	UINT64_C(0x0040)
#define	MAC_SIX_RESOURCE_MAP		UINT64_C(0x0080)
#define	MAC_SIX_RESOURCE_MUTATE	UINT64_C(0x0100)
#define	MAC_SIX_RESOURCE_RIGHTS_ALL	UINT64_C(0x01ff)

enum mac_six_grant_set_state {
	MAC_SIX_GRANT_SET_ACTIVE = 1,
	MAC_SIX_GRANT_SET_REVOKING,
	MAC_SIX_GRANT_SET_DEAD,
};

struct six_grant_set;
struct six_domain;
struct six_resource_guard;
struct mac_six_procdesc_grant;
struct mac_six_procdesc_tag;
struct six_resource_key;
struct six_resource_tag;
struct label;
struct shmfd;
struct thread;
struct ucred;
struct vnode;

struct mac_six_subject_token {
	uint64_t	mst_principal_id;
	uint64_t	mst_domain_id;
	uint64_t	mst_domain_generation;
	uint64_t	mst_policy_epoch;
	uint32_t	mst_personality;
	uint32_t	mst_confinement_flags;
};

struct mac_six_effect_guard {
	struct six_grant_set *meg_grant_set;
	bool		meg_active;
};

struct mac_six_procdesc_guard {
	struct mac_six_procdesc_grant *mpg_grant;
	struct mac_six_procdesc_tag *mpg_tag;
	struct mac_six_effect_guard mpg_domain_guard;
	bool		mpg_active;
	bool		mpg_close;
};

uint64_t mac_six_random_cookie(void);

struct six_grant_set *mac_six_grant_set_alloc(uint64_t, uint64_t);
/* The supervisor funds the set independently of the target domain lifetime. */
int	mac_six_grant_set_alloc_owned(struct six_domain *, uint64_t, uint64_t,
	    uint64_t, struct six_grant_set **);
void	mac_six_grant_set_hold(struct six_grant_set *);
void	mac_six_grant_set_drop(struct six_grant_set *);
uint64_t mac_six_grant_set_domain_generation(struct six_grant_set *);
uint64_t mac_six_grant_set_policy_epoch(struct six_grant_set *);
int	mac_six_grant_set_epoch_check(struct six_grant_set *, uint64_t);
/* Prepare runs with admissions closed, before backing release, without locks. */
int	mac_six_grant_set_advance_epoch(struct six_grant_set *, uint64_t,
	    int (*)(void *), void *);
/* Close admissions without waiting on a caller-owned effect guard. */
void	mac_six_grant_set_quarantine(struct six_grant_set *);
/* Drain admissions without releasing resource backing. */
int	mac_six_grant_set_retire(struct six_grant_set *);
int	mac_six_grant_set_revoke(struct six_grant_set *);
void	mac_six_grant_set_snapshot(struct six_grant_set *,
	    enum mac_six_grant_set_state *, u_int *);
bool	mac_six_grant_set_subject_retired(struct six_grant_set *, uint64_t,
    uint64_t);

#ifdef SIX_DEVELOPMENT_NATIVE
/*
 * mac_six_cred_bind() holds a guard until context publication completes.
 * mac_six_cred_bind_guarded() requires a caller-owned guard that remains
 * active until the function returns.
 */
int	mac_six_cred_bind(struct ucred *, struct six_grant_set *, uint64_t,
	    uint64_t, uint64_t, uint64_t, uint32_t, uint32_t);
int	mac_six_cred_bind_guarded(struct ucred *, struct six_grant_set *,
	    uint64_t, uint64_t, uint64_t, uint64_t, uint32_t, uint32_t,
	    const struct mac_six_effect_guard *);
#endif
/* A NULL guard acquires a local guard; a caller-owned guard is not retired. */
int	mac_six_cred_bind_domain(struct ucred *, struct six_domain *, uint64_t,
	    uint64_t, uint64_t, uint32_t, uint32_t,
	    const struct mac_six_effect_guard *);
int	mac_six_cred_domain(const struct ucred *, struct six_domain **);
int	mac_six_cred_match(const struct ucred *, struct six_grant_set *,
	    uint64_t, uint64_t, uint64_t, uint64_t, uint32_t, uint32_t);
int	mac_six_cred_verify(const struct ucred *, struct six_grant_set *,
	    uint64_t, uint64_t, uint64_t, uint64_t, uint32_t, uint32_t);
bool	mac_six_cred_is_managed(const struct ucred *);
int	mac_six_subject_token(const struct ucred *,
	    struct mac_six_subject_token *);
int	mac_six_subject_acquire(const struct ucred *,
	    struct mac_six_subject_token *, struct six_grant_set **);
bool	mac_six_cred_managed(const struct ucred *);
bool	mac_six_cred_developer(const struct ucred *);
/* The caller publishes the private launch-root clone only in a stopped child. */
bool	mac_six_cred_system(const struct ucred *);
int	mac_six_developer_bind(struct ucred *, const struct ucred *,
	    struct six_domain *, uint64_t, uint32_t, uid_t, gid_t, bool);
int	mac_six_developer_domain(const struct ucred *, struct six_domain **);
int	mac_six_developer_exec(const struct ucred *, uint32_t, bool);
int	mac_six_process_check(const struct ucred *, const struct ucred *);

/* Preparation holds a tag without publishing it; the vnode stays exclusive. */
int	mac_six_vnode_resource_prepare(struct vnode *,
	    const struct six_resource_key *, struct six_domain *, uint64_t,
	    struct six_resource_tag **);
int	mac_six_vnode_resource_acquire(struct vnode *,
	    const struct six_resource_key *, struct six_domain *, uint64_t,
	    struct six_resource_tag **);
int	mac_six_vnode_resource_persist(struct vnode *, struct six_resource_tag *);
int	mac_six_vnode_bind_ipc(struct vnode *, struct six_resource_tag *);
int	mac_six_vnode_resource_hold(struct vnode *, uint32_t,
	    struct six_resource_tag **);
int	mac_six_resource_label_grant(struct label *, const struct ucred *,
	    const struct ucred *, uint64_t);
int	mac_six_resource_label_import(struct label *, const struct ucred *,
	    uint32_t);
void	mac_six_resource_label_revoke(struct label *);

int	mac_six_effect_guard_enter(struct six_grant_set *, uint64_t,
	    uint64_t, struct mac_six_effect_guard *);
void	mac_six_effect_guard_exit(struct mac_six_effect_guard *);
int	mac_six_vnode_mapping_enter(const struct ucred *, struct vnode *,
	    int, int, struct six_resource_guard *);
int	mac_six_device_ioctl_enter(const struct ucred *, struct vnode *, u_long,
	    struct six_resource_guard *);
int	mac_six_posixshm_mapping_enter(const struct ucred *, struct shmfd *,
	    int, int, struct six_resource_guard *);

int	mac_six_procdesc_tag_alloc(const struct ucred *,
	    struct six_domain *, uint64_t,
	    struct mac_six_procdesc_tag **);
void	mac_six_procdesc_tag_hold(struct mac_six_procdesc_tag *);
void	mac_six_procdesc_tag_drop(struct mac_six_procdesc_tag *);
int	mac_six_procdesc_grant_alloc(struct mac_six_procdesc_tag *,
	    struct mac_six_procdesc_grant *, uint32_t,
	    struct six_domain *, uint64_t,
	    struct mac_six_procdesc_grant **);
void	mac_six_procdesc_grant_drop(struct mac_six_procdesc_grant *);
int	mac_six_procdesc_grant_update_begin(
	    struct mac_six_procdesc_grant *, uint32_t);
void	mac_six_procdesc_grant_unregister_begin(
	    struct mac_six_procdesc_grant *, bool);
void	mac_six_procdesc_grant_revoke_begin(
	    struct mac_six_procdesc_grant *);
void	mac_six_procdesc_grant_drain(struct mac_six_procdesc_grant *);
void	mac_six_procdesc_tag_revoke_begin(struct mac_six_procdesc_tag *);
void	mac_six_procdesc_tag_revoke_drain(struct mac_six_procdesc_tag *);
int	mac_six_procdesc_close_arm(struct mac_six_procdesc_tag *,
	    struct thread *);
int	mac_six_procdesc_close_arm_native(struct mac_six_procdesc_tag *,
	    struct thread *);
void	mac_six_procdesc_close_disarm(struct mac_six_procdesc_tag *,
	    struct thread *);
int	mac_six_procdesc_guard_enter(struct mac_six_procdesc_tag *,
	    struct mac_six_procdesc_grant *, const struct ucred *, uint32_t,
	    struct mac_six_procdesc_guard *);
int	mac_six_procdesc_capability_enter(struct mac_six_procdesc_tag *,
	    struct mac_six_procdesc_grant *, const struct ucred *, uint32_t,
	    struct mac_six_procdesc_guard *);
int	mac_six_procdesc_close_guard_enter(struct mac_six_procdesc_tag *,
	    struct thread *, const struct ucred *,
	    struct mac_six_procdesc_guard *);
int	mac_six_procdesc_close_guard_enter_mode(
	    struct mac_six_procdesc_tag *, struct thread *,
	    const struct ucred *, bool *, struct mac_six_procdesc_guard *);
int	mac_six_procdesc_tag_live(struct mac_six_procdesc_tag *);
void	mac_six_procdesc_guard_exit(struct mac_six_procdesc_guard *);

#ifdef SIX_DEVELOPMENT_NATIVE
int	mac_six_cred_clear_private(struct ucred *);
#endif

#endif /* !_SECURITY_MAC_SIX_MAC_SIX_H_ */
