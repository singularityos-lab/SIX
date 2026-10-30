/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include "opt_six.h"

#include <sys/param.h>
#include <sys/condvar.h>
#include <sys/conf.h>
#include <sys/domain.h>
#include <sys/errno.h>
#include <sys/extattr.h>
#include <sys/fcntl.h>
#include <sys/imgact.h>
#include <sys/ioccom.h>
#include <sys/kernel.h>
#include <sys/kthread.h>
#include <sys/libkern.h>
#include <sys/lock.h>
#include <sys/mac.h>
#include <sys/malloc.h>
#include <sys/module.h>
#include <sys/mutex.h>
#include <sys/mman.h>
#include <sys/priv.h>
#include <sys/protosw.h>
#include <sys/proc.h>
#include <sys/refcount.h>
#include <sys/resourcevar.h>
#include <sys/shm.h>
#include <sys/socket.h>
#include <sys/socketvar.h>
#include <sys/six_abi.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/ucred.h>
#include <sys/unistd.h>
#include <sys/vnode.h>

#include <netinet/in.h>

#include <machine/atomic.h>

#include <security/mac/mac_framework.h>
#include <security/mac/mac_internal.h>
#include <security/mac/mac_policy.h>
#include <security/mac_six/mac_six.h>
#include <security/mac_six/six_domain.h>
#include <security/mac_six/six_resource.h>
#include <six/six_wait.h>

#ifdef SIX_DEVELOPMENT_NATIVE
#include <vm/vm.h>
#include <vm/pmap.h>
#include <vm/vm_map.h>
#include <vm/vm_extern.h>
#include <vm/vm_param.h>
#endif

struct six_grant_set {
	u_int		mgs_refs;
	struct six_domain_charge *mgs_memory_charge;
	struct mtx	mgs_lock;
	struct cv	mgs_drain;
	uint64_t	mgs_domain_generation;
	uint64_t	mgs_policy_epoch;
	u_int		mgs_active_effects;
	enum mac_six_grant_set_state mgs_state;
	bool		mgs_epoch_retiring;
	bool		mgs_revoke_active;
	bool		mgs_quarantined;
};

struct mac_six_context {
	u_int		msc_refs;
	struct six_grant_set *msc_grant_set;
	struct six_domain *msc_domain;
	struct six_domain_charge *msc_memory_charge;
	uint64_t	msc_principal_id;
	uint64_t	msc_domain_id;
	uint64_t	msc_domain_generation;
	uint64_t	msc_policy_epoch;
	uint32_t	msc_personality;
	uint32_t	msc_confinement_flags;
};

struct mac_six_procdesc_tag {
	u_int		mpt_refs;
	struct mtx	mpt_lock;
	struct cv	mpt_drain;
	struct six_grant_set *mpt_grant_set;
	struct six_domain_charge *mpt_memory_charge;
	struct mac_six_subject_token mpt_target;
	u_int		mpt_active_effects;
	u_int		mpt_grant_refs;
	struct thread	*mpt_close_thread;
	bool		mpt_revoked;
	bool		mpt_close_active;
	bool		mpt_close_control;
	bool		mpt_close_pending;
	bool		mpt_close_native;
};

struct mac_six_procdesc_grant {
	struct mac_six_procdesc_grant *mpg_parent;
	struct mac_six_procdesc_tag *mpg_tag;
	struct six_domain_charge *mpg_memory_charge;
	uint32_t	mpg_rights;
	u_int		mpg_active_effects;
	bool		mpg_registered;
	bool		mpg_revoked;
};

static MALLOC_DEFINE(M_MAC_SIX, "mac_six", "SIX security contexts");
static int mac_six_slot;

#ifdef SIX_DEVELOPMENT_NATIVE
static void mac_six_bind_test_pause(struct six_grant_set *);
#endif

#define	MAC_SIX_SLOT(label)	((struct mac_six_context *)mac_label_get( \
				    (label), mac_six_slot))
#define	MAC_SIX_SLOT_SET(label, context)	mac_label_set((label), \
				    mac_six_slot, (intptr_t)(context))
#define	MAC_SIX_RESOURCE_SLOT(label)	((struct six_resource_tag *)(void *) \
				    MAC_SIX_SLOT(label))

#define	MAC_SIX_RESOURCE_EXTATTR	"six"
#define	MAC_SIX_RESOURCE_LABEL_MAGIC	UINT64_C(0x5349585245533031)
#define	MAC_SIX_RESOURCE_LABEL_VERSION	1

struct mac_six_resource_delegate {
	TAILQ_ENTRY(mac_six_resource_delegate) msd_link;
	struct six_resource_grant *msd_grant;
	struct six_domain_charge *msd_memory_charge;
};

struct mac_six_resource_binding {
	u_int		msb_refs;
	struct mtx	msb_lock;
	TAILQ_HEAD(, mac_six_resource_delegate) msb_delegates;
	struct six_resource_tag *msb_tag;
	struct six_resource_grant *msb_root;
	struct six_domain_charge *msb_memory_charge;
};

#define	MAC_SIX_BINDING_SLOT(label) \
	((struct mac_six_resource_binding *)(void *)MAC_SIX_SLOT(label))

struct mac_six_resource_label {
	uint64_t	msl_magic;
	uint32_t	msl_version;
	uint32_t	msl_size;
	struct six_resource_key msl_key;
	uint64_t	msl_reserved[2];
};

_Static_assert(sizeof(struct mac_six_resource_label) == 64,
    "SIX resource label size changed");

static void
mac_six_resource_binding_hold(struct mac_six_resource_binding *binding)
{

	refcount_acquire(&binding->msb_refs);
}

static void
mac_six_resource_binding_drop(struct mac_six_resource_binding *binding)
{
	struct mac_six_resource_delegate *delegate;
	struct six_domain_charge *memory;

	if (binding == NULL || !refcount_release(&binding->msb_refs))
		return;
	for (;;) {
		mtx_lock(&binding->msb_lock);
		delegate = TAILQ_FIRST(&binding->msb_delegates);
		if (delegate != NULL)
			TAILQ_REMOVE(&binding->msb_delegates, delegate, msd_link);
		mtx_unlock(&binding->msb_lock);
		if (delegate == NULL)
			break;
		six_resource_grant_drop(delegate->msd_grant);
		memory = delegate->msd_memory_charge;
		free(delegate, M_MAC_SIX);
		six_domain_charge_release(memory);
	}
	six_resource_grant_drop(binding->msb_root);
	six_resource_tag_drop(binding->msb_tag);
	mtx_destroy(&binding->msb_lock);
	memory = binding->msb_memory_charge;
	free(binding, M_MAC_SIX);
	six_domain_charge_release(memory);
}

static int
mac_six_resource_binding_alloc(const struct ucred *cred, uint32_t class,
    struct mac_six_resource_binding **bindingp)
{
	struct mac_six_resource_binding *binding;
	struct mac_six_subject_token subject;
	struct six_resource_key key;
	struct six_domain *domain;
	struct six_domain_charge *memory;
	int error;

	*bindingp = NULL;
	if (!mac_six_cred_managed(cred))
		return (0);
	error = mac_six_subject_token(cred, &subject);
	if (error != 0)
		return (error);
	error = mac_six_cred_domain(cred, &domain);
	if (error != 0)
		return (error);
	if (domain == NULL)
		return (EAUTH);
	error = six_domain_charge_try_acquire(domain, SIX_DOMAIN_CHARGE_MEMORY,
	    sizeof(*binding), subject.mst_domain_generation, &memory);
	if (error != 0) {
		six_domain_drop(domain);
		return (error);
	}
	memset(&key, 0, sizeof(key));
	key.srk_scope = subject.mst_domain_id;
	key.srk_object = mac_six_random_cookie();
	key.srk_generation = subject.mst_domain_generation;
	key.srk_class = class;
	key.srk_flags = SIX_RESOURCE_KEY_TEMPORARY |
	    SIX_RESOURCE_KEY_DIRECTIONAL;
	binding = malloc(sizeof(*binding), M_MAC_SIX, M_WAITOK | M_ZERO);
	refcount_init(&binding->msb_refs, 1);
	binding->msb_memory_charge = memory;
	mtx_init(&binding->msb_lock, "SIX resource binding", NULL, MTX_DEF);
	TAILQ_INIT(&binding->msb_delegates);
	error = six_resource_tag_alloc_domain(&key, domain,
	    subject.mst_domain_generation, &binding->msb_tag);
	six_domain_drop(domain);
	if (error == 0)
		error = six_resource_grant_alloc(binding->msb_tag, NULL, cred,
		    MAC_SIX_RESOURCE_RIGHTS_ALL, &binding->msb_root);
	if (error != 0) {
		if (binding->msb_tag != NULL)
			six_resource_tag_drop(binding->msb_tag);
		mtx_destroy(&binding->msb_lock);
		free(binding, M_MAC_SIX);
		six_domain_charge_release(memory);
		return (error);
	}
	*bindingp = binding;
	return (0);
}

static void
mac_six_resource_label_init(struct label *label)
{

	MAC_SIX_SLOT_SET(label, NULL);
}

static void
mac_six_resource_label_destroy(struct label *label)
{
	struct mac_six_resource_binding *binding;

	binding = MAC_SIX_BINDING_SLOT(label);
	MAC_SIX_SLOT_SET(label, NULL);
	mac_six_resource_binding_drop(binding);
}

static void
mac_six_resource_label_copy(struct label *src, struct label *dest)
{
	struct mac_six_resource_binding *binding, *old;

	if (src == dest)
		return;

	binding = MAC_SIX_BINDING_SLOT(src);
	if (binding != NULL)
		mac_six_resource_binding_hold(binding);
	old = MAC_SIX_BINDING_SLOT(dest);
	MAC_SIX_SLOT_SET(dest, binding);
	mac_six_resource_binding_drop(old);
}

static void
mac_six_resource_label_create(const struct ucred *cred, struct label *label,
    uint32_t class)
{
	struct mac_six_resource_binding *binding;

	binding = NULL;
	if (mac_six_resource_binding_alloc(cred, class, &binding) != 0)
		binding = NULL;
	MAC_SIX_SLOT_SET(label, binding);
}

static int
mac_six_resource_label_check(const struct ucred *cred, struct label *label,
    uint64_t rights)
{
	struct mac_six_resource_binding *binding;
	struct six_resource_guard guard;
	int error;

	binding = MAC_SIX_BINDING_SLOT(label);
	if (!mac_six_cred_managed(cred))
		return (binding == NULL ? 0 : EACCES);
	if (binding == NULL)
		return (EACCES);
	error = six_resource_guard_lookup(binding->msb_tag, cred, rights,
	    &guard);
	if (error == 0)
		six_resource_guard_exit(&guard);
	return (error == 0 ? 0 : EACCES);
}

static int
mac_six_resource_label_cred_check(const struct ucred *active_cred,
    const struct ucred *file_cred, struct label *label, uint64_t rights)
{

	if (mac_six_cred_managed(active_cred))
		return (mac_six_resource_label_check(active_cred, label, rights));
	if (mac_six_cred_managed(file_cred))
		return (EACCES);
	return (MAC_SIX_BINDING_SLOT(label) == NULL ? 0 : EACCES);
}

int
mac_six_resource_label_grant(struct label *label, const struct ucred *owner,
    const struct ucred *target, uint64_t rights)
{
	struct mac_six_resource_binding *binding;
	struct mac_six_resource_delegate *delegate;
	struct six_resource_guard guard;
	struct mac_six_subject_token subject;
	struct six_domain *domain;
	struct six_domain_charge *memory;
	int error;

	if (label == NULL || owner == NULL || target == NULL || rights == 0 ||
	    (rights & ~MAC_SIX_RESOURCE_RIGHTS_ALL) != 0)
		return (EINVAL);
	binding = MAC_SIX_BINDING_SLOT(label);
	if (binding == NULL)
		return (EACCES);
	error = six_resource_guard_lookup(binding->msb_tag, owner,
	    MAC_SIX_RESOURCE_CONTROL, &guard);
	if (error != 0)
		return (EACCES);
	error = mac_six_subject_token(target, &subject);
	if (error == 0)
		error = mac_six_cred_domain(target, &domain);
	if (error == 0) {
		if (domain == NULL)
			error = EAUTH;
		else {
			error = six_domain_charge_try_acquire(domain,
			    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*delegate),
			    subject.mst_domain_generation, &memory);
			six_domain_drop(domain);
		}
	}
	if (error != 0) {
		six_resource_guard_exit(&guard);
		return (error);
	}
	delegate = malloc(sizeof(*delegate), M_MAC_SIX, M_WAITOK | M_ZERO);
	delegate->msd_memory_charge = memory;
	error = six_resource_grant_alloc(binding->msb_tag, binding->msb_root,
	    target, rights, &delegate->msd_grant);
	six_resource_guard_exit(&guard);
	if (error != 0) {
		free(delegate, M_MAC_SIX);
		six_domain_charge_release(memory);
		return (error);
	}
	mtx_lock(&binding->msb_lock);
	TAILQ_INSERT_TAIL(&binding->msb_delegates, delegate, msd_link);
	mtx_unlock(&binding->msb_lock);
	return (0);
}

int
mac_six_resource_label_import(struct label *label, const struct ucred *target,
    uint32_t class)
{
	struct mac_six_resource_binding *binding;
	int error;

	if (label == NULL || target == NULL ||
	    (class != SIX_RESOURCE_IPC && class != SIX_RESOURCE_NETWORK))
		return (EINVAL);
	if (MAC_SIX_BINDING_SLOT(label) != NULL)
		return (EEXIST);
	error = mac_six_resource_binding_alloc(target, class, &binding);
	if (error != 0)
		return (error);
	if (binding == NULL)
		return (EACCES);
	MAC_SIX_SLOT_SET(label, binding);
	return (0);
}

void
mac_six_resource_label_revoke(struct label *label)
{
	struct mac_six_resource_binding *binding;

	if (label == NULL)
		return;
	binding = MAC_SIX_BINDING_SLOT(label);
	if (binding == NULL)
		return;
	six_resource_tag_revoke_begin(binding->msb_tag);
	six_resource_tag_revoke_drain(binding->msb_tag);
}

static void
mac_six_pipe_create(struct ucred *cred, struct pipepair *pp,
    struct label *pplabel)
{

	(void)pp;
	mac_six_resource_label_create(cred, pplabel, SIX_RESOURCE_IPC);
}

static int
mac_six_pipe_check_ioctl(struct ucred *cred, struct pipepair *pp,
    struct label *pplabel, unsigned long cmd, void *data)
{

	(void)pp;
	(void)cmd;
	(void)data;
	return (mac_six_resource_label_check(cred, pplabel,
	    MAC_SIX_RESOURCE_CONTROL));
}

static int
mac_six_pipe_check_poll(struct ucred *cred, struct pipepair *pp,
    struct label *pplabel)
{

	(void)pp;
	return (mac_six_resource_label_check(cred, pplabel,
	    MAC_SIX_RESOURCE_POLL));
}

static int
mac_six_pipe_check_read(struct ucred *cred, struct pipepair *pp,
    struct label *pplabel)
{

	(void)pp;
	return (mac_six_resource_label_check(cred, pplabel,
	    MAC_SIX_RESOURCE_READ));
}

static int
mac_six_pipe_check_stat(struct ucred *cred, struct pipepair *pp,
    struct label *pplabel)
{

	(void)pp;
	return (mac_six_resource_label_check(cred, pplabel,
	    MAC_SIX_RESOURCE_STAT));
}

static int
mac_six_pipe_check_write(struct ucred *cred, struct pipepair *pp,
    struct label *pplabel)
{

	(void)pp;
	return (mac_six_resource_label_check(cred, pplabel,
	    MAC_SIX_RESOURCE_WRITE));
}

static void
mac_six_posixsem_create(struct ucred *cred, struct ksem *ks,
    struct label *kslabel)
{

	(void)ks;
	mac_six_resource_label_create(cred, kslabel, SIX_RESOURCE_IPC);
}

static int
mac_six_posixsem_check_active(struct ucred *active_cred,
    struct ucred *file_cred, struct ksem *ks, struct label *kslabel,
    uint64_t rights)
{

	(void)ks;
	return (mac_six_resource_label_cred_check(active_cred, file_cred,
	    kslabel, rights));
}

static int
mac_six_posixsem_check_getvalue(struct ucred *active_cred,
    struct ucred *file_cred, struct ksem *ks, struct label *kslabel)
{

	return (mac_six_posixsem_check_active(active_cred, file_cred, ks,
	    kslabel, MAC_SIX_RESOURCE_STAT));
}

static int
mac_six_posixsem_check_open(struct ucred *cred, struct ksem *ks,
    struct label *kslabel)
{

	(void)ks;
	return (mac_six_resource_label_check(cred, kslabel,
	    MAC_SIX_RESOURCE_READ));
}

static int
mac_six_posixsem_check_post(struct ucred *active_cred,
    struct ucred *file_cred, struct ksem *ks, struct label *kslabel)
{

	return (mac_six_posixsem_check_active(active_cred, file_cred, ks,
	    kslabel, MAC_SIX_RESOURCE_WRITE));
}

static int
mac_six_posixsem_check_setmode(struct ucred *cred, struct ksem *ks,
    struct label *kslabel, mode_t mode)
{

	(void)ks;
	(void)mode;
	return (mac_six_resource_label_check(cred, kslabel,
	    MAC_SIX_RESOURCE_MUTATE));
}

static int
mac_six_posixsem_check_setowner(struct ucred *cred, struct ksem *ks,
    struct label *kslabel, uid_t uid, gid_t gid)
{

	(void)ks;
	(void)uid;
	(void)gid;
	return (mac_six_resource_label_check(cred, kslabel,
	    MAC_SIX_RESOURCE_MUTATE));
}

static int
mac_six_posixsem_check_stat(struct ucred *active_cred,
    struct ucred *file_cred, struct ksem *ks, struct label *kslabel)
{

	return (mac_six_posixsem_check_active(active_cred, file_cred, ks,
	    kslabel, MAC_SIX_RESOURCE_STAT));
}

static int
mac_six_posixsem_check_unlink(struct ucred *cred, struct ksem *ks,
    struct label *kslabel)
{

	(void)ks;
	return (mac_six_resource_label_check(cred, kslabel,
	    MAC_SIX_RESOURCE_MUTATE));
}

static int
mac_six_posixsem_check_wait(struct ucred *active_cred,
    struct ucred *file_cred, struct ksem *ks, struct label *kslabel)
{

	return (mac_six_posixsem_check_active(active_cred, file_cred, ks,
	    kslabel, MAC_SIX_RESOURCE_READ));
}

static int
mac_six_posixshm_check_create(struct ucred *cred, const char *path)
{

	(void)cred;
	(void)path;
	return (0);
}

static void
mac_six_posixshm_create(struct ucred *cred, struct shmfd *shmfd,
    struct label *shmlabel)
{

	(void)shmfd;
	mac_six_resource_label_create(cred, shmlabel, SIX_RESOURCE_IPC);
}

static int
mac_six_posixshm_check_mmap(struct ucred *cred, struct shmfd *shmfd,
    struct label *shmlabel, int prot, int flags)
{
	uint64_t rights;

	(void)shmfd;
	(void)flags;
	rights = MAC_SIX_RESOURCE_MAP;
	if ((prot & PROT_READ) != 0)
		rights |= MAC_SIX_RESOURCE_READ;
	if ((prot & PROT_WRITE) != 0)
		rights |= MAC_SIX_RESOURCE_WRITE;
	return (mac_six_resource_label_check(cred, shmlabel, rights));
}

int
mac_six_posixshm_mapping_enter(const struct ucred *cred,
    struct shmfd *shmfd, int prot, int flags,
    struct six_resource_guard *guard)
{
	struct mac_six_subject_token subject;
	struct six_resource_key key;
	struct six_resource_tag *tag;
	uint64_t rights;

	if (guard == NULL)
		return (EINVAL);
	memset(guard, 0, sizeof(*guard));
	if (!mac_six_cred_managed(cred))
		return (0);
	if (mac_six_subject_token(cred, &subject) == 0 &&
	    (subject.mst_confinement_flags & MAC_SIX_CONTEXT_LAUNCH_ROOT) != 0)
		return (0);
	if ((flags & MAP_FIXED) != 0)
		return (EACCES);
	tag = shmfd == NULL || shmfd->shm_label == NULL ? NULL :
	    MAC_SIX_RESOURCE_SLOT(shmfd->shm_label);
	if (tag == NULL || six_resource_tag_key(tag, &key) != 0 ||
	    key.srk_class != SIX_RESOURCE_IPC)
		return (EACCES);
	rights = MAC_SIX_RESOURCE_MAP;
	if ((prot & PROT_READ) != 0)
		rights |= MAC_SIX_RESOURCE_READ;
	if ((prot & PROT_WRITE) != 0)
		rights |= MAC_SIX_RESOURCE_WRITE;
	return (six_resource_guard_lookup(tag, cred, rights, guard));
}

static int
mac_six_posixshm_check_open(struct ucred *cred, struct shmfd *shmfd,
    struct label *shmlabel, accmode_t accmode)
{
	uint64_t rights;

	(void)shmfd;
	rights = 0;
	if ((accmode & FREAD) != 0)
		rights |= MAC_SIX_RESOURCE_READ;
	if ((accmode & FWRITE) != 0)
		rights |= MAC_SIX_RESOURCE_WRITE;
	return (mac_six_resource_label_check(cred, shmlabel, rights));
}

static int
mac_six_posixshm_check_active(struct ucred *active_cred,
    struct ucred *file_cred, struct shmfd *shmfd, struct label *shmlabel,
    uint64_t rights)
{

	(void)shmfd;
	return (mac_six_resource_label_cred_check(active_cred, file_cred,
	    shmlabel, rights));
}

static int
mac_six_posixshm_check_read(struct ucred *active_cred,
    struct ucred *file_cred, struct shmfd *shmfd, struct label *shmlabel)
{

	return (mac_six_posixshm_check_active(active_cred, file_cred, shmfd,
	    shmlabel, MAC_SIX_RESOURCE_READ));
}

static int
mac_six_posixshm_check_setmode(struct ucred *cred, struct shmfd *shmfd,
    struct label *shmlabel, mode_t mode)
{

	(void)shmfd;
	(void)mode;
	return (mac_six_resource_label_check(cred, shmlabel,
	    MAC_SIX_RESOURCE_MUTATE));
}

static int
mac_six_posixshm_check_setowner(struct ucred *cred, struct shmfd *shmfd,
    struct label *shmlabel, uid_t uid, gid_t gid)
{

	(void)shmfd;
	(void)uid;
	(void)gid;
	return (mac_six_resource_label_check(cred, shmlabel,
	    MAC_SIX_RESOURCE_MUTATE));
}

static int
mac_six_posixshm_check_stat(struct ucred *active_cred,
    struct ucred *file_cred, struct shmfd *shmfd, struct label *shmlabel)
{

	return (mac_six_posixshm_check_active(active_cred, file_cred, shmfd,
	    shmlabel, MAC_SIX_RESOURCE_STAT));
}

static int
mac_six_posixshm_check_truncate(struct ucred *active_cred,
    struct ucred *file_cred, struct shmfd *shmfd, struct label *shmlabel)
{

	return (mac_six_posixshm_check_active(active_cred, file_cred, shmfd,
	    shmlabel, MAC_SIX_RESOURCE_MUTATE | MAC_SIX_RESOURCE_WRITE));
}

static int
mac_six_posixshm_check_unlink(struct ucred *cred, struct shmfd *shmfd,
    struct label *shmlabel)
{

	(void)shmfd;
	return (mac_six_resource_label_check(cred, shmlabel,
	    MAC_SIX_RESOURCE_MUTATE));
}

static int
mac_six_posixshm_check_write(struct ucred *active_cred,
    struct ucred *file_cred, struct shmfd *shmfd, struct label *shmlabel)
{

	return (mac_six_posixshm_check_active(active_cred, file_cred, shmfd,
	    shmlabel, MAC_SIX_RESOURCE_WRITE));
}

static int
mac_six_socket_check_create(struct ucred *cred, int domain, int type,
    int protocol)
{

	(void)type;
	(void)protocol;
	if (domain == PF_LOCAL)
		return (0);
	return (mac_six_cred_managed(cred) ? EACCES : 0);
}

static void
mac_six_socket_create(struct ucred *cred, struct socket *so,
    struct label *solabel)
{

	mac_six_resource_label_create(cred, solabel,
	    so->so_proto->pr_domain->dom_family == PF_LOCAL ?
	    SIX_RESOURCE_IPC : SIX_RESOURCE_NETWORK);
}

static int
mac_six_socket_check(struct ucred *cred, struct socket *so,
    struct label *solabel, uint64_t rights)
{

	(void)so;
	return (mac_six_resource_label_check(cred, solabel, rights));
}

static int
mac_six_socket_check_accept(struct ucred *cred, struct socket *so,
    struct label *solabel)
{

	return (mac_six_socket_check(cred, so, solabel,
	    MAC_SIX_RESOURCE_ACCEPT));
}

static int
mac_six_socket_check_bind(struct ucred *cred, struct socket *so,
    struct label *solabel, struct sockaddr *sa)
{

	(void)sa;
	return (mac_six_socket_check(cred, so, solabel,
	    MAC_SIX_RESOURCE_CONTROL));
}

static int
mac_six_socket_check_connect(struct ucred *cred, struct socket *so,
    struct label *solabel, struct sockaddr *sa)
{

	(void)sa;
	return (mac_six_socket_check(cred, so, solabel,
	    MAC_SIX_RESOURCE_CONTROL));
}

static int
mac_six_socket_check_listen(struct ucred *cred, struct socket *so,
    struct label *solabel)
{

	return (mac_six_socket_check(cred, so, solabel,
	    MAC_SIX_RESOURCE_CONTROL));
}

static int
mac_six_socket_check_poll(struct ucred *cred, struct socket *so,
    struct label *solabel)
{

	return (mac_six_socket_check(cred, so, solabel,
	    MAC_SIX_RESOURCE_POLL));
}

static int
mac_six_socket_check_receive(struct ucred *cred, struct socket *so,
    struct label *solabel)
{

	return (mac_six_socket_check(cred, so, solabel,
	    MAC_SIX_RESOURCE_READ));
}

static int
mac_six_socket_check_send(struct ucred *cred, struct socket *so,
    struct label *solabel)
{

	return (mac_six_socket_check(cred, so, solabel,
	    MAC_SIX_RESOURCE_WRITE));
}

static int
mac_six_socket_check_stat(struct ucred *cred, struct socket *so,
    struct label *solabel)
{

	return (mac_six_socket_check(cred, so, solabel,
	    MAC_SIX_RESOURCE_STAT));
}

static int
mac_six_socket_check_visible(struct ucred *cred, struct socket *so,
    struct label *solabel)
{

	return (mac_six_socket_check(cred, so, solabel,
	    MAC_SIX_RESOURCE_STAT));
}

static void
mac_six_socket_newconn(struct socket *oldso, struct label *oldsolabel,
    struct socket *newso, struct label *newsolabel)
{

	(void)oldso;
	(void)newso;
	mac_six_resource_label_copy(oldsolabel, newsolabel);
}

static int
mac_six_resource_label_init_flag(struct label *label, int flag)
{

	(void)flag;
	mac_six_resource_label_init(label);
	return (0);
}

static void
mac_six_socket_create_mbuf(struct socket *so, struct label *solabel,
    struct mbuf *m, struct label *mlabel)
{

	(void)so;
	(void)m;
	mac_six_resource_label_copy(solabel, mlabel);
}

static int
mac_six_socket_check_deliver(struct socket *so, struct label *solabel,
    struct mbuf *m, struct label *mlabel)
{
	struct mac_six_resource_binding *packet, *socket;

	(void)so;
	(void)m;
	socket = MAC_SIX_BINDING_SLOT(solabel);
	packet = MAC_SIX_BINDING_SLOT(mlabel);
	if (socket == NULL)
		return (packet == NULL ? 0 : EACCES);
	return (packet == NULL || packet == socket ? 0 : EACCES);
}

static void
mac_six_inpcb_create(struct socket *so, struct label *solabel,
    struct inpcb *inp, struct label *inplabel)
{

	(void)so;
	(void)inp;
	mac_six_resource_label_copy(solabel, inplabel);
}

static void
mac_six_inpcb_create_mbuf(struct inpcb *inp, struct label *inplabel,
    struct mbuf *m, struct label *mlabel)
{

	(void)inp;
	(void)m;
	mac_six_resource_label_copy(inplabel, mlabel);
}

static int
mac_six_inpcb_check_deliver(struct inpcb *inp, struct label *inplabel,
    struct mbuf *m, struct label *mlabel)
{
	struct mac_six_resource_binding *packet, *socket;

	(void)inp;
	(void)m;
	socket = MAC_SIX_BINDING_SLOT(inplabel);
	packet = MAC_SIX_BINDING_SLOT(mlabel);
	if (socket == NULL)
		return (packet == NULL ? 0 : EACCES);
	return (packet == NULL || packet == socket ? 0 : EACCES);
}

static int
mac_six_inpcb_check_visible(struct ucred *cred, struct inpcb *inp,
    struct label *inplabel)
{

	(void)inp;
	return (mac_six_resource_label_check(cred, inplabel,
	    MAC_SIX_RESOURCE_STAT));
}

static void
mac_six_inpcb_sosetlabel(struct socket *so, struct label *solabel,
    struct inpcb *inp, struct label *inplabel)
{

	(void)so;
	(void)inp;
	mac_six_resource_label_copy(solabel, inplabel);
}

static void
mac_six_sysv_cleanup(struct label *label)
{
	struct mac_six_resource_binding *binding;

	binding = MAC_SIX_BINDING_SLOT(label);
	if (binding != NULL)
		six_resource_grant_revoke_begin(binding->msb_root);
}

static void
mac_six_sysv_create(struct ucred *cred, struct label *label)
{

	mac_six_resource_label_create(cred, label, SIX_RESOURCE_IPC);
}

static void
mac_six_sysvmsg_create(struct ucred *cred, struct msqid_kernel *msqkptr,
    struct label *msqlabel, struct msg *msgptr, struct label *msglabel)
{

	(void)cred;
	(void)msqkptr;
	(void)msgptr;
	mac_six_resource_label_copy(msqlabel, msglabel);
}

static void
mac_six_sysvmsq_create(struct ucred *cred, struct msqid_kernel *msqkptr,
    struct label *msqlabel)
{

	(void)msqkptr;
	mac_six_sysv_create(cred, msqlabel);
}

static int
mac_six_sysvmsq_check_msgmsq(struct ucred *cred, struct msg *msgptr,
    struct label *msglabel, struct msqid_kernel *msqkptr,
    struct label *msqklabel)
{
	int error;

	(void)msgptr;
	(void)msqkptr;
	error = mac_six_resource_label_check(cred, msglabel,
	    MAC_SIX_RESOURCE_READ);
	if (error == 0)
		error = mac_six_resource_label_check(cred, msqklabel,
		    MAC_SIX_RESOURCE_WRITE);
	return (error);
}

static int
mac_six_sysvmsg_check(struct ucred *cred, struct msg *msgptr,
    struct label *msglabel, uint64_t rights)
{

	(void)msgptr;
	return (mac_six_resource_label_check(cred, msglabel, rights));
}

static int
mac_six_sysvmsq_check(struct ucred *cred, struct msqid_kernel *msqkptr,
    struct label *msqklabel, uint64_t rights)
{

	(void)msqkptr;
	return (mac_six_resource_label_check(cred, msqklabel, rights));
}

static int
mac_six_sysvmsq_check_msgrcv(struct ucred *cred, struct msg *msgptr,
    struct label *msglabel)
{

	return (mac_six_sysvmsg_check(cred, msgptr, msglabel,
	    MAC_SIX_RESOURCE_READ));
}

static int
mac_six_sysvmsq_check_msgrmid(struct ucred *cred, struct msg *msgptr,
    struct label *msglabel)
{

	return (mac_six_sysvmsg_check(cred, msgptr, msglabel,
	    MAC_SIX_RESOURCE_MUTATE));
}

static int
mac_six_sysvmsq_check_msqget(struct ucred *cred,
    struct msqid_kernel *msqkptr, struct label *msqklabel)
{

	return (mac_six_sysvmsq_check(cred, msqkptr, msqklabel,
	    MAC_SIX_RESOURCE_READ));
}

static int
mac_six_sysvmsq_check_msqctl(struct ucred *cred,
    struct msqid_kernel *msqkptr, struct label *msqklabel, int cmd)
{

	(void)cmd;
	return (mac_six_sysvmsq_check(cred, msqkptr, msqklabel,
	    MAC_SIX_RESOURCE_CONTROL));
}

static int
mac_six_sysvmsq_check_msqrcv(struct ucred *cred,
    struct msqid_kernel *msqkptr, struct label *msqklabel)
{

	return (mac_six_sysvmsq_check(cred, msqkptr, msqklabel,
	    MAC_SIX_RESOURCE_READ));
}

static int
mac_six_sysvmsq_check_msqsnd(struct ucred *cred,
    struct msqid_kernel *msqkptr, struct label *msqklabel)
{

	return (mac_six_sysvmsq_check(cred, msqkptr, msqklabel,
	    MAC_SIX_RESOURCE_WRITE));
}

static void
mac_six_sysvsem_create(struct ucred *cred, struct semid_kernel *semakptr,
    struct label *semalabel)
{

	(void)semakptr;
	mac_six_sysv_create(cred, semalabel);
}

static int
mac_six_sysvsem_check(struct ucred *cred, struct semid_kernel *semakptr,
    struct label *semaklabel, uint64_t rights)
{

	(void)semakptr;
	return (mac_six_resource_label_check(cred, semaklabel, rights));
}

static int
mac_six_sysvsem_check_semctl(struct ucred *cred,
    struct semid_kernel *semakptr, struct label *semaklabel, int cmd)
{

	(void)cmd;
	return (mac_six_sysvsem_check(cred, semakptr, semaklabel,
	    MAC_SIX_RESOURCE_CONTROL));
}

static int
mac_six_sysvsem_check_semget(struct ucred *cred,
    struct semid_kernel *semakptr, struct label *semaklabel)
{

	return (mac_six_sysvsem_check(cred, semakptr, semaklabel,
	    MAC_SIX_RESOURCE_READ));
}

static int
mac_six_sysvsem_check_semop(struct ucred *cred,
    struct semid_kernel *semakptr, struct label *semaklabel,
    size_t accesstype)
{

	(void)accesstype;
	return (mac_six_sysvsem_check(cred, semakptr, semaklabel,
	    MAC_SIX_RESOURCE_READ | MAC_SIX_RESOURCE_WRITE));
}

static void
mac_six_sysvshm_create(struct ucred *cred, struct shmid_kernel *shmsegptr,
    struct label *shmlabel)
{

	(void)shmsegptr;
	mac_six_sysv_create(cred, shmlabel);
}

static int
mac_six_sysvshm_check(struct ucred *cred, struct shmid_kernel *shmsegptr,
    struct label *shmseglabel, uint64_t rights)
{

	(void)shmsegptr;
	return (mac_six_resource_label_check(cred, shmseglabel, rights));
}

static int
mac_six_sysvshm_check_shmat(struct ucred *cred,
    struct shmid_kernel *shmsegptr, struct label *shmseglabel, int shmflg)
{
	uint64_t rights;

	rights = MAC_SIX_RESOURCE_MAP | MAC_SIX_RESOURCE_READ;
	if ((shmflg & SHM_RDONLY) == 0)
		rights |= MAC_SIX_RESOURCE_WRITE;
	return (mac_six_sysvshm_check(cred, shmsegptr, shmseglabel, rights));
}

static int
mac_six_sysvshm_check_shmctl(struct ucred *cred,
    struct shmid_kernel *shmsegptr, struct label *shmseglabel, int cmd)
{

	(void)cmd;
	return (mac_six_sysvshm_check(cred, shmsegptr, shmseglabel,
	    MAC_SIX_RESOURCE_CONTROL));
}

static int
mac_six_sysvshm_check_shmdt(struct ucred *cred,
    struct shmid_kernel *shmsegptr, struct label *shmseglabel)
{

	return (mac_six_sysvshm_check(cred, shmsegptr, shmseglabel,
	    MAC_SIX_RESOURCE_MAP));
}

static int
mac_six_sysvshm_check_shmget(struct ucred *cred,
    struct shmid_kernel *shmsegptr, struct label *shmseglabel, int shmflg)
{

	(void)shmflg;
	return (mac_six_sysvshm_check(cred, shmsegptr, shmseglabel,
	    MAC_SIX_RESOURCE_READ));
}

static struct mac_six_context *
mac_six_context_get(const struct ucred *cred)
{

	if (cred == NULL || cred->cr_label == NULL)
		return (NULL);
	return (MAC_SIX_SLOT(cred->cr_label));
}

bool
mac_six_cred_developer(const struct ucred *cred)
{
	struct mac_six_context *context;
	uint32_t flags;

	if (cred == NULL || (cred->cr_flags & (CRED_FLAG_SIX_SHADOW |
	    CRED_FLAG_SIX_DEVELOPER)) != CRED_FLAG_SIX_DEVELOPER)
		return (false);
	context = mac_six_context_get(cred);
	if (context == NULL)
		return (false);
	flags = context->msc_confinement_flags;
	if ((flags & MAC_SIX_CONTEXT_SYSTEM) == 0 && (cred->cr_uid == 0 ||
	    cred->cr_ruid != cred->cr_uid || cred->cr_svuid != cred->cr_uid ||
	    cred->cr_ngroups != 0 || cred->cr_gid == 0 ||
	    cred->cr_rgid != cred->cr_gid || cred->cr_svgid != cred->cr_gid))
		return (false);
	return (context->msc_domain != NULL &&
	    (flags & ~MAC_SIX_CONTEXT_SYSTEM) == (MAC_SIX_CONTEXT_COMPAT |
	    MAC_SIX_CONTEXT_DEVELOPER) &&
	    (context->msc_personality == SIX_PERSONALITY_BSD ||
	    context->msc_personality == SIX_PERSONALITY_LINUX) &&
	    context->msc_principal_id != 0 &&
	    context->msc_domain_id ==
	    six_domain_id(context->msc_domain) &&
	    context->msc_domain_generation ==
	    six_domain_generation(context->msc_domain) &&
	    context->msc_grant_set ==
	    six_domain_grant_set(context->msc_domain));
}

bool
mac_six_cred_system(const struct ucred *cred)
{
	struct mac_six_context *context;

	if (!mac_six_cred_developer(cred))
		return (false);
	context = mac_six_context_get(cred);
	return ((context->msc_confinement_flags & MAC_SIX_CONTEXT_SYSTEM) != 0);
}

bool
mac_six_cred_managed(const struct ucred *cred)
{

	return (cred != NULL &&
	    ((cred->cr_flags & CRED_FLAG_SIX_SHADOW) != 0 ||
	    (((cred->cr_flags & CRED_FLAG_SIX_DEVELOPER) != 0 ||
	    mac_six_context_get(cred) != NULL) &&
	    !mac_six_cred_developer(cred))));
}

static bool
mac_six_cred_locked(const struct ucred *cred)
{

	if (mac_six_cred_system(cred))
		return (false);
	return (mac_six_cred_managed(cred) || (cred != NULL &&
	    (cred->cr_flags & CRED_FLAG_SIX_DEVELOPER) != 0));
}

bool
mac_six_cred_is_managed(const struct ucred *cred)
{

	return (mac_six_cred_managed(cred));
}

/*
 * A cookie proves that its holder received a kernel-issued reference rather
 * than fabricating the structure that carries it.  It is never exported.
 */
uint64_t
mac_six_random_cookie(void)
{
	uint64_t cookie;

	do {
		arc4random_buf(&cookie, sizeof(cookie));
	} while (cookie == 0);
	return (cookie);
}

struct six_grant_set *
mac_six_grant_set_alloc(uint64_t domain_generation, uint64_t policy_epoch)
{
	struct six_grant_set *grant_set;

	if (domain_generation == 0 || policy_epoch == 0)
		return (NULL);
	grant_set = malloc(sizeof(*grant_set), M_MAC_SIX, M_WAITOK | M_ZERO);
	refcount_init(&grant_set->mgs_refs, 1);
	mtx_init(&grant_set->mgs_lock, "SIX grant set", NULL, MTX_DEF);
	cv_init(&grant_set->mgs_drain, "SIX effect drain");
	grant_set->mgs_domain_generation = domain_generation;
	grant_set->mgs_policy_epoch = policy_epoch;
	grant_set->mgs_state = MAC_SIX_GRANT_SET_ACTIVE;
	return (grant_set);
}

int
mac_six_grant_set_alloc_owned(struct six_domain *owner,
    uint64_t owner_generation, uint64_t domain_generation, uint64_t policy_epoch,
    struct six_grant_set **grant_setp)
{
	struct six_domain_charge *memory;
	struct six_grant_set *grant_set;
	int error;

	*grant_setp = NULL;
	if (owner == NULL || domain_generation == 0 || policy_epoch == 0)
		return (EINVAL);
	error = six_domain_charge_try_acquire(owner, SIX_DOMAIN_CHARGE_MEMORY,
	    sizeof(*grant_set), owner_generation, &memory);
	if (error != 0)
		return (error);
	grant_set = mac_six_grant_set_alloc(domain_generation, policy_epoch);
	if (grant_set == NULL) {
		six_domain_charge_release(memory);
		return (ENOMEM);
	}
	grant_set->mgs_memory_charge = memory;
	*grant_setp = grant_set;
	return (0);
}

void
mac_six_grant_set_hold(struct six_grant_set *grant_set)
{

	refcount_acquire(&grant_set->mgs_refs);
}

void
mac_six_grant_set_drop(struct six_grant_set *grant_set)
{
	struct six_domain_charge *memory;

	if (!refcount_release(&grant_set->mgs_refs))
		return;
	KASSERT(grant_set->mgs_active_effects == 0,
	    ("destroying active SIX grant set"));
	cv_destroy(&grant_set->mgs_drain);
	mtx_destroy(&grant_set->mgs_lock);
	memory = grant_set->mgs_memory_charge;
	free(grant_set, M_MAC_SIX);
	six_domain_charge_release(memory);
}

uint64_t
mac_six_grant_set_domain_generation(struct six_grant_set *grant_set)
{
	uint64_t generation;

	mtx_lock(&grant_set->mgs_lock);
	generation = grant_set->mgs_domain_generation;
	mtx_unlock(&grant_set->mgs_lock);
	return (generation);
}

uint64_t
mac_six_grant_set_policy_epoch(struct six_grant_set *grant_set)
{
	uint64_t policy_epoch;

	mtx_lock(&grant_set->mgs_lock);
	policy_epoch = grant_set->mgs_policy_epoch;
	mtx_unlock(&grant_set->mgs_lock);
	return (policy_epoch);
}

int
mac_six_grant_set_epoch_check(struct six_grant_set *grant_set,
    uint64_t policy_epoch)
{
	int error;

	mtx_lock(&grant_set->mgs_lock);
	if (grant_set->mgs_state != MAC_SIX_GRANT_SET_ACTIVE)
		error = ECANCELED;
	else if (grant_set->mgs_active_effects != 0)
		error = EBUSY;
	else if (policy_epoch <= grant_set->mgs_policy_epoch)
		error = ESTALE;
	else
		error = 0;
	mtx_unlock(&grant_set->mgs_lock);
	return (error);
}

int
mac_six_grant_set_advance_epoch(struct six_grant_set *grant_set,
    uint64_t policy_epoch, int (*prepare)(void *), void *arg)
{
	int error;

	mtx_lock(&grant_set->mgs_lock);
	if (grant_set->mgs_state != MAC_SIX_GRANT_SET_ACTIVE)
		error = ECANCELED;
	else if (grant_set->mgs_active_effects != 0)
		error = EBUSY;
	else if (policy_epoch <= grant_set->mgs_policy_epoch)
		error = ESTALE;
	else {
		grant_set->mgs_state = MAC_SIX_GRANT_SET_REVOKING;
		grant_set->mgs_epoch_retiring = true;
		error = 0;
	}
	mtx_unlock(&grant_set->mgs_lock);
	if (error != 0)
		return (error);
	six_wait_notify(grant_set);
	sigwait_six_notify();
	six_wait_authority_notify();
	error = prepare == NULL ? 0 : prepare(arg);
	mtx_lock(&grant_set->mgs_lock);
	if (error == 0 && grant_set->mgs_quarantined)
		error = ECANCELED;
	mtx_unlock(&grant_set->mgs_lock);
	if (error == 0)
		six_resource_grant_set_revoke(grant_set);
	mtx_lock(&grant_set->mgs_lock);
	if (error == 0 && grant_set->mgs_quarantined)
		error = ECANCELED;
	if (error == 0) {
		grant_set->mgs_policy_epoch = policy_epoch;
		grant_set->mgs_state = MAC_SIX_GRANT_SET_ACTIVE;
	}
	grant_set->mgs_epoch_retiring = false;
	cv_broadcast(&grant_set->mgs_drain);
	mtx_unlock(&grant_set->mgs_lock);
	six_wait_notify(grant_set);
	sigwait_six_notify();
	six_wait_authority_notify();
	return (error);
}

void
mac_six_grant_set_quarantine(struct six_grant_set *grant_set)
{

	mtx_lock(&grant_set->mgs_lock);
	grant_set->mgs_quarantined = true;
	if (grant_set->mgs_state != MAC_SIX_GRANT_SET_DEAD)
		grant_set->mgs_state = MAC_SIX_GRANT_SET_REVOKING;
	cv_broadcast(&grant_set->mgs_drain);
	mtx_unlock(&grant_set->mgs_lock);
	six_wait_notify(grant_set);
	sigwait_six_notify();
	six_wait_authority_notify();
}

int
mac_six_grant_set_retire(struct six_grant_set *grant_set)
{

	mtx_lock(&grant_set->mgs_lock);
	while (grant_set->mgs_epoch_retiring)
		cv_wait(&grant_set->mgs_drain, &grant_set->mgs_lock);
	if (grant_set->mgs_state == MAC_SIX_GRANT_SET_DEAD) {
		mtx_unlock(&grant_set->mgs_lock);
		return (0);
	}
	grant_set->mgs_state = MAC_SIX_GRANT_SET_REVOKING;
	six_wait_notify(grant_set);
	sigwait_six_notify();
	six_wait_authority_notify();
	while (grant_set->mgs_active_effects != 0)
		cv_wait(&grant_set->mgs_drain, &grant_set->mgs_lock);
	mtx_unlock(&grant_set->mgs_lock);
	six_wait_authority_notify();
	return (0);
}

int
mac_six_grant_set_revoke(struct six_grant_set *grant_set)
{
	int error;

	error = mac_six_grant_set_retire(grant_set);
	if (error != 0)
		return (error);
	mtx_lock(&grant_set->mgs_lock);
	while (grant_set->mgs_revoke_active)
		cv_wait(&grant_set->mgs_drain, &grant_set->mgs_lock);
	if (grant_set->mgs_state == MAC_SIX_GRANT_SET_DEAD) {
		mtx_unlock(&grant_set->mgs_lock);
		return (0);
	}
	grant_set->mgs_revoke_active = true;
	mtx_unlock(&grant_set->mgs_lock);
	six_resource_grant_set_revoke(grant_set);
	mtx_lock(&grant_set->mgs_lock);
	grant_set->mgs_state = MAC_SIX_GRANT_SET_DEAD;
	grant_set->mgs_revoke_active = false;
	cv_broadcast(&grant_set->mgs_drain);
	mtx_unlock(&grant_set->mgs_lock);
	six_wait_authority_notify();
	return (0);
}

void
mac_six_grant_set_snapshot(struct six_grant_set *grant_set,
    enum mac_six_grant_set_state *state, u_int *active_effects)
{

	mtx_lock(&grant_set->mgs_lock);
	if (state != NULL)
		*state = grant_set->mgs_state;
	if (active_effects != NULL)
		*active_effects = grant_set->mgs_active_effects;
	mtx_unlock(&grant_set->mgs_lock);
}

bool
mac_six_grant_set_subject_retired(struct six_grant_set *grant_set,
    uint64_t generation, uint64_t policy_epoch)
{
	bool retired;

	mtx_lock(&grant_set->mgs_lock);
	retired = grant_set->mgs_quarantined ||
	    grant_set->mgs_state == MAC_SIX_GRANT_SET_DEAD ||
	    grant_set->mgs_domain_generation != generation ||
	    (!grant_set->mgs_epoch_retiring &&
	    (grant_set->mgs_state != MAC_SIX_GRANT_SET_ACTIVE ||
	    grant_set->mgs_policy_epoch != policy_epoch));
	mtx_unlock(&grant_set->mgs_lock);
	return (retired);
}

static int
mac_six_context_alloc(struct six_grant_set *grant_set,
    uint64_t principal_id, uint64_t domain_id, uint64_t domain_generation,
    uint64_t policy_epoch, uint32_t personality, uint32_t confinement_flags,
    struct six_domain *domain, struct mac_six_context **contextp)
{
	struct mac_six_context *context;
	struct six_domain_charge *memory;
	int error;

	*contextp = NULL;
	memory = NULL;
	if (domain != NULL) {
		if (six_domain_id(domain) != domain_id ||
		    six_domain_generation(domain) != domain_generation ||
		    six_domain_grant_set(domain) != grant_set)
			return (EAUTH);
		error = six_domain_charge_try_acquire(domain,
		    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*context),
		    domain_generation, &memory);
		if (error != 0)
			return (error);
		six_domain_hold(domain);
	}
	context = malloc(sizeof(*context), M_MAC_SIX, M_WAITOK | M_ZERO);
	refcount_init(&context->msc_refs, 1);
	mac_six_grant_set_hold(grant_set);
	context->msc_grant_set = grant_set;
	context->msc_domain = domain;
	context->msc_memory_charge = memory;
	context->msc_principal_id = principal_id;
	context->msc_domain_id = domain_id;
	context->msc_domain_generation = domain_generation;
	context->msc_policy_epoch = policy_epoch;
	context->msc_personality = personality;
	context->msc_confinement_flags = confinement_flags;
	*contextp = context;
	return (0);
}

static void
mac_six_context_hold(struct mac_six_context *context)
{

	refcount_acquire(&context->msc_refs);
}

static void
mac_six_context_drop(struct mac_six_context *context)
{
	struct six_grant_set *grant_set;
	struct six_domain_charge *memory;

	if (!refcount_release(&context->msc_refs))
		return;
	grant_set = context->msc_grant_set;
	memory = context->msc_memory_charge;
	context->msc_grant_set = NULL;
	if (context->msc_domain != NULL)
		six_domain_drop(context->msc_domain);
	free(context, M_MAC_SIX);
	mac_six_grant_set_drop(grant_set);
	six_domain_charge_release(memory);
}

static int
mac_six_grant_set_check(struct six_grant_set *grant_set,
    uint64_t domain_generation, uint64_t policy_epoch)
{
	int error;

	mtx_lock(&grant_set->mgs_lock);
	if (grant_set->mgs_state != MAC_SIX_GRANT_SET_ACTIVE)
		error = ECANCELED;
	else if (grant_set->mgs_domain_generation != domain_generation ||
	    grant_set->mgs_policy_epoch != policy_epoch)
		error = ESTALE;
	else
		error = 0;
	mtx_unlock(&grant_set->mgs_lock);
	return (error);
}

static int
mac_six_effect_guard_check(const struct mac_six_effect_guard *guard,
    struct six_grant_set *grant_set, uint64_t domain_generation,
    uint64_t policy_epoch)
{
	int error;

	if (guard == NULL || !guard->meg_active ||
	    guard->meg_grant_set != grant_set)
		return (EAUTH);
	mtx_lock(&grant_set->mgs_lock);
	if (grant_set->mgs_state != MAC_SIX_GRANT_SET_ACTIVE &&
	    grant_set->mgs_state != MAC_SIX_GRANT_SET_REVOKING)
		error = ECANCELED;
	else if (grant_set->mgs_domain_generation != domain_generation ||
	    grant_set->mgs_policy_epoch != policy_epoch)
		error = ESTALE;
	else
		error = 0;
	mtx_unlock(&grant_set->mgs_lock);
	return (error);
}

static bool
mac_six_context_valid(uint32_t personality, uint32_t confinement_flags)
{
	uint32_t kind;

	if ((confinement_flags & MAC_SIX_CONTEXT_MANAGED) == 0 ||
	    (confinement_flags & MAC_SIX_CONTEXT_DEVELOPER) != 0 ||
	    (confinement_flags & ~MAC_SIX_CONTEXT_FLAGS_ALL) != 0)
		return (false);
	if ((confinement_flags & MAC_SIX_CONTEXT_LAUNCH_ROOT) != 0 &&
	    (confinement_flags & MAC_SIX_CONTEXT_LAUNCH_SXI) != 0)
		return (false);
	kind = confinement_flags &
	    (MAC_SIX_CONTEXT_NATIVE | MAC_SIX_CONTEXT_COMPAT);
	if (personality == SIX_PERSONALITY_NATIVE)
		return (kind == MAC_SIX_CONTEXT_NATIVE);
	if (personality == SIX_PERSONALITY_BSD ||
	    personality == SIX_PERSONALITY_LINUX)
		return (kind == MAC_SIX_CONTEXT_COMPAT &&
		    (confinement_flags & (MAC_SIX_CONTEXT_LAUNCH_ROOT |
		    MAC_SIX_CONTEXT_LAUNCH_SXI)) == 0);
	return (false);
}

static int
mac_six_cred_bind_validate(struct ucred *cred,
    struct six_grant_set *grant_set,
    uint64_t principal_id, uint64_t domain_id, uint64_t domain_generation,
    uint64_t policy_epoch, uint32_t personality, uint32_t confinement_flags)
{
	bool private;

	if (cred == NULL || grant_set == NULL || cred->cr_label == NULL ||
	    principal_id == 0 || domain_id == 0 || domain_generation == 0 ||
	    policy_epoch == 0 ||
	    !mac_six_context_valid(personality, confinement_flags) ||
	    (cred->cr_flags & CRED_FLAG_SIX_DEVELOPER) != 0 ||
	    (cred->cr_flags & CRED_FLAG_SIX_SHADOW) == 0)
		return (EINVAL);
	mtx_lock(&cred->cr_mtx);
	private = cred->cr_ref == 1 && cred->cr_users == 0;
	mtx_unlock(&cred->cr_mtx);
	if (!private)
		return (EBUSY);
	return (0);
}

static int
mac_six_cred_bind_impl(struct ucred *cred,
    struct six_grant_set *grant_set,
    uint64_t principal_id, uint64_t domain_id, uint64_t domain_generation,
    uint64_t policy_epoch, uint32_t personality, uint32_t confinement_flags,
    const struct mac_six_effect_guard *guard, struct six_domain *domain)
{
	struct mac_six_context *context, *old_context;
	int error;

	error = mac_six_cred_bind_validate(cred, grant_set, principal_id,
	    domain_id, domain_generation, policy_epoch, personality,
	    confinement_flags);
	if (error != 0)
		return (error);
	error = mac_six_effect_guard_check(guard, grant_set,
	    domain_generation, policy_epoch);
	if (error != 0)
		return (error);
	error = mac_six_context_alloc(grant_set, principal_id, domain_id,
	    domain_generation, policy_epoch, personality, confinement_flags,
	    domain, &context);
	if (error != 0)
		return (error);
	old_context = MAC_SIX_SLOT(cred->cr_label);
	MAC_SIX_SLOT_SET(cred->cr_label, context);
	if (old_context != NULL)
		mac_six_context_drop(old_context);
	return (0);
}

#ifdef SIX_DEVELOPMENT_NATIVE
int
mac_six_cred_bind(struct ucred *cred, struct six_grant_set *grant_set,
    uint64_t principal_id, uint64_t domain_id, uint64_t domain_generation,
    uint64_t policy_epoch, uint32_t personality, uint32_t confinement_flags)
{
	struct mac_six_effect_guard guard;
	int error;

	error = mac_six_cred_bind_validate(cred, grant_set, principal_id,
	    domain_id, domain_generation, policy_epoch, personality,
	    confinement_flags);
	if (error != 0)
		return (error);
	error = mac_six_effect_guard_enter(grant_set, domain_generation,
	    policy_epoch, &guard);
	if (error != 0)
		return (error);
	mac_six_bind_test_pause(grant_set);
	error = mac_six_cred_bind_impl(cred, grant_set, principal_id,
	    domain_id, domain_generation, policy_epoch, personality,
	    confinement_flags, &guard, NULL);
	mac_six_effect_guard_exit(&guard);
	return (error);
}

int
mac_six_cred_bind_guarded(struct ucred *cred,
    struct six_grant_set *grant_set,
    uint64_t principal_id, uint64_t domain_id, uint64_t domain_generation,
    uint64_t policy_epoch, uint32_t personality, uint32_t confinement_flags,
    const struct mac_six_effect_guard *guard)
{

	return (mac_six_cred_bind_impl(cred, grant_set, principal_id,
	    domain_id, domain_generation, policy_epoch, personality,
	    confinement_flags, guard, NULL));
}
#endif

int
mac_six_cred_bind_domain(struct ucred *cred, struct six_domain *domain,
    uint64_t principal_id, uint64_t domain_generation, uint64_t policy_epoch,
    uint32_t personality, uint32_t confinement_flags,
    const struct mac_six_effect_guard *guard)
{
	struct mac_six_effect_guard local_guard;
	struct six_grant_set *grant_set;
	uint64_t domain_id;
	int error;

	if (domain == NULL)
		return (EINVAL);
	grant_set = six_domain_grant_set(domain);
	domain_id = six_domain_id(domain);
	error = mac_six_cred_bind_validate(cred, grant_set, principal_id,
	    domain_id, domain_generation, policy_epoch, personality,
	    confinement_flags);
	if (error != 0)
		return (error);
	memset(&local_guard, 0, sizeof(local_guard));
	if (guard == NULL) {
		error = mac_six_effect_guard_enter(grant_set, domain_generation,
		    policy_epoch, &local_guard);
		if (error != 0)
			return (error);
		guard = &local_guard;
#ifdef SIX_DEVELOPMENT_NATIVE
		mac_six_bind_test_pause(grant_set);
#endif
	}
	error = mac_six_cred_bind_impl(cred, grant_set, principal_id,
	    domain_id, domain_generation, policy_epoch, personality,
	    confinement_flags, guard, domain);
	mac_six_effect_guard_exit(&local_guard);
	return (error);
}

#ifdef SIX_DEVELOPMENT_NATIVE
int
mac_six_cred_clear_private(struct ucred *cred)
{
	struct mac_six_context *context;
	bool private;

	if (cred == NULL || cred->cr_label == NULL ||
	    (cred->cr_flags & CRED_FLAG_SIX_SHADOW) == 0)
		return (EINVAL);
	mtx_lock(&cred->cr_mtx);
	private = cred->cr_ref == 1 && cred->cr_users == 0;
	mtx_unlock(&cred->cr_mtx);
	if (!private)
		return (EBUSY);
	context = MAC_SIX_SLOT(cred->cr_label);
	MAC_SIX_SLOT_SET(cred->cr_label, NULL);
	if (context != NULL)
		mac_six_context_drop(context);
	return (0);
}
#endif

int
mac_six_developer_bind(struct ucred *cred, const struct ucred *issuer,
    struct six_domain *domain, uint64_t principal_id, uint32_t personality,
    uid_t uid, gid_t gid, bool system_identity)
{
	struct mac_six_context *context, *old_context;
	struct mac_six_subject_token token;
	struct mac_six_effect_guard issuer_guard, child_guard;
	struct six_domain_effect effect;
	struct six_grant_set *issuer_grants, *child_grants;
	struct uidinfo *uip;
	bool private;
	int error;

	if (cred == NULL || cred == issuer || cred->cr_label == NULL ||
	    domain == NULL || principal_id == 0 ||
	    (system_identity ? uid != 0 || gid != 0 : uid == 0 || gid == 0) ||
	    (personality != SIX_PERSONALITY_BSD &&
	    personality != SIX_PERSONALITY_LINUX) ||
	    (cred->cr_flags & (CRED_FLAG_SIX_SHADOW |
	    CRED_FLAG_SIX_DEVELOPER)) != CRED_FLAG_SIX_SHADOW)
		return (EINVAL);
	mtx_lock(&cred->cr_mtx);
	private = cred->cr_ref == 1 && cred->cr_users == 0;
	mtx_unlock(&cred->cr_mtx);
	if (!private)
		return (EBUSY);
	error = mac_six_subject_acquire(issuer, &token, &issuer_grants);
	if (error != 0)
		return (error);
	old_context = mac_six_context_get(cred);
	child_grants = six_domain_grant_set(domain);
	if (token.mst_personality != SIX_PERSONALITY_NATIVE ||
	    token.mst_confinement_flags != (MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_NATIVE | MAC_SIX_CONTEXT_LAUNCH_ROOT) ||
	    old_context != mac_six_context_get(issuer) ||
	    principal_id == token.mst_principal_id ||
	    six_domain_id(domain) == token.mst_domain_id ||
	    child_grants == issuer_grants) {
		error = ENOTCAPABLE;
		goto out_grants;
	}
	memset(&issuer_guard, 0, sizeof(issuer_guard));
	memset(&child_guard, 0, sizeof(child_guard));
	memset(&effect, 0, sizeof(effect));
	error = mac_six_effect_guard_enter(issuer_grants,
	    token.mst_domain_generation, token.mst_policy_epoch, &issuer_guard);
	if (error == 0)
		error = six_domain_effect_enter(domain, six_domain_generation(domain),
		    six_domain_policy_epoch(domain), &effect);
	if (error == 0)
		error = mac_six_effect_guard_enter(child_grants, effect.sde_generation,
		    effect.sde_policy_epoch, &child_guard);
	if (error != 0)
		goto out_guards;
	error = mac_six_context_alloc(child_grants, principal_id,
	    six_domain_id(domain), effect.sde_generation, effect.sde_policy_epoch,
	    personality, MAC_SIX_CONTEXT_COMPAT | MAC_SIX_CONTEXT_DEVELOPER |
	    (system_identity ? MAC_SIX_CONTEXT_SYSTEM : 0),
	    domain, &context);
	if (error != 0)
		goto out_guards;
	uip = uifind(uid);
	change_euid(cred, uip);
	change_ruid(cred, uip);
	change_svuid(cred, uid);
	uifree(uip);
	crsetgroups_and_egid(cred, 0, NULL, gid);
	change_rgid(cred, gid);
	change_svgid(cred, gid);
	MAC_SIX_SLOT_SET(cred->cr_label, context);
	cred->cr_flags &= ~CRED_FLAG_SIX_SHADOW;
	cred->cr_flags |= CRED_FLAG_SIX_DEVELOPER;
	if (system_identity)
		cred->cr_flags |= CRED_FLAG_SIX_SYSTEM;
	mac_six_context_drop(old_context);
out_guards:
	mac_six_effect_guard_exit(&child_guard);
	six_domain_effect_exit(&effect);
	mac_six_effect_guard_exit(&issuer_guard);
out_grants:
	mac_six_grant_set_drop(issuer_grants);
	return (error);
}

int
mac_six_developer_domain(const struct ucred *cred, struct six_domain **domainp)
{
	struct mac_six_context *context;
	int error;

	if (domainp == NULL)
		return (EINVAL);
	*domainp = NULL;
	if (cred == NULL || (cred->cr_flags & CRED_FLAG_SIX_DEVELOPER) == 0)
		return (0);
	if (!mac_six_cred_developer(cred))
		return (EAUTH);
	context = mac_six_context_get(cred);
	error = mac_six_grant_set_check(context->msc_grant_set,
	    context->msc_domain_generation, context->msc_policy_epoch);
	if (error != 0)
		return (error);
	six_domain_hold(context->msc_domain);
	*domainp = context->msc_domain;
	return (0);
}

int
mac_six_cred_domain(const struct ucred *cred, struct six_domain **domainp)
{
	struct mac_six_context *context;
	int error;

	if (domainp == NULL)
		return (EINVAL);
	*domainp = NULL;
	if (!mac_six_cred_locked(cred))
		return (0);
	if ((cred->cr_flags & CRED_FLAG_SIX_DEVELOPER) != 0)
		return (mac_six_developer_domain(cred, domainp));
	context = mac_six_context_get(cred);
	if (context == NULL ||
	    (cred->cr_flags & CRED_FLAG_SIX_SHADOW) == 0 ||
	    !mac_six_context_valid(context->msc_personality,
	    context->msc_confinement_flags))
		return (EAUTH);
	if (context->msc_domain == NULL)
		return (EAUTH);
	if (context->msc_principal_id == 0 ||
	    context->msc_domain_id != six_domain_id(context->msc_domain) ||
	    context->msc_domain_generation !=
	    six_domain_generation(context->msc_domain) ||
	    context->msc_grant_set != six_domain_grant_set(context->msc_domain))
		return (EAUTH);
	error = mac_six_grant_set_check(context->msc_grant_set,
	    context->msc_domain_generation, context->msc_policy_epoch);
	if (error != 0)
		return (error);
	six_domain_hold(context->msc_domain);
	*domainp = context->msc_domain;
	return (0);
}

int
mac_six_developer_exec(const struct ucred *cred, uint32_t personality,
    bool credential_setid)
{
	struct six_domain *domain;
	int error;

	if (cred == NULL)
		return (EINVAL);
	if ((cred->cr_flags & CRED_FLAG_SIX_DEVELOPER) == 0)
		return (0);
	if (credential_setid || (personality != SIX_PERSONALITY_BSD &&
	    personality != SIX_PERSONALITY_LINUX))
		return (EAUTH);
	error = mac_six_developer_domain(cred, &domain);
	if (domain != NULL)
		six_domain_drop(domain);
	return (error);
}

int
mac_six_cred_match(const struct ucred *cred,
    struct six_grant_set *grant_set, uint64_t principal_id,
    uint64_t domain_id, uint64_t domain_generation, uint64_t policy_epoch,
    uint32_t personality, uint32_t confinement_flags)
{
	struct mac_six_context *context;

	if (cred == NULL || (cred->cr_flags & CRED_FLAG_SIX_SHADOW) == 0)
		return (EAUTH);
	context = mac_six_context_get(cred);
	if (context == NULL || grant_set == NULL)
		return (EAUTH);
	if (context->msc_grant_set != grant_set ||
	    context->msc_principal_id != principal_id ||
	    context->msc_domain_id != domain_id ||
	    context->msc_domain_generation != domain_generation ||
	    context->msc_policy_epoch != policy_epoch ||
	    context->msc_personality != personality ||
	    context->msc_confinement_flags != confinement_flags)
		return (EAUTH);
	return (0);
}

int
mac_six_cred_verify(const struct ucred *cred,
    struct six_grant_set *grant_set, uint64_t principal_id,
    uint64_t domain_id, uint64_t domain_generation, uint64_t policy_epoch,
    uint32_t personality, uint32_t confinement_flags)
{
	int error;

	error = mac_six_cred_match(cred, grant_set, principal_id, domain_id,
	    domain_generation, policy_epoch, personality, confinement_flags);
	if (error != 0)
		return (error);
	return (mac_six_grant_set_check(grant_set, domain_generation,
	    policy_epoch));
}

int
mac_six_subject_acquire(const struct ucred *cred,
    struct mac_six_subject_token *token, struct six_grant_set **grant_setp)
{
	struct mac_six_context *context;
	struct six_grant_set *grant_set;
	int error;

	if (token == NULL || grant_setp == NULL)
		return (EINVAL);
	memset(token, 0, sizeof(*token));
	*grant_setp = NULL;
	if (cred == NULL || ((cred->cr_flags & CRED_FLAG_SIX_SHADOW) == 0 &&
	    !mac_six_cred_developer(cred)))
		return (EAUTH);
	context = mac_six_context_get(cred);
	if (context == NULL)
		return (EAUTH);
	grant_set = context->msc_grant_set;
	mac_six_grant_set_hold(grant_set);
	error = mac_six_grant_set_check(grant_set,
	    context->msc_domain_generation, context->msc_policy_epoch);
	if (error != 0) {
		mac_six_grant_set_drop(grant_set);
		return (error);
	}
	token->mst_principal_id = context->msc_principal_id;
	token->mst_domain_id = context->msc_domain_id;
	token->mst_domain_generation = context->msc_domain_generation;
	token->mst_policy_epoch = context->msc_policy_epoch;
	token->mst_personality = context->msc_personality;
	token->mst_confinement_flags = context->msc_confinement_flags;
	*grant_setp = grant_set;
	return (0);
}

int
mac_six_subject_token(const struct ucred *cred,
    struct mac_six_subject_token *token)
{
	struct six_grant_set *grant_set;
	int error;

	error = mac_six_subject_acquire(cred, token, &grant_set);
	if (error == 0)
		mac_six_grant_set_drop(grant_set);
	return (error);
}

int
mac_six_process_check(const struct ucred *subject, const struct ucred *target)
{
	struct mac_six_subject_token subject_token, target_token;
	bool subject_managed, target_managed;

	subject_managed = mac_six_cred_managed(subject);
	target_managed = mac_six_cred_managed(target);
	if (!subject_managed && !target_managed)
		return (0);
	if (!subject_managed || !target_managed)
		return (ESRCH);
	if (mac_six_subject_token(subject, &subject_token) != 0 ||
	    mac_six_subject_token(target, &target_token) != 0)
		return (ESRCH);
	if (subject_token.mst_domain_id != target_token.mst_domain_id ||
	    subject_token.mst_domain_generation !=
	    target_token.mst_domain_generation)
		return (ESRCH);
	return (0);
}

int
mac_six_vnode_resource_prepare(struct vnode *vp,
    const struct six_resource_key *key, struct six_domain *domain,
    uint64_t generation, struct six_resource_tag **tagp)
{
	struct six_resource_key current;
	struct six_resource_tag *tag;
	int error;

	if (vp == NULL || vp->v_label == NULL || key == NULL || tagp == NULL)
		return (EINVAL);
	*tagp = NULL;
	if (domain == NULL || generation == 0)
		return (ENOTCAPABLE);
	ASSERT_VOP_ELOCKED(vp, "mac_six_vnode_resource_prepare");
	tag = MAC_SIX_RESOURCE_SLOT(vp->v_label);
	if (tag != NULL) {
		error = six_resource_tag_key(tag, &current);
		if (error != 0 || memcmp(&current, key, sizeof(current)) != 0)
			return (EAUTH);
		six_resource_tag_hold(tag);
		*tagp = tag;
		return (0);
	}
	error = six_resource_tag_alloc_cache(key, domain, generation, &tag);
	if (error != 0)
		return (error);
	*tagp = tag;
	return (0);
}

int
mac_six_vnode_resource_acquire(struct vnode *vp,
    const struct six_resource_key *key, struct six_domain *domain,
    uint64_t generation, struct six_resource_tag **tagp)
{
	struct six_resource_tag *tag;
	int error;

	if (tagp == NULL)
		return (EINVAL);
	*tagp = NULL;
	error = mac_six_vnode_resource_prepare(vp, key, domain, generation, &tag);
	if (error != 0)
		return (error);
	if (MAC_SIX_RESOURCE_SLOT(vp->v_label) == NULL) {
		MAC_SIX_SLOT_SET(vp->v_label, tag);
		six_resource_tag_hold(tag);
	}
	*tagp = tag;
	return (0);
}

int
mac_six_vnode_resource_persist(struct vnode *vp, struct six_resource_tag *tag)
{
	struct mac_six_resource_label disk_label;
	struct six_resource_key key;
	int error;

	if (vp == NULL || vp->v_label == NULL || tag == NULL)
		return (EINVAL);
	ASSERT_VOP_ELOCKED(vp, "mac_six_vnode_resource_persist");
	if (MAC_SIX_RESOURCE_SLOT(vp->v_label) != NULL &&
	    MAC_SIX_RESOURCE_SLOT(vp->v_label) != tag)
		return (EAUTH);
	error = six_resource_tag_key(tag, &key);
	if (error != 0)
		return (error);
	memset(&disk_label, 0, sizeof(disk_label));
	disk_label.msl_magic = MAC_SIX_RESOURCE_LABEL_MAGIC;
	disk_label.msl_version = MAC_SIX_RESOURCE_LABEL_VERSION;
	disk_label.msl_size = sizeof(disk_label);
	disk_label.msl_key = key;
	error = vn_extattr_set(vp, IO_NODELOCKED, EXTATTR_NAMESPACE_SYSTEM,
	    MAC_SIX_RESOURCE_EXTATTR, sizeof(disk_label),
	    (char *)&disk_label, curthread);
	if (error != 0)
		return (error);
	if (MAC_SIX_RESOURCE_SLOT(vp->v_label) == NULL) {
		MAC_SIX_SLOT_SET(vp->v_label, tag);
		six_resource_tag_hold(tag);
	}
	return (0);
}

int
mac_six_vnode_bind_ipc(struct vnode *vp, struct six_resource_tag *tag)
{
	struct six_resource_key key;
	struct six_resource_tag *current;
	int error;

	if (vp == NULL || vp->v_label == NULL || tag == NULL)
		return (EINVAL);
	ASSERT_VOP_ELOCKED(vp, "mac_six_vnode_bind_ipc");
	error = six_resource_tag_key(tag, &key);
	if (error != 0)
		return (error);
	if (key.srk_class != SIX_RESOURCE_IPC ||
	    key.srk_flags != (SIX_RESOURCE_KEY_TEMPORARY |
	    SIX_RESOURCE_KEY_DIRECTIONAL))
		return (EAUTH);
	current = MAC_SIX_RESOURCE_SLOT(vp->v_label);
	if (current != NULL && current != tag)
		return (EAUTH);
	if (current == NULL) {
		six_resource_tag_hold(tag);
		MAC_SIX_SLOT_SET(vp->v_label, tag);
	}
	return (0);
}

int
mac_six_vnode_resource_hold(struct vnode *vp, uint32_t resource_class,
    struct six_resource_tag **tagp)
{
	struct six_resource_key key;
	struct six_resource_tag *tag;

	if (vp == NULL || vp->v_label == NULL || tagp == NULL)
		return (EINVAL);
	*tagp = NULL;
	tag = MAC_SIX_RESOURCE_SLOT(vp->v_label);
	if (tag == NULL || six_resource_tag_key(tag, &key) != 0 ||
	    key.srk_class != resource_class)
		return (EACCES);
	six_resource_tag_hold(tag);
	*tagp = tag;
	return (0);
}

int
mac_six_effect_guard_enter(struct six_grant_set *grant_set,
    uint64_t domain_generation, uint64_t policy_epoch,
    struct mac_six_effect_guard *guard)
{
	int error;

	if (grant_set == NULL || guard == NULL || domain_generation == 0 ||
	    policy_epoch == 0)
		return (EINVAL);
	memset(guard, 0, sizeof(*guard));
	mac_six_grant_set_hold(grant_set);
	mtx_lock(&grant_set->mgs_lock);
	if (grant_set->mgs_state != MAC_SIX_GRANT_SET_ACTIVE)
		error = ECANCELED;
	else if (grant_set->mgs_domain_generation != domain_generation ||
	    grant_set->mgs_policy_epoch != policy_epoch)
		error = ESTALE;
	else if (grant_set->mgs_active_effects == ~0U)
		error = EOVERFLOW;
	else {
		grant_set->mgs_active_effects++;
		guard->meg_grant_set = grant_set;
		guard->meg_active = true;
		error = 0;
	}
	mtx_unlock(&grant_set->mgs_lock);
	if (error != 0)
		mac_six_grant_set_drop(grant_set);
	return (error);
}

void
mac_six_effect_guard_exit(struct mac_six_effect_guard *guard)
{
	struct six_grant_set *grant_set;

	if (guard == NULL || !guard->meg_active)
		return;
	grant_set = guard->meg_grant_set;
	mtx_lock(&grant_set->mgs_lock);
	KASSERT(grant_set->mgs_active_effects != 0,
	    ("SIX effect guard underflow"));
	grant_set->mgs_active_effects--;
	if (grant_set->mgs_active_effects == 0)
		cv_broadcast(&grant_set->mgs_drain);
	mtx_unlock(&grant_set->mgs_lock);
	guard->meg_grant_set = NULL;
	guard->meg_active = false;
	mac_six_grant_set_drop(grant_set);
}

int
mac_six_procdesc_tag_alloc(const struct ucred *target,
    struct six_domain *owner, uint64_t generation,
    struct mac_six_procdesc_tag **tagp)
{
	struct mac_six_context *context;
	struct mac_six_procdesc_tag *tag;
	struct mac_six_subject_token token;
	struct six_domain_charge *memory;
	int error;

	if (tagp == NULL)
		return (EINVAL);
	*tagp = NULL;
	if (owner == NULL || generation == 0)
		return (EINVAL);
	error = mac_six_subject_token(target, &token);
	if (error != 0)
		return (error);
	context = mac_six_context_get(target);
	if (context == NULL)
		return (EAUTH);
	error = six_domain_charge_try_acquire(owner, SIX_DOMAIN_CHARGE_MEMORY,
	    sizeof(*tag), generation, &memory);
	if (error != 0)
		return (error);
	tag = malloc(sizeof(*tag), M_MAC_SIX, M_NOWAIT | M_ZERO);
	if (tag == NULL) {
		six_domain_charge_release(memory);
		return (ENOMEM);
	}
	refcount_init(&tag->mpt_refs, 1);
	tag->mpt_memory_charge = memory;
	mtx_init(&tag->mpt_lock, "SIX procdesc", NULL, MTX_DEF);
	cv_init(&tag->mpt_drain, "SIX procdesc drain");
	mac_six_grant_set_hold(context->msc_grant_set);
	tag->mpt_grant_set = context->msc_grant_set;
	tag->mpt_target = token;
	*tagp = tag;
	return (0);
}

void
mac_six_procdesc_tag_hold(struct mac_six_procdesc_tag *tag)
{

	refcount_acquire(&tag->mpt_refs);
}

void
mac_six_procdesc_tag_drop(struct mac_six_procdesc_tag *tag)
{
	struct six_domain_charge *memory;

	if (tag == NULL || !refcount_release(&tag->mpt_refs))
		return;
	KASSERT(tag->mpt_active_effects == 0 && tag->mpt_grant_refs == 0 &&
	    tag->mpt_close_thread == NULL && !tag->mpt_close_active &&
	    !tag->mpt_close_control && !tag->mpt_close_pending &&
	    !tag->mpt_close_native,
	    ("destroying live SIX procdesc tag"));
	mac_six_grant_set_drop(tag->mpt_grant_set);
	cv_destroy(&tag->mpt_drain);
	mtx_destroy(&tag->mpt_lock);
	memory = tag->mpt_memory_charge;
	free(tag, M_MAC_SIX);
	six_domain_charge_release(memory);
}

static bool
mac_six_procdesc_rights_bounded(uint32_t rights)
{

	return ((rights & ~MAC_SIX_PROCDESC_RIGHTS_ALL) == 0);
}

int
mac_six_procdesc_grant_alloc(struct mac_six_procdesc_tag *tag,
    struct mac_six_procdesc_grant *parent, uint32_t rights,
    struct six_domain *owner, uint64_t generation,
    struct mac_six_procdesc_grant **grantp)
{
	struct mac_six_procdesc_grant *cursor;
	struct mac_six_procdesc_grant *grant;
	struct six_domain_charge *memory;
	int error;

	if (grantp == NULL)
		return (EINVAL);
	*grantp = NULL;
	if (tag == NULL || owner == NULL || generation == 0 ||
	    !mac_six_procdesc_rights_bounded(rights))
		return (EINVAL);
	error = six_domain_charge_try_acquire(owner, SIX_DOMAIN_CHARGE_MEMORY,
	    sizeof(*grant), generation, &memory);
	if (error != 0)
		return (error);
	grant = malloc(sizeof(*grant), M_MAC_SIX, M_NOWAIT | M_ZERO);
	if (grant == NULL) {
		six_domain_charge_release(memory);
		return (ENOMEM);
	}
	mtx_lock(&tag->mpt_lock);
	error = tag->mpt_revoked ? ECANCELED : 0;
	if (error == 0 && (tag->mpt_close_thread != NULL ||
	    tag->mpt_close_active))
		error = ECANCELED;
	if (error == 0 && parent != NULL && !parent->mpg_registered)
		error = ECANCELED;
	for (cursor = parent; error == 0 && cursor != NULL;
	    cursor = cursor->mpg_parent) {
		if (cursor->mpg_tag != tag || cursor->mpg_revoked)
			error = ECANCELED;
		else if ((rights & ~cursor->mpg_rights) != 0)
			error = ENOTCAPABLE;
	}
	if (error == 0 && tag->mpt_grant_refs == ~0U)
		error = EOVERFLOW;
	if (error == 0) {
		tag->mpt_grant_refs++;
		tag->mpt_close_pending = false;
		grant->mpg_parent = parent;
		grant->mpg_tag = tag;
		grant->mpg_memory_charge = memory;
		grant->mpg_rights = rights;
		grant->mpg_registered = true;
		mac_six_procdesc_tag_hold(tag);
		*grantp = grant;
		error = 0;
	}
	mtx_unlock(&tag->mpt_lock);
	if (error != 0) {
		free(grant, M_MAC_SIX);
		six_domain_charge_release(memory);
	}
	return (error);
}

void
mac_six_procdesc_grant_drop(struct mac_six_procdesc_grant *grant)
{
	struct mac_six_procdesc_tag *tag;
	struct six_domain_charge *memory;

	if (grant == NULL)
		return;
	tag = grant->mpg_tag;
	mtx_lock(&tag->mpt_lock);
	KASSERT(!grant->mpg_registered && grant->mpg_active_effects == 0,
	    ("destroying live SIX procdesc grant"));
	mtx_unlock(&tag->mpt_lock);
	memory = grant->mpg_memory_charge;
	free(grant, M_MAC_SIX);
	mac_six_procdesc_tag_drop(tag);
	six_domain_charge_release(memory);
}

int
mac_six_procdesc_grant_update_begin(
    struct mac_six_procdesc_grant *grant, uint32_t new_rights)
{
	struct mac_six_procdesc_tag *tag;
	int error;

	if (grant == NULL || !mac_six_procdesc_rights_bounded(new_rights))
		return (EINVAL);
	tag = grant->mpg_tag;
	mtx_lock(&tag->mpt_lock);
	if (tag->mpt_revoked || !grant->mpg_registered)
		error = ECANCELED;
	else if ((new_rights & ~grant->mpg_rights) != 0)
		error = EINVAL;
	else {
		grant->mpg_rights = new_rights;
		six_wait_notify(tag);
		error = 0;
	}
	mtx_unlock(&tag->mpt_lock);
	return (error);
}

void
mac_six_procdesc_grant_unregister_begin(
    struct mac_six_procdesc_grant *grant, bool close_authorized)
{
	struct mac_six_procdesc_tag *tag;

	if (grant == NULL)
		return;
	tag = grant->mpg_tag;
	mtx_lock(&tag->mpt_lock);
	KASSERT(grant->mpg_registered && tag->mpt_grant_refs != 0,
	    ("unregistering stale SIX procdesc grant"));
	grant->mpg_registered = false;
	tag->mpt_grant_refs--;
	six_wait_notify(tag);
	tag->mpt_close_pending = tag->mpt_grant_refs == 0 &&
	    close_authorized && !tag->mpt_revoked &&
	    (grant->mpg_rights & MAC_SIX_PROCDESC_CONTROL) != 0;
	mtx_unlock(&tag->mpt_lock);
}

void
mac_six_procdesc_grant_revoke_begin(
    struct mac_six_procdesc_grant *grant)
{
	struct mac_six_procdesc_tag *tag;

	if (grant == NULL)
		return;
	tag = grant->mpg_tag;
	mtx_lock(&tag->mpt_lock);
	KASSERT(grant->mpg_registered && tag->mpt_grant_refs != 0,
	    ("revoking stale SIX procdesc grant"));
	grant->mpg_registered = false;
	grant->mpg_revoked = true;
	six_wait_notify(tag);
	tag->mpt_grant_refs--;
	tag->mpt_close_pending = false;
	mtx_unlock(&tag->mpt_lock);
}

void
mac_six_procdesc_grant_drain(struct mac_six_procdesc_grant *grant)
{
	struct mac_six_procdesc_tag *tag;

	if (grant == NULL)
		return;
	tag = grant->mpg_tag;
	mtx_lock(&tag->mpt_lock);
	while (grant->mpg_active_effects != 0)
		cv_wait(&tag->mpt_drain, &tag->mpt_lock);
	mtx_unlock(&tag->mpt_lock);
}

void
mac_six_procdesc_tag_revoke_begin(struct mac_six_procdesc_tag *tag)
{

	if (tag == NULL)
		return;
	mtx_lock(&tag->mpt_lock);
	tag->mpt_revoked = true;
	six_wait_notify(tag);
	tag->mpt_close_pending = false;
	tag->mpt_close_thread = NULL;
	tag->mpt_close_control = false;
	tag->mpt_close_native = false;
	mtx_unlock(&tag->mpt_lock);
}

void
mac_six_procdesc_tag_revoke_drain(struct mac_six_procdesc_tag *tag)
{

	if (tag == NULL)
		return;
	mtx_lock(&tag->mpt_lock);
	while (tag->mpt_active_effects != 0)
		cv_wait(&tag->mpt_drain, &tag->mpt_lock);
	mtx_unlock(&tag->mpt_lock);
}

static int
mac_six_procdesc_close_arm_impl(struct mac_six_procdesc_tag *tag,
    struct thread *td, bool native)
{
	int error;

	if (tag == NULL || td == NULL)
		return (EINVAL);
	mtx_lock(&tag->mpt_lock);
	if (tag->mpt_close_thread != NULL || tag->mpt_close_active)
		error = ENOTCAPABLE;
	else if (tag->mpt_grant_refs != 0)
		error = tag->mpt_revoked ? ECANCELED : ENOTCAPABLE;
	else {
		tag->mpt_close_control = tag->mpt_close_pending &&
		    !tag->mpt_revoked;
		tag->mpt_close_pending = false;
		tag->mpt_close_thread = td;
		tag->mpt_close_native = native;
		error = 0;
	}
	mtx_unlock(&tag->mpt_lock);
	return (error);
}

int
mac_six_procdesc_close_arm(struct mac_six_procdesc_tag *tag,
    struct thread *td)
{

	return (mac_six_procdesc_close_arm_impl(tag, td, false));
}

/* Caller retains the deferred native close provenance guards through fdrop. */
int
mac_six_procdesc_close_arm_native(struct mac_six_procdesc_tag *tag,
    struct thread *td)
{

	return (mac_six_procdesc_close_arm_impl(tag, td, true));
}

void
mac_six_procdesc_close_disarm(struct mac_six_procdesc_tag *tag,
    struct thread *td)
{

	if (tag == NULL || td == NULL)
		return;
	mtx_lock(&tag->mpt_lock);
	tag->mpt_close_pending = false;
	if (tag->mpt_close_thread == td) {
		tag->mpt_close_thread = NULL;
		tag->mpt_close_control = false;
		tag->mpt_close_native = false;
	}
	mtx_unlock(&tag->mpt_lock);
}

static int
mac_six_procdesc_guard_enter_impl(struct mac_six_procdesc_tag *tag,
    struct mac_six_procdesc_grant *grant, const struct ucred *subject,
    struct thread *close_td, bool *close_controlp, uint32_t rights,
    bool close, bool internal, bool native,
    struct mac_six_procdesc_guard *guard)
{
	struct mac_six_procdesc_grant *cursor;
	struct mac_six_subject_token subject_token;
	bool allowed, grant_revoked, native_close;
	int error;

	if (guard == NULL)
		return (EINVAL);
	memset(guard, 0, sizeof(*guard));
	if (rights == 0 || !mac_six_procdesc_rights_bounded(rights))
		return (EINVAL);
	if (close_controlp != NULL)
		*close_controlp = false;
	if (native && (tag == NULL || grant == NULL || close || internal))
		return (EAUTH);
	if (tag == NULL)
		return (mac_six_cred_managed(subject) ? EAUTH : 0);
	native_close = false;
	if (close && !internal) {
		mtx_lock(&tag->mpt_lock);
		native_close = close_td != NULL &&
		    tag->mpt_close_thread == close_td && tag->mpt_close_native;
		mtx_unlock(&tag->mpt_lock);
	}
	if (!internal && !native_close && subject == NULL)
		return (EAUTH);
	if (!internal && !native_close) {
		error = mac_six_subject_token(subject, &subject_token);
		if (error != 0)
			return (EAUTH);
		if (native && subject_token.mst_personality != SIX_PERSONALITY_NATIVE)
			return (EAUTH);
		if (!native && (subject_token.mst_domain_id !=
		    tag->mpt_target.mst_domain_id ||
		    subject_token.mst_domain_generation !=
		    tag->mpt_target.mst_domain_generation))
			return (EAUTH);
	}
	error = mac_six_effect_guard_enter(tag->mpt_grant_set,
	    tag->mpt_target.mst_domain_generation,
	    tag->mpt_target.mst_policy_epoch, &guard->mpg_domain_guard);
	if (error != 0)
		return (error);
	mac_six_procdesc_tag_hold(tag);
	mtx_lock(&tag->mpt_lock);
	grant_revoked = false;
	if (!internal && close)
		allowed = close_td != NULL && tag->mpt_close_thread == close_td &&
		    tag->mpt_close_native == native_close;
	else {
		allowed = !tag->mpt_revoked;
	}
	if (allowed && !internal && !close) {
		allowed = grant != NULL && grant->mpg_tag == tag &&
		    grant->mpg_registered &&
		    (rights & ~grant->mpg_rights) == 0;
		for (cursor = grant; allowed && cursor != NULL;
		    cursor = cursor->mpg_parent) {
			if (cursor->mpg_revoked) {
				grant_revoked = true;
				allowed = false;
			} else
				allowed = (rights & ~cursor->mpg_rights) == 0;
		}
	}
	if (!allowed)
		error = tag->mpt_revoked || grant_revoked ? ECANCELED :
		    ENOTCAPABLE;
	else if (tag->mpt_active_effects == ~0U)
		error = EOVERFLOW;
	else {
		for (cursor = grant; cursor != NULL;
		    cursor = cursor->mpg_parent) {
			if (cursor->mpg_active_effects == ~0U) {
				error = EOVERFLOW;
				break;
			}
		}
	}
	if (allowed && error == 0) {
		tag->mpt_active_effects++;
		for (cursor = grant; cursor != NULL;
		    cursor = cursor->mpg_parent)
			cursor->mpg_active_effects++;
		if (close) {
			KASSERT(!tag->mpt_close_active,
			    ("concurrent SIX procdesc close"));
			if (close_controlp != NULL)
				*close_controlp = tag->mpt_close_control;
			tag->mpt_revoked = true;
			tag->mpt_close_pending = false;
			tag->mpt_close_thread = NULL;
			tag->mpt_close_active = true;
			tag->mpt_close_control = false;
			tag->mpt_close_native = false;
			guard->mpg_close = true;
		}
		guard->mpg_grant = grant;
		guard->mpg_tag = tag;
		guard->mpg_active = true;
	}
	mtx_unlock(&tag->mpt_lock);
	if (error != 0) {
		mac_six_procdesc_tag_drop(tag);
		mac_six_effect_guard_exit(&guard->mpg_domain_guard);
	}
	return (error);
}

int
mac_six_procdesc_guard_enter(struct mac_six_procdesc_tag *tag,
    struct mac_six_procdesc_grant *grant, const struct ucred *subject,
    uint32_t rights, struct mac_six_procdesc_guard *guard)
{

	return (mac_six_procdesc_guard_enter_impl(tag, grant, subject, NULL,
	    NULL, rights, false, false, false, guard));
}

/* Caller retains native handle, origin and caller-domain effect guards. */
int
mac_six_procdesc_capability_enter(struct mac_six_procdesc_tag *tag,
    struct mac_six_procdesc_grant *grant, const struct ucred *subject,
    uint32_t rights, struct mac_six_procdesc_guard *guard)
{

	return (mac_six_procdesc_guard_enter_impl(tag, grant, subject, NULL,
	    NULL, rights, false, false, true, guard));
}

int
mac_six_procdesc_close_guard_enter(struct mac_six_procdesc_tag *tag,
    struct thread *td, const struct ucred *subject,
    struct mac_six_procdesc_guard *guard)
{

	return (mac_six_procdesc_close_guard_enter_mode(tag, td, subject,
	    NULL, guard));
}

int
mac_six_procdesc_close_guard_enter_mode(struct mac_six_procdesc_tag *tag,
    struct thread *td, const struct ucred *subject, bool *controlp,
    struct mac_six_procdesc_guard *guard)
{

	return (mac_six_procdesc_guard_enter_impl(tag, NULL, subject, td,
	    controlp, MAC_SIX_PROCDESC_CONTROL, true, false, false, guard));
}

int
mac_six_procdesc_tag_live(struct mac_six_procdesc_tag *tag)
{
	struct mac_six_procdesc_guard guard;
	int error;

	error = mac_six_procdesc_guard_enter_impl(tag, NULL, NULL, NULL, NULL,
	    MAC_SIX_PROCDESC_OBSERVE, false, true, false, &guard);
	mac_six_procdesc_guard_exit(&guard);
	return (error);
}

void
mac_six_procdesc_guard_exit(struct mac_six_procdesc_guard *guard)
{
	struct mac_six_procdesc_grant *grant;
	struct mac_six_procdesc_tag *tag;

	if (guard == NULL || !guard->mpg_active)
		return;
	grant = guard->mpg_grant;
	tag = guard->mpg_tag;
	mtx_lock(&tag->mpt_lock);
	KASSERT(tag->mpt_active_effects != 0,
	    ("SIX procdesc effect guard underflow"));
	if (guard->mpg_close) {
		KASSERT(tag->mpt_close_active,
		    ("SIX procdesc close guard inactive"));
		tag->mpt_close_active = false;
	}
	tag->mpt_active_effects--;
	for (; grant != NULL; grant = grant->mpg_parent) {
		KASSERT(grant->mpg_active_effects != 0,
		    ("SIX procdesc grant effect underflow"));
		grant->mpg_active_effects--;
	}
	if (tag->mpt_active_effects == 0 ||
	    guard->mpg_grant != NULL)
		cv_broadcast(&tag->mpt_drain);
	mtx_unlock(&tag->mpt_lock);
	guard->mpg_grant = NULL;
	guard->mpg_tag = NULL;
	guard->mpg_active = false;
	guard->mpg_close = false;
	mac_six_procdesc_tag_drop(tag);
	mac_six_effect_guard_exit(&guard->mpg_domain_guard);
}

static void
mac_six_cred_init_label(struct label *label)
{

	MAC_SIX_SLOT_SET(label, NULL);
}

static void
mac_six_cred_copy_label(struct label *src, struct label *dest)
{
	struct mac_six_context *context, *old_context;

	context = src == NULL ? NULL : MAC_SIX_SLOT(src);
	if (context != NULL)
		mac_six_context_hold(context);
	old_context = MAC_SIX_SLOT(dest);
	MAC_SIX_SLOT_SET(dest, context);
	if (old_context != NULL)
		mac_six_context_drop(old_context);
}

static void
mac_six_cred_destroy_label(struct label *label)
{
	struct mac_six_context *context;

	context = MAC_SIX_SLOT(label);
	MAC_SIX_SLOT_SET(label, NULL);
	if (context != NULL)
		mac_six_context_drop(context);
}

static void
mac_six_vnode_init_label(struct label *label)
{

	MAC_SIX_SLOT_SET(label, NULL);
}

static void
mac_six_vnode_copy_label(struct label *src, struct label *dest)
{
	struct six_resource_tag *old_tag, *tag;

	tag = src == NULL ? NULL : MAC_SIX_RESOURCE_SLOT(src);
	if (tag != NULL)
		six_resource_tag_hold(tag);
	old_tag = MAC_SIX_RESOURCE_SLOT(dest);
	MAC_SIX_SLOT_SET(dest, tag);
	if (old_tag != NULL)
		six_resource_tag_drop(old_tag);
}

static void
mac_six_vnode_destroy_label(struct label *label)
{
	struct six_resource_tag *tag;

	tag = MAC_SIX_RESOURCE_SLOT(label);
	MAC_SIX_SLOT_SET(label, NULL);
	if (tag != NULL)
		six_resource_tag_drop(tag);
}

static uint32_t
mac_six_device_class(const struct cdev *dev)
{
	const char *name;

	name = dev == NULL ? NULL : dev->si_name;
	if (name == NULL)
		return (SIX_DEVICE_CLASS_MEDIATED);
	if (strncmp(name, "dri/card", 8) == 0 || strncmp(name, "fb", 2) == 0)
		return (SIX_DEVICE_CLASS_DISPLAY_CAPTURE);
	if (strncmp(name, "dri/render", 10) == 0 ||
	    strncmp(name, "drm/", 4) == 0)
		return (SIX_DEVICE_CLASS_GPU_RENDER);
	if (strncmp(name, "input/", 6) == 0 || strncmp(name, "kbd", 3) == 0 ||
	    strncmp(name, "ukbd", 4) == 0 || strncmp(name, "ums", 3) == 0)
		return (SIX_DEVICE_CLASS_INPUT);
	if (strncmp(name, "video", 5) == 0 || strncmp(name, "webcam", 6) == 0)
		return (SIX_DEVICE_CLASS_CAMERA);
	if (strncmp(name, "dsp", 3) == 0 || strncmp(name, "mixer", 5) == 0 ||
	    strncmp(name, "sndstat", 7) == 0)
		return (SIX_DEVICE_CLASS_MICROPHONE);
	if (strncmp(name, "ada", 3) == 0 || strncmp(name, "da", 2) == 0 ||
	    strncmp(name, "nvme", 4) == 0 || strncmp(name, "mmcsd", 5) == 0)
		return (SIX_DEVICE_CLASS_RAW_STORAGE);
	return (SIX_DEVICE_CLASS_MEDIATED);
}

static void
mac_six_devfs_create_device(struct ucred *cred __unused,
    struct mount *mp __unused, struct cdev *dev,
    struct devfs_dirent *de __unused, struct label *delabel)
{
	struct six_resource_key key;
	struct six_resource_tag *tag;

	memset(&key, 0, sizeof(key));
	key.srk_scope = mac_six_device_class(dev);
	key.srk_object = (uint64_t)(uintptr_t)dev;
	key.srk_generation = mac_six_random_cookie();
	key.srk_class = key.srk_scope == SIX_DEVICE_CLASS_DISPLAY_CAPTURE ?
	    SIX_RESOURCE_DISPLAY : SIX_RESOURCE_DEVICE;
	key.srk_flags = SIX_RESOURCE_KEY_DIRECTIONAL;
	if (six_resource_tag_alloc(&key, &tag) != 0)
		return;
	if (MAC_SIX_RESOURCE_SLOT(delabel) == NULL)
		MAC_SIX_SLOT_SET(delabel, tag);
	else
		six_resource_tag_drop(tag);
}

static void
mac_six_devfs_vnode_associate(struct mount *mp __unused,
    struct label *mplabel __unused, struct devfs_dirent *de __unused,
    struct label *delabel, struct vnode *vp __unused, struct label *vplabel)
{

	mac_six_vnode_copy_label(delabel, vplabel);
}

static int
mac_six_vnode_associate_extattr(struct mount *mp __unused,
    struct label *mplabel __unused, struct vnode *vp,
    struct label *vplabel)
{
	struct mac_six_resource_label disk_label;
	struct six_resource_tag *tag;
	int length, error;

	memset(&disk_label, 0, sizeof(disk_label));
	length = sizeof(disk_label);
	error = vn_extattr_get(vp, IO_NODELOCKED, EXTATTR_NAMESPACE_SYSTEM,
	    MAC_SIX_RESOURCE_EXTATTR, &length, (char *)&disk_label, curthread);
	if (error == ENOATTR || error == EOPNOTSUPP)
		return (0);
	if (error != 0)
		return (error);
	if (length != sizeof(disk_label) ||
	    disk_label.msl_magic != MAC_SIX_RESOURCE_LABEL_MAGIC ||
	    disk_label.msl_version != MAC_SIX_RESOURCE_LABEL_VERSION ||
	    disk_label.msl_size != sizeof(disk_label) ||
	    disk_label.msl_reserved[0] != 0 ||
	    disk_label.msl_reserved[1] != 0)
		return (EAUTH);
	error = six_resource_tag_alloc_cache_cred(&disk_label.msl_key,
	    curthread->td_ucred, &tag);
	if (error != 0)
		return (error);
	if (MAC_SIX_RESOURCE_SLOT(vplabel) != NULL) {
		six_resource_tag_drop(tag);
		return (EAUTH);
	}
	MAC_SIX_SLOT_SET(vplabel, tag);
	return (0);
}

static void
mac_six_vnode_associate_singlelabel(struct mount *mp __unused,
    struct label *mplabel __unused, struct vnode *vp __unused,
    struct label *vplabel __unused)
{
}

static int
mac_six_vnode_resource_check(const struct ucred *cred, struct label *label,
    uint64_t rights)
{
	struct mac_six_subject_token subject;
	struct six_resource_key key;
	struct six_resource_guard guard;
	struct six_resource_tag *tag;
	int error;

	tag = label == NULL ? NULL : MAC_SIX_RESOURCE_SLOT(label);
	if (!mac_six_cred_managed(cred))
		return (tag != NULL && six_resource_tag_key(tag, &key) == 0 &&
		    key.srk_class == SIX_RESOURCE_IPC ? EACCES : 0);
	if (tag == NULL || rights == 0 || six_resource_tag_key(tag, &key) != 0)
		return (EACCES);
	if (key.srk_class == SIX_RESOURCE_IPC) {
		/* A queue vnode exposes metadata, not the message payload. */
		if (key.srk_flags != (SIX_RESOURCE_KEY_TEMPORARY |
		    SIX_RESOURCE_KEY_DIRECTIONAL) ||
		    (rights & ~(SIX_RIGHT_FILE_READ | SIX_RIGHT_FILE_STAT |
		    SIX_RIGHT_FILE_WRITE | SIX_RIGHT_FILE_MUTATE |
		    MAC_SIX_RESOURCE_POLL)) != 0)
			return (EACCES);
		rights = ((rights & (SIX_RIGHT_FILE_READ | SIX_RIGHT_FILE_STAT)) != 0 ?
		    MAC_SIX_RESOURCE_STAT : 0) |
		    ((rights & (SIX_RIGHT_FILE_WRITE | SIX_RIGHT_FILE_MUTATE)) != 0 ?
		    MAC_SIX_RESOURCE_MUTATE : 0) |
		    (rights & MAC_SIX_RESOURCE_POLL);
	}
	if (key.srk_class == SIX_RESOURCE_FILE &&
	    mac_six_subject_token(cred, &subject) == 0 &&
	    (subject.mst_confinement_flags & MAC_SIX_CONTEXT_LAUNCH_ROOT) != 0)
		return (0);
	error = six_resource_guard_lookup(tag, cred, rights, &guard);
	if (error != 0)
		return (EACCES);
	six_resource_guard_exit(&guard);
	return (0);
}

static int
mac_six_vnode_cred_check(struct ucred *active_cred, struct ucred *file_cred,
    struct label *label, uint64_t rights)
{

	if (mac_six_cred_managed(active_cred))
		return (mac_six_vnode_resource_check(active_cred, label, rights));
	if (mac_six_cred_managed(file_cred))
		return (EACCES);
	return (mac_six_vnode_resource_check(active_cred, label, rights));
}

static uint64_t
mac_six_vnode_access_rights(struct label *label, accmode_t accmode)
{
	struct six_resource_key key;
	struct six_resource_tag *tag;
	uint64_t rights;

	tag = label == NULL ? NULL : MAC_SIX_RESOURCE_SLOT(label);
	if (tag != NULL && six_resource_tag_key(tag, &key) == 0 &&
	    (key.srk_class == SIX_RESOURCE_DEVICE ||
	    key.srk_class == SIX_RESOURCE_DISPLAY)) {
		rights = 0;
		if ((accmode & VREAD) != 0)
			rights |= SIX_RIGHT_DEVICE_READ;
		if ((accmode & (VWRITE | VAPPEND)) != 0)
			rights |= SIX_RIGHT_DEVICE_WRITE;
		if ((accmode & (VEXEC | VADMIN_PERMS)) != 0)
			return (0);
		return (rights == 0 ? SIX_RIGHT_DEVICE_POLL : rights);
	}
	rights = 0;
	if ((accmode & VREAD) != 0)
		rights |= SIX_RIGHT_FILE_READ;
	if ((accmode & (VWRITE | VAPPEND)) != 0)
		rights |= SIX_RIGHT_FILE_WRITE;
	if ((accmode & VEXEC) != 0)
		rights |= SIX_RIGHT_FILE_EXEC;
	if ((accmode & VSTAT_PERMS) != 0)
		rights |= SIX_RIGHT_FILE_STAT;
	if ((accmode & VADMIN_PERMS) != 0)
		rights |= SIX_RIGHT_FILE_MUTATE;
	return (rights == 0 ? SIX_RIGHT_FILE_STAT : rights);
}

static int
mac_six_vnode_check_access(struct ucred *cred, struct vnode *vp __unused,
    struct label *vplabel, accmode_t accmode)
{

	return (mac_six_vnode_resource_check(cred, vplabel,
	    mac_six_vnode_access_rights(vplabel, accmode)));
}

static int
mac_six_vnode_check_lookup(struct ucred *cred, struct vnode *dvp __unused,
    struct label *dvplabel, struct componentname *cnp __unused)
{
	struct mac_six_subject_token subject;

	/*
	 * The kernel launch root admits state and images by path, so it may
	 * search directories that carry no resource tag.  Every other managed
	 * task still needs a granted tag for each directory it walks.
	 */
	if (mac_six_cred_managed(cred) && dvplabel != NULL &&
	    MAC_SIX_RESOURCE_SLOT(dvplabel) == NULL &&
	    mac_six_subject_token(cred, &subject) == 0 &&
	    (subject.mst_confinement_flags & MAC_SIX_CONTEXT_LAUNCH_ROOT) != 0)
		return (0);
	return (mac_six_vnode_resource_check(cred, dvplabel,
	    SIX_RIGHT_FILE_STAT));
}

static int
mac_six_vnode_check_open(struct ucred *cred, struct vnode *vp __unused,
    struct label *vplabel, accmode_t accmode)
{

	return (mac_six_vnode_resource_check(cred, vplabel,
	    mac_six_vnode_access_rights(vplabel, accmode)));
}

static int
mac_six_vnode_check_exec(struct ucred *cred, struct vnode *vp __unused,
	struct label *vplabel, struct image_params *imgp,
	struct label *execlabel __unused)
{

	if ((cred->cr_flags & CRED_FLAG_SIX_DEVELOPER) != 0 &&
	    (!mac_six_cred_developer(cred) || imgp == NULL ||
	    imgp->attr == NULL ||
	    (imgp->attr->va_mode & (S_ISUID | S_ISGID)) != 0))
		return (EAUTH);
	if (imgp != NULL && imgp->args != NULL &&
	    imgp->args->exec_vp_authorized)
		return (0);
	return (mac_six_vnode_resource_check(cred, vplabel,
	    SIX_RIGHT_FILE_EXEC));
}

static int
mac_six_vnode_check_read(struct ucred *active_cred,
    struct ucred *file_cred, struct vnode *vp __unused,
    struct label *vplabel)
{

	return (mac_six_vnode_cred_check(active_cred, file_cred, vplabel,
	    mac_six_vnode_access_rights(vplabel, VREAD)));
}

static int
mac_six_vnode_check_write(struct ucred *active_cred,
    struct ucred *file_cred, struct vnode *vp __unused,
    struct label *vplabel)
{

	return (mac_six_vnode_cred_check(active_cred, file_cred, vplabel,
	    mac_six_vnode_access_rights(vplabel, VWRITE)));
}

static int
mac_six_vnode_check_poll(struct ucred *active_cred,
    struct ucred *file_cred, struct vnode *vp __unused,
    struct label *vplabel)
{
	struct six_resource_key key;
	struct six_resource_tag *tag;
	uint64_t rights;

	tag = vplabel == NULL ? NULL : MAC_SIX_RESOURCE_SLOT(vplabel);
	rights = tag != NULL && six_resource_tag_key(tag, &key) == 0 &&
	    key.srk_class == SIX_RESOURCE_IPC ? MAC_SIX_RESOURCE_POLL :
	    mac_six_vnode_access_rights(vplabel, 0);
	return (mac_six_vnode_cred_check(active_cred, file_cred, vplabel, rights));
}

static uint64_t
mac_six_vnode_map_rights(int prot)
{
	uint64_t rights;

	rights = SIX_RIGHT_FILE_MAP;
	if ((prot & PROT_READ) != 0)
		rights |= SIX_RIGHT_FILE_READ;
	if ((prot & PROT_WRITE) != 0)
		rights |= SIX_RIGHT_FILE_WRITE;
	if ((prot & PROT_EXEC) != 0)
		rights |= SIX_RIGHT_FILE_EXEC;
	return (rights);
}

static uint64_t
mac_six_device_map_rights(int prot)
{
	uint64_t rights;

	if ((prot & PROT_EXEC) != 0)
		return (0);
	rights = SIX_RIGHT_DEVICE_MAP;
	if ((prot & PROT_READ) != 0)
		rights |= SIX_RIGHT_DEVICE_READ;
	if ((prot & PROT_WRITE) != 0)
		rights |= SIX_RIGHT_DEVICE_WRITE;
	return (rights);
}

static int
mac_six_vnode_map_check(struct ucred *cred, struct label *vplabel, int prot,
    int flags)
{
	struct mac_six_subject_token subject;
	struct six_resource_key key;
	struct six_resource_tag *tag;

	if (!mac_six_cred_managed(cred))
		return (0);
	tag = vplabel == NULL ? NULL : MAC_SIX_RESOURCE_SLOT(vplabel);
	if (tag == NULL || six_resource_tag_key(tag, &key) != 0)
		return (EACCES);
	if (key.srk_class == SIX_RESOURCE_FILE &&
	    mac_six_subject_token(cred, &subject) == 0 &&
	    (subject.mst_confinement_flags & MAC_SIX_CONTEXT_LAUNCH_ROOT) != 0)
		return (0);
	if (key.srk_class == SIX_RESOURCE_DEVICE ||
	    key.srk_class == SIX_RESOURCE_DISPLAY)
		return (mac_six_vnode_resource_check(cred, vplabel,
		    mac_six_device_map_rights(prot)));
	if ((key.srk_class != SIX_RESOURCE_FILE &&
	    key.srk_class != SIX_RESOURCE_STATE) ||
	    (key.srk_class == SIX_RESOURCE_FILE &&
	    (prot & PROT_WRITE) != 0 && (flags & MAP_PRIVATE) == 0) ||
	    (key.srk_class == SIX_RESOURCE_STATE && (prot & PROT_EXEC) != 0))
		return (EACCES);
	return (mac_six_vnode_resource_check(cred, vplabel,
	    mac_six_vnode_map_rights(prot)));
}

int
mac_six_vnode_mapping_enter(const struct ucred *cred, struct vnode *vp,
    int prot, int flags, struct six_resource_guard *guard)
{
	struct mac_six_subject_token subject;
	struct six_resource_key key;
	struct six_resource_tag *tag;

	if (guard == NULL)
		return (EINVAL);
	memset(guard, 0, sizeof(*guard));
	if (!mac_six_cred_managed(cred))
		return (0);
	tag = vp == NULL || vp->v_label == NULL ? NULL :
	    MAC_SIX_RESOURCE_SLOT(vp->v_label);
	if (tag == NULL || six_resource_tag_key(tag, &key) != 0)
		return (EACCES);
	if (key.srk_class == SIX_RESOURCE_FILE &&
	    mac_six_subject_token(cred, &subject) == 0 &&
	    (subject.mst_confinement_flags & MAC_SIX_CONTEXT_LAUNCH_ROOT) != 0)
		return (0);
	if ((flags & MAP_FIXED) != 0 ||
	    (prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC))
		return (EACCES);
	if (key.srk_class == SIX_RESOURCE_DEVICE ||
	    key.srk_class == SIX_RESOURCE_DISPLAY)
		return (six_resource_guard_lookup(tag, cred,
		    mac_six_device_map_rights(prot), guard));
	if ((key.srk_class != SIX_RESOURCE_FILE &&
	    key.srk_class != SIX_RESOURCE_STATE) ||
	    (key.srk_class == SIX_RESOURCE_FILE &&
	    (prot & PROT_WRITE) != 0 && (flags & MAP_PRIVATE) == 0) ||
	    (key.srk_class == SIX_RESOURCE_STATE && (prot & PROT_EXEC) != 0))
		return (EACCES);
	return (six_resource_guard_lookup(tag, cred,
	    mac_six_vnode_map_rights(prot), guard));
}

static int
mac_six_vnode_check_mmap(struct ucred *cred, struct vnode *vp __unused,
    struct label *vplabel, int prot, int flags)
{

	if ((prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC))
		return (mac_six_cred_managed(cred) ? EACCES : 0);
	return (mac_six_vnode_map_check(cred, vplabel, prot, flags));
}

static uint64_t
mac_six_device_class_right(uint64_t device_class)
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

static bool
mac_six_device_ioctl_group_allowed(uint64_t device_class, u_long command)
{
	int group;

	group = IOCGROUP(command);
	switch (device_class) {
	case SIX_DEVICE_CLASS_GPU_RENDER:
		return (group == 'd');
	case SIX_DEVICE_CLASS_INPUT:
		return (group == 'U' || group == 'K' || group == 'k');
	case SIX_DEVICE_CLASS_CAMERA:
		return (group == 'V');
	case SIX_DEVICE_CLASS_MICROPHONE:
		return (group == 'A' || group == 'M' || group == 'm');
	case SIX_DEVICE_CLASS_RAW_STORAGE:
		return (group == 'd');
	case SIX_DEVICE_CLASS_DISPLAY_CAPTURE:
		return (group == 'F' || group == 'f' || group == 'd');
	default:
		return (false);
	}
}

int
mac_six_device_ioctl_enter(const struct ucred *cred, struct vnode *vp,
    u_long command, struct six_resource_guard *guard)
{
	struct six_resource_key key;
	struct six_resource_tag *tag;
	uint64_t class_right;

	if (guard == NULL)
		return (EINVAL);
	memset(guard, 0, sizeof(*guard));
	if (!mac_six_cred_managed(cred))
		return (0);
	tag = vp == NULL || vp->v_label == NULL ? NULL :
	    MAC_SIX_RESOURCE_SLOT(vp->v_label);
	if (tag == NULL || six_resource_tag_key(tag, &key) != 0 ||
	    (key.srk_class != SIX_RESOURCE_DEVICE &&
	    key.srk_class != SIX_RESOURCE_DISPLAY) ||
	    !mac_six_device_ioctl_group_allowed(key.srk_scope, command))
		return (EACCES);
	class_right = mac_six_device_class_right(key.srk_scope);
	if (class_right == 0)
		return (EACCES);
	return (six_resource_guard_lookup(tag, cred,
	    SIX_RIGHT_DEVICE_IOCTL | class_right, guard));
}

static int
mac_six_vnode_check_mprotect(struct ucred *cred,
    struct vnode *vp __unused, struct label *vplabel, int prot)
{

	if ((prot & (PROT_WRITE | PROT_EXEC)) == (PROT_WRITE | PROT_EXEC))
		return (mac_six_cred_managed(cred) ? EACCES : 0);
	return (mac_six_vnode_map_check(cred, vplabel, prot, 0));
}

static void
mac_six_vnode_check_mmap_downgrade(struct ucred *cred,
    struct vnode *vp __unused, struct label *vplabel, int *prot)
{

	if (!mac_six_cred_managed(cred))
		return;
	if (mac_six_vnode_map_check(cred, vplabel, *prot, MAP_PRIVATE) != 0) {
		*prot = 0;
		return;
	}
	if ((*prot & PROT_WRITE) != 0 &&
	    mac_six_vnode_resource_check(cred, vplabel,
	    SIX_RIGHT_FILE_MAP | SIX_RIGHT_FILE_WRITE) != 0)
		*prot &= ~PROT_WRITE;
	if ((*prot & PROT_EXEC) != 0 &&
	    mac_six_vnode_resource_check(cred, vplabel,
	    SIX_RIGHT_FILE_MAP | SIX_RIGHT_FILE_EXEC) != 0)
		*prot &= ~PROT_EXEC;
}

static int
mac_six_vnode_check_stat(struct ucred *active_cred,
    struct ucred *file_cred, struct vnode *vp __unused,
    struct label *vplabel)
{

	return (mac_six_vnode_cred_check(active_cred, file_cred, vplabel,
	    SIX_RIGHT_FILE_STAT));
}

static int
mac_six_vnode_check_readdir(struct ucred *cred,
    struct vnode *dvp __unused, struct label *dvplabel)
{

	return (mac_six_vnode_resource_check(cred, dvplabel,
	    SIX_RIGHT_FILE_READ));
}

static int
mac_six_vnode_check_readlink(struct ucred *cred,
    struct vnode *vp __unused, struct label *vplabel)
{

	return (mac_six_vnode_resource_check(cred, vplabel,
	    SIX_RIGHT_FILE_READ));
}

static int
mac_six_vnode_check_chdir(struct ucred *cred, struct vnode *dvp __unused,
    struct label *dvplabel)
{

	return (mac_six_vnode_resource_check(cred, dvplabel,
	    SIX_RIGHT_FILE_STAT));
}

static int
mac_six_vnode_check_chroot(struct ucred *cred, struct vnode *dvp __unused,
    struct label *dvplabel)
{

	return (mac_six_cred_managed(cred) ? EACCES : 0);
}

static int
mac_six_vnode_mutate_check(struct ucred *cred, struct label *label)
{

	return (mac_six_vnode_resource_check(cred, label,
	    SIX_RIGHT_FILE_MUTATE));
}

static int
mac_six_vnode_check_relabel(struct ucred *cred, struct vnode *vp __unused,
    struct label *vplabel, struct label *newlabel __unused)
{

	return (mac_six_cred_managed(cred) ||
	    (newlabel != NULL && MAC_SIX_RESOURCE_SLOT(newlabel) != NULL) ?
	    EPERM : mac_six_vnode_mutate_check(cred, vplabel));
}

static int
mac_six_vnode_check_revoke(struct ucred *cred, struct vnode *vp __unused,
    struct label *vplabel)
{

	return (mac_six_vnode_mutate_check(cred, vplabel));
}

static int
mac_six_vnode_check_create(struct ucred *cred, struct vnode *dvp __unused,
    struct label *dvplabel, struct componentname *cnp __unused,
    struct vattr *vap __unused)
{

	return (mac_six_vnode_mutate_check(cred, dvplabel));
}

static int
mac_six_vnode_check_link(struct ucred *cred, struct vnode *dvp __unused,
    struct label *dvplabel, struct vnode *vp __unused,
    struct label *vplabel, struct componentname *cnp __unused)
{
	int error;

	error = mac_six_vnode_mutate_check(cred, dvplabel);
	return (error == 0 ? mac_six_vnode_mutate_check(cred, vplabel) : error);
}

static int
mac_six_vnode_check_unlink(struct ucred *cred, struct vnode *dvp __unused,
    struct label *dvplabel, struct vnode *vp __unused,
    struct label *vplabel, struct componentname *cnp __unused)
{
	int error;

	error = mac_six_vnode_mutate_check(cred, dvplabel);
	return (error == 0 ? mac_six_vnode_mutate_check(cred, vplabel) : error);
}

static int
mac_six_vnode_check_rename_from(struct ucred *cred,
    struct vnode *dvp __unused, struct label *dvplabel,
    struct vnode *vp __unused, struct label *vplabel,
    struct componentname *cnp __unused)
{
	int error;

	error = mac_six_vnode_mutate_check(cred, dvplabel);
	return (error == 0 ? mac_six_vnode_mutate_check(cred, vplabel) : error);
}

static int
mac_six_vnode_check_rename_to(struct ucred *cred,
    struct vnode *dvp __unused, struct label *dvplabel,
    struct vnode *vp __unused, struct label *vplabel, int samedir __unused,
    struct componentname *cnp __unused)
{
	int error;

	error = mac_six_vnode_mutate_check(cred, dvplabel);
	if (error == 0 && vplabel != NULL)
		error = mac_six_vnode_mutate_check(cred, vplabel);
	return (error);
}

static int
mac_six_vnode_check_getacl(struct ucred *cred, struct vnode *vp __unused,
    struct label *vplabel, acl_type_t type __unused)
{

	return (mac_six_vnode_resource_check(cred, vplabel,
	    SIX_RIGHT_FILE_STAT));
}

static int
mac_six_vnode_check_getextattr(struct ucred *cred,
    struct vnode *vp __unused, struct label *vplabel,
    int attrnamespace __unused, const char *name __unused)
{

	return (mac_six_vnode_resource_check(cred, vplabel,
	    SIX_RIGHT_FILE_STAT));
}

static int
mac_six_vnode_check_listextattr(struct ucred *cred,
    struct vnode *vp __unused, struct label *vplabel,
    int attrnamespace __unused)
{

	return (mac_six_vnode_resource_check(cred, vplabel,
	    SIX_RIGHT_FILE_STAT));
}

static int
mac_six_vnode_check_setacl(struct ucred *cred, struct vnode *vp __unused,
    struct label *vplabel, acl_type_t type __unused, struct acl *acl __unused)
{

	return (mac_six_vnode_mutate_check(cred, vplabel));
}

static int
mac_six_vnode_check_deleteacl(struct ucred *cred,
    struct vnode *vp __unused, struct label *vplabel,
    acl_type_t type __unused)
{

	return (mac_six_vnode_mutate_check(cred, vplabel));
}

static int
mac_six_vnode_check_setextattr(struct ucred *cred,
    struct vnode *vp __unused, struct label *vplabel,
    int attrnamespace __unused, const char *name __unused)
{

	return (mac_six_vnode_mutate_check(cred, vplabel));
}

static int
mac_six_vnode_check_deleteextattr(struct ucred *cred,
    struct vnode *vp __unused, struct label *vplabel,
    int attrnamespace __unused, const char *name __unused)
{

	return (mac_six_vnode_mutate_check(cred, vplabel));
}

static int
mac_six_vnode_check_setowner(struct ucred *cred,
    struct vnode *vp __unused, struct label *vplabel, uid_t uid __unused,
    gid_t gid __unused)
{

	return (mac_six_vnode_mutate_check(cred, vplabel));
}

static int
mac_six_vnode_check_setmode(struct ucred *cred, struct vnode *vp __unused,
    struct label *vplabel, mode_t mode __unused)
{

	return (mac_six_vnode_mutate_check(cred, vplabel));
}

static int
mac_six_vnode_check_setflags(struct ucred *cred,
    struct vnode *vp __unused, struct label *vplabel, u_long flags __unused)
{

	return (mac_six_vnode_mutate_check(cred, vplabel));
}

static int
mac_six_vnode_check_setutimes(struct ucred *cred,
    struct vnode *vp __unused, struct label *vplabel,
    struct timespec atime __unused, struct timespec mtime __unused)
{

	return (mac_six_vnode_mutate_check(cred, vplabel));
}

static int
mac_six_vnode_create_extattr(struct ucred *cred,
    struct mount *mp __unused, struct label *mplabel __unused,
    struct vnode *dvp __unused, struct label *dvplabel __unused,
    struct vnode *vp __unused, struct label *vplabel __unused,
    struct componentname *cnp __unused)
{

	return (mac_six_cred_managed(cred) ? EACCES : 0);
}

static int
mac_six_vnode_setlabel_extattr(struct ucred *cred,
    struct vnode *vp __unused, struct label *vplabel,
    struct label *intlabel)
{

	if (mac_six_cred_managed(cred) ||
	    (intlabel != NULL && MAC_SIX_RESOURCE_SLOT(intlabel) != NULL))
		return (EPERM);
	return (mac_six_vnode_mutate_check(cred, vplabel));
}

static void
mac_six_vnode_relabel(struct ucred *cred __unused,
    struct vnode *vp __unused, struct label *vplabel __unused,
    struct label *newlabel __unused)
{
}

static int
mac_six_cred_check_relabel(struct ucred *cred, struct label *newlabel)
{

	if (mac_six_cred_locked(cred) ||
	    (newlabel != NULL && MAC_SIX_SLOT(newlabel) != NULL))
		return (EPERM);
	return (0);
}

static int
mac_six_cred_check_setcred(u_int flags __unused,
    const struct ucred *old_cred, struct ucred *new_cred)
{

	if (mac_six_cred_locked(old_cred) || mac_six_cred_locked(new_cred))
		return (EPERM);
	return (0);
}

static int
mac_six_cred_check_setegid(struct ucred *cred, gid_t egid __unused)
{

	return (mac_six_cred_locked(cred) ? EPERM : 0);
}

static int
mac_six_cred_check_seteuid(struct ucred *cred, uid_t euid __unused)
{

	return (mac_six_cred_locked(cred) ? EPERM : 0);
}

static int
mac_six_cred_check_setgid(struct ucred *cred, gid_t gid)
{

	if (mac_six_cred_developer(cred) && gid == cred->cr_gid)
		return (0);
	return (mac_six_cred_locked(cred) ? EPERM : 0);
}

static int
mac_six_cred_check_setgroups(struct ucred *cred, int ngroups __unused,
    gid_t *gidset __unused)
{

	return (mac_six_cred_locked(cred) ? EPERM : 0);
}

static int
mac_six_cred_check_setregid(struct ucred *cred, gid_t rgid __unused,
    gid_t egid __unused)
{

	return (mac_six_cred_locked(cred) ? EPERM : 0);
}

static int
mac_six_cred_check_setresgid(struct ucred *cred, gid_t rgid __unused,
    gid_t egid __unused, gid_t sgid __unused)
{

	return (mac_six_cred_locked(cred) ? EPERM : 0);
}

static int
mac_six_cred_check_setresuid(struct ucred *cred, uid_t ruid __unused,
    uid_t euid __unused, uid_t suid __unused)
{

	return (mac_six_cred_locked(cred) ? EPERM : 0);
}

static int
mac_six_cred_check_setreuid(struct ucred *cred, uid_t ruid __unused,
    uid_t euid __unused)
{

	return (mac_six_cred_locked(cred) ? EPERM : 0);
}

static int
mac_six_cred_check_setuid(struct ucred *cred, uid_t uid)
{

	if (mac_six_cred_developer(cred) && uid == cred->cr_uid)
		return (0);
	return (mac_six_cred_locked(cred) ? EPERM : 0);
}

static int
mac_six_cred_check_visible(struct ucred *subject, struct ucred *target)
{

	return (mac_six_process_check(subject, target));
}

static int
mac_six_priv_check(struct ucred *cred, int priv)
{

	if (priv == PRIV_VM_MLOCK || priv == PRIV_VM_MUNLOCK)
		return (0);
	return (mac_six_cred_locked(cred) ? EPERM : 0);
}

static int
mac_six_system_check_sysctl(struct ucred *cred,
    struct sysctl_oid *oidp __unused, void *arg1 __unused,
    int arg2 __unused, struct sysctl_req *req __unused)
{
	struct mac_six_context *context;

	context = mac_six_context_get(cred);
	return (mac_six_cred_managed(cred) && context != NULL &&
	    (context->msc_confinement_flags & MAC_SIX_CONTEXT_COMPAT) != 0 ?
	    EPERM : 0);
}

static int
mac_six_proc_check_debug(struct ucred *cred, struct proc *p)
{

	return (mac_six_process_check(cred, p->p_ucred));
}

static int
mac_six_proc_check_sched(struct ucred *cred, struct proc *p)
{

	return (mac_six_process_check(cred, p->p_ucred));
}

static int
mac_six_proc_check_signal(struct ucred *cred, struct proc *p,
    int signum __unused)
{

	return (mac_six_process_check(cred, p->p_ucred));
}

static int
mac_six_process_check_wait(const struct ucred *cred,
    const struct ucred *target, bool final_reap)
{

	if (final_reap)
		return (0);
	return (mac_six_process_check(cred, target));
}

static int
mac_six_proc_check_wait(struct ucred *cred, struct proc *p)
{
	bool final_reap;

	/*
	 * p_canwait binds cred to curproc and enters this hook with both the
	 * process tree and target process locked.  A detached managed task is
	 * handed to p_reaper so its zombie and PID have a final owner.  Admit
	 * only that final reap; live state remains hidden across domains.
	 */
	sx_assert(&proctree_lock, SA_LOCKED);
	final_reap = p->p_reaper == curproc && p->p_pptr == curproc &&
	    p->p_procdesc == NULL && p->p_state == PRS_ZOMBIE;
	return (mac_six_process_check_wait(cred, p->p_ucred, final_reap));
}

#ifdef SIX_DEVELOPMENT_NATIVE
static volatile u_int mac_six_selftest_status;

enum mac_six_bind_test_operation {
	MAC_SIX_BIND_TEST_BIND = 1,
	MAC_SIX_BIND_TEST_REVOKE,
};

struct mac_six_bind_test_gate {
	struct mtx	mbtg_lock;
	struct cv	mbtg_cv;
	struct cv	mbtg_drain_cv;
	struct six_grant_set *mbtg_grant_set;
	u_int		mbtg_readers;
	bool		mbtg_reached;
	bool		mbtg_release;
};

struct mac_six_bind_test_work {
	struct mac_six_bind_test_gate *mbtw_gate;
	struct six_grant_set *mbtw_grant_set;
	struct ucred	*mbtw_cred;
	enum mac_six_bind_test_operation mbtw_operation;
	uint64_t	mbtw_domain_generation;
	uint64_t	mbtw_policy_epoch;
	int		mbtw_error;
	bool		mbtw_created;
	bool		mbtw_done;
};

static struct mac_six_bind_test_gate *mac_six_bind_test_gate;
static struct mtx mac_six_bind_test_registry_lock;
MTX_SYSINIT(mac_six_bind_test_registry, &mac_six_bind_test_registry_lock,
    "SIX MAC bind test registry", MTX_DEF);

static void
mac_six_bind_test_pause(struct six_grant_set *grant_set)
{
	struct mac_six_bind_test_gate *gate;

	mtx_lock(&mac_six_bind_test_registry_lock);
	gate = mac_six_bind_test_gate;
	if (gate != NULL && gate->mbtg_grant_set == grant_set)
		gate->mbtg_readers++;
	else
		gate = NULL;
	mtx_unlock(&mac_six_bind_test_registry_lock);
	if (gate == NULL)
		return;
	mtx_lock(&gate->mbtg_lock);
	gate->mbtg_reached = true;
	cv_broadcast(&gate->mbtg_cv);
	while (!gate->mbtg_release)
		cv_wait(&gate->mbtg_cv, &gate->mbtg_lock);
	mtx_unlock(&gate->mbtg_lock);
	mtx_lock(&mac_six_bind_test_registry_lock);
	KASSERT(gate->mbtg_readers != 0,
	    ("SIX MAC bind test reader underflow"));
	gate->mbtg_readers--;
	if (gate->mbtg_readers == 0)
		cv_broadcast(&gate->mbtg_drain_cv);
	mtx_unlock(&mac_six_bind_test_registry_lock);
}

static void
mac_six_bind_test_gate_init(struct mac_six_bind_test_gate *gate,
    struct six_grant_set *grant_set)
{

	memset(gate, 0, sizeof(*gate));
	mtx_init(&gate->mbtg_lock, "SIX MAC bind test", NULL, MTX_DEF);
	cv_init(&gate->mbtg_cv, "SIX MAC bind test");
	cv_init(&gate->mbtg_drain_cv, "SIX MAC bind test drain");
	gate->mbtg_grant_set = grant_set;
	mtx_lock(&mac_six_bind_test_registry_lock);
	KASSERT(mac_six_bind_test_gate == NULL,
	    ("SIX MAC bind test gate already active"));
	mac_six_bind_test_gate = gate;
	mtx_unlock(&mac_six_bind_test_registry_lock);
}

static int
mac_six_bind_test_wait(struct mac_six_bind_test_gate *gate, bool *condition)
{
	int error;

	error = 0;
	mtx_lock(&gate->mbtg_lock);
	while (!*condition) {
		error = cv_timedwait(&gate->mbtg_cv, &gate->mbtg_lock, 5 * hz);
		if (error != 0)
			break;
	}
	mtx_unlock(&gate->mbtg_lock);
	return (error == EWOULDBLOCK ? ETIMEDOUT : error);
}

static bool
mac_six_bind_test_done(struct mac_six_bind_test_work *work)
{
	bool done;

	mtx_lock(&work->mbtw_gate->mbtg_lock);
	done = work->mbtw_done;
	mtx_unlock(&work->mbtw_gate->mbtg_lock);
	return (done);
}

static void
mac_six_bind_test_worker(void *arg)
{
	struct mac_six_bind_test_work *work;
	int error;

	work = arg;
	switch (work->mbtw_operation) {
	case MAC_SIX_BIND_TEST_BIND:
		error = mac_six_cred_bind(work->mbtw_cred,
		    work->mbtw_grant_set, 1, 2,
		    work->mbtw_domain_generation, work->mbtw_policy_epoch, 1,
		    MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE);
		break;
	case MAC_SIX_BIND_TEST_REVOKE:
		error = mac_six_grant_set_revoke(work->mbtw_grant_set);
		break;
	default:
		error = EINVAL;
		break;
	}
	mtx_lock(&work->mbtw_gate->mbtg_lock);
	work->mbtw_error = error;
	work->mbtw_done = true;
	cv_broadcast(&work->mbtw_gate->mbtg_cv);
	mtx_unlock(&work->mbtw_gate->mbtg_lock);
	kthread_exit();
}

static int
mac_six_bind_test_work_start(struct mac_six_bind_test_work *work,
    struct mac_six_bind_test_gate *gate, struct six_grant_set *grant_set,
    struct ucred *cred, enum mac_six_bind_test_operation operation,
    uint64_t domain_generation, uint64_t policy_epoch)
{
	int error;

	memset(work, 0, sizeof(*work));
	work->mbtw_gate = gate;
	work->mbtw_grant_set = grant_set;
	work->mbtw_cred = cred;
	work->mbtw_operation = operation;
	work->mbtw_domain_generation = domain_generation;
	work->mbtw_policy_epoch = policy_epoch;
	error = kthread_add(mac_six_bind_test_worker, work, curproc, NULL, 0, 0,
	    "six MAC bind race");
	if (error == 0)
		work->mbtw_created = true;
	return (error);
}

static int
mac_six_bind_test_gate_stop(struct mac_six_bind_test_gate *gate,
    struct mac_six_bind_test_work *bind_work,
    struct mac_six_bind_test_work *revoke_work)
{
	int error;

	mtx_lock(&gate->mbtg_lock);
	gate->mbtg_release = true;
	cv_broadcast(&gate->mbtg_cv);
	mtx_unlock(&gate->mbtg_lock);
	error = 0;
	if (bind_work->mbtw_created)
		error = mac_six_bind_test_wait(gate, &bind_work->mbtw_done);
	if (error == 0 && revoke_work->mbtw_created)
		error = mac_six_bind_test_wait(gate, &revoke_work->mbtw_done);
	if (error != 0)
		panic("SIX MAC bind race worker timeout");
	mtx_lock(&mac_six_bind_test_registry_lock);
	KASSERT(mac_six_bind_test_gate == gate,
	    ("SIX MAC bind test gate changed during test"));
	mac_six_bind_test_gate = NULL;
	while (gate->mbtg_readers != 0)
		cv_wait(&gate->mbtg_drain_cv,
		    &mac_six_bind_test_registry_lock);
	mtx_unlock(&mac_six_bind_test_registry_lock);
	cv_destroy(&gate->mbtg_drain_cv);
	cv_destroy(&gate->mbtg_cv);
	mtx_destroy(&gate->mbtg_lock);
	return (0);
}

static int
mac_six_bind_test_wait_revoking(struct six_grant_set *grant_set,
    struct mac_six_bind_test_work *revoke_work)
{
	enum mac_six_grant_set_state state;
	u_int active_effects, attempt;

	for (attempt = 0; attempt < 5 * hz; attempt++) {
		mac_six_grant_set_snapshot(grant_set, &state, &active_effects);
		if (state == MAC_SIX_GRANT_SET_REVOKING)
			return (active_effects == 1 &&
			    !mac_six_bind_test_done(revoke_work) ? 0 : EIO);
		if (state != MAC_SIX_GRANT_SET_ACTIVE ||
		    mac_six_bind_test_done(revoke_work))
			return (EIO);
		pause("sixmrv", 1);
	}
	return (ETIMEDOUT);
}

static int
mac_six_effect_guard_selftest(void)
{
	const uint64_t domain_generation = UINT64_C(0x707);
	const uint64_t policy_epoch = UINT64_C(0x808);
	struct mac_six_bind_test_work bind_work, revoke_work;
	struct mac_six_bind_test_gate gate;
	struct six_grant_set *grant_set;
	struct ucred *admitted, *rejected;
	u_int active_effects;
	enum mac_six_grant_set_state state;
	int error, stop_error;

	memset(&bind_work, 0, sizeof(bind_work));
	memset(&revoke_work, 0, sizeof(revoke_work));
	grant_set = mac_six_grant_set_alloc(domain_generation, policy_epoch);
	admitted = crdup(curthread->td_ucred);
	rejected = crdup(curthread->td_ucred);
	admitted->cr_flags |= CRED_FLAG_SIX_SHADOW;
	rejected->cr_flags |= CRED_FLAG_SIX_SHADOW;
	if (mac_six_cred_bind(rejected, grant_set, 1, 2,
	    domain_generation + 1, policy_epoch, 1,
	    MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE) != ESTALE ||
	    mac_six_cred_bind(rejected, grant_set, 1, 2,
	    domain_generation, policy_epoch + 1, 1,
	    MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE) != ESTALE) {
		error = EIO;
		goto out;
	}
	mac_six_bind_test_gate_init(&gate, grant_set);
	error = mac_six_bind_test_work_start(&bind_work, &gate, grant_set,
	    admitted, MAC_SIX_BIND_TEST_BIND, domain_generation, policy_epoch);
	if (error == 0)
		error = mac_six_bind_test_wait(&gate, &gate.mbtg_reached);
	if (error == 0) {
		mac_six_grant_set_snapshot(grant_set, &state, &active_effects);
		if (state != MAC_SIX_GRANT_SET_ACTIVE || active_effects != 1 ||
		    mac_six_bind_test_done(&bind_work))
			error = EIO;
	}
	if (error == 0)
		error = mac_six_bind_test_work_start(&revoke_work, &gate,
		    grant_set, NULL, MAC_SIX_BIND_TEST_REVOKE,
		    domain_generation, policy_epoch);
	if (error == 0)
		error = mac_six_bind_test_wait_revoking(grant_set,
		    &revoke_work);
	if (error == 0 &&
	    mac_six_cred_bind(rejected, grant_set, 1, 2,
	    domain_generation, policy_epoch, 1,
	    MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE) != ECANCELED)
		error = EIO;
	stop_error = mac_six_bind_test_gate_stop(&gate, &bind_work,
	    &revoke_work);
	if (error == 0)
		error = stop_error;
	mac_six_grant_set_snapshot(grant_set, &state, &active_effects);
	if (error == 0 && (bind_work.mbtw_error != 0 ||
	    revoke_work.mbtw_error != 0 ||
	    state != MAC_SIX_GRANT_SET_DEAD || active_effects != 0 ||
	    mac_six_cred_match(admitted, grant_set, 1, 2,
	    domain_generation, policy_epoch, 1,
	    MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE) != 0 ||
	    mac_six_cred_bind(rejected, grant_set, 1, 2,
	    domain_generation, policy_epoch, 1,
	    MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE) != ECANCELED))
		error = EIO;
out:
	crfree(admitted);
	crfree(rejected);
	mac_six_grant_set_drop(grant_set);
	return (error);
}

static int
mac_six_selftest(void)
{
	const uint64_t principal_id = UINT64_C(0x101);
	const uint64_t domain_id = UINT64_C(0x202);
	struct mac_six_subject_token token;
	struct six_grant_set *grant_set;
	struct label *newlabel;
	struct ucred *compat, *copy, *corrupt, *cred, *plain, *unbound;
	int error;

	grant_set = mac_six_grant_set_alloc(1, 1);
	error = mac_six_effect_guard_selftest();
	if (error != 0) {
		mac_six_grant_set_drop(grant_set);
		return (error);
	}
	cred = crdup(curthread->td_ucred);
	compat = crdup(curthread->td_ucred);
	corrupt = crdup(curthread->td_ucred);
	plain = crdup(curthread->td_ucred);
	unbound = crdup(curthread->td_ucred);
	plain->cr_flags |= CRED_FLAG_SIX_SHADOW;
	error = mac_six_cred_clear_private(plain);
	plain->cr_flags &= ~CRED_FLAG_SIX_SHADOW;
	if (error != 0)
		goto out;
	cred->cr_flags |= CRED_FLAG_SIX_SHADOW;
	compat->cr_flags |= CRED_FLAG_SIX_SHADOW;
	corrupt->cr_flags |= CRED_FLAG_SIX_SHADOW;
	unbound->cr_flags |= CRED_FLAG_SIX_SHADOW;
	error = mac_six_cred_verify(unbound, grant_set, principal_id,
	    domain_id, 1, 1, 1, MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_NATIVE);
	if (error != EAUTH || mac_six_subject_token(unbound, &token) != EAUTH ||
	    mac_cred_check_relabel(corrupt, NULL) != EPERM ||
	    mac_cred_check_setcred(0, unbound, corrupt) != EPERM ||
	    mac_cred_check_setuid(corrupt, UID_NOBODY) != EPERM ||
	    mac_cred_check_setgid(corrupt, GID_NOBODY) != EPERM ||
	    mac_cred_check_setgroups(corrupt, 0, NULL) != EPERM ||
	    mac_priv_check(corrupt, 0) != EPERM ||
	    mac_six_cred_bind(cred, grant_set, 0,
	    domain_id, 1, 1, 1, MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_NATIVE) != EINVAL ||
	    mac_six_cred_bind(cred, grant_set, principal_id, 0, 1, 1, 1,
	    MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE) != EINVAL ||
	    mac_six_cred_bind(cred, grant_set, principal_id, domain_id, 0, 1,
	    1, MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE) != EINVAL ||
	    mac_six_cred_bind(cred, grant_set, principal_id, domain_id, 1, 0,
	    1, MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE) != EINVAL) {
		error = EIO;
		goto out;
	}
	error = mac_six_cred_bind(cred, grant_set, principal_id, domain_id,
	    1, 1, 1, MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE);
	if (error != 0)
		goto out;
	if (mac_six_cred_bind(compat, grant_set, principal_id, domain_id,
	    1, 1, SIX_PERSONALITY_BSD, MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_NATIVE) != EINVAL ||
	    mac_six_cred_bind(compat, grant_set, principal_id, domain_id,
	    1, 1, SIX_PERSONALITY_BSD, MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_COMPAT | MAC_SIX_CONTEXT_LAUNCH_ROOT) != EINVAL) {
		error = EIO;
		goto out;
	}
	error = mac_six_cred_bind(compat, grant_set, principal_id, domain_id,
	    1, 1, SIX_PERSONALITY_BSD, MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_COMPAT);
	if (error != 0)
		goto out;
	if (mac_six_subject_token(compat, &token) != 0 ||
	    token.mst_personality != SIX_PERSONALITY_BSD ||
	    token.mst_confinement_flags != (MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_COMPAT) ||
	    mac_six_system_check_sysctl(compat, NULL, NULL, 0, NULL) !=
	    EPERM || mac_six_system_check_sysctl(plain, NULL, NULL, 0,
	    NULL) != 0 || mac_six_system_check_sysctl(cred, NULL, NULL, 0,
	    NULL) != 0) {
		error = EIO;
		goto out;
	}
	if (mac_six_cred_verify(cred, grant_set, principal_id, domain_id,
	    1, 1, 1, MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE) != 0 ||
	    mac_six_cred_verify(cred, grant_set, principal_id + 1, domain_id,
	    1, 1, 1, MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_NATIVE) != EAUTH ||
	    mac_six_cred_verify(cred, grant_set, principal_id, domain_id + 1,
	    1, 1, 1, MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_NATIVE) != EAUTH ||
	    mac_six_subject_token(cred, &token) != 0 ||
	    token.mst_principal_id != principal_id ||
	    token.mst_domain_id != domain_id ||
	    token.mst_domain_generation != 1 || token.mst_policy_epoch != 1) {
		error = EIO;
		goto out;
	}
	copy = crdup(cred);
	crfree(cred);
	cred = copy;
	if (mac_six_cred_verify(cred, grant_set, principal_id, domain_id,
	    1, 1, 1, MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE) != 0) {
		error = EIO;
		goto out;
	}
	newlabel = mac_cred_label_alloc();
	mac_six_cred_copy_label(cred->cr_label, newlabel);
	if (mac_cred_check_relabel(plain, newlabel) != EPERM ||
	    mac_cred_check_relabel(cred, NULL) != EPERM ||
	    mac_cred_check_setcred(0, cred, cred) != EPERM ||
	    mac_cred_check_setuid(cred, UID_NOBODY) != EPERM ||
	    mac_cred_check_seteuid(cred, UID_NOBODY) != EPERM ||
	    mac_cred_check_setreuid(cred, UID_NOBODY,
	    UID_NOBODY) != EPERM ||
	    mac_cred_check_setresuid(cred, UID_NOBODY, UID_NOBODY,
	    UID_NOBODY) != EPERM ||
	    mac_cred_check_setgid(cred, GID_NOBODY) != EPERM ||
	    mac_cred_check_setegid(cred, GID_NOBODY) != EPERM ||
	    mac_cred_check_setregid(cred, GID_NOBODY,
	    GID_NOBODY) != EPERM ||
	    mac_cred_check_setresgid(cred, GID_NOBODY, GID_NOBODY,
	    GID_NOBODY) != EPERM ||
	    mac_cred_check_setgroups(cred, 0, NULL) != EPERM ||
	    mac_priv_check(cred, 0) != EPERM) {
		error = EIO;
		mac_cred_label_free(newlabel);
		goto out;
	}
	mac_cred_label_free(newlabel);
	mtx_lock(&cred->cr_mtx);
	cred->cr_users = 1;
	mtx_unlock(&cred->cr_mtx);
	if (mac_six_cred_bind(cred, grant_set, principal_id, domain_id, 1, 1,
	    1, MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE) != EBUSY) {
		error = EIO;
		goto out_users;
	}
	error = 0;
out_users:
	mtx_lock(&cred->cr_mtx);
	cred->cr_users = 0;
	mtx_unlock(&cred->cr_mtx);
	if (error != 0)
		goto out;
	if (mac_six_grant_set_advance_epoch(grant_set, 2, NULL, NULL) != 0 ||
	    mac_six_cred_verify(cred, grant_set, principal_id, domain_id, 1,
	    1, 1, MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_NATIVE) != ESTALE ||
	    mac_six_subject_token(cred, &token) != ESTALE)
		error = EIO;
out:
	crfree(compat);
	crfree(corrupt);
	crfree(plain);
	crfree(unbound);
	crfree(cred);
	mac_six_grant_set_drop(grant_set);
	return (error);
}

static struct six_domain *mac_six_test_domain_alloc(struct six_grant_set *,
    uint64_t, uint64_t, uint64_t);

static int
mac_six_procdesc_accounting_selftest(const struct ucred *target,
    struct six_domain *owner)
{
	struct six_domain_controller controller;
	struct six_domain_status initial, status;
	struct mac_six_procdesc_tag *tag, *refused_tag;
	struct mac_six_procdesc_grant *grant, *refused_grant;
	uint64_t memory, generation;
	int error, restore_error;

	memset(&controller, 0, sizeof(controller));
	tag = refused_tag = NULL;
	grant = refused_grant = NULL;
	generation = six_domain_generation(owner);
	six_domain_snapshot(owner, &initial);
	memory = initial.sds_used[SIX_DOMAIN_CHARGE_MEMORY];
	error = six_domain_controller_bind(owner, SIX_DOMAIN_RIGHTS_CONTROLLER,
	    &controller);
	if (error != 0)
		return (error);
	error = six_domain_set_limit(&controller, SIX_DOMAIN_CHARGE_MEMORY,
	    memory);
	if (error != 0)
		goto out;
	if (mac_six_procdesc_tag_alloc(target, owner, generation,
	    &refused_tag) != EDQUOT || refused_tag != NULL ||
	    mac_six_procdesc_tag_alloc(target, owner, generation + 1,
	    &refused_tag) != ESTALE || refused_tag != NULL) {
		error = EIO;
		goto out;
	}
	error = six_domain_set_limit(&controller, SIX_DOMAIN_CHARGE_MEMORY,
	    memory + sizeof(*tag));
	if (error == 0)
		error = mac_six_procdesc_tag_alloc(target, owner, generation, &tag);
	if (error != 0)
		goto out;
	if (mac_six_procdesc_grant_alloc(tag, NULL, MAC_SIX_PROCDESC_OBSERVE,
	    owner, generation, &refused_grant) != EDQUOT ||
	    refused_grant != NULL ||
	    mac_six_procdesc_grant_alloc(tag, NULL, MAC_SIX_PROCDESC_OBSERVE,
	    owner, generation + 1, &refused_grant) != ESTALE ||
	    refused_grant != NULL) {
		error = EIO;
		goto out;
	}
	six_domain_snapshot(owner, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != memory + sizeof(*tag)) {
		error = EIO;
		goto out;
	}
	error = six_domain_set_limit(&controller, SIX_DOMAIN_CHARGE_MEMORY,
	    memory + sizeof(*tag) + sizeof(*grant));
	if (error == 0)
		error = mac_six_procdesc_grant_alloc(tag, NULL,
		    MAC_SIX_PROCDESC_OBSERVE, owner, generation, &grant);
	if (error != 0)
		goto out;
	/* Drop the constructor reference; the grant still owns the tag. */
	mac_six_procdesc_tag_drop(tag);
	tag = NULL;
	six_domain_snapshot(owner, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != memory +
	    sizeof(struct mac_six_procdesc_tag) + sizeof(*grant)) {
		error = EIO;
		goto out;
	}
	mac_six_procdesc_grant_unregister_begin(grant, false);
	mac_six_procdesc_grant_drain(grant);
	mac_six_procdesc_grant_drop(grant);
	grant = NULL;
	six_domain_snapshot(owner, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != memory)
		error = EIO;
out:
	if (grant != NULL) {
		if (grant->mpg_registered)
			mac_six_procdesc_grant_unregister_begin(grant, false);
		mac_six_procdesc_grant_drain(grant);
		mac_six_procdesc_grant_drop(grant);
	}
	if (refused_grant != NULL) {
		if (refused_grant->mpg_registered)
			mac_six_procdesc_grant_unregister_begin(refused_grant, false);
		mac_six_procdesc_grant_drain(refused_grant);
		mac_six_procdesc_grant_drop(refused_grant);
	}
	mac_six_procdesc_tag_drop(tag);
	mac_six_procdesc_tag_drop(refused_tag);
	restore_error = six_domain_set_limit(&controller,
	    SIX_DOMAIN_CHARGE_MEMORY, initial.sds_limit[SIX_DOMAIN_CHARGE_MEMORY]);
	if (error == 0)
		error = restore_error;
	six_domain_controller_release(&controller);
	return (error);
}

static int
mac_six_process_selftest(void)
{
	const uint64_t principal_id = UINT64_C(0x301);
	const uint64_t domain_id = UINT64_C(0x401);
	struct mac_six_procdesc_guard active_guard, guard;
	struct mac_six_procdesc_grant *control, *observe, *revoked_grant;
	struct mac_six_procdesc_tag *tag;
	struct six_grant_set *domain, *other_domain;
	struct six_domain *owner;
	struct proc target;
	struct ucred *cross, *first, *plain, *second;
	bool close_control;
	int error;

	control = NULL;
	observe = NULL;
	revoked_grant = NULL;
	owner = NULL;

	domain = mac_six_grant_set_alloc(7, 1);
	other_domain = mac_six_grant_set_alloc(8, 1);
	first = crdup(curthread->td_ucred);
	second = crdup(curthread->td_ucred);
	cross = crdup(curthread->td_ucred);
	plain = crdup(curthread->td_ucred);
	first->cr_flags |= CRED_FLAG_SIX_SHADOW;
	second->cr_flags |= CRED_FLAG_SIX_SHADOW;
	cross->cr_flags |= CRED_FLAG_SIX_SHADOW;
	owner = mac_six_test_domain_alloc(domain, domain_id, 7, 1);
	if (owner == NULL) {
		error = ENOMEM;
		goto out;
	}
	error = mac_six_cred_bind_domain(first, owner, principal_id, 7, 1,
	    1, MAC_SIX_CONTEXT_MANAGED | MAC_SIX_CONTEXT_NATIVE, NULL);
	if (error == 0)
		error = mac_six_cred_bind_domain(second, owner, principal_id + 1,
		    7, 1, 1, MAC_SIX_CONTEXT_MANAGED |
		    MAC_SIX_CONTEXT_NATIVE, NULL);
	if (error == 0)
		error = mac_six_cred_bind(cross, other_domain, principal_id,
		    domain_id + 1, 8, 1, 1, MAC_SIX_CONTEXT_MANAGED |
		    MAC_SIX_CONTEXT_NATIVE);
	if (error != 0)
		goto out;
	error = mac_six_procdesc_accounting_selftest(first, owner);
	if (error != 0)
		goto out;
	memset(&target, 0, sizeof(target));
	target.p_ucred = second;
	if (mac_six_process_check(first, second) != 0 ||
	    mac_six_cred_check_visible(first, second) != 0 ||
	    mac_six_proc_check_debug(first, &target) != 0 ||
	    mac_six_proc_check_sched(first, &target) != 0 ||
	    mac_six_proc_check_signal(first, &target, 1) != 0 ||
	    mac_six_process_check_wait(first, second, false) != 0 ||
	    mac_six_process_check_wait(first, cross, false) != ESRCH ||
	    mac_six_process_check_wait(first, cross, true) != 0 ||
	    mac_six_process_check(first, cross) != ESRCH ||
	    mac_six_process_check(cross, first) != ESRCH ||
	    mac_six_process_check(first, plain) != ESRCH ||
	    mac_six_process_check(plain, first) != ESRCH ||
	    mac_six_process_check(plain, plain) != 0) {
		error = EIO;
		goto out;
	}
	error = mac_six_procdesc_tag_alloc(first, owner, 7, &tag);
	if (error != 0) {
		error = EIO;
		goto out;
	}
	error = mac_six_procdesc_grant_alloc(tag, NULL,
	    MAC_SIX_PROCDESC_OBSERVE, owner, 7,
	    &observe);
	if (error == 0)
		error = mac_six_procdesc_guard_enter(tag, observe, second,
		    MAC_SIX_PROCDESC_OBSERVE, &guard);
	if (error == 0)
		mac_six_procdesc_guard_exit(&guard);
	if (error != 0 || mac_six_procdesc_guard_enter(tag, observe, second,
	    MAC_SIX_PROCDESC_CONTROL, &guard) != ENOTCAPABLE ||
	    mac_six_procdesc_guard_enter(tag, NULL, second,
	    MAC_SIX_PROCDESC_OBSERVE, &guard) != ENOTCAPABLE ||
	    mac_six_procdesc_guard_enter(tag, observe, NULL,
	    MAC_SIX_PROCDESC_OBSERVE, &guard) != EAUTH ||
	    mac_six_procdesc_tag_live(tag) != 0 ||
	    mac_six_procdesc_guard_enter(tag, observe, cross,
	    MAC_SIX_PROCDESC_OBSERVE, &guard) != EAUTH ||
	    mac_six_procdesc_guard_enter(tag, observe, plain,
	    MAC_SIX_PROCDESC_OBSERVE, &guard) != EAUTH ||
	    mac_six_procdesc_grant_update_begin(observe, 0) != 0) {
		error = EIO;
		goto out_tag;
	}
	mac_six_procdesc_grant_drain(observe);
	if (mac_six_procdesc_guard_enter(tag, observe, second,
	    MAC_SIX_PROCDESC_OBSERVE, &guard) != ENOTCAPABLE) {
		error = EIO;
		goto out_tag;
	}
	mac_six_procdesc_grant_unregister_begin(observe, false);
	mac_six_procdesc_grant_drain(observe);
	mac_six_procdesc_grant_drop(observe);
	observe = NULL;
	if (mac_six_procdesc_grant_alloc(tag, NULL,
	    MAC_SIX_PROCDESC_CONTROL, owner, 7,
	    &control) != 0 || mac_six_procdesc_grant_alloc(tag,
	    NULL, MAC_SIX_PROCDESC_OBSERVE, owner, 7, &observe) != 0) {
		error = EIO;
		goto out_tag;
	}
	mac_six_procdesc_grant_unregister_begin(control, true);
	mac_six_procdesc_grant_drain(control);
	if (mac_six_procdesc_close_guard_enter(tag, curthread, second,
	    &guard) !=
	    ENOTCAPABLE) {
		error = EIO;
		goto out_tag;
	}
	mac_six_procdesc_grant_drop(control);
	control = NULL;
	mac_six_procdesc_grant_unregister_begin(observe, false);
	mac_six_procdesc_grant_drain(observe);
	mac_six_procdesc_grant_drop(observe);
	observe = NULL;
	if (mac_six_procdesc_close_guard_enter(tag, curthread, second,
	    &guard) !=
	    ENOTCAPABLE || mac_six_procdesc_grant_alloc(tag,
	    NULL, MAC_SIX_PROCDESC_CONTROL, owner, 7, &control) != 0) {
		error = EIO;
		goto out_tag;
	}
	mac_six_procdesc_grant_unregister_begin(control, true);
	mac_six_procdesc_grant_drain(control);
	mac_six_procdesc_grant_drop(control);
	control = NULL;
	if (mac_six_procdesc_close_arm(tag, curthread) != 0) {
		error = EIO;
		goto out_tag;
	}
	if (mac_six_procdesc_grant_alloc(tag, NULL,
	    MAC_SIX_PROCDESC_CONTROL, owner, 7, &control) != ECANCELED) {
		error = EIO;
		goto out_tag;
	}
	mac_six_procdesc_close_disarm(tag, curthread);
	if (mac_six_procdesc_close_guard_enter(tag, curthread, second,
	    &guard) != ENOTCAPABLE || mac_six_procdesc_grant_alloc(tag, NULL,
	    MAC_SIX_PROCDESC_CONTROL, owner, 7, &control) != 0) {
		error = EIO;
		goto out_tag;
	}
	mac_six_procdesc_grant_unregister_begin(control, true);
	mac_six_procdesc_grant_drain(control);
	mac_six_procdesc_grant_drop(control);
	control = NULL;
	if (mac_six_procdesc_close_arm(tag, curthread) != 0) {
		error = EIO;
		goto out_tag;
	}
	close_control = false;
	error = mac_six_procdesc_close_guard_enter_mode(tag, curthread, second,
	    &close_control, &guard);
	if (error == 0 && mac_six_procdesc_grant_alloc(tag, NULL,
	    MAC_SIX_PROCDESC_CONTROL, owner, 7, &control) != ECANCELED)
		error = EIO;
	if (guard.mpg_active)
		mac_six_procdesc_guard_exit(&guard);
	if (error != 0 || !close_control ||
	    mac_six_procdesc_close_guard_enter(tag, curthread,
	    second, &guard) != ECANCELED) {
		error = EIO;
		goto out_tag;
	}
	mac_six_procdesc_tag_drop(tag);
	if (mac_six_procdesc_tag_alloc(first, owner, 7, &tag) != 0 ||
	    mac_six_procdesc_grant_alloc(tag, NULL,
	    MAC_SIX_PROCDESC_RIGHTS_ALL, owner, 7, &control) != 0 ||
	    mac_six_procdesc_grant_alloc(tag, control,
	    MAC_SIX_PROCDESC_OBSERVE, owner, 7, &observe) != 0) {
		error = EIO;
		goto out_tag;
	}
	error = mac_six_procdesc_guard_enter(tag, observe, second,
	    MAC_SIX_PROCDESC_OBSERVE, &active_guard);
	if (error != 0)
		goto out_tag;
	mac_six_procdesc_grant_revoke_begin(control);
	if (mac_six_procdesc_guard_enter(tag, observe, second,
	    MAC_SIX_PROCDESC_OBSERVE, &guard) != ECANCELED) {
		mac_six_procdesc_guard_exit(&active_guard);
		error = EIO;
		goto out_tag;
	}
	mac_six_procdesc_guard_exit(&active_guard);
	mac_six_procdesc_grant_drain(control);
	mac_six_procdesc_grant_unregister_begin(observe, false);
	mac_six_procdesc_grant_drain(observe);
	mac_six_procdesc_grant_drop(observe);
	observe = NULL;
	mac_six_procdesc_grant_drop(control);
	control = NULL;
	if (mac_six_procdesc_grant_alloc(tag, NULL,
	    MAC_SIX_PROCDESC_RIGHTS_ALL, owner, 7,
	    &revoked_grant) != 0) {
		error = EIO;
		goto out_tag;
	}
	error = mac_six_procdesc_guard_enter(tag, revoked_grant, second,
	    MAC_SIX_PROCDESC_OBSERVE, &active_guard);
	if (error != 0)
		goto out_tag;
	mac_six_procdesc_tag_revoke_begin(tag);
	if (mac_six_procdesc_guard_enter(tag, revoked_grant, second,
	    MAC_SIX_PROCDESC_OBSERVE, &guard) != ECANCELED) {
		mac_six_procdesc_guard_exit(&active_guard);
		error = EIO;
		goto out_tag;
	}
	mac_six_procdesc_guard_exit(&active_guard);
	mac_six_procdesc_tag_revoke_drain(tag);
	if (mac_six_procdesc_guard_enter(tag, revoked_grant, second,
	    MAC_SIX_PROCDESC_CONTROL, &guard) != ECANCELED ||
	    mac_six_procdesc_close_arm(tag, curthread) != ECANCELED ||
	    mac_six_procdesc_close_guard_enter(tag, curthread, second,
	    &guard) !=
	    ECANCELED)
		error = EIO;
	else
		error = 0;
	mac_six_procdesc_grant_unregister_begin(revoked_grant, false);
	mac_six_procdesc_grant_drain(revoked_grant);
	mac_six_procdesc_grant_drop(revoked_grant);
	revoked_grant = NULL;
	error = mac_six_procdesc_close_arm(tag, curthread);
	if (error == 0) {
		close_control = true;
		error = mac_six_procdesc_close_guard_enter_mode(tag, curthread,
		    second, &close_control, &guard);
		if (error == 0) {
			mac_six_procdesc_guard_exit(&guard);
			if (close_control)
				error = EIO;
		}
	}
	if (error != 0) {
		error = EIO;
		goto out_tag;
	}
out_tag:
	if (revoked_grant != NULL) {
		if (revoked_grant->mpg_registered)
			mac_six_procdesc_grant_unregister_begin(revoked_grant,
			    false);
		mac_six_procdesc_grant_drain(revoked_grant);
		mac_six_procdesc_grant_drop(revoked_grant);
	}
	if (observe != NULL) {
		if (observe->mpg_registered)
			mac_six_procdesc_grant_unregister_begin(observe, false);
		mac_six_procdesc_grant_drain(observe);
		mac_six_procdesc_grant_drop(observe);
	}
	if (control != NULL) {
		if (control->mpg_registered)
			mac_six_procdesc_grant_unregister_begin(control, false);
		mac_six_procdesc_grant_drain(control);
		mac_six_procdesc_grant_drop(control);
	}
	mac_six_procdesc_close_disarm(tag, curthread);
	mac_six_procdesc_tag_drop(tag);
	if (error == 0 &&
	    (mac_six_grant_set_advance_epoch(other_domain, 2, NULL, NULL) != 0 ||
	    mac_six_process_check(cross, cross) != ESRCH))
		error = EIO;
out:
	crfree(plain);
	crfree(cross);
	crfree(second);
	crfree(first);
	if (owner != NULL)
		six_domain_drop(owner);
	mac_six_grant_set_drop(other_domain);
	mac_six_grant_set_drop(domain);
	return (error);
}

static struct six_domain *
mac_six_test_domain_alloc(struct six_grant_set *grant_set, uint64_t id,
    uint64_t generation, uint64_t epoch)
{
	struct six_domain_config config;

	memset(&config, 0, sizeof(config));
	config.sdc_id = id;
	config.sdc_generation = generation;
	config.sdc_policy_epoch = epoch;
	config.sdc_image_id = id + 1;
	config.sdc_grant_set = grant_set;
	six_domain_limits_default(&config.sdc_limits);
	return (six_domain_alloc(&config));
}

static int
mac_six_quarantine_epoch_prepare(void *arg)
{

	mac_six_grant_set_quarantine(arg);
	return (0);
}

static int
mac_six_quarantine_selftest(void)
{
	struct six_domain_controller controller;
	struct six_domain_effect effect, rejected_effect;
	struct six_domain_status status;
	struct mac_six_effect_guard guard, rejected_guard;
	struct six_grant_set *grant_set;
	struct six_domain *domain;
	enum mac_six_grant_set_state state;
	u_int active_effects;
	int error;

	memset(&controller, 0, sizeof(controller));
	memset(&effect, 0, sizeof(effect));
	memset(&guard, 0, sizeof(guard));
	grant_set = mac_six_grant_set_alloc(41, 1);
	domain = mac_six_test_domain_alloc(grant_set, 0xc01, 41, 1);
	if (domain == NULL) {
		error = ENOMEM;
		goto out;
	}
	error = six_domain_controller_bind(domain, SIX_DOMAIN_RIGHT_TEARDOWN |
	    SIX_DOMAIN_RIGHT_POLICY_EPOCH, &controller);
	if (error == 0)
		error = six_domain_effect_enter(domain, 41, 1, &effect);
	if (error == 0)
		error = mac_six_effect_guard_enter(grant_set, 41, 1, &guard);
	if (error != 0)
		goto out;
	six_domain_quarantine(domain);
	six_domain_snapshot(domain, &status);
	mac_six_grant_set_snapshot(grant_set, &state, &active_effects);
	if (status.sds_state != SIX_DOMAIN_REVOKING ||
	    status.sds_active_effects != 1 ||
	    state != MAC_SIX_GRANT_SET_REVOKING || active_effects != 1)
		error = EIO;
	if (mac_six_effect_guard_enter(grant_set, 41, 1, &rejected_guard) !=
	    ECANCELED)
		error = EIO;
	mac_six_effect_guard_exit(&rejected_guard);
	if (six_domain_effect_enter(domain, 41, 1, &rejected_effect) != ECANCELED)
		error = EIO;
	six_domain_effect_exit(&rejected_effect);
	if (six_domain_advance_epoch(&controller, 2) != ECANCELED)
		error = EIO;
out:
	mac_six_effect_guard_exit(&guard);
	six_domain_effect_exit(&effect);
	if (controller.sdc_domain != NULL) {
		if (six_domain_teardown(&controller) != 0)
			error = EIO;
		six_domain_quarantine(domain);
		six_domain_snapshot(domain, &status);
		mac_six_grant_set_snapshot(grant_set, &state, NULL);
		if (status.sds_state != SIX_DOMAIN_DEAD ||
		    state != MAC_SIX_GRANT_SET_DEAD)
			error = EIO;
		six_domain_controller_release(&controller);
	}
	if (domain != NULL)
		six_domain_drop(domain);
	mac_six_grant_set_drop(grant_set);
	if (error != 0)
		return (error);
	grant_set = mac_six_grant_set_alloc(42, 1);
	error = mac_six_grant_set_advance_epoch(grant_set, 2,
	    mac_six_quarantine_epoch_prepare, grant_set);
	mac_six_grant_set_snapshot(grant_set, &state, NULL);
	if (error != ECANCELED || state != MAC_SIX_GRANT_SET_REVOKING ||
	    mac_six_grant_set_policy_epoch(grant_set) != 1)
		error = EIO;
	else
		error = 0;
	if (mac_six_grant_set_revoke(grant_set) != 0)
		error = EIO;
	mac_six_grant_set_drop(grant_set);
	return (error);
}

static int
mac_six_mapping_test_map(struct vmspace *space, const struct ucred *owner,
    struct six_resource_grant *grant, vm_offset_t address, vm_prot_t prot)
{
	struct six_resource_guard guard;
	int error, rv;

	error = six_resource_mapping_guard_enter(grant, owner, &guard);
	if (error != 0)
		return (error);
	rv = vm_map_find_six(&space->vm_map, NULL, 0, &address, PAGE_SIZE,
	    0, VMFS_NO_SPACE, prot, prot, 0, grant);
	six_resource_guard_exit(&guard);
	return (vm_mmap_to_errno(rv));
}

static int
mac_six_mapping_selftest(struct six_domain *domain,
    const struct ucred *owner, bool resident)
{
	struct six_domain_status initial, status;
	struct six_resource_guard guard;
	struct six_resource_grant *child, *denied, *grant, *sibling;
	struct six_resource_key key;
	struct six_resource_tag *tag;
	struct vmspace *first, *second;
	vm_map_entry_t entry;
	uint64_t generation;
	int error, rv;

	first = second = NULL;
	child = denied = grant = sibling = NULL;
	tag = NULL;
	generation = six_domain_generation(domain);
	six_domain_snapshot(domain, &initial);
	memset(&key, 0, sizeof(key));
	key.srk_scope = six_domain_id(domain);
	key.srk_object = 0x104;
	key.srk_generation = generation;
	key.srk_class = SIX_RESOURCE_MEMORY;
	key.srk_flags = SIX_RESOURCE_KEY_TEMPORARY;
	error = six_resource_tag_alloc_domain(&key, domain, generation, &tag);
	if (error == 0)
		error = six_resource_grant_alloc_domain(tag, NULL, owner,
		    SIX_RIGHT_MEMORY_MAP | SIX_RIGHT_MEMORY_READ |
		    SIX_RIGHT_MEMORY_WRITE, domain, &grant);
	if (error == 0)
		error = six_resource_grant_alloc_domain(tag, grant, owner,
		    SIX_RIGHT_MEMORY_MAP | SIX_RIGHT_MEMORY_READ, domain, &child);
	if (error == 0)
		error = six_resource_grant_alloc_domain(tag, NULL, owner,
		    SIX_RIGHT_MEMORY_MAP, domain, &sibling);
	if (error == 0)
		error = six_resource_grant_alloc_domain(tag, NULL, owner,
		    SIX_RIGHT_MEMORY_READ, domain, &denied);
	if (error != 0)
		goto out;
	rv = six_resource_mapping_guard_enter(denied, owner, &guard);
	six_resource_guard_exit(&guard);
	if (rv != ENOTCAPABLE) {
		error = EIO;
		goto out;
	}

	/* Neither vmspace is assigned to a process. */
	first = vmspace_alloc(PAGE_SIZE, 16 * PAGE_SIZE, pmap_pinit);
	second = vmspace_alloc(PAGE_SIZE, 16 * PAGE_SIZE, pmap_pinit);
	if (first == NULL || second == NULL) {
		error = ENOMEM;
		goto out;
	}
	vmspace_six_bind(first, domain, generation);
	vmspace_six_bind(second, domain, generation);
	error = mac_six_mapping_test_map(first, owner, grant, PAGE_SIZE,
	    VM_PROT_READ | VM_PROT_WRITE);
	if (error == 0)
		error = mac_six_mapping_test_map(second, owner, child, PAGE_SIZE,
		    VM_PROT_READ);
	if (error == 0)
		error = mac_six_mapping_test_map(second, owner, sibling,
		    2 * PAGE_SIZE, VM_PROT_NONE);
	if (error != 0)
		goto out;

	if (resident) {
		rv = vm_fault(&first->vm_map, PAGE_SIZE,
		    VM_PROT_READ | VM_PROT_WRITE, 0, NULL);
		if (rv == KERN_SUCCESS)
			rv = vm_fault(&second->vm_map, PAGE_SIZE,
			    VM_PROT_READ, 0, NULL);
		if (rv == KERN_SUCCESS)
			rv = vm_map_wire(&first->vm_map, PAGE_SIZE,
			    2 * PAGE_SIZE, VM_MAP_WIRE_USER |
			    VM_MAP_WIRE_NOHOLES | VM_MAP_WIRE_WRITE);
		if (rv != KERN_SUCCESS) {
			error = vm_mmap_to_errno(rv);
			goto out;
		}
		if (pmap_extract(vmspace_pmap(first), PAGE_SIZE) == 0 ||
		    pmap_extract(vmspace_pmap(second), PAGE_SIZE) == 0 ||
		    pmap_wired_count(vmspace_pmap(first)) != 1) {
			error = EIO;
			goto out;
		}
		vm_map_lock_read(&first->vm_map);
		if (!vm_map_lookup_entry(&first->vm_map, PAGE_SIZE, &entry) ||
		    (entry->eflags & MAP_ENTRY_USER_WIRED) == 0 ||
		    entry->wired_count != 1)
			error = EIO;
		vm_map_unlock_read(&first->vm_map);
		if (error != 0)
			goto out;
	}

	six_resource_grant_revoke_begin(grant);
	six_resource_grant_revoke_drain(grant);
	vm_map_lock_read(&first->vm_map);
	if (first->vm_map.nentries != 0 ||
	    vm_map_lookup_entry(&first->vm_map, PAGE_SIZE, &entry))
		error = EIO;
	vm_map_unlock_read(&first->vm_map);
	vm_map_lock_read(&second->vm_map);
	if (second->vm_map.nentries != 1 ||
	    vm_map_lookup_entry(&second->vm_map, PAGE_SIZE, &entry) ||
	    !vm_map_lookup_entry(&second->vm_map, 2 * PAGE_SIZE, &entry) ||
	    entry->six_resource_grant != sibling)
		error = EIO;
	vm_map_unlock_read(&second->vm_map);
	if (resident &&
	    (pmap_extract(vmspace_pmap(first), PAGE_SIZE) != 0 ||
	    pmap_extract(vmspace_pmap(second), PAGE_SIZE) != 0 ||
	    pmap_wired_count(vmspace_pmap(first)) != 0 ||
	    pmap_wired_count(vmspace_pmap(second)) != 0))
		error = EIO;
	if (error != 0)
		goto out;
	rv = six_resource_mapping_guard_enter(child, owner, &guard);
	six_resource_guard_exit(&guard);
	if (rv != ECANCELED) {
		error = EIO;
		goto out;
	}
	six_resource_tag_revoke_begin(tag);
	six_resource_tag_revoke_drain(tag);
	vm_map_lock_read(&second->vm_map);
	if (second->vm_map.nentries != 0 ||
	    vm_map_lookup_entry(&second->vm_map, 2 * PAGE_SIZE, &entry))
		error = EIO;
	vm_map_unlock_read(&second->vm_map);
	rv = six_resource_mapping_guard_enter(sibling, owner, &guard);
	six_resource_guard_exit(&guard);
	if (rv != ECANCELED)
		error = EIO;
out:
	if (first != NULL)
		vmspace_free(first);
	if (second != NULL)
		vmspace_free(second);
	if (denied != NULL)
		six_resource_grant_drop(denied);
	if (sibling != NULL)
		six_resource_grant_drop(sibling);
	if (child != NULL)
		six_resource_grant_drop(child);
	if (grant != NULL)
		six_resource_grant_drop(grant);
	if (tag != NULL)
		six_resource_tag_drop(tag);
	six_domain_snapshot(domain, &status);
	if (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] !=
	    initial.sds_used[SIX_DOMAIN_CHARGE_MEMORY])
		error = EIO;
	return (error);
}

static int
mac_six_resource_selftest(void)
{
	struct six_resource_guard guard;
	struct six_resource_grant *child, *grant;
	struct six_resource_key key;
	struct six_resource_tag *tag;
	struct six_grant_set *domain, *other_domain;
	struct six_domain *owner_domain;
	struct ucred *cross, *owner, *peer;
	int error;

	child = NULL;
	grant = NULL;
	tag = NULL;
	domain = mac_six_grant_set_alloc(17, 1);
	other_domain = mac_six_grant_set_alloc(18, 1);
	owner_domain = mac_six_test_domain_alloc(domain, 0x601, 17, 1);
	owner = crdup(curthread->td_ucred);
	peer = crdup(curthread->td_ucred);
	cross = crdup(curthread->td_ucred);
	owner->cr_flags |= CRED_FLAG_SIX_SHADOW;
	peer->cr_flags |= CRED_FLAG_SIX_SHADOW;
	cross->cr_flags |= CRED_FLAG_SIX_SHADOW;
	error = owner_domain == NULL ? EINVAL :
	    mac_six_cred_bind_domain(owner, owner_domain, 0x501, 17, 1,
	    SIX_PERSONALITY_NATIVE, MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_NATIVE, NULL);
	if (error == 0)
		error = mac_six_cred_bind_domain(peer, owner_domain, 0x502, 17, 1,
		    SIX_PERSONALITY_NATIVE, MAC_SIX_CONTEXT_MANAGED |
		    MAC_SIX_CONTEXT_NATIVE, NULL);
	if (error == 0)
		error = mac_six_cred_bind(cross, other_domain, 0x501, 0x602,
		    18, 1, SIX_PERSONALITY_NATIVE, MAC_SIX_CONTEXT_MANAGED |
		    MAC_SIX_CONTEXT_NATIVE);
	memset(&key, 0, sizeof(key));
	key.srk_scope = 1;
	key.srk_object = 2;
	key.srk_generation = 3;
	key.srk_class = SIX_RESOURCE_FILE;
	key.srk_flags = SIX_RESOURCE_KEY_SEALED;
	if (error == 0)
		error = six_resource_tag_alloc_domain(&key, owner_domain, 17, &tag);
	if (error == 0)
		error = six_resource_grant_alloc(tag, NULL, owner,
		    SIX_RIGHT_FILE_READ | SIX_RIGHT_FILE_STAT, &grant);
	if (error == 0)
		error = six_resource_grant_alloc(tag, grant, owner,
		    SIX_RIGHT_FILE_READ, &child);
	if (error == 0)
		error = six_resource_guard_lookup(tag, owner,
		    SIX_RIGHT_FILE_READ, &guard);
	if (error == 0)
		six_resource_guard_exit(&guard);
	if (error == 0)
		error = mac_six_mapping_selftest(owner_domain, owner, false);
	if (error == 0)
		error = mac_six_mapping_selftest(owner_domain, owner, true);
	if (error == 0 &&
	    (six_resource_guard_lookup(tag, owner, SIX_RIGHT_FILE_WRITE,
	    &guard) != ENOTCAPABLE || six_resource_guard_lookup(tag, peer,
	    SIX_RIGHT_FILE_READ, &guard) != ENOTCAPABLE ||
	    six_resource_guard_lookup(tag, cross, SIX_RIGHT_FILE_READ,
	    &guard) != ENOTCAPABLE))
		error = EIO;
	if (error == 0) {
		six_resource_grant_revoke_begin(grant);
		six_resource_grant_revoke_drain(grant);
		if (six_resource_guard_lookup(tag, owner, SIX_RIGHT_FILE_READ,
		    &guard) != ENOTCAPABLE)
			error = EIO;
	}
	if (child != NULL)
		six_resource_grant_drop(child);
	if (grant != NULL)
		six_resource_grant_drop(grant);
	if (tag != NULL)
		six_resource_tag_drop(tag);
	crfree(cross);
	crfree(peer);
	crfree(owner);
	if (owner_domain != NULL)
		six_domain_drop(owner_domain);
	mac_six_grant_set_drop(other_domain);
	mac_six_grant_set_drop(domain);
	return (error);
}

static int
mac_six_ipc_network_selftest(void)
{
	struct label *copy, *label, *untagged;
	struct six_grant_set *domain, *other_domain;
	struct six_domain *owner_domain;
	struct ucred *cross, *owner, *peer, *plain;
	int error;

	domain = mac_six_grant_set_alloc(27, 3);
	other_domain = mac_six_grant_set_alloc(28, 3);
	owner_domain = mac_six_test_domain_alloc(domain, 0x801, 27, 3);
	owner = crdup(curthread->td_ucred);
	peer = crdup(curthread->td_ucred);
	cross = crdup(curthread->td_ucred);
	plain = crdup(curthread->td_ucred);
	owner->cr_flags |= CRED_FLAG_SIX_SHADOW;
	peer->cr_flags |= CRED_FLAG_SIX_SHADOW;
	cross->cr_flags |= CRED_FLAG_SIX_SHADOW;
	error = owner_domain == NULL ? EINVAL :
	    mac_six_cred_bind_domain(owner, owner_domain, 0x701, 27, 3,
	    SIX_PERSONALITY_NATIVE, MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_NATIVE, NULL);
	if (error == 0)
		error = mac_six_cred_bind_domain(peer, owner_domain, 0x702, 27, 3,
		    SIX_PERSONALITY_NATIVE, MAC_SIX_CONTEXT_MANAGED |
		    MAC_SIX_CONTEXT_NATIVE, NULL);
	if (error == 0)
		error = mac_six_cred_bind(cross, other_domain, 0x701, 0x802,
		    28, 3, SIX_PERSONALITY_NATIVE, MAC_SIX_CONTEXT_MANAGED |
		    MAC_SIX_CONTEXT_NATIVE);
	label = mac_labelzone_alloc(M_WAITOK);
	copy = mac_labelzone_alloc(M_WAITOK);
	untagged = mac_labelzone_alloc(M_WAITOK);
	mac_six_resource_label_init(label);
	mac_six_resource_label_init(copy);
	mac_six_resource_label_init(untagged);
	if (error == 0)
		mac_six_resource_label_create(owner, label,
		    SIX_RESOURCE_IPC);
	if (error == 0 &&
	    (mac_six_resource_label_check(owner, label,
	    MAC_SIX_RESOURCE_READ | MAC_SIX_RESOURCE_WRITE) != 0 ||
	    mac_six_resource_label_check(peer, label,
	    MAC_SIX_RESOURCE_READ) != EACCES ||
	    mac_six_resource_label_check(cross, label,
	    MAC_SIX_RESOURCE_READ) != EACCES ||
	    mac_six_resource_label_check(owner, untagged,
	    MAC_SIX_RESOURCE_READ) != EACCES ||
	    mac_six_resource_label_check(plain, untagged,
	    MAC_SIX_RESOURCE_READ) != 0 ||
	    mac_six_socket_check_create(owner, AF_INET, SOCK_STREAM,
	    IPPROTO_TCP) != EACCES ||
	    mac_six_socket_check_create(owner, AF_LOCAL, SOCK_STREAM,
	    0) != 0 ||
	    mac_six_socket_check_create(plain, AF_INET, SOCK_STREAM,
	    IPPROTO_TCP) != 0))
		error = EIO;
	if (error == 0)
		error = mac_six_resource_label_grant(label, owner, peer,
		    MAC_SIX_RESOURCE_READ | MAC_SIX_RESOURCE_POLL);
	if (error == 0 &&
	    (mac_six_resource_label_check(peer, label,
	    MAC_SIX_RESOURCE_READ) != 0 ||
	    mac_six_resource_label_check(peer, label,
	    MAC_SIX_RESOURCE_WRITE) != EACCES))
		error = EIO;
	if (error == 0) {
		mac_six_resource_label_copy(label, copy);
		if (mac_six_resource_label_check(peer, copy,
		    MAC_SIX_RESOURCE_POLL) != 0)
			error = EIO;
	}
	if (error == 0) {
		mac_six_resource_label_revoke(label);
		if (mac_six_resource_label_check(owner, label,
		    MAC_SIX_RESOURCE_READ) != EACCES ||
		    mac_six_resource_label_check(peer, copy,
		    MAC_SIX_RESOURCE_READ) != EACCES)
			error = EIO;
	}
	mac_six_resource_label_destroy(untagged);
	mac_six_resource_label_destroy(copy);
	mac_six_resource_label_destroy(label);
	mac_labelzone_free(untagged);
	mac_labelzone_free(copy);
	mac_labelzone_free(label);
	crfree(plain);
	crfree(cross);
	crfree(peer);
	crfree(owner);
	if (owner_domain != NULL)
		six_domain_drop(owner_domain);
	mac_six_grant_set_drop(other_domain);
	mac_six_grant_set_drop(domain);
	return (error);
}

static int
mac_six_device_selftest(void)
{
	struct six_resource_guard guard;
	struct six_resource_grant *grant;
	struct six_resource_key alias_key, key, replacement_key;
	struct six_resource_tag *tag;
	struct six_grant_set *domain;
	struct six_domain *owner_domain;
	struct label *alias, *label, *replacement;
	struct ucred *owner;
	struct cdev device;
	struct vnode vnode;
	int error;

	grant = NULL;
	tag = NULL;
	domain = mac_six_grant_set_alloc(37, 5);
	owner_domain = mac_six_test_domain_alloc(domain, 0xb01, 37, 5);
	owner = crdup(curthread->td_ucred);
	owner->cr_flags |= CRED_FLAG_SIX_SHADOW;
	error = owner_domain == NULL ? EINVAL :
	    mac_six_cred_bind_domain(owner, owner_domain, 0xa01, 37, 5,
	    SIX_PERSONALITY_NATIVE, MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_NATIVE | MAC_SIX_CONTEXT_LAUNCH_ROOT, NULL);
	label = mac_labelzone_alloc(M_WAITOK);
	alias = mac_labelzone_alloc(M_WAITOK);
	replacement = mac_labelzone_alloc(M_WAITOK);
	mac_six_vnode_init_label(label);
	mac_six_vnode_init_label(alias);
	mac_six_vnode_init_label(replacement);
	memset(&device, 0, sizeof(device));
	strlcpy(device.si_name, "ukbd0", sizeof(device.si_name));
	memset(&vnode, 0, sizeof(vnode));
	vnode.v_type = VCHR;
	vnode.v_label = label;
	mac_six_devfs_create_device(NULL, NULL, &device, NULL, label);
	tag = MAC_SIX_RESOURCE_SLOT(label);
	if (error == 0 && (tag == NULL || six_resource_tag_key(tag, &key) != 0 ||
	    key.srk_class != SIX_RESOURCE_DEVICE ||
	    key.srk_scope != SIX_DEVICE_CLASS_INPUT ||
	    mac_six_vnode_check_open(owner, &vnode, label, VREAD) != EACCES ||
	    mac_six_vnode_check_poll(owner, owner, &vnode, label) != EACCES))
		error = EIO;
	if (error == 0)
		error = six_resource_grant_alloc(tag, NULL, owner,
		    SIX_RIGHT_DEVICE_READ | SIX_RIGHT_DEVICE_POLL |
		    SIX_RIGHT_DEVICE_IOCTL | SIX_RIGHT_RAW_INPUT, &grant);
	if (error == 0 &&
	    (mac_six_vnode_check_open(owner, &vnode, label, VREAD) != 0 ||
	    mac_six_vnode_check_write(owner, owner, &vnode, label) != EACCES ||
	    mac_six_vnode_check_poll(owner, owner, &vnode, label) != 0 ||
	    mac_six_device_ioctl_enter(owner, &vnode, _IO('V', 1),
	    &guard) != EACCES))
		error = EIO;
	if (error == 0)
		error = mac_six_device_ioctl_enter(owner, &vnode, _IO('U', 1),
		    &guard);
	if (error == 0)
		six_resource_guard_exit(&guard);
	if (error == 0) {
		mac_six_vnode_copy_label(label, alias);
		mac_six_devfs_create_device(NULL, NULL, &device, NULL,
		    replacement);
		if (six_resource_tag_key(MAC_SIX_RESOURCE_SLOT(alias),
		    &alias_key) != 0 || memcmp(&alias_key, &key, sizeof(key)) != 0 ||
		    six_resource_tag_key(MAC_SIX_RESOURCE_SLOT(replacement),
		    &replacement_key) != 0 || replacement_key.srk_generation ==
		    key.srk_generation)
			error = EIO;
	}
	if (grant != NULL) {
		six_resource_grant_revoke_begin(grant);
		six_resource_grant_revoke_drain(grant);
		if (error == 0 && mac_six_vnode_check_open(owner, &vnode, label,
		    VREAD) != EACCES)
			error = EIO;
		six_resource_grant_drop(grant);
	}
	mac_six_vnode_destroy_label(replacement);
	mac_six_vnode_destroy_label(alias);
	mac_six_vnode_destroy_label(label);
	mac_labelzone_free(replacement);
	mac_labelzone_free(alias);
	mac_labelzone_free(label);
	crfree(owner);
	if (owner_domain != NULL)
		six_domain_drop(owner_domain);
	mac_six_grant_set_drop(domain);
	return (error);
}

static int
mac_six_developer_selftest(void)
{
	const char *stage;
	struct six_domain_config config;
	struct six_domain *domain, *held;
	struct six_domain_charge *charge, *extra;
	struct six_grant_set *root_grants, *child_grants;
	struct mac_six_subject_token token;
	struct ucred *issuer, *child, *copy, *corrupt;
	int error;

	stage = "issuer";
	root_grants = mac_six_grant_set_alloc(1, 1);
	child_grants = mac_six_grant_set_alloc(1, 1);
	memset(&config, 0, sizeof(config));
	config.sdc_id = 0x503;
	config.sdc_generation = config.sdc_policy_epoch = 1;
	config.sdc_image_id = 0x504;
	config.sdc_grant_set = child_grants;
	six_domain_limits_default(&config.sdc_limits);
	config.sdc_limits.sdl_limit[SIX_DOMAIN_CHARGE_TASK] = 1;
	domain = six_domain_alloc(&config);
	issuer = crdup(curthread->td_ucred);
	issuer->cr_flags |= CRED_FLAG_SIX_SHADOW;
	child = copy = corrupt = NULL;
	held = NULL;
	charge = extra = NULL;
	error = mac_six_cred_bind(issuer, root_grants, 0x501, 0x502, 1, 1,
	    SIX_PERSONALITY_NATIVE, MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_NATIVE);
	if (error != 0)
		goto out;
	child = crdup(issuer);
	stage = "unapproved-issuer";
	if (mac_six_developer_bind(child, issuer, domain, 0x505,
	    SIX_PERSONALITY_LINUX, 1002, 1002, false) != ENOTCAPABLE) {
		error = EIO;
		goto out;
	}
	error = mac_six_cred_bind(issuer, root_grants, 0x501, 0x502, 1, 1,
	    SIX_PERSONALITY_NATIVE, MAC_SIX_CONTEXT_MANAGED |
	    MAC_SIX_CONTEXT_NATIVE | MAC_SIX_CONTEXT_LAUNCH_ROOT);
	if (error != 0)
		goto out;
	crfree(child);
	child = crdup(issuer);
	stage = "invalid-descriptor";
	if (mac_six_developer_bind(issuer, issuer, domain, 0x505,
	    SIX_PERSONALITY_LINUX, 1002, 1002, false) != EINVAL ||
	    mac_six_developer_bind(child, issuer, domain, 0x505,
	    SIX_PERSONALITY_LINUX, 1002, 1002, true) != EINVAL ||
	    mac_six_developer_bind(child, issuer, domain, 0x505,
	    SIX_PERSONALITY_LINUX, 0, 1002, false) != EINVAL ||
	    mac_six_developer_bind(child, issuer, domain, 0x505,
	    SIX_PERSONALITY_LINUX, 1002, 0, false) != EINVAL ||
	    mac_six_developer_bind(child, issuer, domain, 0x505,
	    SIX_PERSONALITY_NATIVE, 1002, 1002, false) != EINVAL ||
	    mac_six_developer_bind(child, issuer, domain, 0x501,
	    SIX_PERSONALITY_LINUX, 1002, 1002, false) != ENOTCAPABLE) {
		error = EIO;
		goto out;
	}
	crhold(child);
	stage = "shared-credential";
	error = mac_six_developer_bind(child, issuer, domain, 0x505,
	    SIX_PERSONALITY_LINUX, 1002, 1002, false);
	crfree(child);
	if (error != EBUSY) {
		error = EIO;
		goto out;
	}
	stage = "bind";
	error = mac_six_developer_bind(child, issuer, domain, 0x505,
	    SIX_PERSONALITY_LINUX, 1002, 1002, false);
	if (error != 0)
		goto out;
	stage = "identity-and-denials";
	if (!mac_six_cred_developer(child) || mac_six_cred_managed(child) ||
	    mac_six_subject_token(child, &token) != 0 ||
	    token.mst_confinement_flags != (MAC_SIX_CONTEXT_COMPAT |
	    MAC_SIX_CONTEXT_DEVELOPER) || token.mst_domain_id != 0x503 ||
	    token.mst_principal_id != 0x505 ||
	    mac_six_process_check(child, issuer) != ESRCH ||
	    mac_six_process_check(issuer, child) != ESRCH ||
	    mac_six_cred_check_relabel(child, NULL) != EPERM ||
	    mac_six_cred_check_setcred(0, child, issuer) != EPERM ||
	    mac_six_cred_check_setuid(child, 1002) != 0 ||
	    mac_six_cred_check_setgid(child, 1002) != 0 ||
	    mac_six_cred_check_setuid(child, 0) != EPERM ||
	    mac_six_cred_check_setgid(child, 0) != EPERM ||
	    mac_six_cred_check_setuid(child, 1003) != EPERM ||
	    mac_six_cred_check_setgid(child, 1003) != EPERM ||
	    mac_six_cred_check_setuid(issuer, issuer->cr_uid) != EPERM ||
	    mac_six_cred_check_setgid(issuer, issuer->cr_gid) != EPERM ||
	    mac_six_cred_check_setgroups(child, 0, NULL) != EPERM ||
	    priv_check_cred(child, PRIV_PROC_LIMIT) != EPERM ||
	    mac_six_system_check_sysctl(child, NULL, NULL, 0, NULL) != 0 ||
	    mac_six_developer_exec(child, SIX_PERSONALITY_LINUX, false) != 0 ||
	    mac_six_developer_exec(child, SIX_PERSONALITY_BSD, false) != 0 ||
	    mac_six_developer_exec(child, SIX_PERSONALITY_NATIVE, false) != EAUTH ||
	    mac_six_developer_exec(child, SIX_PERSONALITY_LINUX, true) != EAUTH) {
		error = EIO;
		goto out;
	}
	copy = crdup(child);
	stage = "copy";
	if (!mac_six_cred_developer(copy) ||
	    mac_six_developer_bind(copy, issuer, domain, 0x505,
	    SIX_PERSONALITY_LINUX, 1002, 1002, false) != EINVAL) {
		error = EIO;
		goto out;
	}
	corrupt = crdup(child);
	stage = "supplementary-groups";
	crsetgroups(corrupt, 1, &child->cr_gid);
	if (mac_six_cred_developer(corrupt) ||
	    !mac_six_cred_managed(corrupt) ||
	    mac_six_cred_check_setuid(corrupt, corrupt->cr_uid) != EPERM ||
	    mac_six_cred_check_setgid(corrupt, corrupt->cr_gid) != EPERM ||
	    mac_six_subject_token(corrupt, &token) != EAUTH) {
		error = EIO;
		goto out;
	}
	crfree(corrupt);
	corrupt = crdup(child);
	stage = "corrupt";
	corrupt->cr_flags &= ~CRED_FLAG_SIX_DEVELOPER;
	if (!mac_six_cred_managed(corrupt) ||
	    mac_six_cred_check_setuid(corrupt, corrupt->cr_uid) != EPERM ||
	    mac_six_cred_check_setgid(corrupt, corrupt->cr_gid) != EPERM ||
	    mac_six_subject_token(corrupt, &token) != EAUTH) {
		error = EIO;
		goto out;
	}
	stage = "domain";
	error = mac_six_developer_domain(copy, &held);
	if (error != 0)
		goto out;
	if (held != domain) {
		error = EIO;
		goto out;
	}
	stage = "charge";
	error = six_domain_charge_acquire(held, SIX_DOMAIN_CHARGE_TASK, 1, 1,
	    &charge);
	if (error != 0)
		goto out;
	if (six_domain_charge_acquire(held, SIX_DOMAIN_CHARGE_TASK, 1, 1,
	    &extra) != EDQUOT || extra != NULL) {
		error = EIO;
		goto out;
	}
	stage = "stale-epoch";
	error = mac_six_grant_set_advance_epoch(child_grants, 2, NULL, NULL);
	if (error == 0 && mac_six_developer_exec(copy,
	    SIX_PERSONALITY_LINUX, false) != ESTALE)
		error = EIO;
out:
	if (error != 0)
		printf("SIX_DEVELOPER_SELFTEST_ERROR stage=%s error=%d\n",
		    stage, error);
	six_domain_charge_release(extra);
	six_domain_charge_release(charge);
	if (held != NULL)
		six_domain_drop(held);
	if (corrupt != NULL)
		crfree(corrupt);
	if (copy != NULL)
		crfree(copy);
	if (child != NULL)
		crfree(child);
	crfree(issuer);
	six_domain_drop(domain);
	mac_six_grant_set_drop(child_grants);
	mac_six_grant_set_drop(root_grants);
	return (error);
}

static void
mac_six_selftest_main(void)
{
	const char *stage;
	int error;

	stage = "context";
	error = mac_six_selftest();
	if (error == 0) {
		stage = "quarantine";
		error = mac_six_quarantine_selftest();
	}
	if (error == 0) {
		stage = "process";
		error = mac_six_process_selftest();
	}
	if (error == 0) {
		stage = "resource";
		error = mac_six_resource_selftest();
	}
	if (error == 0) {
		stage = "ipc-network";
		error = mac_six_ipc_network_selftest();
	}
	if (error == 0) {
		stage = "device";
		error = mac_six_device_selftest();
	}
	if (error == 0) {
		stage = "developer";
		error = mac_six_developer_selftest();
	}
	if (error == 0) {
		printf("SIX_MAC_CONTEXT_OK immutable=1 credentials=locked "
		    "subject=kernel\n");
		printf("SIX_MAC_QUARANTINE_OK active_guards=2 admission=closed "
		    "epoch_reopen=denied dead=preserved\n");
		printf("SIX_DEVELOPER_CONTEXT_OK opt_in=1 grants=separate "
		    "identity=unprivileged copy=bound native=denied stale=denied\n");
		printf("SIX_MAC_EFFECT_GUARD_OK bind-race=1 "
		    "stale-generation=1 stale-epoch=1 revoking=1 "
		    "revoked=1 drain=1\n");
		printf("SIX_MAC_NEGATIVE_OK missing=1 zero=4 relabel=2 "
		    "credentials=11 privilege=1 corrupt=6 lifetime=1 "
		    "mismatch=2 stale=2 compat=3 sysctl=1\n");
		printf("SIX_S1_PROCESS_CONTROL_OK hooks=5 exact_grant=1 "
		    "close_ticket=1 lineage=1\n");
		printf("SIX_S1_PROCESS_NEGATIVE_OK cross_domain=2 "
		    "managed_boundary=2 missing_right=3 close_order=4 "
		    "transfer_guard=1 root_bypass=1 stale=1\n");
		printf("SIX_S4_RESOURCE_OK typed=1 lineage=1 rights=1 "
		    "cross_principal=1 cross_domain=1 revoke=1\n");
		printf("SIX_RESOURCE_MAPPING_OK hidden=2 unfaulted=3 "
		    "descendants=1 tag=1 no_map=1 quota=1\n");
		printf("SIX_RESOURCE_MAPPING_PTE_OK hidden=2 resident=2 "
		    "wired=1 quota=1\n");
		printf("SIX_S5_IPC_OK hooks=pipe,socket,posix,sysv "
		    "directional_grant=1 inherit=1 revoke=1\n");
		printf("SIX_S6_NETWORK_OK raw_native=absent raw_linux=denied "
		    "typed=connection,listener endpoint=bound revoke=1\n");
		printf("SIX_S7_DEVICE_OK devfs=class,instance open=gate "
		    "read=gate write=gate poll=gate mmap=gate ioctl=allowlist "
		    "alias=stable hotplug=fresh root_direct=denied revoke=1\n");
		atomic_store_rel_int(&mac_six_selftest_status, 1);
	} else {
		printf("SIX_MAC_CONTEXT_FAIL stage=%s error=%d\n", stage, error);
		atomic_store_rel_int(&mac_six_selftest_status, 2);
	}
	kproc_exit(0);
}

static int
mac_six_selftest_sysctl(SYSCTL_HANDLER_ARGS)
{
	int status;

	status = atomic_load_acq_int(&mac_six_selftest_status);
	return (sysctl_handle_int(oidp, &status, 0, req));
}

static struct kproc_desc mac_six_selftest_kp = {
	.arg0 = "six_mac_context",
	.func = mac_six_selftest_main,
};
SYSINIT(mac_six_selftest, SI_SUB_KTHREAD_INIT, SI_ORDER_ANY, kproc_start,
    &mac_six_selftest_kp);

static SYSCTL_NODE(_security_mac, OID_AUTO, six,
	CTLFLAG_RD | CTLFLAG_MPSAFE, 0, "SIX MAC policy");
SYSCTL_PROC(_security_mac_six, OID_AUTO, selftest_status,
	CTLTYPE_INT | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
	mac_six_selftest_sysctl, "I", "SIX MAC context self-test status");
#endif

static struct mac_policy_ops mac_six_ops = {
	.mpo_devfs_create_device = mac_six_devfs_create_device,
	.mpo_devfs_destroy_label = mac_six_vnode_destroy_label,
	.mpo_devfs_init_label = mac_six_vnode_init_label,
	.mpo_devfs_vnode_associate = mac_six_devfs_vnode_associate,
	.mpo_inpcb_check_deliver = mac_six_inpcb_check_deliver,
	.mpo_inpcb_check_visible = mac_six_inpcb_check_visible,
	.mpo_inpcb_create = mac_six_inpcb_create,
	.mpo_inpcb_create_mbuf = mac_six_inpcb_create_mbuf,
	.mpo_inpcb_destroy_label = mac_six_resource_label_destroy,
	.mpo_inpcb_init_label = mac_six_resource_label_init_flag,
	.mpo_inpcb_sosetlabel = mac_six_inpcb_sosetlabel,
	.mpo_mbuf_copy_label = mac_six_resource_label_copy,
	.mpo_mbuf_destroy_label = mac_six_resource_label_destroy,
	.mpo_mbuf_init_label = mac_six_resource_label_init_flag,
	.mpo_pipe_check_ioctl = mac_six_pipe_check_ioctl,
	.mpo_pipe_check_poll = mac_six_pipe_check_poll,
	.mpo_pipe_check_read = mac_six_pipe_check_read,
	.mpo_pipe_check_stat = mac_six_pipe_check_stat,
	.mpo_pipe_check_write = mac_six_pipe_check_write,
	.mpo_pipe_copy_label = mac_six_resource_label_copy,
	.mpo_pipe_create = mac_six_pipe_create,
	.mpo_pipe_destroy_label = mac_six_resource_label_destroy,
	.mpo_pipe_init_label = mac_six_resource_label_init,
	.mpo_posixsem_check_getvalue = mac_six_posixsem_check_getvalue,
	.mpo_posixsem_check_open = mac_six_posixsem_check_open,
	.mpo_posixsem_check_post = mac_six_posixsem_check_post,
	.mpo_posixsem_check_setmode = mac_six_posixsem_check_setmode,
	.mpo_posixsem_check_setowner = mac_six_posixsem_check_setowner,
	.mpo_posixsem_check_stat = mac_six_posixsem_check_stat,
	.mpo_posixsem_check_unlink = mac_six_posixsem_check_unlink,
	.mpo_posixsem_check_wait = mac_six_posixsem_check_wait,
	.mpo_posixsem_create = mac_six_posixsem_create,
	.mpo_posixsem_destroy_label = mac_six_resource_label_destroy,
	.mpo_posixsem_init_label = mac_six_resource_label_init,
	.mpo_posixshm_check_create = mac_six_posixshm_check_create,
	.mpo_posixshm_check_mmap = mac_six_posixshm_check_mmap,
	.mpo_posixshm_check_open = mac_six_posixshm_check_open,
	.mpo_posixshm_check_read = mac_six_posixshm_check_read,
	.mpo_posixshm_check_setmode = mac_six_posixshm_check_setmode,
	.mpo_posixshm_check_setowner = mac_six_posixshm_check_setowner,
	.mpo_posixshm_check_stat = mac_six_posixshm_check_stat,
	.mpo_posixshm_check_truncate = mac_six_posixshm_check_truncate,
	.mpo_posixshm_check_unlink = mac_six_posixshm_check_unlink,
	.mpo_posixshm_check_write = mac_six_posixshm_check_write,
	.mpo_posixshm_create = mac_six_posixshm_create,
	.mpo_posixshm_destroy_label = mac_six_resource_label_destroy,
	.mpo_posixshm_init_label = mac_six_resource_label_init,
	.mpo_socket_check_accept = mac_six_socket_check_accept,
	.mpo_socket_check_bind = mac_six_socket_check_bind,
	.mpo_socket_check_connect = mac_six_socket_check_connect,
	.mpo_socket_check_create = mac_six_socket_check_create,
	.mpo_socket_check_deliver = mac_six_socket_check_deliver,
	.mpo_socket_check_listen = mac_six_socket_check_listen,
	.mpo_socket_check_poll = mac_six_socket_check_poll,
	.mpo_socket_check_receive = mac_six_socket_check_receive,
	.mpo_socket_check_send = mac_six_socket_check_send,
	.mpo_socket_check_stat = mac_six_socket_check_stat,
	.mpo_socket_check_visible = mac_six_socket_check_visible,
	.mpo_socket_copy_label = mac_six_resource_label_copy,
	.mpo_socket_create = mac_six_socket_create,
	.mpo_socket_create_mbuf = mac_six_socket_create_mbuf,
	.mpo_socket_destroy_label = mac_six_resource_label_destroy,
	.mpo_socket_init_label = mac_six_resource_label_init_flag,
	.mpo_socket_newconn = mac_six_socket_newconn,
	.mpo_sysvmsg_cleanup = mac_six_sysv_cleanup,
	.mpo_sysvmsg_create = mac_six_sysvmsg_create,
	.mpo_sysvmsg_destroy_label = mac_six_resource_label_destroy,
	.mpo_sysvmsg_init_label = mac_six_resource_label_init,
	.mpo_sysvmsq_check_msgmsq = mac_six_sysvmsq_check_msgmsq,
	.mpo_sysvmsq_check_msgrcv = mac_six_sysvmsq_check_msgrcv,
	.mpo_sysvmsq_check_msgrmid = mac_six_sysvmsq_check_msgrmid,
	.mpo_sysvmsq_check_msqctl = mac_six_sysvmsq_check_msqctl,
	.mpo_sysvmsq_check_msqget = mac_six_sysvmsq_check_msqget,
	.mpo_sysvmsq_check_msqrcv = mac_six_sysvmsq_check_msqrcv,
	.mpo_sysvmsq_check_msqsnd = mac_six_sysvmsq_check_msqsnd,
	.mpo_sysvmsq_cleanup = mac_six_sysv_cleanup,
	.mpo_sysvmsq_create = mac_six_sysvmsq_create,
	.mpo_sysvmsq_destroy_label = mac_six_resource_label_destroy,
	.mpo_sysvmsq_init_label = mac_six_resource_label_init,
	.mpo_sysvsem_check_semctl = mac_six_sysvsem_check_semctl,
	.mpo_sysvsem_check_semget = mac_six_sysvsem_check_semget,
	.mpo_sysvsem_check_semop = mac_six_sysvsem_check_semop,
	.mpo_sysvsem_cleanup = mac_six_sysv_cleanup,
	.mpo_sysvsem_create = mac_six_sysvsem_create,
	.mpo_sysvsem_destroy_label = mac_six_resource_label_destroy,
	.mpo_sysvsem_init_label = mac_six_resource_label_init,
	.mpo_sysvshm_check_shmat = mac_six_sysvshm_check_shmat,
	.mpo_sysvshm_check_shmctl = mac_six_sysvshm_check_shmctl,
	.mpo_sysvshm_check_shmdt = mac_six_sysvshm_check_shmdt,
	.mpo_sysvshm_check_shmget = mac_six_sysvshm_check_shmget,
	.mpo_sysvshm_cleanup = mac_six_sysv_cleanup,
	.mpo_sysvshm_create = mac_six_sysvshm_create,
	.mpo_sysvshm_destroy_label = mac_six_resource_label_destroy,
	.mpo_sysvshm_init_label = mac_six_resource_label_init,
	.mpo_cred_check_relabel = mac_six_cred_check_relabel,
	.mpo_cred_check_setcred = mac_six_cred_check_setcred,
	.mpo_cred_check_setegid = mac_six_cred_check_setegid,
	.mpo_cred_check_seteuid = mac_six_cred_check_seteuid,
	.mpo_cred_check_setgid = mac_six_cred_check_setgid,
	.mpo_cred_check_setgroups = mac_six_cred_check_setgroups,
	.mpo_cred_check_setregid = mac_six_cred_check_setregid,
	.mpo_cred_check_setresgid = mac_six_cred_check_setresgid,
	.mpo_cred_check_setresuid = mac_six_cred_check_setresuid,
	.mpo_cred_check_setreuid = mac_six_cred_check_setreuid,
	.mpo_cred_check_setuid = mac_six_cred_check_setuid,
	.mpo_cred_check_visible = mac_six_cred_check_visible,
	.mpo_cred_copy_label = mac_six_cred_copy_label,
	.mpo_cred_destroy_label = mac_six_cred_destroy_label,
	.mpo_cred_init_label = mac_six_cred_init_label,
	.mpo_priv_check = mac_six_priv_check,
	.mpo_system_check_sysctl = mac_six_system_check_sysctl,
	.mpo_proc_check_debug = mac_six_proc_check_debug,
	.mpo_proc_check_sched = mac_six_proc_check_sched,
	.mpo_proc_check_signal = mac_six_proc_check_signal,
	.mpo_proc_check_wait = mac_six_proc_check_wait,
	.mpo_vnode_associate_extattr = mac_six_vnode_associate_extattr,
	.mpo_vnode_associate_singlelabel = mac_six_vnode_associate_singlelabel,
	.mpo_vnode_check_access = mac_six_vnode_check_access,
	.mpo_vnode_check_chdir = mac_six_vnode_check_chdir,
	.mpo_vnode_check_chroot = mac_six_vnode_check_chroot,
	.mpo_vnode_check_create = mac_six_vnode_check_create,
	.mpo_vnode_check_deleteacl = mac_six_vnode_check_deleteacl,
	.mpo_vnode_check_deleteextattr = mac_six_vnode_check_deleteextattr,
	.mpo_vnode_check_exec = mac_six_vnode_check_exec,
	.mpo_vnode_check_getacl = mac_six_vnode_check_getacl,
	.mpo_vnode_check_getextattr = mac_six_vnode_check_getextattr,
	.mpo_vnode_check_link = mac_six_vnode_check_link,
	.mpo_vnode_check_listextattr = mac_six_vnode_check_listextattr,
	.mpo_vnode_check_lookup = mac_six_vnode_check_lookup,
	.mpo_vnode_check_mmap = mac_six_vnode_check_mmap,
	.mpo_vnode_check_mmap_downgrade = mac_six_vnode_check_mmap_downgrade,
	.mpo_vnode_check_mprotect = mac_six_vnode_check_mprotect,
	.mpo_vnode_check_open = mac_six_vnode_check_open,
	.mpo_vnode_check_poll = mac_six_vnode_check_poll,
	.mpo_vnode_check_read = mac_six_vnode_check_read,
	.mpo_vnode_check_readdir = mac_six_vnode_check_readdir,
	.mpo_vnode_check_readlink = mac_six_vnode_check_readlink,
	.mpo_vnode_check_relabel = mac_six_vnode_check_relabel,
	.mpo_vnode_check_rename_from = mac_six_vnode_check_rename_from,
	.mpo_vnode_check_rename_to = mac_six_vnode_check_rename_to,
	.mpo_vnode_check_revoke = mac_six_vnode_check_revoke,
	.mpo_vnode_check_setacl = mac_six_vnode_check_setacl,
	.mpo_vnode_check_setextattr = mac_six_vnode_check_setextattr,
	.mpo_vnode_check_setflags = mac_six_vnode_check_setflags,
	.mpo_vnode_check_setmode = mac_six_vnode_check_setmode,
	.mpo_vnode_check_setowner = mac_six_vnode_check_setowner,
	.mpo_vnode_check_setutimes = mac_six_vnode_check_setutimes,
	.mpo_vnode_check_stat = mac_six_vnode_check_stat,
	.mpo_vnode_check_unlink = mac_six_vnode_check_unlink,
	.mpo_vnode_check_write = mac_six_vnode_check_write,
	.mpo_vnode_copy_label = mac_six_vnode_copy_label,
	.mpo_vnode_create_extattr = mac_six_vnode_create_extattr,
	.mpo_vnode_destroy_label = mac_six_vnode_destroy_label,
	.mpo_vnode_init_label = mac_six_vnode_init_label,
	.mpo_vnode_relabel = mac_six_vnode_relabel,
	.mpo_vnode_setlabel_extattr = mac_six_vnode_setlabel_extattr,
};

MAC_POLICY_SET(&mac_six_ops, mac_six, "SIX immutable security context",
    MPC_LOADTIME_FLAG_NOTLATE, &mac_six_slot);
