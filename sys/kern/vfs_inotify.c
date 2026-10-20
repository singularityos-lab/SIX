/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2025 Klara, Inc.
 */

#include "opt_ktrace.h"
#include "opt_six.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/caprights.h>
#include <sys/counter.h>
#include <sys/dirent.h>
#define	EXTERR_CATEGORY	EXTERR_CAT_INOTIFY
#include <sys/exterrvar.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filio.h>
#include <sys/inotify.h>
#include <sys/kernel.h>
#include <sys/limits.h>
#include <sys/lock.h>
#include <sys/ktrace.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/namei.h>
#include <sys/poll.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/refcount.h>
#include <sys/resourcevar.h>
#include <sys/selinfo.h>
#include <sys/stat.h>
#include <sys/sx.h>
#include <sys/syscallsubr.h>
#include <sys/sysctl.h>
#include <sys/sysent.h>
#include <sys/syslimits.h>
#include <sys/sysproto.h>
#include <sys/taskqueue.h>
#include <sys/tree.h>
#include <sys/user.h>
#include <sys/vnode.h>
#ifdef SIX
#include <sys/six_abi.h>
#include <security/mac_six/mac_six.h>
#include <security/mac_six/six_domain.h>
#include <security/mac_six/six_resource.h>
#include <six/six_event.h>
#include <six/six_handle.h>
#include <six/six_wait.h>
#endif

uint32_t inotify_rename_cookie;

static SYSCTL_NODE(_vfs, OID_AUTO, inotify, CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
    "inotify configuration");

static int inotify_max_queued_events = 16384;
SYSCTL_INT(_vfs_inotify, OID_AUTO, max_queued_events, CTLFLAG_RWTUN,
    &inotify_max_queued_events, 0,
    "Maximum number of events to queue on an inotify descriptor");

static int inotify_max_user_instances = 256;
SYSCTL_INT(_vfs_inotify, OID_AUTO, max_user_instances, CTLFLAG_RWTUN,
    &inotify_max_user_instances, 0,
    "Maximum number of inotify descriptors per user");

static int inotify_max_user_watches;
SYSCTL_INT(_vfs_inotify, OID_AUTO, max_user_watches, CTLFLAG_RWTUN,
    &inotify_max_user_watches, 0,
    "Maximum number of inotify watches per user");

static int inotify_max_watches;
SYSCTL_INT(_vfs_inotify, OID_AUTO, max_watches, CTLFLAG_RWTUN,
    &inotify_max_watches, 0,
    "Maximum number of inotify watches system-wide");

static int inotify_watches;
SYSCTL_INT(_vfs_inotify, OID_AUTO, watches, CTLFLAG_RD,
    &inotify_watches, 0,
    "Total number of inotify watches currently in use");

static int inotify_coalesce = 1;
SYSCTL_INT(_vfs_inotify, OID_AUTO, coalesce, CTLFLAG_RWTUN,
    &inotify_coalesce, 0,
    "Coalesce inotify events when possible");

static COUNTER_U64_DEFINE_EARLY(inotify_event_drops);
SYSCTL_COUNTER_U64(_vfs_inotify, OID_AUTO, event_drops, CTLFLAG_RD,
    &inotify_event_drops,
    "Number of inotify events dropped due to limits or allocation failures");

static fo_rdwr_t	inotify_read;
static fo_ioctl_t	inotify_ioctl;
static fo_poll_t	inotify_poll;
static fo_kqfilter_t	inotify_kqfilter;
static fo_stat_t	inotify_stat;
static fo_close_t	inotify_close;
static fo_fill_kinfo_t	inotify_fill_kinfo;

static const struct fileops inotifyfdops = {
	.fo_read = inotify_read,
	.fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = inotify_ioctl,
	.fo_poll = inotify_poll,
	.fo_kqfilter = inotify_kqfilter,
	.fo_stat = inotify_stat,
	.fo_close = inotify_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_fill_kinfo = inotify_fill_kinfo,
	.fo_cmp = file_kcmp_generic,
	.fo_flags = DFLAG_PASSABLE,
};

static void	filt_inotifydetach(struct knote *kn);
static int	filt_inotifyevent(struct knote *kn, long hint);
#ifdef SIX
static int	filt_inotifycopy(struct knote *kn, struct proc *p);
static int	filt_inotifyenter(struct knote *kn, struct thread *td,
		    struct six_event_delivery *delivery);
static bool	filt_inotifyretired(const struct knote *kn);
static int	filt_inotifydump_enter(struct knote *, struct thread *,
		    struct six_event_delivery *);
#endif

static const struct filterops inotify_rfiltops = {
	.f_isfd = 1,
	.f_detach = filt_inotifydetach,
	.f_event = filt_inotifyevent,
#ifdef SIX
	.f_copy = filt_inotifycopy,
	.f_six_enter = filt_inotifyenter,
	.f_six_retired = filt_inotifyretired,
	.f_six_dump_enter = filt_inotifydump_enter,
#else
	.f_copy = knote_triv_copy,
#endif
};

static MALLOC_DEFINE(M_INOTIFY, "inotify", "inotify data structures");

struct inotify_binding;
struct inotify_authority;
#ifdef SIX
struct inotify_authority {
	struct six_domain *domain;
	struct ucred *cred;
	struct mac_six_subject_token subject;
	uint64_t generation;
	uint64_t policy_epoch;
	bool managed;
};

struct inotify_effect {
	struct six_domain_effect domain;
	struct mac_six_effect_guard mac;
	struct six_resource_guard resource;
	struct six_resource_guard object;
};

struct inotify_binding {
	struct inotify_authority authority;
	struct six_resource_tag *tag;
	struct six_resource_grant *grant;
	struct six_domain_charge *memory;
	uint64_t rights;
	u_int refs;
};

struct inotify_knote {
	struct inotify_authority authority;
	struct six_domain_charge *memory;
	struct inotify_snapshot *snapshot;
	int snapshot_error;
};

struct inotify_snapshot_record {
	struct inotify_binding *binding;
	struct six_resource_tag *object_tag;
	struct six_resource_grant *object_grant;
	uint64_t object_rights;
	size_t bytes;
};

struct inotify_snapshot {
	struct six_domain_charge *memory;
	size_t count;
	size_t bytes;
	u_int refs;
	struct inotify_snapshot_record records[];
};

struct inotify_delivery {
	struct inotify_snapshot *snapshot;
	struct six_domain_charge *memory;
	struct six_domain *registrant;
	struct six_domain *instance;
	struct inotify_effect registration;
	struct inotify_effect operation;
	uint64_t sequence;
	size_t count;
	struct inotify_effect records[];
};
#endif

struct inotify_record {
	STAILQ_ENTRY(inotify_record) link;
#ifdef SIX
	struct inotify_binding *binding;
	struct six_resource_tag *object_tag;
	struct six_resource_grant *object_grant;
	uint64_t object_rights;
	struct six_domain_charge *memory;
#endif
	struct inotify_event	ev;
};

static uint64_t inotify_ino = 1;

/* The non-SIX LP64 watch fits a 64-byte malloc bucket. */
struct inotify_watch {
	struct inotify_softc *sc; /* back-pointer */
	int		wd;	/* unique ID */
	uint32_t	mask;	/* event mask */
	struct vnode	*vp;	/* vnode being watched, refed */
	RB_ENTRY(inotify_watch) ilink;		/* inotify linkage */
	TAILQ_ENTRY(inotify_watch) vlink;	/* vnode linkage */
#ifdef SIX
	struct inotify_binding *binding;
	struct six_domain_charge *memory;
#endif
};

#ifdef SIX
static LIST_HEAD(, inotify_softc) inotify_instances =
    LIST_HEAD_INITIALIZER(inotify_instances);
static struct sx inotify_instances_lock;
SX_SYSINIT(inotify_instances, &inotify_instances_lock, "inotify instances");
static void inotify_authority_changed(void *);
#endif

static void
inotify_init(void *arg __unused)
{
	/* Don't let a user hold too many vnodes. */
	inotify_max_user_watches = desiredvnodes / 3;
	/* Don't let the system hold too many vnodes. */
	inotify_max_watches = desiredvnodes / 2;
#ifdef SIX
	EVENTHANDLER_REGISTER(six_authority_changed, inotify_authority_changed,
	    NULL, EVENTHANDLER_PRI_ANY);
#endif
}
SYSINIT(inotify, SI_SUB_VFS, SI_ORDER_ANY, inotify_init, NULL);

static int
inotify_watch_cmp(const struct inotify_watch *a,
    const struct inotify_watch *b)
{
	if (a->wd < b->wd)
		return (-1);
	else if (a->wd > b->wd)
		return (1);
	else
		return (0);
}
RB_HEAD(inotify_watch_tree, inotify_watch);
RB_GENERATE_STATIC(inotify_watch_tree, inotify_watch, ilink, inotify_watch_cmp);

struct inotify_softc {
	struct mtx	lock;			/* serialize all softc writes */
	STAILQ_HEAD(, inotify_record) pending;	/* events waiting to be read */
	struct inotify_record overflow;		/* preallocated record */
	int		nextwatch;		/* next watch ID to try */
	int		npending;		/* number of pending events */
	size_t		nbpending;		/* bytes available to read */
	uint64_t	ino;			/* unique identifier */
	struct inotify_watch_tree watches;	/* active watches */
	TAILQ_HEAD(, inotify_watch) deadwatches; /* watches pending vrele() */
	struct task	reaptask;		/* task to reap dead watches */
	struct selinfo	sel;			/* select/poll/kevent info */
	struct ucred	*cred;			/* credential ref */
#ifdef SIX
	struct inotify_authority authority;
	struct six_domain_charge *memory;
	uint64_t pending_sequence;
	LIST_ENTRY(inotify_softc) authority_link;
#endif
};

#ifdef SIX
static void
inotify_effect_exit(struct inotify_effect *effect)
{

	six_resource_guard_exit(&effect->object);
	six_resource_guard_exit(&effect->resource);
	mac_six_effect_guard_exit(&effect->mac);
	six_domain_effect_exit(&effect->domain);
}

static int
inotify_authority_enter(const struct inotify_authority *authority,
    struct inotify_effect *effect)
{
	int error;

	memset(effect, 0, sizeof(*effect));
	if (authority->domain == NULL)
		return (0);
	error = six_domain_effect_enter(authority->domain, authority->generation,
	    authority->policy_epoch, &effect->domain);
	if (error == 0)
		error = mac_six_effect_guard_enter(
		    six_domain_grant_set(authority->domain), authority->generation,
		    authority->policy_epoch, &effect->mac);
	if (error != 0)
		inotify_effect_exit(effect);
	return (error);
}

static void
inotify_authority_drop(struct inotify_authority *authority)
{

	if (authority->domain != NULL)
		six_domain_drop(authority->domain);
	if (authority->cred != NULL)
		crfree(authority->cred);
}

static int
inotify_authority_init(struct proc *p, struct ucred *cred,
    struct inotify_authority *authority)
{
	int error;

	memset(authority, 0, sizeof(*authority));
	authority->cred = crhold(cred);
	authority->managed = mac_six_cred_managed(authority->cred);
	error = mac_six_cred_domain(authority->cred, &authority->domain);
	if (error != 0)
		return (error);
	if (authority->domain != NULL) {
		error = mac_six_subject_token(authority->cred, &authority->subject);
		if (error != 0)
			return (error);
		authority->generation = authority->subject.mst_domain_generation;
		authority->policy_epoch = authority->subject.mst_policy_epoch;
	} else {
		authority->domain = six_handle_domain_borrow_epoch(p,
		    &authority->generation, &authority->policy_epoch);
		if (authority->domain == NULL &&
		    mac_six_cred_is_managed(authority->cred))
			return (EAUTH);
	}
	return (0);
}

static int
inotify_actor_check(const struct inotify_authority *authority,
    struct proc *p, struct ucred *cred)
{
	const struct mac_six_subject_token *subject;
	struct mac_six_subject_token actor;
	struct six_domain *domain;
	uint64_t generation, policy_epoch;
	int error;

	if (authority->managed) {
		subject = &authority->subject;
		return (mac_six_cred_match(cred,
		    six_domain_grant_set(authority->domain),
		    subject->mst_principal_id, subject->mst_domain_id,
		    subject->mst_domain_generation, subject->mst_policy_epoch,
		    subject->mst_personality, subject->mst_confinement_flags));
	}
	if (mac_six_cred_is_managed(cred))
		return (EACCES);
	if (authority->domain == NULL)
		return (0);
	error = mac_six_cred_domain(cred, &domain);
	if (error != 0)
		return (error);
	if (domain != NULL) {
		error = mac_six_subject_token(cred, &actor);
		if (error != 0) {
			six_domain_drop(domain);
			return (error);
		}
		generation = actor.mst_domain_generation;
		policy_epoch = actor.mst_policy_epoch;
	} else
		domain = six_handle_domain_borrow_epoch(p, &generation, &policy_epoch);
	error = domain == authority->domain && generation == authority->generation &&
	    policy_epoch == authority->policy_epoch ? 0 : EACCES;
	if (domain != NULL)
		six_domain_drop(domain);
	return (error);
}

static int
inotify_operation_enter(struct inotify_softc *sc, struct proc *p,
    struct ucred *cred, struct inotify_effect *effect)
{
	int error;

	memset(effect, 0, sizeof(*effect));
	error = inotify_actor_check(&sc->authority, p, cred);
	if (error == 0)
		error = inotify_authority_enter(&sc->authority, effect);
	return (error);
}

static int
inotify_memory_acquire(const struct inotify_authority *authority,
    size_t size, struct six_domain_charge **memoryp)
{

	*memoryp = NULL;
	if (authority->domain == NULL)
		return (0);
	return (six_domain_charge_try_acquire(authority->domain,
	    SIX_DOMAIN_CHARGE_MEMORY, malloc_size(size), authority->generation,
	    memoryp));
}

static void
inotify_binding_drop(struct inotify_binding *binding)
{
	struct six_domain_charge *memory;

	if (binding == NULL || !refcount_release(&binding->refs))
		return;
	memory = binding->memory;
	six_resource_grant_drop(binding->grant);
	six_resource_tag_drop(binding->tag);
	inotify_authority_drop(&binding->authority);
	free(binding, M_INOTIFY);
	six_domain_charge_release(memory);
}

static int
inotify_binding_enter(struct inotify_binding *binding,
    struct inotify_effect *effect)
{
	int error;

	error = inotify_authority_enter(&binding->authority, effect);
	if (error == 0 && binding->tag != NULL)
		error = six_resource_guard_enter(binding->tag, binding->grant,
		    binding->authority.cred, binding->rights, &effect->resource);
	if (error != 0)
		inotify_effect_exit(effect);
	return (error);
}

static bool
inotify_authority_retired(const struct inotify_authority *authority)
{
	struct six_domain_status status;

	if (authority->domain == NULL)
		return (false);
	six_domain_snapshot(authority->domain, &status);
	if (status.sds_generation != authority->generation ||
	    status.sds_state != SIX_DOMAIN_ACTIVE)
		return (true);
	if (status.sds_epoch_retiring)
		return (false);
	return (status.sds_policy_epoch != authority->policy_epoch ||
	    mac_six_grant_set_subject_retired(
	    six_domain_grant_set(authority->domain), authority->generation,
	    authority->policy_epoch));
}

static bool
inotify_binding_retired(const struct inotify_binding *binding)
{

	return (inotify_authority_retired(&binding->authority) ||
	    (binding->grant != NULL &&
	    six_resource_grant_revoked(binding->grant)));
}

static bool
filt_inotifyretired(const struct knote *kn)
{
	const struct inotify_knote *watch = kn->kn_hook;
	const struct inotify_softc *sc = kn->kn_fp->f_data;

	/* Revoked records are pruned separately; a mixed snapshot stays usable. */
	return (watch == NULL || inotify_authority_retired(&watch->authority) ||
	    inotify_authority_retired(&sc->authority));
}

static int
inotify_record_enter(const struct inotify_record *rec,
    struct inotify_effect *effect)
{
	int error;

	error = inotify_binding_enter(rec->binding, effect);
	if (error == 0 && rec->object_tag != NULL)
		error = six_resource_guard_enter(rec->object_tag, rec->object_grant,
		    rec->binding->authority.cred, rec->object_rights, &effect->object);
	if (error != 0)
		inotify_effect_exit(effect);
	return (error);
}

static bool
inotify_record_retired(const struct inotify_record *rec)
{

	return (rec->binding != NULL &&
	    (inotify_binding_retired(rec->binding) ||
	    (rec->object_grant != NULL &&
	    six_resource_grant_revoked(rec->object_grant))));
}

static void
inotify_record_drop_authority(struct inotify_record *rec)
{

	six_resource_grant_drop(rec->object_grant);
	six_resource_tag_drop(rec->object_tag);
	inotify_binding_drop(rec->binding);
	rec->object_grant = NULL;
	rec->object_tag = NULL;
	rec->object_rights = 0;
	rec->binding = NULL;
}

static int
inotify_binding_alloc(struct thread *td, struct vnode *vp,
    struct inotify_binding **bindingp)
{
	struct inotify_authority authority;
	struct inotify_effect effect = { 0 };
	struct inotify_binding *binding;
	struct six_resource_tag *tag = NULL;
	struct six_resource_grant *grant = NULL;
	struct six_domain_charge *memory = NULL;
	uint64_t rights;
	int error;

	*bindingp = NULL;
	error = inotify_authority_init(td->td_proc, td->td_ucred, &authority);
	if (error == 0)
		error = inotify_authority_enter(&authority, &effect);
	if (error != 0)
		goto out;
	rights = SIX_RIGHT_FILE_STAT;
	if (authority.managed) {
		error = mac_six_vnode_resource_hold(vp, SIX_RESOURCE_FILE, &tag);
		if (error != 0)
			error = mac_six_vnode_resource_hold(vp, SIX_RESOURCE_STATE, &tag);
		if (error != 0) {
			error = mac_six_vnode_resource_hold(vp, SIX_RESOURCE_IPC, &tag);
			rights = MAC_SIX_RESOURCE_POLL;
		}
		if (error != 0)
			goto out;
		error = six_resource_guard_lookup(tag, authority.cred, rights,
		    &effect.resource);
		if (error != 0)
			goto out;
		grant = effect.resource.srg_grant;
		six_resource_grant_hold(grant);
	}
	error = inotify_memory_acquire(&authority, sizeof(*binding), &memory);
	if (error != 0)
		goto out;
	binding = malloc(sizeof(*binding), M_INOTIFY,
	    (authority.domain != NULL ? M_NOWAIT : M_WAITOK) | M_ZERO);
	if (binding == NULL) {
		error = ENOMEM;
		goto out;
	}
	refcount_init(&binding->refs, 1);
	binding->authority = authority;
	memset(&authority, 0, sizeof(authority));
	binding->memory = memory;
	memory = NULL;
	binding->tag = tag;
	tag = NULL;
	binding->grant = grant;
	grant = NULL;
	binding->rights = rights;
	*bindingp = binding;
out:
	inotify_effect_exit(&effect);
	inotify_authority_drop(&authority);
	six_resource_grant_drop(grant);
	six_resource_tag_drop(tag);
	six_domain_charge_release(memory);
	return (error);
}

static int
inotify_knote_alloc(struct inotify_softc *sc, struct proc *p,
    struct ucred *cred, struct inotify_knote **watchp)
{
	struct inotify_authority authority;
	struct inotify_effect effect = { 0 };
	struct inotify_knote *watch;
	struct six_domain_charge *memory = NULL;
	int error;

	*watchp = NULL;
	error = inotify_actor_check(&sc->authority, p, cred);
	if (error != 0)
		return (error);
	error = inotify_authority_init(p, cred, &authority);
	if (error == 0)
		error = inotify_authority_enter(&authority, &effect);
	if (error == 0)
		error = inotify_memory_acquire(&authority, sizeof(*watch), &memory);
	if (error != 0)
		goto out;
	watch = malloc(sizeof(*watch), M_INOTIFY,
	    (authority.domain != NULL ? M_NOWAIT : M_WAITOK) | M_ZERO);
	if (watch == NULL) {
		error = ENOMEM;
		goto out;
	}
	watch->authority = authority;
	memset(&authority, 0, sizeof(authority));
	watch->memory = memory;
	memory = NULL;
	*watchp = watch;
out:
	inotify_effect_exit(&effect);
	inotify_authority_drop(&authority);
	six_domain_charge_release(memory);
	return (error);
}

static void
inotify_snapshot_drop(struct inotify_snapshot *snapshot)
{
	struct inotify_snapshot_record *record;
	struct six_domain_charge *memory;
	size_t i;

	if (snapshot == NULL || !refcount_release(&snapshot->refs))
		return;
	memory = snapshot->memory;
	for (i = 0; i < snapshot->count; i++) {
		record = &snapshot->records[i];
		six_resource_grant_drop(record->object_grant);
		six_resource_tag_drop(record->object_tag);
		inotify_binding_drop(record->binding);
	}
	free(snapshot, M_INOTIFY);
	six_domain_charge_release(memory);
}

static int
inotify_snapshot_alloc(struct inotify_softc *sc,
    const struct inotify_authority *authority,
    struct inotify_snapshot **snapshotp)
{
	struct inotify_snapshot_record *record;
	struct inotify_snapshot *snapshot;
	struct inotify_record *rec;
	struct inotify_effect effect;
	struct six_domain_charge *memory = NULL;
	size_t size, bytes;
	int error;

	mtx_assert(&sc->lock, MA_OWNED);
	*snapshotp = NULL;
	if (sc->npending == 0)
		return (0);
	if (sc->npending < 0 || (size_t)sc->npending >
	    (SIZE_MAX - sizeof(*snapshot)) / sizeof(*record))
		return (EOVERFLOW);
	size = sizeof(*snapshot) + (size_t)sc->npending * sizeof(*record);
	error = inotify_memory_acquire(authority, size, &memory);
	if (error != 0)
		return (error);
	snapshot = malloc(size, M_INOTIFY, M_NOWAIT | M_ZERO);
	if (snapshot == NULL) {
		six_domain_charge_release(memory);
		return (ENOMEM);
	}
	snapshot->memory = memory;
	refcount_init(&snapshot->refs, 1);
	STAILQ_FOREACH(rec, &sc->pending, link) {
		if (rec->binding != NULL &&
		    inotify_record_enter(rec, &effect) != 0)
			continue;
		bytes = sizeof(rec->ev) + rec->ev.len;
		if (bytes > INTPTR_MAX - snapshot->bytes) {
			if (rec->binding != NULL)
				inotify_effect_exit(&effect);
			inotify_snapshot_drop(snapshot);
			return (EOVERFLOW);
		}
		record = &snapshot->records[snapshot->count++];
		record->binding = rec->binding;
		record->object_tag = rec->object_tag;
		record->object_grant = rec->object_grant;
		record->object_rights = rec->object_rights;
		record->bytes = bytes;
		if (record->binding != NULL)
			refcount_acquire(&record->binding->refs);
		if (record->object_tag != NULL)
			six_resource_tag_hold(record->object_tag);
		if (record->object_grant != NULL)
			six_resource_grant_hold(record->object_grant);
		snapshot->bytes += bytes;
		if (rec->binding != NULL)
			inotify_effect_exit(&effect);
	}
	*snapshotp = snapshot;
	return (0);
}

static void
inotify_knote_free(struct inotify_knote *watch)
{
	struct six_domain_charge *memory = watch->memory;

	inotify_snapshot_drop(watch->snapshot);
	inotify_authority_drop(&watch->authority);
	free(watch, M_INOTIFY);
	six_domain_charge_release(memory);
}

static void
inotify_pending_sample(struct inotify_softc *sc, size_t *bytesp, int *countp)
{
	struct inotify_record *rec;
	struct inotify_effect effect;

	mtx_assert(&sc->lock, MA_OWNED);
	*bytesp = 0;
	*countp = 0;
	STAILQ_FOREACH(rec, &sc->pending, link) {
		if (rec->binding != NULL) {
			if (inotify_record_enter(rec, &effect) != 0)
				continue;
			*bytesp += sizeof(rec->ev) + rec->ev.len;
			(*countp)++;
			inotify_effect_exit(&effect);
		} else {
			*bytesp += sizeof(rec->ev) + rec->ev.len;
			(*countp)++;
		}
	}
}

#endif

static void
inotify_free_record(struct inotify_record *rec)
{
#ifdef SIX
	struct six_domain_charge *memory = rec->memory;

	inotify_record_drop_authority(rec);
#endif
	free(rec, M_INOTIFY);
#ifdef SIX
	six_domain_charge_release(memory);
#endif
}

static struct inotify_record *
inotify_dequeue(struct inotify_softc *sc)
{
	struct inotify_record *rec;

	mtx_assert(&sc->lock, MA_OWNED);
	KASSERT(!STAILQ_EMPTY(&sc->pending),
	    ("%s: queue for %p is empty", __func__, sc));

	rec = STAILQ_FIRST(&sc->pending);
	STAILQ_REMOVE_HEAD(&sc->pending, link);
	sc->npending--;
	sc->nbpending -= sizeof(rec->ev) + rec->ev.len;
#ifdef SIX
	sc->pending_sequence++;
#endif
	return (rec);
}

static void
inotify_enqueue(struct inotify_softc *sc, struct inotify_record *rec, bool head)
{
	mtx_assert(&sc->lock, MA_OWNED);

	if (head)
		STAILQ_INSERT_HEAD(&sc->pending, rec, link);
	else
		STAILQ_INSERT_TAIL(&sc->pending, rec, link);
	sc->npending++;
	sc->nbpending += sizeof(rec->ev) + rec->ev.len;
#ifdef SIX
	sc->pending_sequence++;
#endif
}

static int
inotify_read(struct file *fp, struct uio *uio, struct ucred *cred, int flags,
    struct thread *td)
{
	struct inotify_softc *sc;
	struct inotify_record *rec;
	int error;
	bool first;
#ifdef SIX
	struct inotify_effect operation = { 0 }, resource = { 0 };
	struct six_waiter waiter;
	struct six_wait_link links[3];
	bool bound;
#endif

	sc = fp->f_data;
	error = 0;
#ifdef SIX
	error = inotify_actor_check(&sc->authority, td->td_proc, td->td_ucred);
	if (error != 0)
		return (error);
	bound = sc->authority.domain != NULL;
	if (bound) {
		six_waiter_init(&waiter);
		six_wait_link(&links[0], &waiter, &sc->pending);
		six_wait_link(&links[1], &waiter, sc->authority.domain);
		six_wait_link(&links[2], &waiter,
		    six_domain_grant_set(sc->authority.domain));
	}
#endif

	mtx_lock(&sc->lock);
	while (STAILQ_EMPTY(&sc->pending)) {
#ifdef SIX
		if (bound)
			six_waiter_prepare(&waiter);
		error = inotify_authority_enter(&sc->authority, &operation);
		inotify_effect_exit(&operation);
		if (error != 0)
			goto out;
#endif
		if ((flags & IO_NDELAY) != 0 || (fp->f_flag & FNONBLOCK) != 0) {
			error = EWOULDBLOCK;
			goto out;
		}
#ifdef SIX
		if (bound) {
			mtx_unlock(&sc->lock);
			error = six_waiter_sleep(&waiter, 0);
			mtx_lock(&sc->lock);
		} else
#endif
			error = msleep(&sc->pending, &sc->lock, PCATCH, "inotify", 0);
		if (error != 0) {
			goto out;
		}
	}
	for (first = true; !STAILQ_EMPTY(&sc->pending); first = false) {
		size_t len;

#ifdef SIX
		error = inotify_authority_enter(&sc->authority, &operation);
		if (error != 0) {
			if (!first)
				error = 0;
			goto out;
		}
#endif
		rec = inotify_dequeue(sc);
#ifdef SIX
		if (rec->binding != NULL) {
			error = inotify_record_enter(rec, &resource);
			if (error != 0) {
				if (error == EAGAIN || error == EOVERFLOW)
					inotify_enqueue(sc, rec, true);
				else
					inotify_free_record(rec);
				if (!first)
					error = 0;
				goto out;
			}
		}
#endif
		len = sizeof(rec->ev) + rec->ev.len;
		if (uio->uio_resid < (ssize_t)len) {
			inotify_enqueue(sc, rec, true);
			if (first) {
				error = EXTERROR(EINVAL,
				    "read buffer is too small");
			}
			break;
		}
		mtx_unlock(&sc->lock);
		error = uiomove(&rec->ev, len, uio);
#ifdef KTRACE
		if (error == 0 && KTRPOINT(td, KTR_STRUCT))
			ktrstruct("inotify", &rec->ev, len);
#endif
		mtx_lock(&sc->lock);
#ifdef SIX
		inotify_effect_exit(&resource);
		inotify_effect_exit(&operation);
#endif
		if (error != 0) {
			inotify_enqueue(sc, rec, true);
			goto out;
		}
		if (rec == &sc->overflow) {
			/*
			 * Signal to inotify_queue_record() that the overflow
			 * record can be reused.
			 */
			memset(rec, 0, sizeof(*rec));
		} else {
			inotify_free_record(rec);
		}
	}
out:
	mtx_unlock(&sc->lock);
#ifdef SIX
	inotify_effect_exit(&resource);
	inotify_effect_exit(&operation);
	if (bound) {
		six_wait_unlink(&links[2]);
		six_wait_unlink(&links[1]);
		six_wait_unlink(&links[0]);
		six_waiter_destroy(&waiter);
	}
#endif
	return (error);
}

static int
inotify_ioctl(struct file *fp, u_long com, void *data, struct ucred *cred,
    struct thread *td)
{
	struct inotify_softc *sc;
	int error;
#ifdef SIX
	struct inotify_effect effect;
	size_t bytes;
	int count;
#endif

	sc = fp->f_data;
#ifdef SIX
	error = inotify_operation_enter(sc, td->td_proc, td->td_ucred, &effect);
	if (error != 0)
		return (error);
#endif
	error = 0;

	switch (com) {
	case FIONREAD:
#ifdef SIX
		mtx_lock(&sc->lock);
		inotify_pending_sample(sc, &bytes, &count);
		*(int *)data = (int)bytes;
		mtx_unlock(&sc->lock);
#else
		*(int *)data = (int)sc->nbpending;
#endif
		break;
	case FIONBIO:
	case FIOASYNC:
		break;
	default:
		error = ENOTTY;
		break;
	}

#ifdef SIX
	inotify_effect_exit(&effect);
#endif
	return (error);
}

static int
inotify_poll(struct file *fp, int events, struct ucred *cred, struct thread *td)
{
	struct inotify_softc *sc;
	int revents;
#ifdef SIX
	struct inotify_effect effect;
	size_t bytes;
	int count, error;
#endif

	sc = fp->f_data;
	revents = 0;
#ifdef SIX
	error = inotify_operation_enter(sc, td->td_proc, td->td_ucred, &effect);
	if (error != 0)
		return (error == EAGAIN || error == EOVERFLOW ? 0 : POLLERR);
#endif

	mtx_lock(&sc->lock);
#ifdef SIX
	inotify_pending_sample(sc, &bytes, &count);
	if ((events & (POLLIN | POLLRDNORM)) != 0 && count > 0)
#else
	if ((events & (POLLIN | POLLRDNORM)) != 0 && sc->npending > 0)
#endif
		revents |= events & (POLLIN | POLLRDNORM);
	else
		selrecord(td, &sc->sel);
	mtx_unlock(&sc->lock);
#ifdef SIX
	inotify_effect_exit(&effect);
#endif
	return (revents);
}

static void
filt_inotifydetach(struct knote *kn)
{
	struct inotify_softc *sc;

#ifdef SIX
	sc = kn->kn_fp->f_data;
	if (kn->kn_knlist != NULL)
		knlist_remove(&sc->sel.si_note, kn, 0);
	if (kn->kn_hook != NULL) {
		inotify_knote_free(kn->kn_hook);
		kn->kn_hook = NULL;
	}
#else
	sc = kn->kn_hook;
	knlist_remove(&sc->sel.si_note, kn, 0);
#endif
}

#ifdef SIX
static int
filt_inotifycopy(struct knote *kn, struct proc *p)
{
	struct inotify_knote *watch, *source;
	struct inotify_softc *sc;
	struct ucred *cred;
	int error;

	source = kn->kn_hook;
	kn->kn_hook = NULL;
	if (source == NULL)
		return (EAUTH);
	sc = kn->kn_fp->f_data;
	PROC_LOCK(p);
	cred = crhold(p->p_ucred);
	PROC_UNLOCK(p);
	error = inotify_knote_alloc(sc, p, cred, &watch);
	crfree(cred);
	if (error == 0) {
		mtx_lock(&sc->lock);
		watch->snapshot = source->snapshot;
		watch->snapshot_error = source->snapshot_error;
		if (watch->snapshot != NULL)
			refcount_acquire(&watch->snapshot->refs);
		mtx_unlock(&sc->lock);
		kn->kn_hook = watch;
	}
	return (error);
}
#endif

static int
filt_inotifyevent(struct knote *kn, long hint)
{
	struct inotify_softc *sc;
#ifdef SIX
	struct inotify_knote *watch = kn->kn_hook;
	struct inotify_effect registration = { 0 }, operation = { 0 };
	struct inotify_snapshot *snapshot, *previous;
	size_t bytes;
	int count, error;

	sc = kn->kn_fp->f_data;
	mtx_assert(&sc->lock, MA_OWNED);
	error = watch == NULL ? EAUTH :
	    inotify_authority_enter(&watch->authority, &registration);
	if (error == 0)
		error = inotify_authority_enter(&sc->authority, &operation);
	if (error == 0) {
		if (watch->authority.domain != NULL) {
			error = inotify_snapshot_alloc(sc, &watch->authority, &snapshot);
			if (error == 0) {
				previous = watch->snapshot;
				watch->snapshot = snapshot;
				kn->kn_data = snapshot != NULL ? snapshot->bytes : 0;
				inotify_snapshot_drop(previous);
			}
		} else {
			inotify_pending_sample(sc, &bytes, &count);
			kn->kn_data = bytes;
		}
		if (error != 0) {
			watch->snapshot_error = error;
			kn->kn_flags |= EV_ERROR;
			kn->kn_data = error;
			inotify_effect_exit(&operation);
			inotify_effect_exit(&registration);
			return (1);
		}
		if (watch->snapshot_error != 0) {
			watch->snapshot_error = 0;
			kn->kn_flags &= ~EV_ERROR;
		}
	} else
		kn->kn_data = 0;
	inotify_effect_exit(&operation);
	inotify_effect_exit(&registration);
	if (error != 0) {
		if (error == EAGAIN || error == EOVERFLOW)
			return (0);
		kn->kn_flags |= EV_EOF;
		kn->kn_fflags = error;
		return (1);
	}
#else

	sc = kn->kn_hook;
	mtx_assert(&sc->lock, MA_OWNED);
	kn->kn_data = sc->nbpending;
#endif
	return (kn->kn_data > 0);
}

#ifdef SIX
static void
inotify_delivery_exit(void *arg)
{
	struct inotify_delivery *delivery = arg;
	struct six_domain_charge *memory;
	size_t i;

	memory = delivery->memory;
	for (i = 0; i < delivery->count; i++)
		inotify_effect_exit(&delivery->records[i]);
	inotify_effect_exit(&delivery->operation);
	inotify_effect_exit(&delivery->registration);
	if (delivery->instance != NULL)
		six_domain_drop(delivery->instance);
	if (delivery->registrant != NULL)
		six_domain_drop(delivery->registrant);
	inotify_snapshot_drop(delivery->snapshot);
	free(delivery, M_INOTIFY);
	six_domain_charge_release(memory);
}

static bool
inotify_delivery_rearm(struct knote *kn, void *arg)
{
	struct inotify_delivery *delivery = arg;
	struct inotify_softc *sc = kn->kn_fp->f_data;

	mtx_assert(&sc->lock, MA_OWNED);
	if (sc->pending_sequence == delivery->sequence)
		return (false);
	/* Replace a producer activation skipped while the note was in flux. */
	(void)filt_inotifyevent(kn, 0);
	return (true);
}

static int
inotify_delivery_prepare(struct knote *kn, struct thread *td,
    struct six_event_delivery *delivery, bool sample)
{
	struct inotify_knote *watch = kn->kn_hook;
	struct inotify_softc *sc = kn->kn_fp->f_data;
	struct inotify_effect registration = { 0 }, operation = { 0 };
	struct inotify_snapshot *snapshot = NULL;
	struct inotify_snapshot_record *record;
	struct inotify_delivery *prepared;
	struct six_domain_charge *memory = NULL;
	struct inotify_effect *effect;
	struct kevent event;
	uint64_t sequence;
	size_t count, size, bytes, i;
	int error;

	if (watch == NULL)
		return (EAUTH);
	error = inotify_actor_check(&watch->authority, td->td_proc, td->td_ucred);
	if (error == 0)
		error = inotify_authority_enter(&watch->authority, &registration);
	if (error == 0)
		error = inotify_operation_enter(sc, td->td_proc, td->td_ucred,
		    &operation);
	if (error != 0 || (watch->authority.domain == NULL &&
	    sc->authority.domain == NULL))
		goto out;
	mtx_lock(&sc->lock);
	if (sample && (kn->kn_flags & EV_ONESHOT) == 0)
		(void)filt_inotifyevent(kn, 0);
	event = kn->kn_kevent;
	sequence = sc->pending_sequence;
	if ((event.flags & (EV_ERROR | EV_EOF)) == 0 && event.data > 0) {
		snapshot = watch->snapshot;
		if (snapshot != NULL)
			refcount_acquire(&snapshot->refs);
	}
	mtx_unlock(&sc->lock);
	if (snapshot == NULL && event.data > 0 &&
	    (event.flags & (EV_ERROR | EV_EOF)) == 0) {
		error = EAUTH;
		goto out;
	}
	count = snapshot != NULL ? snapshot->count : 0;
	if (count > (SIZE_MAX - sizeof(*prepared)) / sizeof(*effect)) {
		error = EOVERFLOW;
		goto out;
	}
	size = sizeof(*prepared) + count * sizeof(*effect);
	error = inotify_memory_acquire(&watch->authority, size, &memory);
	if (error != 0)
		goto out;
	prepared = malloc(size, M_INOTIFY, M_NOWAIT | M_ZERO);
	if (prepared == NULL) {
		error = ENOMEM;
		goto out;
	}
	prepared->snapshot = snapshot;
	snapshot = NULL;
	prepared->memory = memory;
	memory = NULL;
	prepared->registration = registration;
	memset(&registration, 0, sizeof(registration));
	prepared->operation = operation;
	memset(&operation, 0, sizeof(operation));
	prepared->registrant = watch->authority.domain;
	if (prepared->registrant != NULL)
		six_domain_hold(prepared->registrant);
	prepared->instance = sc->authority.domain;
	if (prepared->instance != NULL)
		six_domain_hold(prepared->instance);
	prepared->sequence = sequence;
	prepared->count = count;
	bytes = 0;
	for (i = 0; i < count; i++) {
		record = &prepared->snapshot->records[i];
		effect = &prepared->records[i];
		if (record->binding != NULL) {
			if (inotify_actor_check(&record->binding->authority,
			    td->td_proc, td->td_ucred) != 0)
				continue;
			if (inotify_authority_enter(&record->binding->authority,
			    effect) != 0)
				continue;
			error = 0;
			if (record->binding->tag != NULL)
				error = six_resource_guard_enter(record->binding->tag,
				    record->binding->grant, td->td_ucred,
				    record->binding->rights, &effect->resource);
			if (error == 0 && record->object_tag != NULL)
				error = six_resource_guard_enter(record->object_tag,
				    record->object_grant, td->td_ucred,
				    record->object_rights, &effect->object);
			if (error != 0) {
				inotify_effect_exit(effect);
				continue;
			}
		}
		bytes += record->bytes;
	}
	delivery->sed_event = event;
	if ((event.flags & (EV_ERROR | EV_EOF)) == 0)
		delivery->sed_event.data = bytes;
	delivery->sed_prepared = true;
	delivery->sed_ready = (event.flags & (EV_ERROR | EV_EOF)) != 0 || bytes > 0;
	delivery->sed_arg = prepared;
	delivery->sed_release = inotify_delivery_exit;
	delivery->sed_rearm = inotify_delivery_rearm;
	error = 0;
out:
	inotify_effect_exit(&operation);
	inotify_effect_exit(&registration);
	inotify_snapshot_drop(snapshot);
	six_domain_charge_release(memory);
	return (error);
}

static int
filt_inotifyenter(struct knote *kn, struct thread *td,
    struct six_event_delivery *delivery)
{

	return (inotify_delivery_prepare(kn, td, delivery, true));
}

static int
filt_inotifydump_enter(struct knote *kn, struct thread *td,
    struct six_event_delivery *delivery)
{

	return (inotify_delivery_prepare(kn, td, delivery, false));
}
#endif

static int
inotify_kqfilter(struct file *fp, struct knote *kn)
{
	struct inotify_softc *sc;
#ifdef SIX
	struct inotify_knote *watch;
	struct inotify_effect effect;
	int error;
#endif

	if (kn->kn_filter != EVFILT_READ)
		return (EINVAL);
	sc = fp->f_data;
#ifdef SIX
	error = inotify_operation_enter(sc, curthread->td_proc,
	    curthread->td_ucred, &effect);
	if (error != 0)
		return (error);
	error = inotify_knote_alloc(sc, curthread->td_proc,
	    curthread->td_ucred, &watch);
	if (error != 0) {
		inotify_effect_exit(&effect);
		return (error);
	}
#endif
	kn->kn_fop = &inotify_rfiltops;
#ifdef SIX
	kn->kn_hook = watch;
#else
	kn->kn_hook = sc;
#endif
	knlist_add(&sc->sel.si_note, kn, 0);
#ifdef SIX
	inotify_effect_exit(&effect);
#endif
	return (0);
}

static int
inotify_stat(struct file *fp, struct stat *sb, struct ucred *cred)
{
	struct inotify_softc *sc;
#ifdef SIX
	struct inotify_effect effect;
	size_t bytes;
	int count, error;
#endif

	sc = fp->f_data;
#ifdef SIX
	error = inotify_operation_enter(sc, curthread->td_proc,
	    curthread->td_ucred, &effect);
	if (error != 0)
		return (error);
#endif

	memset(sb, 0, sizeof(*sb));
	sb->st_mode = S_IFREG | S_IRUSR;
	sb->st_blksize = sizeof(struct inotify_event) + _IN_NAMESIZE(NAME_MAX);
	mtx_lock(&sc->lock);
#ifdef SIX
	inotify_pending_sample(sc, &bytes, &count);
	sb->st_size = bytes;
	sb->st_blocks = count;
#else
	sb->st_size = sc->nbpending;
	sb->st_blocks = sc->npending;
#endif
	sb->st_uid = sc->cred->cr_ruid;
	sb->st_gid = sc->cred->cr_rgid;
	sb->st_ino = sc->ino;
	mtx_unlock(&sc->lock);
#ifdef SIX
	inotify_effect_exit(&effect);
#endif
	return (0);
}

static void
inotify_unlink_watch_locked(struct inotify_softc *sc, struct inotify_watch *watch)
{
	struct vnode *vp;

	vp = watch->vp;
	mtx_assert(&vp->v_pollinfo->vpi_lock, MA_OWNED);

	atomic_subtract_int(&inotify_watches, 1);
	(void)chginotifywatchcnt(sc->cred->cr_ruidinfo, -1, 0);

	TAILQ_REMOVE(&vp->v_pollinfo->vpi_inotify, watch, vlink);
	if (TAILQ_EMPTY(&vp->v_pollinfo->vpi_inotify))
		vn_irflag_unset(vp, VIRF_INOTIFY);
}

static void
inotify_free_watch_storage(struct inotify_watch *watch)
{
#ifdef SIX
	struct six_domain_charge *memory = watch->memory;

	inotify_binding_drop(watch->binding);
#endif
	free(watch, M_INOTIFY);
#ifdef SIX
	six_domain_charge_release(memory);
#endif
}

static void
inotify_free_watch(struct inotify_watch *watch)
{
	/*
	 * Formally, we don't need to lock the vnode here.  However, if we
	 * don't, and vrele() releases the last reference, it's possible the
	 * vnode will be recycled while a different thread holds the vnode lock.
	 * Work around this bug by acquiring the lock here.
	 */
	(void)vn_lock(watch->vp, LK_EXCLUSIVE | LK_RETRY);
	vput(watch->vp);
	inotify_free_watch_storage(watch);
}

/*
 * Assumes that the watch has already been removed from its softc.
 */
static void
inotify_remove_watch(struct inotify_watch *watch)
{
	struct inotify_softc *sc;
	struct vnode *vp;

	sc = watch->sc;

	vp = watch->vp;
	mtx_lock(&vp->v_pollinfo->vpi_lock);
	inotify_unlink_watch_locked(sc, watch);
	mtx_unlock(&vp->v_pollinfo->vpi_lock);
	inotify_free_watch(watch);
}

static void
inotify_reap(void *arg, int pending)
{
	struct inotify_softc *sc;
	struct inotify_watch *watch;

	sc = arg;
	mtx_lock(&sc->lock);
	while ((watch = TAILQ_FIRST(&sc->deadwatches)) != NULL) {
		TAILQ_REMOVE(&sc->deadwatches, watch, vlink);
		mtx_unlock(&sc->lock);
		inotify_free_watch(watch);
		mtx_lock(&sc->lock);
	}
	mtx_unlock(&sc->lock);
}

static int
inotify_close(struct file *fp, struct thread *td)
{
	struct inotify_softc *sc;
	struct inotify_record *rec;
	struct inotify_watch *watch;

	sc = fp->f_data;
#ifdef SIX
	sx_xlock(&inotify_instances_lock);
	LIST_REMOVE(sc, authority_link);
	sx_xunlock(&inotify_instances_lock);
#endif

	/* Detach watches from their vnodes. */
	mtx_lock(&sc->lock);
	(void)chginotifycnt(sc->cred->cr_ruidinfo, -1, 0);
	while ((watch = RB_MIN(inotify_watch_tree, &sc->watches)) != NULL) {
		RB_REMOVE(inotify_watch_tree, &sc->watches, watch);
		mtx_unlock(&sc->lock);
		inotify_remove_watch(watch);
		mtx_lock(&sc->lock);
	}

	/* Make sure that any asynchronous vrele() calls are done. */
	mtx_unlock(&sc->lock);
	taskqueue_drain(taskqueue_thread, &sc->reaptask);
	mtx_lock(&sc->lock);
	KASSERT(RB_EMPTY(&sc->watches),
	    ("%s: watches not empty in %p", __func__, sc));
	KASSERT(TAILQ_EMPTY(&sc->deadwatches),
	    ("%s: deadwatches not empty in %p", __func__, sc));

	/* Drop pending events. */
	while (!STAILQ_EMPTY(&sc->pending)) {
		rec = inotify_dequeue(sc);
		if (rec != &sc->overflow)
			inotify_free_record(rec);
	}
	mtx_unlock(&sc->lock);
	seldrain(&sc->sel);
	knlist_destroy(&sc->sel.si_note);
	mtx_destroy(&sc->lock);
	crfree(sc->cred);
#ifdef SIX
	{
		struct six_domain_charge *memory = sc->memory;

		inotify_authority_drop(&sc->authority);
		free(sc, M_INOTIFY);
		six_domain_charge_release(memory);
	}
#else
	free(sc, M_INOTIFY);
#endif
	return (0);
}

static int
inotify_fill_kinfo(struct file *fp, struct kinfo_file *kif,
    struct filedesc *fdp)
{
	struct inotify_softc *sc;
#ifdef SIX
	struct inotify_effect effect;
	size_t bytes;
	int count, error;
#endif

	sc = fp->f_data;
#ifdef SIX
	error = inotify_operation_enter(sc, curthread->td_proc,
	    curthread->td_ucred, &effect);
	if (error != 0)
		return (error);
	mtx_lock(&sc->lock);
	inotify_pending_sample(sc, &bytes, &count);
	kif->kf_type = KF_TYPE_INOTIFY;
	kif->kf_un.kf_inotify.kf_inotify_npending = count;
	kif->kf_un.kf_inotify.kf_inotify_nbpending = bytes;
	mtx_unlock(&sc->lock);
	inotify_effect_exit(&effect);
#else

	kif->kf_type = KF_TYPE_INOTIFY;
	kif->kf_un.kf_inotify.kf_inotify_npending = sc->npending;
	kif->kf_un.kf_inotify.kf_inotify_nbpending = sc->nbpending;
#endif
	return (0);
}

int
inotify_create_file(struct thread *td, struct file *fp, int flags, int *fflagsp)
{
	struct inotify_softc *sc;
	int fflags, mflags;
#ifdef SIX
	struct inotify_authority authority;
	struct inotify_effect effect;
	struct six_domain_charge *memory;
	int error;
#endif

	if ((flags & ~(IN_NONBLOCK | IN_CLOEXEC)) != 0)
		return (EINVAL);

	if (!chginotifycnt(td->td_ucred->cr_ruidinfo, 1,
	    inotify_max_user_instances))
		return (EMFILE);

	mflags = M_WAITOK;
#ifdef SIX
	memset(&effect, 0, sizeof(effect));
	memory = NULL;
	error = inotify_authority_init(td->td_proc, td->td_ucred, &authority);
	if (error == 0)
		error = inotify_authority_enter(&authority, &effect);
	if (error == 0)
		error = inotify_memory_acquire(&authority, sizeof(*sc), &memory);
	if (error != 0)
		goto out;
	if (authority.domain != NULL)
		mflags = M_NOWAIT;
#endif
	sc = malloc(sizeof(*sc), M_INOTIFY, mflags | M_ZERO);
#ifdef SIX
	if (sc == NULL) {
		error = ENOMEM;
		goto out;
	}
	sc->authority = authority;
	memset(&authority, 0, sizeof(authority));
	sc->memory = memory;
	memory = NULL;
#endif
	sc->nextwatch = 1; /* Required for compatibility. */
	STAILQ_INIT(&sc->pending);
	RB_INIT(&sc->watches);
	TAILQ_INIT(&sc->deadwatches);
	TASK_INIT(&sc->reaptask, 0, inotify_reap, sc);
	mtx_init(&sc->lock, "inotify", NULL, MTX_DEF);
	knlist_init_mtx(&sc->sel.si_note, &sc->lock);
	sc->cred = crhold(td->td_ucred);
	sc->ino = atomic_fetchadd_64(&inotify_ino, 1);
#ifdef SIX
	sx_xlock(&inotify_instances_lock);
	LIST_INSERT_HEAD(&inotify_instances, sc, authority_link);
	sx_xunlock(&inotify_instances_lock);
#endif

	fflags = FREAD;
	if ((flags & IN_NONBLOCK) != 0)
		fflags |= FNONBLOCK;
	if ((flags & IN_CLOEXEC) != 0)
		*fflagsp |= O_CLOEXEC;
	finit(fp, fflags, DTYPE_INOTIFY, sc, &inotifyfdops);

#ifdef SIX
	inotify_effect_exit(&effect);
#endif
	return (0);
#ifdef SIX
out:
	inotify_effect_exit(&effect);
	inotify_authority_drop(&authority);
	six_domain_charge_release(memory);
	(void)chginotifycnt(td->td_ucred->cr_ruidinfo, -1, 0);
	return (error);
#endif
}

static struct inotify_record *
inotify_alloc_record(struct inotify_softc *sc __unused,
    struct inotify_watch *watch __unused,
    uint32_t wd, const char *name, size_t namelen, int event,
    uint32_t cookie, int waitok,
    const struct inotify_authority *payer __unused)
{
	struct inotify_event *evp;
	struct inotify_record *rec;
#ifdef SIX
	struct six_domain_charge *memory;

	if (payer == NULL)
		payer = watch != NULL ? &watch->binding->authority : &sc->authority;
	if (inotify_memory_acquire(payer,
	    sizeof(*rec) + _IN_NAMESIZE(namelen), &memory) != 0)
		return (NULL);
	if (payer->domain != NULL)
		waitok = M_NOWAIT;
#endif

	rec = malloc(sizeof(*rec) + _IN_NAMESIZE(namelen), M_INOTIFY,
	    waitok | M_ZERO);
	if (rec == NULL) {
#ifdef SIX
		six_domain_charge_release(memory);
#endif
		return (NULL);
	}
#ifdef SIX
	rec->memory = memory;
	if (watch != NULL && (event & (IN_IGNORED | IN_Q_OVERFLOW)) == 0) {
		rec->binding = watch->binding;
		refcount_acquire(&rec->binding->refs);
	}
#endif
	evp = &rec->ev;
	evp->wd = wd;
	evp->mask = event;
	evp->cookie = cookie;
	evp->len = _IN_NAMESIZE(namelen);
	if (name != NULL)
		memcpy(evp->name, name, namelen);
	return (rec);
}

static bool
inotify_can_coalesce(struct inotify_softc *sc, struct inotify_record *rec)
{
	struct inotify_record *prev;
	struct inotify_event *evp = &rec->ev;

	mtx_assert(&sc->lock, MA_OWNED);

	prev = STAILQ_LAST(&sc->pending, inotify_record, link);
#ifdef SIX
	if (prev != NULL && (prev->binding != rec->binding ||
	    prev->object_tag != rec->object_tag ||
	    prev->object_grant != rec->object_grant ||
	    prev->object_rights != rec->object_rights))
		return (false);
#endif
	return (prev != NULL && prev->ev.mask == evp->mask &&
	    prev->ev.wd == evp->wd && prev->ev.cookie == evp->cookie &&
	    prev->ev.len == evp->len &&
	    memcmp(prev->ev.name, evp->name, evp->len) == 0);
}

static void
inotify_overflow_event(struct inotify_event *evp)
{
	evp->mask = IN_Q_OVERFLOW;
	evp->wd = -1;
	evp->cookie = 0;
	evp->len = 0;
}

/*
 * Put an event record on the queue for an inotify desscriptor.  Return false if
 * the record was not enqueued for some reason, true otherwise.
 */
static bool
inotify_queue_record(struct inotify_softc *sc, struct inotify_record *rec)
{
	struct inotify_event *evp;

	mtx_assert(&sc->lock, MA_OWNED);

	evp = &rec->ev;
	if (__predict_false(rec == &sc->overflow)) {
		/*
		 * Is the overflow record already in the queue?  If so, there's
		 * not much else we can do: we're here because a kernel memory
		 * shortage prevented new record allocations.
		 */
		counter_u64_add(inotify_event_drops, 1);
		if (evp->mask == IN_Q_OVERFLOW)
			return (false);
		inotify_overflow_event(evp);
	} else {
		/* Try to coalesce duplicate events. */
		if (inotify_coalesce && inotify_can_coalesce(sc, rec))
			return (false);

		/*
		 * Would this one overflow the queue?  If so, convert it to an
		 * overflow event and try again to coalesce.
		 */
		if (sc->npending >= inotify_max_queued_events) {
			counter_u64_add(inotify_event_drops, 1);
			inotify_overflow_event(evp);
#ifdef SIX
			inotify_record_drop_authority(rec);
#endif
			if (inotify_can_coalesce(sc, rec))
				return (false);
		}
	}
	inotify_enqueue(sc, rec, false);
	selwakeup(&sc->sel);
	KNOTE_LOCKED(&sc->sel.si_note, 0);
	wakeup(&sc->pending);
#ifdef SIX
	six_wait_notify(&sc->pending);
#endif
	return (true);
}

static void
inotify_log_one(struct inotify_watch *watch, const char *name, size_t namelen,
    int event, uint32_t cookie, struct six_resource_tag *object_tag __unused,
    uint64_t object_rights __unused)
{
	struct inotify_watch key;
	struct inotify_softc *sc;
	struct inotify_record *rec;
	bool allocfail;
#ifdef SIX
	struct inotify_effect effect;
	int error;
#endif

	mtx_assert(&watch->vp->v_pollinfo->vpi_lock, MA_OWNED);

	sc = watch->sc;
#ifdef SIX
	error = inotify_binding_enter(watch->binding, &effect);
	if (error != 0)
		return;
	if (object_tag != NULL) {
		error = six_resource_guard_lookup(object_tag,
		    watch->binding->authority.cred, object_rights, &effect.object);
		if (error != 0) {
			inotify_effect_exit(&effect);
			return;
		}
	}
#endif
	rec = inotify_alloc_record(sc, watch, watch->wd, name, namelen, event, cookie,
	    M_NOWAIT, NULL);
	if (rec == NULL) {
		rec = &sc->overflow;
		allocfail = true;
	} else {
		allocfail = false;
#ifdef SIX
		if (object_tag != NULL) {
			rec->object_tag = object_tag;
			six_resource_tag_hold(object_tag);
			rec->object_grant = effect.object.srg_grant;
			six_resource_grant_hold(rec->object_grant);
			rec->object_rights = object_rights;
		}
#endif
	}

	mtx_lock(&sc->lock);
	if (!inotify_queue_record(sc, rec) && rec != &sc->overflow)
		inotify_free_record(rec);
	if ((watch->mask & IN_ONESHOT) != 0 ||
	    (event & (IN_DELETE_SELF | IN_UNMOUNT)) != 0) {
		if (!allocfail) {
			rec = inotify_alloc_record(sc, watch, watch->wd, NULL, 0,
			    IN_IGNORED, 0, M_NOWAIT, NULL);
			if (rec == NULL)
				rec = &sc->overflow;
			if (!inotify_queue_record(sc, rec) &&
			    rec != &sc->overflow)
				inotify_free_record(rec);
		}

		/*
		 * Remove the watch, taking care to handle races with
		 * inotify_close().  The thread that removes the watch is
		 * responsible for freeing it.
		 */
		key.wd = watch->wd;
		if (RB_FIND(inotify_watch_tree, &sc->watches, &key) != NULL) {
			RB_REMOVE(inotify_watch_tree, &sc->watches, watch);
			inotify_unlink_watch_locked(sc, watch);

			/*
			 * Defer the vrele() to a sleepable thread context.
			 */
			TAILQ_INSERT_TAIL(&sc->deadwatches, watch, vlink);
			taskqueue_enqueue(taskqueue_thread, &sc->reaptask);
		}
	}
	mtx_unlock(&sc->lock);
#ifdef SIX
	inotify_effect_exit(&effect);
#endif
}

#ifdef SIX
static void
inotify_retire_pending(struct inotify_softc *sc)
{
	struct inotify_record *rec, *next, *prev;
	bool retired;

	mtx_assert(&sc->lock, MA_OWNED);
	retired = inotify_authority_retired(&sc->authority);
	prev = NULL;
	STAILQ_FOREACH_SAFE(rec, &sc->pending, link, next) {
		if (!retired && !inotify_record_retired(rec)) {
			prev = rec;
			continue;
		}
		if (prev == NULL)
			STAILQ_REMOVE_HEAD(&sc->pending, link);
		else
			STAILQ_REMOVE_AFTER(&sc->pending, prev, link);
		sc->npending--;
		sc->nbpending -= sizeof(rec->ev) + rec->ev.len;
		sc->pending_sequence++;
		if (rec == &sc->overflow)
			memset(rec, 0, sizeof(*rec));
		else
			inotify_free_record(rec);
	}
}

static void
inotify_authority_changed(void *arg __unused)
{
	struct inotify_softc *sc;
	struct inotify_watch *watch, key;
	struct inotify_binding *binding;
	struct inotify_record *rec;
	struct inotify_effect effect;
	struct vnode *vp;
	bool retired;

	/* Close cannot destroy an instance while this scan holds the registry. */
	sx_xlock(&inotify_instances_lock);
	LIST_FOREACH(sc, &inotify_instances, authority_link) {
		mtx_lock(&sc->lock);
		key.wd = INT_MIN;
		for (;;) {
			retired = inotify_authority_retired(&sc->authority);
			watch = RB_NFIND(inotify_watch_tree, &sc->watches, &key);
			for (; watch != NULL;
			    watch = RB_NEXT(inotify_watch_tree, &sc->watches, watch)) {
				if (retired || inotify_binding_retired(watch->binding))
					break;
			}
			if (watch == NULL)
				break;
			key.wd = watch->wd;
			vp = watch->vp;
			binding = watch->binding;
			vhold(vp);
			refcount_acquire(&binding->refs);
			mtx_unlock(&sc->lock);

			/* Producers take the vnode pollinfo lock before the instance. */
			mtx_lock(&vp->v_pollinfo->vpi_lock);
			mtx_lock(&sc->lock);
			watch = RB_FIND(inotify_watch_tree, &sc->watches, &key);
			retired = inotify_authority_retired(&sc->authority);
			if (watch != NULL && watch->vp == vp &&
			    watch->binding == binding &&
			    (retired || inotify_binding_retired(binding))) {
				RB_REMOVE(inotify_watch_tree, &sc->watches, watch);
				inotify_unlink_watch_locked(sc, watch);
				if (!retired) {
					rec = NULL;
					if (inotify_authority_enter(&binding->authority,
					    &effect) == 0)
						rec = inotify_alloc_record(sc, watch,
						    watch->wd, NULL, 0, IN_IGNORED, 0,
						    M_NOWAIT, NULL);
					if (rec == NULL)
						rec = &sc->overflow;
					if (!inotify_queue_record(sc, rec) &&
					    rec != &sc->overflow)
						inotify_free_record(rec);
					inotify_effect_exit(&effect);
				}
				TAILQ_INSERT_TAIL(&sc->deadwatches, watch, vlink);
				taskqueue_enqueue(taskqueue_thread, &sc->reaptask);
			}
			mtx_unlock(&sc->lock);
			mtx_unlock(&vp->v_pollinfo->vpi_lock);
			inotify_binding_drop(binding);
			vdrop(vp);
			mtx_lock(&sc->lock);
			if (key.wd == INT_MAX)
				break;
			key.wd++;
		}
		inotify_retire_pending(sc);
		selwakeup(&sc->sel);
		KNOTE_LOCKED(&sc->sel.si_note, 0);
		wakeup(&sc->pending);
		six_wait_notify(&sc->pending);
		mtx_unlock(&sc->lock);
	}
	sx_xunlock(&inotify_instances_lock);
}
#endif

static void
inotify_log_impl(struct vnode *vp, const char *name, size_t namelen, int event,
    uint32_t cookie, struct six_resource_tag *object_tag, uint64_t object_rights)
{
	struct inotify_watch *watch, *tmp;

	KASSERT((event & ~(IN_ALL_EVENTS | IN_ISDIR | IN_UNMOUNT)) == 0,
	    ("inotify_log: invalid event %#x", event));

	mtx_lock(&vp->v_pollinfo->vpi_lock);
	TAILQ_FOREACH_SAFE(watch, &vp->v_pollinfo->vpi_inotify, vlink, tmp) {
		KASSERT(watch->vp == vp,
		    ("inotify_log: watch %p vp != vp", watch));
		if ((watch->mask & event) != 0 || event == IN_UNMOUNT)
			inotify_log_one(watch, name, namelen, event, cookie,
			    object_tag, object_rights);
	}
	mtx_unlock(&vp->v_pollinfo->vpi_lock);
}

void
inotify_log(struct vnode *vp, const char *name, size_t namelen, int event,
    uint32_t cookie)
{

	inotify_log_impl(vp, name, namelen, event, cookie, NULL, 0);
}

#ifdef SIX
void
inotify_log_resource(struct vnode *vp, const char *name, size_t namelen, int event,
    uint32_t cookie, struct six_resource_tag *tag, uint64_t rights)
{

	KASSERT(tag != NULL && rights != 0, ("missing inotify object authority"));
	inotify_log_impl(vp, name, namelen, event, cookie, tag, rights);
}
#endif

/*
 * An inotify event occurred on a watched vnode.
 */
void
vn_inotify(struct vnode *vp, struct vnode *dvp, struct componentname *cnp,
    int event, uint32_t cookie)
{
	int isdir;

	VNPASS(vp->v_holdcnt > 0, vp);

	isdir = vp->v_type == VDIR ? IN_ISDIR : 0;

	if (dvp != NULL) {
		VNPASS(dvp->v_holdcnt > 0, dvp);

		/*
		 * Should we log an event for the vnode itself?
		 */
		if ((vn_irflag_read(vp) & VIRF_INOTIFY) != 0) {
			int selfevent;

			switch (event) {
			case _IN_MOVE_DELETE:
			case IN_DELETE:
				/*
				 * IN_DELETE_SELF is only generated when the
				 * last hard link of a file is removed.
				 */
				selfevent = IN_DELETE_SELF;
				if (vp->v_type != VDIR) {
					struct vattr va;
					int error;

					error = VOP_GETATTR(vp, &va,
					    cnp->cn_cred);
					if (error == 0 && va.va_nlink != 0)
						selfevent = 0;
				}
				break;
			case IN_MOVED_FROM:
				selfevent = IN_MOVE_SELF;
				break;
			case _IN_ATTRIB_LINKCOUNT:
				selfevent = IN_ATTRIB;
				break;
			default:
				selfevent = event;
				break;
			}

			if ((selfevent & ~_IN_DIR_EVENTS) != 0)
				inotify_log(vp, NULL, 0, selfevent | isdir, 0);
		}

		/*
		 * Something is watching the directory through which this vnode
		 * was referenced, so we may need to log the event.
		 */
		if ((event & IN_ALL_EVENTS) != 0 &&
		    (vn_irflag_read(dvp) & VIRF_INOTIFY) != 0) {
			inotify_log(dvp, cnp->cn_nameptr,
			    cnp->cn_namelen, event | isdir, cookie);
		}
	} else {
		/*
		 * We don't know which watched directory might contain the
		 * vnode, so we have to fall back to searching the name cache.
		 */
		cache_vop_inotify(vp, event, cookie);
	}
}

static int
vn_inotify_add_watch_impl(struct vnode *vp, struct inotify_softc *sc, uint32_t mask,
    uint32_t *wdp, struct thread *td, bool cache_names)
{
	struct inotify_watch *watch, *watch1;
	uint32_t wd;
	int error, mflags;
#ifdef SIX
	struct inotify_binding *binding = NULL;
	struct inotify_effect operation, effect = { 0 };
	struct six_domain_charge *memory = NULL, *buffer_memory = NULL;

	error = inotify_operation_enter(sc, td->td_proc, td->td_ucred, &operation);
	if (error == 0)
		error = inotify_binding_alloc(td, vp, &binding);
	if (error == 0)
		error = inotify_binding_enter(binding, &effect);
	if (error == 0)
		error = inotify_memory_acquire(&binding->authority,
		    sizeof(*watch), &memory);
	if (error != 0)
		goto out;
#endif
	mflags = M_WAITOK;
#ifdef SIX
	if (binding->authority.domain != NULL)
		mflags = M_NOWAIT;
#endif

	/*
	 * If this is a directory, make sure all of its entries are present in
	 * the name cache so that we're able to look them up if an event occurs.
	 * The persistent reference on the directory prevents the outgoing name
	 * cache entries from being reclaimed.
	 */
	if (vp->v_type == VDIR && cache_names) {
		struct dirent *dp;
		char *buf;
		off_t off;
		size_t buflen, len;
		int eof;

		buflen = 128 * sizeof(struct dirent);
#ifdef SIX
		error = inotify_memory_acquire(&binding->authority,
		    buflen, &buffer_memory);
		if (error != 0)
			goto out;
#endif
		buf = malloc(buflen, M_TEMP, mflags);
		if (buf == NULL) {
			error = ENOMEM;
			goto out;
		}

		error = 0;
		len = off = eof = 0;
		for (;;) {
			struct nameidata nd;

			error = vn_dir_next_dirent(vp, td, buf, buflen, &dp,
			    &len, &off, &eof);
			if (error != 0)
				break;
			if (len == 0)
				/* Finished reading. */
				break;
			if (strcmp(dp->d_name, ".") == 0 ||
			    strcmp(dp->d_name, "..") == 0)
				continue;

			/*
			 * namei() consumes a reference on the starting
			 * directory if it's specified as a vnode.
			 */
			vrefact(vp);
			VOP_UNLOCK(vp);
			NDINIT_ATVP(&nd, LOOKUP, NOFOLLOW, UIO_SYSSPACE,
			    dp->d_name, vp);
			error = namei(&nd);
			vn_lock(vp, LK_SHARED | LK_RETRY);
			if (error != 0)
				break;
			NDFREE_PNBUF(&nd);
			vn_irflag_set_cond(nd.ni_vp, VIRF_INOTIFY_PARENT);
			vrele(nd.ni_vp);
		}
		free(buf, M_TEMP);
#ifdef SIX
		six_domain_charge_release(buffer_memory);
		buffer_memory = NULL;
#endif
		if (error != 0)
			goto out;
	}

	/*
	 * The vnode referenced in kern_inotify_add_watch() might be different
	 * than this one if nullfs is in the picture.
	 */
	watch = malloc(sizeof(*watch), M_INOTIFY, mflags | M_ZERO);
	if (watch == NULL) {
		error = ENOMEM;
		goto out;
	}
	vrefact(vp);
	watch->sc = sc;
	watch->vp = vp;
	watch->mask = mask;
#ifdef SIX
	watch->binding = binding;
	refcount_acquire(&binding->refs);
	watch->memory = memory;
	memory = NULL;
#endif

	/*
	 * Are we updating an existing watch?  Search the vnode's list rather
	 * than that of the softc, as the former is likely to be shorter.
	 */
	error = v_addpollinfo(vp, td);
	if (error != 0) {
		vrele(vp);
		inotify_free_watch_storage(watch);
		goto out;
	}
	mtx_lock(&vp->v_pollinfo->vpi_lock);
	TAILQ_FOREACH(watch1, &vp->v_pollinfo->vpi_inotify, vlink) {
		if (watch1->sc == sc)
			break;
	}
	mtx_lock(&sc->lock);
	if (watch1 != NULL) {
		/*
		 * We found an existing watch, update it based on our flags.
		 */
		if ((mask & IN_MASK_CREATE) != 0) {
			mtx_unlock(&sc->lock);
			mtx_unlock(&vp->v_pollinfo->vpi_lock);
			vrele(vp);
			inotify_free_watch_storage(watch);
			error = EEXIST;
			goto out;
		}
		if ((mask & IN_MASK_ADD) != 0)
			watch1->mask |= mask;
		else
			watch1->mask = mask;
#ifdef SIX
		/* Pending records retain the old binding, not this new watch. */
		watch->binding = watch1->binding;
		watch1->binding = binding;
#endif
		*wdp = watch1->wd;
		mtx_unlock(&sc->lock);
		mtx_unlock(&vp->v_pollinfo->vpi_lock);
		vrele(vp);
		inotify_free_watch_storage(watch);
		error = EJUSTRETURN;
		goto out;
	}

	/*
	 * We're creating a new watch.  Add it to the softc and vnode watch
	 * lists.
	 */
	do {
		struct inotify_watch key;

		/*
		 * Search for the next available watch descriptor.  This is
		 * implemented so as to avoid reusing watch descriptors for as
		 * long as possible.
		 */
		key.wd = wd = sc->nextwatch++;
		watch1 = RB_FIND(inotify_watch_tree, &sc->watches, &key);
	} while (watch1 != NULL || wd == 0);
	watch->wd = wd;
	RB_INSERT(inotify_watch_tree, &sc->watches, watch);
	TAILQ_INSERT_TAIL(&vp->v_pollinfo->vpi_inotify, watch, vlink);
	mtx_unlock(&sc->lock);
	mtx_unlock(&vp->v_pollinfo->vpi_lock);
	vn_irflag_set_cond(vp, VIRF_INOTIFY);

	*wdp = wd;

	error = 0;
out:
#ifdef SIX
	inotify_effect_exit(&effect);
	inotify_effect_exit(&operation);
	inotify_binding_drop(binding);
	six_domain_charge_release(memory);
	six_domain_charge_release(buffer_memory);
#endif
	return (error);
}

int
vn_inotify_add_watch(struct vnode *vp, struct inotify_softc *sc, uint32_t mask,
    uint32_t *wdp, struct thread *td)
{

	return (vn_inotify_add_watch_impl(vp, sc, mask, wdp, td, true));
}

#ifdef SIX
int
vn_inotify_add_watch_nocache(struct vnode *vp, struct inotify_softc *sc,
    uint32_t mask, uint32_t *wdp, struct thread *td)
{

	return (vn_inotify_add_watch_impl(vp, sc, mask, wdp, td, false));
}
#endif

void
vn_inotify_revoke(struct vnode *vp)
{
	inotify_log(vp, NULL, 0, IN_UNMOUNT, 0);
}

static int
fget_inotify(struct thread *td, int fd, const cap_rights_t *needrightsp,
    struct file **fpp)
{
	struct file *fp;
	int error;

	error = fget(td, fd, needrightsp, &fp);
	if (error != 0)
		return (error);
	if (fp->f_type != DTYPE_INOTIFY) {
		fdrop(fp, td);
		return (EINVAL);
	}
#ifdef SIX
	error = inotify_actor_check(&((struct inotify_softc *)fp->f_data)->authority,
	    td->td_proc, td->td_ucred);
	if (error != 0) {
		fdrop(fp, td);
		return (error);
	}
#endif
	*fpp = fp;
	return (0);
}

int
kern_inotify_add_watch(int fd, int dfd, const char *path, uint32_t mask,
    struct thread *td)
{
	struct nameidata nd;
	struct file *fp;
	struct inotify_softc *sc;
	struct vnode *vp;
	uint32_t wd;
	int count, error;

	fp = NULL;
	vp = NULL;

	if ((mask & IN_ALL_EVENTS) == 0)
		return (EXTERROR(EINVAL, "no events specified"));
	if ((mask & (IN_MASK_ADD | IN_MASK_CREATE)) ==
	    (IN_MASK_ADD | IN_MASK_CREATE))
		return (EXTERROR(EINVAL,
		    "IN_MASK_ADD and IN_MASK_CREATE are mutually exclusive"));
	if ((mask & ~(IN_ALL_EVENTS | _IN_ALL_FLAGS | IN_UNMOUNT)) != 0)
		return (EXTERROR(EINVAL, "unrecognized flag"));

	error = fget_inotify(td, fd, &cap_inotify_add_rights, &fp);
	if (error != 0)
		return (error);
	sc = fp->f_data;

	NDINIT_AT(&nd, LOOKUP,
	    ((mask & IN_DONT_FOLLOW) ? NOFOLLOW : FOLLOW) | LOCKLEAF |
	    LOCKSHARED | AUDITVNODE1, UIO_USERSPACE, path, dfd);
	error = namei(&nd);
	if (error != 0)
		goto out;
	NDFREE_PNBUF(&nd);
	vp = nd.ni_vp;

	error = VOP_ACCESS(vp, VREAD, td->td_ucred, td);
	if (error != 0)
		goto out;

	if ((mask & IN_ONLYDIR) != 0 && vp->v_type != VDIR) {
		error = ENOTDIR;
		goto out;
	}

	count = atomic_fetchadd_int(&inotify_watches, 1);
	if (count > inotify_max_watches) {
		atomic_subtract_int(&inotify_watches, 1);
		error = ENOSPC;
		goto out;
	}
	if (!chginotifywatchcnt(sc->cred->cr_ruidinfo, 1,
	    inotify_max_user_watches)) {
		atomic_subtract_int(&inotify_watches, 1);
		error = ENOSPC;
		goto out;
	}
	error = VOP_INOTIFY_ADD_WATCH(vp, sc, mask, &wd, td);
	if (error != 0) {
		atomic_subtract_int(&inotify_watches, 1);
		(void)chginotifywatchcnt(sc->cred->cr_ruidinfo, -1, 0);
		if (error == EJUSTRETURN) {
			/* We updated an existing watch, everything is ok. */
			error = 0;
		} else {
			goto out;
		}
	}
	td->td_retval[0] = wd;

out:
	if (vp != NULL)
		vput(vp);
	fdrop(fp, td);
	return (error);
}

int
sys_inotify_add_watch_at(struct thread *td,
    struct inotify_add_watch_at_args *uap)
{
	return (kern_inotify_add_watch(uap->fd, uap->dfd, uap->path,
	    uap->mask, td));
}

int
kern_inotify_rm_watch(int fd, uint32_t wd, struct thread *td)
{
	struct file *fp;
	struct inotify_softc *sc;
	struct inotify_record *rec;
	struct inotify_watch key, *watch;
	int error;
#ifdef SIX
	struct inotify_effect effect;
	struct inotify_effect allocation_effect = { 0 };
	struct inotify_authority payer;
#endif

	error = fget_inotify(td, fd, &cap_inotify_rm_rights, &fp);
	if (error != 0)
		return (error);
	sc = fp->f_data;
#ifdef SIX
	error = inotify_operation_enter(sc, td->td_proc, td->td_ucred, &effect);
	if (error != 0) {
		fdrop(fp, td);
		return (error);
	}
	error = inotify_authority_init(td->td_proc, td->td_ucred, &payer);
	if (error == 0)
		error = inotify_authority_enter(&payer, &allocation_effect);
	if (error != 0) {
		inotify_effect_exit(&allocation_effect);
		inotify_authority_drop(&payer);
		inotify_effect_exit(&effect);
		fdrop(fp, td);
		return (error);
	}
#endif

	rec = inotify_alloc_record(sc, NULL, wd, NULL, 0, IN_IGNORED, 0, M_WAITOK,
#ifdef SIX
	    &payer);
#else
	    NULL);
#endif
	if (rec == NULL) {
#ifdef SIX
		inotify_effect_exit(&allocation_effect);
		inotify_authority_drop(&payer);
		inotify_effect_exit(&effect);
#endif
		fdrop(fp, td);
		return (ENOMEM);
	}

	/*
	 * For compatibility with Linux, we do not remove pending events
	 * associated with the watch.  Watch descriptors are implemented so as
	 * to avoid being reused for as long as possible, so one hopes that any
	 * pending events from the removed watch descriptor will be removed
	 * before the watch descriptor is recycled.
	 */
	key.wd = wd;
	mtx_lock(&sc->lock);
	watch = RB_FIND(inotify_watch_tree, &sc->watches, &key);
	if (watch == NULL) {
		inotify_free_record(rec);
		error = EINVAL;
	} else {
		RB_REMOVE(inotify_watch_tree, &sc->watches, watch);
		if (!inotify_queue_record(sc, rec)) {
			inotify_free_record(rec);
			error = 0;
		}
	}
	mtx_unlock(&sc->lock);
	if (watch != NULL)
		inotify_remove_watch(watch);
#ifdef SIX
	inotify_effect_exit(&allocation_effect);
	inotify_authority_drop(&payer);
	inotify_effect_exit(&effect);
#endif
	fdrop(fp, td);
	return (error);
}

int
sys_inotify_rm_watch(struct thread *td, struct inotify_rm_watch_args *uap)
{
	return (kern_inotify_rm_watch(uap->fd, uap->wd, td));
}
