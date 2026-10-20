/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2005 David Xu <davidxu@freebsd.org>
 * Copyright (c) 2016-2017 Robert N. M. Watson
 * All rights reserved.
 *
 * Portions of this software were developed by BAE Systems, the University of
 * Cambridge Computer Laboratory, and Memorial University under DARPA/AFRL
 * contract FA8650-15-C-7558 ("CADETS"), as part of the DARPA Transparent
 * Computing (TC) research program.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 *
 */

/*
 * POSIX message queue implementation.
 *
 * 1) A mqueue filesystem can be mounted, each message queue appears
 *    in mounted directory, user can change queue's permission and
 *    ownership, or remove a queue. Manually creating a file in the
 *    directory causes a message queue to be created in the kernel with
 *    default message queue attributes applied and same name used, this
 *    method is not advocated since mq_open syscall allows user to specify
 *    different attributes. Also the file system can be mounted multiple
 *    times at different mount points but shows same contents.
 *
 * 2) Standard POSIX message queue API. The syscalls do not use vfs layer,
 *    but directly operate on internal data structure, this allows user to
 *    use the IPC facility without having to mount mqueue file system.
 */

#include "opt_capsicum.h"
#include "opt_six.h"

#include <sys/param.h>
#include <sys/kernel.h>
#include <sys/systm.h>
#include <sys/limits.h>
#include <sys/malloc.h>
#include <sys/buf.h>
#include <sys/capsicum.h>
#include <sys/dirent.h>
#include <sys/event.h>
#include <sys/eventhandler.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/inotify.h>
#include <sys/jail.h>
#include <sys/lock.h>
#include <sys/module.h>
#include <sys/mount.h>
#include <sys/mqueue.h>
#include <sys/mutex.h>
#include <sys/namei.h>
#include <sys/posix4.h>
#include <sys/poll.h>
#include <sys/priv.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/sysproto.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/syscallsubr.h>
#include <sys/sysent.h>
#include <sys/sx.h>
#include <sys/sysctl.h>
#include <sys/taskqueue.h>
#include <sys/ucred.h>
#include <sys/unistd.h>
#include <sys/user.h>
#include <sys/vnode.h>
#include <machine/atomic.h>

#include <security/audit/audit.h>

#ifdef SIX
#include <sys/six_abi.h>
#include <security/mac_six/mac_six.h>
#include <security/mac_six/six_domain.h>
#include <security/mac_six/six_resource.h>
#include <six/six_event.h>
#include <six/six_handle.h>
#include <six/six_wait.h>
#endif

struct six_domain;
struct mqueue_admission;

FEATURE(p1003_1b_mqueue, "POSIX P1003.1B message queues support");

/*
 * Limits and constants
 */
#define	MQFS_NAMELEN		NAME_MAX
#define MQFS_DELEN		(8 + MQFS_NAMELEN)

/* node types */
typedef enum {
	mqfstype_none = 0,
	mqfstype_root,
	mqfstype_dir,
	mqfstype_this,
	mqfstype_parent,
	mqfstype_file,
	mqfstype_symlink,
} mqfs_type_t;

struct mqfs_node;
#ifdef SIX
struct mqfs_view {
	LIST_ENTRY(mqfs_view)	mw_link;
	struct mac_six_subject_token mw_subject;
	const void		*mw_pr_root;
	struct six_domain_charge *mw_memory;
	struct mqfs_node	*mw_node;
	u_int			mw_refs;
	bool			mw_retired;
	struct timespec		mw_birth;
	struct timespec		mw_atime;
	struct timespec		mw_mtime;
	struct timespec		mw_ctime;
};
#endif

/*
 * mqfs_info: describes a mqfs instance
 */
struct mqfs_info {
	struct sx		mi_lock;
	struct mqfs_node	*mi_root;
	struct unrhdr		*mi_unrhdr;
#ifdef SIX
	LIST_HEAD(,mqfs_vdata)	mi_events;
	LIST_HEAD(,mqfs_node)	mi_queues;
	struct task		mi_event_task;
	bool			mi_event_closing;
#endif
};

struct mqfs_vdata {
	LIST_ENTRY(mqfs_vdata)	mv_link;
	struct mqfs_node	*mv_node;
	struct vnode		*mv_vnode;
#ifndef SIX
	struct task		mv_task;
#endif
	struct six_domain_charge *mv_memory;
#ifdef SIX
	struct mac_six_subject_token mv_subject;
	const void		*mv_pr_root;
	struct six_resource_grant *mv_root;
	struct mqfs_view	*mv_view;
	LIST_ENTRY(mqfs_vdata)	mv_event_link;
	u_int			mv_events;
	bool			mv_event_queued;
	bool			mv_managed;
#endif
};

/*
 * mqfs_node: describes a node (file or directory) within a mqfs
 */
struct mqfs_node {
	char			mn_name[MQFS_NAMELEN+1];
	struct mqfs_info	*mn_info;
	struct mqfs_node	*mn_parent;
	LIST_HEAD(,mqfs_node)	mn_children;
	LIST_ENTRY(mqfs_node)	mn_sibling;
	LIST_HEAD(,mqfs_vdata)	mn_vnodes;
#ifdef SIX
	LIST_HEAD(,mqfs_view)	mn_views;
	LIST_ENTRY(mqfs_node)	mn_queue_link;
	bool			mn_queue_registered;
#endif
	const void		*mn_pr_root;
	int			mn_refcount;
	mqfs_type_t		mn_type;
	int			mn_deleted;
	uint32_t		mn_fileno;
	void			*mn_data;
	struct timespec		mn_birth;
	struct timespec		mn_ctime;
	struct timespec		mn_atime;
	struct timespec		mn_mtime;
	uid_t			mn_uid;
	gid_t			mn_gid;
	int			mn_mode;
	struct six_domain_charge *mn_memory;
};

#define	VTON(vp)	(((struct mqfs_vdata *)((vp)->v_data))->mv_node)
#define VTOMQ(vp) 	((struct mqueue *)(VTON(vp)->mn_data))
#define	VFSTOMQFS(m)	((struct mqfs_info *)((m)->mnt_data))
#define	FPTOMQ(fp)	((struct mqueue *)(((struct mqfs_node *) \
				(fp)->f_data)->mn_data))

TAILQ_HEAD(msgq, mqueue_msg);

struct mqueue;

struct mqueue_notifier {
	LIST_ENTRY(mqueue_notifier)	nt_link;
	struct sigevent			nt_sigev;
	ksiginfo_t			nt_ksi;
	struct proc			*nt_proc;
	struct six_domain_charge	*nt_memory;
	struct six_domain		*nt_domain;
	uint64_t			nt_generation;
	uint64_t			nt_policy_epoch;
};

struct mqueue {
	struct mtx	mq_mutex;
	int		mq_flags;
	long		mq_maxmsg;
	long		mq_msgsize;
	long		mq_curmsgs;
	long		mq_totalbytes;
	struct msgq	mq_msgq;
	int		mq_receivers;
	int		mq_senders;
	struct selinfo	mq_rsel;
	struct selinfo	mq_wsel;
	struct mqueue_notifier	*mq_notifier;
	struct six_domain_charge *mq_memory;
#ifdef SIX
	struct six_resource_tag *mq_tag;
	struct six_resource_grant *mq_root;
	struct mac_six_subject_token mq_subject;
	struct mqfs_node *mq_node;
#endif
};

#define	MQ_RSEL		0x01
#define	MQ_WSEL		0x02

struct mqueue_msg {
	TAILQ_ENTRY(mqueue_msg)	msg_link;
	unsigned int	msg_prio;
	unsigned int	msg_size;
	struct six_domain_charge *msg_memory;
	uint64_t	msg_generation;
	uint64_t	msg_policy_epoch;
	/* following real data... */
};

static SYSCTL_NODE(_kern, OID_AUTO, mqueue, CTLFLAG_RW | CTLFLAG_MPSAFE, 0,
	"POSIX real time message queue");

static int	default_maxmsg  = 10;
SYSCTL_INT(_kern_mqueue, OID_AUTO, default_maxmsg, CTLFLAG_RD,
    &default_maxmsg, 0, "Default maximum messages in queue");
static int	default_msgsize = 1024;
SYSCTL_INT(_kern_mqueue, OID_AUTO, default_msgsize, CTLFLAG_RD,
    &default_msgsize, 0, "Default maximum message size");

static int	maxmsg = 100;
SYSCTL_INT(_kern_mqueue, OID_AUTO, maxmsg, CTLFLAG_RW,
    &maxmsg, 0, "maximum messages in queue");
static int	maxmsgsize = 16384;
SYSCTL_INT(_kern_mqueue, OID_AUTO, maxmsgsize, CTLFLAG_RW,
    &maxmsgsize, 0, "maximum message size");
static int	maxmq = 100;
SYSCTL_INT(_kern_mqueue, OID_AUTO, maxmq, CTLFLAG_RW,
    &maxmq, 0, "maximum message queues");
static int	curmq = 0;
SYSCTL_INT(_kern_mqueue, OID_AUTO, curmq, CTLFLAG_RW,
    &curmq, 0, "current message queue number");
static int	unloadable = 0;
static MALLOC_DEFINE(M_MQUEUEDATA, "mqdata", "mqueue data");

static eventhandler_tag exit_tag;
#ifdef SIX
static eventhandler_tag authority_tag;
#endif

/* Only one instance per-system */
static struct mqfs_info		mqfs_data;
static uma_zone_t		mqnode_zone;
static uma_zone_t		mqueue_zone;
static uma_zone_t		mvdata_zone;
static uma_zone_t		mqnoti_zone;
static struct vop_vector	mqfs_vnodeops;
static const struct fileops	mqueueops;
static unsigned			mqfs_osd_jail_slot;

/*
 * Directory structure construction and manipulation
 */
#ifdef notyet
static struct mqfs_node	*mqfs_create_dir(struct mqfs_node *parent,
	const char *name, int namelen, struct ucred *cred, int mode);
static struct mqfs_node	*mqfs_create_link(struct mqfs_node *parent,
	const char *name, int namelen, struct ucred *cred, int mode);
#endif

static struct mqfs_node	*mqfs_create_file(struct mqfs_node *parent,
	const char *name, int namelen, struct ucred *cred, int mode,
	int mflags, struct six_domain_charge *memory);
static int	mqfs_destroy(struct mqfs_node *mn);
static int	do_unlink(struct mqfs_node *pn, struct ucred *ucred);
static void	mqfs_unlink_node(struct mqfs_node *pn);
static void	mqfs_fileno_alloc(struct mqfs_info *mi, struct mqfs_node *mn);
static void	mqfs_fileno_free(struct mqfs_info *mi, struct mqfs_node *mn);
static int	mqfs_allocv(struct mount *mp, struct vnode **vpp, struct mqfs_node *pn);
static int	mqfs_prison_remove(void *obj, void *data);

/*
 * Message queue construction and maniplation
 */
static struct mqueue	*mqueue_alloc(const struct mq_attr *attr,
	int mflags, struct six_domain_charge *memory);
static void	mqueue_free(struct mqueue *mq);
static void	mqueue_freemsg(struct mqueue_msg *msg);
static int	mqueue_send(struct mqueue *mq, const char *msg_ptr,
			size_t msg_len, unsigned msg_prio, int waitok,
			const struct timespec *abs_timeout);
static int	mqueue_receive(struct mqueue *mq, char *msg_ptr,
			size_t msg_len, unsigned *msg_prio, int waitok,
			const struct timespec *abs_timeout);
static int	_mqueue_send(struct mqueue *mq, struct mqueue_msg *msg,
			int timo);
static int	_mqueue_recv(struct mqueue *mq, struct mqueue_msg **msg,
			int timo, struct mqueue_admission *admission);
static void	mqueue_send_notification(struct mqueue *mq);
static void	mq_proc_exit(void *arg, struct proc *p);

#ifdef SIX
struct mqueue_admission {
	struct six_domain *ma_domain;
	struct six_domain_effect ma_effect;
	struct mac_six_effect_guard ma_guard;
	uint64_t ma_generation;
	uint64_t ma_policy_epoch;
	struct six_resource_tag *ma_tag;
	struct six_resource_grant *ma_grant;
	struct ucred *ma_cred;
	uint64_t ma_rights;
	struct six_resource_guard ma_resource;
};

struct mqueue_wait {
	struct six_waiter mw_waiter;
	struct six_wait_link mw_links[4];
	u_int mw_nlinks;
	bool mw_active;
};

struct mqfs_namespace {
	struct mac_six_subject_token mn_subject;
	const void *mn_pr_root;
	bool mn_managed;
};

struct mqfs_watch {
	struct vnode *mw_vnode;
	struct mqueue_admission mw_admission;
	struct six_domain_charge *mw_memory;
};

struct mqueue_watch {
	struct mqueue_admission mw_admission;
	struct six_domain_charge *mw_memory;
};

static int
mqfs_namespace_enter(struct ucred *cred, struct mqfs_namespace *namespace)
{

	memset(namespace, 0, sizeof(*namespace));
	namespace->mn_pr_root = cred->cr_prison->pr_root;
	namespace->mn_managed = mac_six_cred_managed(cred);
	if (!namespace->mn_managed)
		return (0);
	return (mac_six_subject_token(cred, &namespace->mn_subject));
}

static bool
mqfs_subject_match(const struct mac_six_subject_token *owner,
    const struct mac_six_subject_token *subject)
{

	return (owner->mst_principal_id == subject->mst_principal_id &&
	    owner->mst_domain_id == subject->mst_domain_id &&
	    owner->mst_domain_generation == subject->mst_domain_generation &&
	    owner->mst_policy_epoch == subject->mst_policy_epoch);
}

static bool
mqfs_namespace_match(struct mqfs_node *node,
    const struct mqfs_namespace *namespace)
{
	struct mqueue *mq;
	const struct mac_six_subject_token *owner, *subject;

	if (node->mn_type != mqfstype_file)
		return (true);
	mq = node->mn_data;
	if (mq == NULL)
		return (false);
	if (!namespace->mn_managed)
		return (mq->mq_tag == NULL);
	if (mq->mq_tag == NULL)
		return (false);
	owner = &mq->mq_subject;
	subject = &namespace->mn_subject;
	return (mqfs_subject_match(owner, subject));
}

static bool
mqfs_vnode_match(struct mqfs_vdata *vd,
    const struct mqfs_namespace *namespace)
{

	if (vd->mv_node->mn_type == mqfstype_file)
		return (true);
	return (vd->mv_pr_root == namespace->mn_pr_root &&
	    vd->mv_managed == namespace->mn_managed &&
	    (!vd->mv_managed || (!vd->mv_view->mw_retired &&
	    mqfs_subject_match(&vd->mv_subject, &namespace->mn_subject))));
}

static struct mqfs_view *
mqfs_view_find(struct mqfs_node *node, const struct mqfs_namespace *namespace)
{
	struct mqfs_view *view;

	sx_assert(&node->mn_info->mi_lock, SX_XLOCKED);
	LIST_FOREACH(view, &node->mn_views, mw_link) {
		if (!view->mw_retired &&
		    view->mw_pr_root == namespace->mn_pr_root &&
		    mqfs_subject_match(&view->mw_subject, &namespace->mn_subject))
			return (view);
	}
	return (NULL);
}

static void
mqfs_view_free(struct mqfs_view *view)
{
	struct six_domain_charge *memory;

	KASSERT(view->mw_refs == 0, ("freeing referenced MQ namespace view"));
	memory = view->mw_memory;
	free(view, M_MQUEUEDATA);
	six_domain_charge_release(memory);
}

static int
mqfs_view_hold(struct mqfs_view *view)
{

	sx_assert(&view->mw_node->mn_info->mi_lock, SX_XLOCKED);
	if (view->mw_refs == ~0U)
		return (EOVERFLOW);
	view->mw_refs++;
	return (0);
}

static void
mqfs_view_release(struct mqfs_view *view)
{

	sx_assert(&view->mw_node->mn_info->mi_lock, SX_XLOCKED);
	KASSERT(view->mw_refs != 0, ("MQ namespace view reference underflow"));
	view->mw_refs--;
	if (view->mw_refs == 0 && view->mw_retired) {
		LIST_REMOVE(view, mw_link);
		mqfs_view_free(view);
	}
}

static int
mqfs_view_alloc(const struct mqfs_namespace *namespace,
    struct mqueue_admission *admission, struct mqfs_view **viewp)
{
	struct six_domain_charge *memory;
	struct mqfs_view *view;
	int error;

	*viewp = NULL;
	if (admission->ma_domain == NULL)
		return (EAUTH);
	error = six_domain_charge_try_acquire(admission->ma_domain,
	    SIX_DOMAIN_CHARGE_MEMORY, malloc_size(sizeof(*view)),
	    admission->ma_effect.sde_generation, &memory);
	if (error != 0)
		return (error);
	view = malloc(sizeof(*view), M_MQUEUEDATA, M_NOWAIT | M_ZERO);
	if (view == NULL) {
		six_domain_charge_release(memory);
		return (ENOMEM);
	}
	view->mw_memory = memory;
	view->mw_subject = namespace->mn_subject;
	view->mw_pr_root = namespace->mn_pr_root;
	vfs_timestamp(&view->mw_birth);
	view->mw_atime = view->mw_mtime = view->mw_ctime = view->mw_birth;
	*viewp = view;
	return (0);
}

static void
mqfs_vnode_notify(struct mqfs_vdata *vd, u_int events)
{
	struct mqfs_info *mi = vd->mv_node->mn_info;

	sx_assert(&mi->mi_lock, SX_XLOCKED);
	if (mi->mi_event_closing)
		return;
	if (!vd->mv_event_queued) {
		vhold(vd->mv_vnode);
		LIST_INSERT_HEAD(&mi->mi_events, vd, mv_event_link);
		vd->mv_event_queued = true;
	}
	vd->mv_events |= events;
	taskqueue_enqueue(taskqueue_thread, &mi->mi_event_task);
}

static bool
mqfs_subject_retired(struct six_domain *domain,
    const struct mac_six_subject_token *subject)
{
	struct six_domain_status status;

	if (domain == NULL)
		return (true);
	six_domain_snapshot(domain, &status);
	if (status.sds_id != subject->mst_domain_id ||
	    status.sds_generation != subject->mst_domain_generation ||
	    status.sds_state != SIX_DOMAIN_ACTIVE)
		return (true);
	if (status.sds_epoch_retiring)
		return (false);
	return (status.sds_policy_epoch != subject->mst_policy_epoch ||
	    mac_six_grant_set_subject_retired(six_domain_grant_set(domain),
	    subject->mst_domain_generation, subject->mst_policy_epoch));
}

static void
mqfs_retire_views(struct mqfs_node *node)
{
	struct mqfs_view *view, *next;
	struct mqfs_vdata *vd;

	sx_assert(&node->mn_info->mi_lock, SX_XLOCKED);
	LIST_FOREACH_SAFE(view, &node->mn_views, mw_link, next) {
		if (view->mw_retired || !mqfs_subject_retired(
		    six_domain_charge_domain(view->mw_memory), &view->mw_subject))
			continue;
		view->mw_retired = true;
		if (view->mw_refs == 0) {
			LIST_REMOVE(view, mw_link);
			mqfs_view_free(view);
			continue;
		}
		LIST_FOREACH(vd, &node->mn_vnodes, mv_link) {
			if (vd->mv_view == view)
				mqfs_vnode_notify(vd, NOTE_REVOKE);
		}
	}
}

static void
mqfs_node_notify(struct mqfs_node *node, u_int events)
{
	struct mqfs_vdata *vd;

	sx_assert(&node->mn_info->mi_lock, SX_XLOCKED);
	LIST_FOREACH(vd, &node->mn_vnodes, mv_link)
		mqfs_vnode_notify(vd, events);
}

static void
mqfs_parent_inotify(struct mqfs_node *node, int event)
{
	struct mqfs_namespace namespace;
	struct mqfs_vdata *vd;
	struct vnode *vp;
	struct mqueue *mq = node->mn_data;
	size_t namelen;

	sx_assert(&node->mn_info->mi_lock, SX_XLOCKED);
	if (node->mn_parent == NULL)
		return;
	namespace.mn_subject = mq->mq_subject;
	namespace.mn_pr_root = node->mn_pr_root;
	namespace.mn_managed = mq->mq_tag != NULL;
	namelen = strlen(node->mn_name);
	LIST_FOREACH(vd, &node->mn_parent->mn_vnodes, mv_link) {
		vp = vd->mv_vnode;
		if (!mqfs_vnode_match(vd, &namespace) ||
		    (vn_irflag_read(vp) & VIRF_INOTIFY) == 0)
			continue;
		if (mq->mq_tag != NULL)
			inotify_log_resource(vp, node->mn_name, namelen, event, 0,
			    mq->mq_tag, MAC_SIX_RESOURCE_STAT);
		else
			inotify_log(vp, node->mn_name, namelen, event, 0);
	}
}

static void
mqfs_node_inotify(struct mqfs_node *node, int event)
{
	struct mqfs_vdata *vd;
	struct vnode *vp;

	sx_assert(&node->mn_info->mi_lock, SX_XLOCKED);
	LIST_FOREACH(vd, &node->mn_vnodes, mv_link) {
		vp = vd->mv_vnode;
		if ((vn_irflag_read(vp) & VIRF_INOTIFY) != 0)
			inotify_log(vp, NULL, 0,
			    event | (vp->v_type == VDIR ? IN_ISDIR : 0), 0);
	}
}

static int
mqfs_inotify_add_watch(struct vop_inotify_add_watch_args *ap)
{
	struct mqfs_node *node = VTON(ap->a_vp);
	struct mqfs_node *child;
	struct mqfs_namespace namespace;
	struct mqfs_vdata *vd;
	int error;

	ASSERT_VOP_LOCKED(ap->a_vp, "mqfs_inotify_add_watch");
	sx_xlock(&node->mn_info->mi_lock);
	error = mqfs_namespace_enter(ap->a_td->td_ucred, &namespace);
	if (error == 0 && ap->a_vp->v_type == VDIR &&
	    !mqfs_vnode_match(ap->a_vp->v_data, &namespace))
		error = EACCES;
	if (error == 0)
		error = vn_inotify_add_watch_nocache(ap->a_vp, ap->a_sc,
		    ap->a_mask, ap->a_wdp, ap->a_td);
	if ((error == 0 || error == EJUSTRETURN) && ap->a_vp->v_type == VDIR) {
		LIST_FOREACH(child, &node->mn_children, mn_sibling) {
			if (child->mn_type != mqfstype_file ||
			    (child->mn_pr_root != NULL &&
			    child->mn_pr_root != namespace.mn_pr_root) ||
			    !mqfs_namespace_match(child, &namespace))
				continue;
			LIST_FOREACH(vd, &child->mn_vnodes, mv_link)
				vn_irflag_set_cond(vd->mv_vnode, VIRF_INOTIFY_PARENT);
		}
	}
	sx_xunlock(&node->mn_info->mi_lock);
	return (error);
}

static void
mqfs_inotify_parent_hint(struct mqfs_node *node, struct vnode *vp)
{
	struct mqfs_namespace namespace;
	struct mqfs_vdata *vd;
	struct mqueue *mq = node->mn_data;

	sx_assert(&node->mn_info->mi_lock, SX_XLOCKED);
	if (node->mn_parent == NULL)
		return;
	namespace.mn_subject = mq->mq_subject;
	namespace.mn_pr_root = node->mn_pr_root;
	namespace.mn_managed = mq->mq_tag != NULL;
	LIST_FOREACH(vd, &node->mn_parent->mn_vnodes, mv_link) {
		if (mqfs_vnode_match(vd, &namespace) &&
		    (vn_irflag_read(vd->mv_vnode) & VIRF_INOTIFY) != 0) {
			vn_irflag_set_cond(vp, VIRF_INOTIFY_PARENT);
			break;
		}
	}
}

static int
mqfs_inotify(struct vop_inotify_args *ap)
{
	struct mqfs_node *node;
	struct vnode *vp = ap->a_vp;

	/* Namespace and attribute producers publish under mi_lock already. */
	if (ap->a_dvp != NULL || ap->a_event == IN_ATTRIB)
		return (0);

	/* This VOP may be unlocked; the namespace lock protects live v_data. */
	sx_xlock(&mqfs_data.mi_lock);
	if (vp->v_op == &mqfs_vnodeops && vp->v_data != NULL) {
		node = VTON(vp);
		if (node->mn_type == mqfstype_file) {
			mqfs_node_inotify(node, ap->a_event);
			mqfs_parent_inotify(node, ap->a_event);
		} else if ((vn_irflag_read(vp) & VIRF_INOTIFY) != 0)
			inotify_log(vp, NULL, 0, ap->a_event | IN_ISDIR, ap->a_cookie);
	}
	sx_xunlock(&mqfs_data.mi_lock);
	return (0);
}

static void
mqueue_payload_changed_locked(struct mqueue *mq, int event)
{
	struct mqfs_node *node = mq->mq_node;

	mtx_assert(&mq->mq_mutex, MA_NOTOWNED);
	/* The open descriptor pins the node that owns this queue. */
	KASSERT(node != NULL, ("payload change on unpublished MQ"));
	sx_assert(&node->mn_info->mi_lock, SX_XLOCKED);
	vfs_timestamp(&node->mn_mtime);
	node->mn_ctime = node->mn_mtime;
	mqfs_node_notify(node, NOTE_WRITE);
	mqfs_node_inotify(node, event);
	mqfs_parent_inotify(node, event);
}

static void
mqfs_events_dispatch(void *context, int pending __unused)
{
	struct mqfs_info *mi = context;
	struct mqfs_vdata *vd;
	struct vnode *vp;
	u_int events;

	for (;;) {
		sx_xlock(&mi->mi_lock);
		vd = LIST_FIRST(&mi->mi_events);
		if (vd == NULL) {
			sx_xunlock(&mi->mi_lock);
			return;
		}
		vp = vd->mv_vnode;
		events = vd->mv_events;
		vd->mv_events = 0;
		vd->mv_event_queued = false;
		LIST_REMOVE(vd, mv_event_link);
		sx_xunlock(&mi->mi_lock);

		/* The queue's hold protects vp, never its reclaimable v_data. */
		vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
		if (vp->v_op == &mqfs_vnodeops && vp->v_data != NULL) {
			VFS_KNOTE_LOCKED(vp, events);
			if ((events & (NOTE_DELETE | NOTE_REVOKE)) != 0)
				vrecycle(vp);
		}
		VOP_UNLOCK(vp);
		vdrop(vp);
	}
}

static void
mqfs_namespace_changed(struct mqfs_node *node, int event)
{
	struct mqfs_namespace namespace;
	struct mqfs_view *view;
	struct mqfs_vdata *vd;
	struct mqueue *mq = node->mn_data;

	sx_assert(&node->mn_info->mi_lock, SX_XLOCKED);
	namespace.mn_subject = mq->mq_subject;
	namespace.mn_pr_root = node->mn_pr_root;
	namespace.mn_managed = mq->mq_tag != NULL;
	view = NULL;
	if (namespace.mn_managed) {
		view = mqfs_view_find(node->mn_parent, &namespace);
		if (view != NULL) {
			vfs_timestamp(&view->mw_mtime);
			view->mw_ctime = view->mw_mtime;
		}
	} else {
		vfs_timestamp(&node->mn_parent->mn_mtime);
		node->mn_parent->mn_ctime = node->mn_parent->mn_mtime;
	}
	LIST_FOREACH(vd, &node->mn_parent->mn_vnodes, mv_link) {
		if (mqfs_vnode_match(vd, &namespace))
			mqfs_vnode_notify(vd, NOTE_WRITE);
	}
	mqfs_parent_inotify(node, event);
}

static bool
mqueue_admission_retired(const struct mqueue_admission *admission)
{
	struct six_domain_status status;

	if (admission->ma_grant != NULL &&
	    six_resource_grant_revoked(admission->ma_grant))
		return (true);
	if (admission->ma_tag != NULL &&
	    six_resource_tag_revoked(admission->ma_tag))
		return (true);
	if (admission->ma_domain == NULL)
		return (false);
	six_domain_snapshot(admission->ma_domain, &status);
	if (status.sds_generation != admission->ma_generation ||
	    status.sds_state != SIX_DOMAIN_ACTIVE)
		return (true);
	return (!status.sds_epoch_retiring &&
	    (status.sds_policy_epoch != admission->ma_policy_epoch ||
	    mac_six_grant_set_subject_retired(
	    six_domain_grant_set(admission->ma_domain), admission->ma_generation,
	    admission->ma_policy_epoch)));
}

static int
mqueue_admission_resume(struct mqueue_admission *admission)
{
	struct six_domain *domain;
	int error;

	/* Pausing effects does not replace the operation's admitted binding. */
	domain = admission->ma_domain;
	error = 0;
	if (domain != NULL) {
		error = six_domain_effect_enter(domain, admission->ma_generation,
		    admission->ma_policy_epoch, &admission->ma_effect);
		if (error == 0)
			error = mac_six_effect_guard_enter(six_domain_grant_set(domain),
			    admission->ma_generation, admission->ma_policy_epoch,
			    &admission->ma_guard);
	}
	if (error == 0 && admission->ma_tag != NULL)
		error = six_resource_guard_enter(admission->ma_tag,
		    admission->ma_grant, admission->ma_cred, admission->ma_rights,
		    &admission->ma_resource);
	return (error);
}

static void
mqueue_admission_pause(struct mqueue_admission *admission)
{

	six_resource_guard_exit(&admission->ma_resource);
	mac_six_effect_guard_exit(&admission->ma_guard);
	six_domain_effect_exit(&admission->ma_effect);
}

static int
mqueue_admission_enter_proc(struct proc *p, struct ucred *cred,
    struct mqueue_admission *admission)
{
	struct six_domain *domain;
	struct mac_six_subject_token subject;
	uint64_t generation, policy_epoch;
	int error;

	memset(admission, 0, sizeof(*admission));
	error = mac_six_cred_domain(cred, &admission->ma_domain);
	if (error != 0)
		return (error);
	domain = admission->ma_domain;
	if (domain != NULL) {
		error = mac_six_subject_token(cred, &subject);
		if (error != 0)
			return (error);
		generation = subject.mst_domain_generation;
		policy_epoch = subject.mst_policy_epoch;
	} else {
		domain = six_handle_domain_borrow_epoch(p, &generation,
		    &policy_epoch);
		admission->ma_domain = domain;
	}
	if (domain == NULL)
		return (mac_six_cred_is_managed(cred) ? EAUTH : 0);
	admission->ma_generation = generation;
	admission->ma_policy_epoch = policy_epoch;
	return (mqueue_admission_resume(admission));
}

static int
mqueue_admission_enter(struct thread *td, struct ucred *cred,
    struct mqueue_admission *admission)
{

	return (mqueue_admission_enter_proc(td->td_proc, cred, admission));
}

static void
mqueue_admission_exit(struct mqueue_admission *admission)
{

	mqueue_admission_pause(admission);
	if (admission->ma_domain != NULL)
		six_domain_drop(admission->ma_domain);
	if (admission->ma_cred != NULL)
		crfree(admission->ma_cred);
	six_resource_grant_drop(admission->ma_grant);
	six_resource_tag_drop(admission->ma_tag);
}

static int
mqueue_resource_init(struct mqueue *mq, struct ucred *cred,
    struct mqueue_admission *admission)
{
	struct mac_six_subject_token subject;
	struct six_resource_key key;
	int error;

	if (!mac_six_cred_managed(cred))
		return (0);
	error = mac_six_subject_token(cred, &subject);
	if (error != 0)
		return (error);
	memset(&key, 0, sizeof(key));
	key.srk_scope = subject.mst_domain_id;
	do {
		arc4random_buf(&key.srk_object, sizeof(key.srk_object));
	} while (key.srk_object == 0);
	key.srk_generation = subject.mst_domain_generation;
	key.srk_class = SIX_RESOURCE_IPC;
	key.srk_flags = SIX_RESOURCE_KEY_TEMPORARY |
	    SIX_RESOURCE_KEY_DIRECTIONAL;
	error = six_resource_tag_alloc_domain(&key, admission->ma_domain,
	    admission->ma_generation, &mq->mq_tag);
	if (error == 0)
		error = six_resource_grant_alloc(mq->mq_tag, NULL, cred,
		    MAC_SIX_RESOURCE_RIGHTS_ALL, &mq->mq_root);
	if (error == 0)
		mq->mq_subject = subject;
	return (error);
}

static int
mqueue_resource_enter(struct mqueue *mq, struct ucred *cred,
    uint64_t rights, struct six_resource_guard *guard)
{

	memset(guard, 0, sizeof(*guard));
	if (cred == NULL)
		return (EAUTH);
	if (!mac_six_cred_managed(cred))
		return (mq->mq_tag == NULL ? 0 : EACCES);
	if (mq->mq_tag == NULL)
		return (EACCES);
	return (six_resource_guard_lookup(mq->mq_tag, cred, rights, guard));
}

static int
mqueue_admission_bind(struct mqueue_admission *admission,
    struct mqueue *mq, struct ucred *cred, uint64_t rights)
{
	int error;

	/* Neither an open descriptor nor its storage payer conveys IPC rights. */
	error = mqueue_resource_enter(mq, cred, rights,
	    &admission->ma_resource);
	if (error != 0 || mq->mq_tag == NULL)
		return (error);
	admission->ma_tag = mq->mq_tag;
	six_resource_tag_hold(admission->ma_tag);
	admission->ma_grant = admission->ma_resource.srg_grant;
	six_resource_grant_hold(admission->ma_grant);
	admission->ma_cred = crhold(cred);
	admission->ma_rights = rights;
	return (0);
}

static int
mqueue_binding_enter(const struct mqueue_admission *admission,
    const struct ucred *cred, struct six_resource_guard *guard)
{

	if (admission->ma_tag == NULL)
		return (mac_six_cred_managed(cred) ? EACCES : 0);
	if (admission->ma_grant == NULL)
		return (EAUTH);
	return (six_resource_guard_enter(admission->ma_tag, admission->ma_grant,
	    cred, admission->ma_rights, guard));
}

static int
mqueue_admission_copy_bind(struct mqueue_admission *admission,
    const struct mqueue_admission *source, struct ucred *cred)
{
	int error;

	error = mqueue_binding_enter(source, cred, &admission->ma_resource);
	if (error != 0 || source->ma_tag == NULL)
		return (error);
	admission->ma_tag = source->ma_tag;
	six_resource_tag_hold(admission->ma_tag);
	admission->ma_grant = source->ma_grant;
	six_resource_grant_hold(admission->ma_grant);
	admission->ma_cred = crhold(cred);
	admission->ma_rights = source->ma_rights;
	return (0);
}

static int
mqueue_operation_enter(struct thread *td, struct ucred *cred,
    struct mqueue *mq, uint64_t rights, struct mqueue_admission *admission)
{
	int error;

	error = mqueue_admission_enter(td, cred, admission);
	if (error == 0)
		error = mqueue_admission_bind(admission, mq, cred, rights);
	return (error);
}

static void
mqueue_wait_init(struct mqueue_wait *wait, const void *key,
    struct mqueue_admission *admission)
{

	wait->mw_active = admission != NULL && admission->ma_domain != NULL;
	if (!wait->mw_active)
		return;
	six_waiter_init(&wait->mw_waiter);
	six_wait_link(&wait->mw_links[0], &wait->mw_waiter, key);
	six_wait_link(&wait->mw_links[1], &wait->mw_waiter,
	    admission->ma_domain);
	six_wait_link(&wait->mw_links[2], &wait->mw_waiter,
	    six_domain_grant_set(admission->ma_domain));
	wait->mw_nlinks = 3;
	if (admission->ma_tag != NULL) {
		six_wait_link(&wait->mw_links[3], &wait->mw_waiter,
		    admission->ma_tag);
		wait->mw_nlinks++;
	}
}

static void
mqueue_wait_destroy(struct mqueue_wait *wait)
{

	if (!wait->mw_active)
		return;
	while (wait->mw_nlinks != 0)
		six_wait_unlink(&wait->mw_links[--wait->mw_nlinks]);
	six_waiter_destroy(&wait->mw_waiter);
}
#endif

/*
 * kqueue filters
 */
static void	filt_mqdetach(struct knote *kn);
static int	filt_mqread(struct knote *kn, long hint);
static int	filt_mqwrite(struct knote *kn, long hint);
#ifdef SIX
static int	filt_mqcopy(struct knote *kn, struct proc *p);
static int	filt_mqenter(struct knote *kn, struct thread *td,
		    struct six_event_delivery *delivery);
static bool	filt_mqretired(const struct knote *kn);
#endif

static const struct filterops mq_rfiltops = {
	.f_isfd = 1,
	.f_detach = filt_mqdetach,
	.f_event = filt_mqread,
#ifdef SIX
	.f_copy = filt_mqcopy,
	.f_six_enter = filt_mqenter,
	.f_six_retired = filt_mqretired,
	.f_six_dump_enter = filt_mqenter,
#else
	.f_copy = knote_triv_copy,
#endif
};
static const struct filterops mq_wfiltops = {
	.f_isfd = 1,
	.f_detach = filt_mqdetach,
	.f_event = filt_mqwrite,
#ifdef SIX
	.f_copy = filt_mqcopy,
	.f_six_enter = filt_mqenter,
	.f_six_retired = filt_mqretired,
	.f_six_dump_enter = filt_mqenter,
#else
	.f_copy = knote_triv_copy,
#endif
};

/*
 * Initialize fileno bitmap
 */
static void
mqfs_fileno_init(struct mqfs_info *mi)
{
	struct unrhdr *up;

	up = new_unrhdr(1, INT_MAX, NULL);
	mi->mi_unrhdr = up;
}

/*
 * Tear down fileno bitmap
 */
static void
mqfs_fileno_uninit(struct mqfs_info *mi)
{
	struct unrhdr *up;

	up = mi->mi_unrhdr;
	mi->mi_unrhdr = NULL;
	delete_unrhdr(up);
}

/*
 * Allocate a file number
 */
static void
mqfs_fileno_alloc(struct mqfs_info *mi, struct mqfs_node *mn)
{
	/* make sure our parent has a file number */
	if (mn->mn_parent && !mn->mn_parent->mn_fileno)
		mqfs_fileno_alloc(mi, mn->mn_parent);

	switch (mn->mn_type) {
	case mqfstype_root:
	case mqfstype_dir:
	case mqfstype_file:
	case mqfstype_symlink:
		mn->mn_fileno = alloc_unr(mi->mi_unrhdr);
		break;
	case mqfstype_this:
		KASSERT(mn->mn_parent != NULL,
		    ("mqfstype_this node has no parent"));
		mn->mn_fileno = mn->mn_parent->mn_fileno;
		break;
	case mqfstype_parent:
		KASSERT(mn->mn_parent != NULL,
		    ("mqfstype_parent node has no parent"));
		if (mn->mn_parent == mi->mi_root) {
			mn->mn_fileno = mn->mn_parent->mn_fileno;
			break;
		}
		KASSERT(mn->mn_parent->mn_parent != NULL,
		    ("mqfstype_parent node has no grandparent"));
		mn->mn_fileno = mn->mn_parent->mn_parent->mn_fileno;
		break;
	default:
		KASSERT(0,
		    ("mqfs_fileno_alloc() called for unknown type node: %d",
			mn->mn_type));
		break;
	}
}

/*
 * Release a file number
 */
static void
mqfs_fileno_free(struct mqfs_info *mi, struct mqfs_node *mn)
{
	switch (mn->mn_type) {
	case mqfstype_root:
	case mqfstype_dir:
	case mqfstype_file:
	case mqfstype_symlink:
		free_unr(mi->mi_unrhdr, mn->mn_fileno);
		break;
	case mqfstype_this:
	case mqfstype_parent:
		/* ignore these, as they don't "own" their file number */
		break;
	default:
		KASSERT(0,
		    ("mqfs_fileno_free() called for unknown type node: %d", 
			mn->mn_type));
		break;
	}
}

static __inline struct mqfs_node *
mqnode_alloc(int mflags)
{
	return (uma_zalloc(mqnode_zone, mflags | M_ZERO));
}

static __inline void
mqnode_free(struct mqfs_node *node)
{
#ifdef SIX
	struct six_domain_charge *memory = node->mn_memory;
#endif

	uma_zfree(mqnode_zone, node);
#ifdef SIX
	six_domain_charge_release(memory);
#endif
}

static void
mqvdata_free(struct mqfs_vdata *vd)
{
#ifdef SIX
	struct six_domain_charge *memory = vd->mv_memory;

	six_resource_grant_drop(vd->mv_root);
#endif

	uma_zfree(mvdata_zone, vd);
#ifdef SIX
	six_domain_charge_release(memory);
#endif
}

static __inline void
mqnode_addref(struct mqfs_node *node)
{
	atomic_add_int(&node->mn_refcount, 1);
}

static __inline void
mqnode_release(struct mqfs_node *node)
{
	struct mqfs_info *mqfs;
	int old, exp;

	mqfs = node->mn_info;
	old = atomic_fetchadd_int(&node->mn_refcount, -1);
	if (node->mn_type == mqfstype_dir ||
	    node->mn_type == mqfstype_root)
		exp = 3; /* include . and .. */
	else
		exp = 1;
	if (old == exp) {
		int locked = sx_xlocked(&mqfs->mi_lock);
		if (!locked)
			sx_xlock(&mqfs->mi_lock);
		mqfs_destroy(node);
		if (!locked)
			sx_xunlock(&mqfs->mi_lock);
	}
}

/*
 * Add a node to a directory
 */
static int
mqfs_add_node(struct mqfs_node *parent, struct mqfs_node *node)
{
	KASSERT(parent != NULL, ("%s(): parent is NULL", __func__));
	KASSERT(parent->mn_info != NULL,
	    ("%s(): parent has no mn_info", __func__));
	KASSERT(parent->mn_type == mqfstype_dir ||
	    parent->mn_type == mqfstype_root,
	    ("%s(): parent is not a directory", __func__));

	node->mn_info = parent->mn_info;
	node->mn_parent = parent;
	LIST_INIT(&node->mn_children);
	LIST_INIT(&node->mn_vnodes);
	LIST_INSERT_HEAD(&parent->mn_children, node, mn_sibling);
	mqnode_addref(parent);
	return (0);
}

static struct mqfs_node *
mqfs_create_node(const char *name, int namelen, struct ucred *cred, int mode,
	int nodetype, int mflags, struct six_domain_charge *memory)
{
	struct mqfs_node *node;

	node = mqnode_alloc(mflags);
	if (node == NULL)
		return (NULL);
	node->mn_memory = memory;
#ifdef SIX
	LIST_INIT(&node->mn_views);
#endif
	strncpy(node->mn_name, name, namelen);
	node->mn_pr_root = cred->cr_prison->pr_root;
	node->mn_type = nodetype;
	node->mn_refcount = 1;
	vfs_timestamp(&node->mn_birth);
	node->mn_ctime = node->mn_atime = node->mn_mtime =
	    node->mn_birth;
	node->mn_uid = cred->cr_uid;
	node->mn_gid = cred->cr_gid;
	node->mn_mode = mode;
	return (node);
}

/*
 * Create a file
 */
static struct mqfs_node *
mqfs_create_file(struct mqfs_node *parent, const char *name, int namelen,
	struct ucred *cred, int mode, int mflags,
	struct six_domain_charge *memory)
{
	struct mqfs_node *node;

	node = mqfs_create_node(name, namelen, cred, mode, mqfstype_file,
	    mflags, memory);
	if (node == NULL)
		return (NULL);
	if (mqfs_add_node(parent, node) != 0) {
		node->mn_memory = NULL;
		mqnode_free(node);
		return (NULL);
	}
	return (node);
}

/*
 * Add . and .. to a directory
 */
static int
mqfs_fixup_dir(struct mqfs_node *parent)
{
	struct mqfs_node *dir;

	dir = mqnode_alloc(M_WAITOK);
	dir->mn_name[0] = '.';
	dir->mn_type = mqfstype_this;
	dir->mn_refcount = 1;
	if (mqfs_add_node(parent, dir) != 0) {
		mqnode_free(dir);
		return (-1);
	}

	dir = mqnode_alloc(M_WAITOK);
	dir->mn_name[0] = dir->mn_name[1] = '.';
	dir->mn_type = mqfstype_parent;
	dir->mn_refcount = 1;

	if (mqfs_add_node(parent, dir) != 0) {
		mqnode_free(dir);
		return (-1);
	}

	return (0);
}

#ifdef notyet

/*
 * Create a directory
 */
static struct mqfs_node *
mqfs_create_dir(struct mqfs_node *parent, const char *name, int namelen,
	struct ucred *cred, int mode)
{
	struct mqfs_node *node;

	node = mqfs_create_node(name, namelen, cred, mode, mqfstype_dir,
	    M_WAITOK, NULL);
	if (mqfs_add_node(parent, node) != 0) {
		mqnode_free(node);
		return (NULL);
	}

	if (mqfs_fixup_dir(node) != 0) {
		mqfs_destroy(node);
		return (NULL);
	}
	return (node);
}

/*
 * Create a symlink
 */
static struct mqfs_node *
mqfs_create_link(struct mqfs_node *parent, const char *name, int namelen,
	struct ucred *cred, int mode)
{
	struct mqfs_node *node;

	node = mqfs_create_node(name, namelen, cred, mode, mqfstype_symlink,
	    M_WAITOK, NULL);
	if (mqfs_add_node(parent, node) != 0) {
		mqnode_free(node);
		return (NULL);
	}
	return (node);
}

#endif

/*
 * Destroy a node or a tree of nodes
 */
static int
mqfs_destroy(struct mqfs_node *node)
{
	struct mqfs_node *parent;
#ifdef SIX
	struct mqfs_view *view;
#endif

	KASSERT(node != NULL,
	    ("%s(): node is NULL", __func__));
	KASSERT(node->mn_info != NULL,
	    ("%s(): node has no mn_info", __func__));

	/* destroy children */
	if (node->mn_type == mqfstype_dir || node->mn_type == mqfstype_root)
		while (! LIST_EMPTY(&node->mn_children))
			mqfs_destroy(LIST_FIRST(&node->mn_children));

	/* unlink from parent */
	if ((parent = node->mn_parent) != NULL) {
		KASSERT(parent->mn_info == node->mn_info,
		    ("%s(): parent has different mn_info", __func__));
		LIST_REMOVE(node, mn_sibling);
	}

	if (node->mn_fileno != 0)
		mqfs_fileno_free(node->mn_info, node);
	if (node->mn_data != NULL)
		mqueue_free(node->mn_data);
#ifdef SIX
	if (node->mn_queue_registered)
		LIST_REMOVE(node, mn_queue_link);
	while ((view = LIST_FIRST(&node->mn_views)) != NULL) {
		LIST_REMOVE(view, mw_link);
		mqfs_view_free(view);
	}
#endif
	mqnode_free(node);
	return (0);
}

#ifdef SIX
static void
mqfs_authority_changed(void *context)
{
	struct mqfs_info *mi = context;
	struct mqfs_node *node, *next;
	struct mqueue *mq;

	sx_xlock(&mi->mi_lock);
	if (mi->mi_event_closing) {
		sx_xunlock(&mi->mi_lock);
		return;
	}
	mqfs_retire_views(mi->mi_root);
	mqfs_node_notify(mi->mi_root, 0);
	node = LIST_FIRST(&mi->mi_queues);
	if (node != NULL)
		mqnode_addref(node);
	while (node != NULL) {
		mq = node->mn_data;
		if (!node->mn_deleted && mq->mq_tag != NULL &&
		    (six_resource_tag_revoked(mq->mq_tag) ||
		    mqfs_subject_retired(six_domain_charge_domain(mq->mq_memory),
		    &mq->mq_subject)))
			mqfs_unlink_node(node);
		mqfs_node_notify(node, 0);
		sx_xunlock(&mi->mi_lock);

		/* Node pinning keeps unlinked, still-open queues in this scan. */
		mtx_lock(&mq->mq_mutex);
		mq->mq_flags &= ~(MQ_RSEL | MQ_WSEL);
		selwakeup(&mq->mq_rsel);
		selwakeup(&mq->mq_wsel);
		KNOTE_LOCKED(&mq->mq_rsel.si_note, 0);
		KNOTE_LOCKED(&mq->mq_wsel.si_note, 0);
		mtx_unlock(&mq->mq_mutex);

		sx_xlock(&mi->mi_lock);
		next = LIST_NEXT(node, mn_queue_link);
		if (next != NULL)
			mqnode_addref(next);
		mqnode_release(node);
		node = next;
	}
	sx_xunlock(&mi->mi_lock);
}
#endif

/*
 * Mount a mqfs instance
 */
static int
mqfs_mount(struct mount *mp)
{
	struct statfs *sbp;

	if (mp->mnt_flag & MNT_UPDATE)
		return (EOPNOTSUPP);

	mp->mnt_data = &mqfs_data;
	MNT_ILOCK(mp);
	mp->mnt_flag |= MNT_LOCAL;
	MNT_IUNLOCK(mp);
	vfs_getnewfsid(mp);

	sbp = &mp->mnt_stat;
	vfs_mountedfrom(mp, "mqueue");
	sbp->f_bsize = PAGE_SIZE;
	sbp->f_iosize = PAGE_SIZE;
	sbp->f_blocks = 1;
	sbp->f_bfree = 1;
	sbp->f_bavail = 0;
	sbp->f_files = 0;
	sbp->f_ffree = 0;
	return (0);
}

/*
 * Unmount a mqfs instance
 */
static int
mqfs_unmount(struct mount *mp, int mntflags)
{
	int error;

	error = vflush(mp, 0, (mntflags & MNT_FORCE) ?  FORCECLOSE : 0,
	    curthread);
	return (error);
}

/*
 * Return a root vnode
 */
static int
mqfs_root(struct mount *mp, int flags, struct vnode **vpp)
{
	struct mqfs_info *mqfs;
	int ret;

	mqfs = VFSTOMQFS(mp);
	ret = mqfs_allocv(mp, vpp, mqfs->mi_root);
	return (ret);
}

/*
 * Return filesystem stats
 */
static int
mqfs_statfs(struct mount *mp, struct statfs *sbp)
{
	/* XXX update statistics */
	return (0);
}

/*
 * Initialize a mqfs instance
 */
static int
mqfs_init(struct vfsconf *vfc)
{
	struct mqfs_node *root;
	struct mqfs_info *mi;
	osd_method_t methods[PR_MAXMETHOD] = {
	    [PR_METHOD_REMOVE] = mqfs_prison_remove,
	};

	mqnode_zone = uma_zcreate("mqnode", sizeof(struct mqfs_node),
		NULL, NULL, NULL, NULL, UMA_ALIGN_PTR, 0);
	mqueue_zone = uma_zcreate("mqueue", sizeof(struct mqueue),
		NULL, NULL, NULL, NULL, UMA_ALIGN_PTR, 0);
	mvdata_zone = uma_zcreate("mvdata",
		sizeof(struct mqfs_vdata), NULL, NULL, NULL,
		NULL, UMA_ALIGN_PTR, 0);
	mqnoti_zone = uma_zcreate("mqnotifier", sizeof(struct mqueue_notifier),
		NULL, NULL, NULL, NULL, UMA_ALIGN_PTR, 0);
	mi = &mqfs_data;
	sx_init(&mi->mi_lock, "mqfs lock");
#ifdef SIX
	LIST_INIT(&mi->mi_events);
	LIST_INIT(&mi->mi_queues);
	TASK_INIT(&mi->mi_event_task, 0, mqfs_events_dispatch, mi);
	mi->mi_event_closing = false;
#endif
	/* set up the root diretory */
	root = mqfs_create_node("/", 1, curthread->td_ucred, 01777,
		mqfstype_root, M_WAITOK, NULL);
	root->mn_info = mi;
	LIST_INIT(&root->mn_children);
	LIST_INIT(&root->mn_vnodes);
	mi->mi_root = root;
	mqfs_fileno_init(mi);
	mqfs_fileno_alloc(mi, root);
	mqfs_fixup_dir(root);
	exit_tag = EVENTHANDLER_REGISTER(process_exit, mq_proc_exit, NULL,
	    EVENTHANDLER_PRI_ANY);
	p31b_setcfg(CTL_P1003_1B_MESSAGE_PASSING, _POSIX_MESSAGE_PASSING);
	mqfs_osd_jail_slot = osd_jail_register(NULL, methods);
#ifdef SIX
	authority_tag = EVENTHANDLER_REGISTER(six_authority_changed,
	    mqfs_authority_changed, mi, EVENTHANDLER_PRI_ANY);
#endif
	return (0);
}

/*
 * Destroy a mqfs instance
 */
static int
mqfs_uninit(struct vfsconf *vfc)
{
	struct mqfs_info *mi;

	if (!unloadable)
		return (EOPNOTSUPP);
	mi = &mqfs_data;
#ifdef SIX
	EVENTHANDLER_DEREGISTER(six_authority_changed, authority_tag);
	sx_xlock(&mi->mi_lock);
	mi->mi_event_closing = true;
	sx_xunlock(&mi->mi_lock);
	taskqueue_drain(taskqueue_thread, &mi->mi_event_task);
#endif
	osd_jail_deregister(mqfs_osd_jail_slot);
	EVENTHANDLER_DEREGISTER(process_exit, exit_tag);
	mqfs_destroy(mi->mi_root);
	mi->mi_root = NULL;
	mqfs_fileno_uninit(mi);
	sx_destroy(&mi->mi_lock);
	uma_zdestroy(mqnode_zone);
	uma_zdestroy(mqueue_zone);
	uma_zdestroy(mvdata_zone);
	uma_zdestroy(mqnoti_zone);
	return (0);
}

/*
 * task routine
 */
#ifndef SIX
static void
do_recycle(void *context, int pending __unused)
{
	struct vnode *vp = (struct vnode *)context;

	vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
	vrecycle(vp);
	VOP_UNLOCK(vp);
	vdrop(vp);
}
#endif

/*
 * Allocate a vnode
 */
#ifdef SIX
static int
mqfs_vnode_label_init(struct vnode *vp, struct mqfs_node *node,
    struct mqfs_vdata *vd, struct ucred *cred,
    const struct mqfs_namespace *namespace, struct mqueue_admission *admission)
{
	struct six_resource_key key;
	struct six_resource_tag *tag;
	struct mqueue *mq;
	int error;

	if (node->mn_type == mqfstype_file) {
		mq = node->mn_data;
		return (mq->mq_tag == NULL ? 0 :
		    mac_six_vnode_bind_ipc(vp, mq->mq_tag));
	}
	vd->mv_managed = namespace->mn_managed;
	vd->mv_subject = namespace->mn_subject;
	vd->mv_pr_root = namespace->mn_pr_root;
	if (!vd->mv_managed)
		return (0);
	memset(&key, 0, sizeof(key));
	key.srk_scope = vd->mv_subject.mst_domain_id;
	key.srk_object = mac_six_random_cookie();
	key.srk_generation = vd->mv_subject.mst_domain_generation;
	key.srk_class = SIX_RESOURCE_FILE;
	key.srk_flags = SIX_RESOURCE_KEY_TEMPORARY |
	    SIX_RESOURCE_KEY_DIRECTIONAL;
	error = mac_six_vnode_resource_acquire(vp, &key, admission->ma_domain,
	    admission->ma_generation, &tag);
	if (error != 0)
		return (error);
	/* These rights cover traversal and entry changes, never mmap. */
	error = six_resource_grant_alloc(tag, NULL, cred,
	    SIX_RIGHT_FILE_READ | SIX_RIGHT_FILE_STAT | SIX_RIGHT_FILE_EXEC |
	    SIX_RIGHT_FILE_WRITE | SIX_RIGHT_FILE_MUTATE, &vd->mv_root);
	six_resource_tag_drop(tag);
	return (error);
}
#endif

static int
mqfs_allocv(struct mount *mp, struct vnode **vpp, struct mqfs_node *pn)
{
	struct mqfs_vdata *vd, *newvd;
	struct mqfs_info  *mqfs;
	struct vnode *newvpp, *vp;
	struct six_domain_charge *memory = NULL;
	int error, mflags;
#ifdef SIX
	struct mqueue_admission admission = { 0 };
	struct mqfs_namespace namespace;
	struct mqfs_view *view, *newview = NULL, *heldview = NULL;
#endif

	mqfs = pn->mn_info;
	*vpp = NULL;
	newvd = NULL;
#ifdef SIX
	error = mqueue_admission_enter(curthread, curthread->td_ucred,
	    &admission);
	if (error == 0)
		error = mqfs_namespace_enter(curthread->td_ucred, &namespace);
	if (error != 0)
		goto out;
#endif
	sx_xlock(&mqfs->mi_lock);
	LIST_FOREACH(vd, &pn->mn_vnodes, mv_link) {
#ifdef SIX
		if (!mqfs_vnode_match(vd, &namespace))
			continue;
#endif
		if (vd->mv_vnode->v_mount == mp) {
			vp = vd->mv_vnode;
			vhold(vp);
			break;
		}
	}

#ifdef SIX
	view = NULL;
	if (namespace.mn_managed && pn->mn_type != mqfstype_file)
		view = mqfs_view_find(pn, &namespace);
	if (vd == NULL && view != NULL) {
		error = mqfs_view_hold(view);
		if (error != 0) {
			sx_xunlock(&mqfs->mi_lock);
			goto out;
		}
		heldview = view;
	}
#endif
	sx_xunlock(&mqfs->mi_lock);
	if (vd != NULL)
		goto found;

#ifdef SIX
	if (namespace.mn_managed && pn->mn_type != mqfstype_file &&
	    view == NULL) {
		error = mqfs_view_alloc(&namespace, &admission, &newview);
		if (error != 0)
			goto out;
	}
#endif
	mflags = M_WAITOK;
#ifdef SIX
	if (admission.ma_domain != NULL) {
		error = six_domain_charge_try_acquire(admission.ma_domain,
		    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*newvd),
		    admission.ma_effect.sde_generation, &memory);
		if (error != 0)
			goto out;
		mflags = M_NOWAIT;
	}
#endif
	newvd = uma_zalloc(mvdata_zone, mflags | M_ZERO);
	if (newvd == NULL) {
		error = ENOMEM;
		goto out;
	}
	newvd->mv_memory = memory;
	memory = NULL;

	error = getnewvnode("mqueue", mp, &mqfs_vnodeops, &newvpp);
	if (error)
		goto out;
	vn_lock(newvpp, LK_EXCLUSIVE | LK_RETRY);
	error = insmntque(newvpp, mp);
	if (error != 0)
		goto out;
#ifdef SIX
	error = mqfs_vnode_label_init(newvpp, pn, newvd,
	    curthread->td_ucred, &namespace, &admission);
	if (error != 0) {
		newvpp->v_op = &dead_vnodeops;
		vgone(newvpp);
		vput(newvpp);
		goto out;
	}
#endif

	sx_xlock(&mqfs->mi_lock);
	/*
	 * Check if it has already been allocated
	 * while we were blocked.
	 */
	LIST_FOREACH(vd, &pn->mn_vnodes, mv_link) {
#ifdef SIX
		if (!mqfs_vnode_match(vd, &namespace))
			continue;
#endif
		if (vd->mv_vnode->v_mount == mp) {
			vp = vd->mv_vnode;
			vhold(vp);
			sx_xunlock(&mqfs->mi_lock);

			newvpp->v_op = &dead_vnodeops;
			vgone(newvpp);
			vput(newvpp);
			goto found;
		}
	}

	vd = newvd;
#ifdef SIX
	if (vd->mv_managed) {
		if (mqfs_subject_retired(admission.ma_domain,
		    &namespace.mn_subject)) {
			error = ECANCELED;
			goto discard;
		}
		view = mqfs_view_find(pn, &namespace);
		if (view == NULL) {
			if (newview == NULL) {
				error = ECANCELED;
				goto discard;
			}
			view = newview;
			newview = NULL;
			view->mw_node = pn;
			view->mw_refs = 1;
			LIST_INSERT_HEAD(&pn->mn_views, view, mw_link);
		} else {
			error = mqfs_view_hold(view);
			if (error != 0)
				goto discard;
		}
		/* The node owns this record across vnode reclaim and remount. */
		vd->mv_view = view;
	}
#endif
	newvd = NULL;
	*vpp = newvpp;
	(*vpp)->v_data = vd;
	vd->mv_vnode = *vpp;
	vd->mv_node = pn;
#ifndef SIX
	TASK_INIT(&vd->mv_task, 0, do_recycle, *vpp);
#endif
	LIST_INSERT_HEAD(&pn->mn_vnodes, vd, mv_link);
#ifdef SIX
	if (pn->mn_type == mqfstype_file)
		mqfs_inotify_parent_hint(pn, *vpp);
#endif
	mqnode_addref(pn);
	switch (pn->mn_type) {
	case mqfstype_root:
		(*vpp)->v_vflag = VV_ROOT;
		/* fall through */
	case mqfstype_dir:
	case mqfstype_this:
	case mqfstype_parent:
		(*vpp)->v_type = VDIR;
		break;
	case mqfstype_file:
		(*vpp)->v_type = VREG;
		break;
	case mqfstype_symlink:
		(*vpp)->v_type = VLNK;
		break;
	case mqfstype_none:
		KASSERT(0, ("mqfs_allocf called for null node\n"));
	default:
		panic("%s has unexpected type: %d", pn->mn_name, pn->mn_type);
	}
	sx_xunlock(&mqfs->mi_lock);
	vn_set_state(*vpp, VSTATE_CONSTRUCTED);
	error = 0;
	goto out;
#ifdef SIX
discard:
	sx_xunlock(&mqfs->mi_lock);
	newvpp->v_op = &dead_vnodeops;
	vgone(newvpp);
	vput(newvpp);
	goto out;
#endif
found:
	*vpp = vp;
	error = vget(*vpp, LK_RETRY | LK_EXCLUSIVE);
	vdrop(*vpp);
out:
	if (newvd != NULL)
		mqvdata_free(newvd);
#ifdef SIX
	if (newview != NULL)
		mqfs_view_free(newview);
	if (heldview != NULL) {
		sx_xlock(&mqfs->mi_lock);
		mqfs_view_release(heldview);
		sx_xunlock(&mqfs->mi_lock);
	}
	six_domain_charge_release(memory);
	mqueue_admission_exit(&admission);
#endif
	return (error);
}

/* 
 * Search a directory entry
 */
static int
mqfs_search(struct mqfs_node *pd, const char *name, int len, struct ucred *cred,
    struct mqfs_node **nodep)
{
	struct mqfs_node *pn;
	const void *pr_root;
#ifdef SIX
	struct mqfs_namespace namespace;
	int error;
#endif

	sx_assert(&pd->mn_info->mi_lock, SX_LOCKED);
	*nodep = NULL;
#ifdef SIX
	error = mqfs_namespace_enter(cred, &namespace);
	if (error != 0)
		return (error);
#endif
	pr_root = cred->cr_prison->pr_root;
	LIST_FOREACH(pn, &pd->mn_children, mn_sibling) {
		if (pn->mn_pr_root != NULL && pn->mn_pr_root != pr_root)
			continue;
#ifdef SIX
		if (!mqfs_namespace_match(pn, &namespace))
			continue;
#endif
		/* Only match names within the same prison root directory */
		if (strncmp(pn->mn_name, name, len) == 0 &&
		    pn->mn_name[len] == '\0') {
			*nodep = pn;
			break;
		}
	}
	return (0);
}

/*
 * Look up a file or directory.
 */
static int
mqfs_lookupx(struct vop_cachedlookup_args *ap)
{
	struct componentname *cnp;
	struct vnode *dvp, **vpp;
	struct mqfs_node *pd;
	struct mqfs_node *pn;
	struct mqfs_info *mqfs;
	uint64_t flags;
	int nameiop, error, namelen;
	char *pname;
	struct thread *td;

	td = curthread;
	cnp = ap->a_cnp;
#ifdef SIX
	/* The shared name cache has no security-context key. */
	cnp->cn_flags &= ~MAKEENTRY;
	cnp->cn_flags |= NOCACHE;
#endif
	vpp = ap->a_vpp;
	dvp = ap->a_dvp;
	pname = cnp->cn_nameptr;
	namelen = cnp->cn_namelen;
	flags = cnp->cn_flags;
	nameiop = cnp->cn_nameiop;
	pd = VTON(dvp);
	pn = NULL;
	mqfs = pd->mn_info;
	*vpp = NULLVP;

	if (dvp->v_type != VDIR)
		return (ENOTDIR);

	error = VOP_ACCESS(dvp, VEXEC, cnp->cn_cred, td);
	if (error)
		return (error);

	/* shortcut: check if the name is too long */
	if (cnp->cn_namelen >= MQFS_NAMELEN)
		return (ENOENT);

	/* self */
	if (namelen == 1 && pname[0] == '.') {
		if ((flags & ISLASTCN) && nameiop != LOOKUP)
			return (EINVAL);
		pn = pd;
		*vpp = dvp;
		VREF(dvp);
		return (0);
	}

	/* parent */
	if (cnp->cn_flags & ISDOTDOT) {
		if (dvp->v_vflag & VV_ROOT)
			return (EIO);
		if ((flags & ISLASTCN) && nameiop != LOOKUP)
			return (EINVAL);
		VOP_UNLOCK(dvp);
		KASSERT(pd->mn_parent, ("non-root directory has no parent"));
		pn = pd->mn_parent;
		error = mqfs_allocv(dvp->v_mount, vpp, pn);
		vn_lock(dvp, LK_EXCLUSIVE | LK_RETRY);
		return (error);
	}

	/* named node */
	sx_xlock(&mqfs->mi_lock);
	error = mqfs_search(pd, pname, namelen, cnp->cn_cred, &pn);
	if (pn != NULL)
		mqnode_addref(pn);
	sx_xunlock(&mqfs->mi_lock);
	if (error != 0)
		return (error);

	/* found */
	if (pn != NULL) {
		/* DELETE */
		if (nameiop == DELETE && (flags & ISLASTCN)) {
			error = VOP_ACCESS(dvp, VWRITE, cnp->cn_cred, td);
			if (error) {
				mqnode_release(pn);
				return (error);
			}
			if (*vpp == dvp) {
				VREF(dvp);
				*vpp = dvp;
				mqnode_release(pn);
				return (0);
			}
		}

		/* allocate vnode */
		error = mqfs_allocv(dvp->v_mount, vpp, pn);
		mqnode_release(pn);
		if (error == 0 && cnp->cn_flags & MAKEENTRY)
			cache_enter(dvp, *vpp, cnp);
		return (error);
	}

	/* not found */

	/* will create a new entry in the directory ? */
	if ((nameiop == CREATE || nameiop == RENAME) && (flags & LOCKPARENT)
	    && (flags & ISLASTCN)) {
		error = VOP_ACCESS(dvp, VWRITE, cnp->cn_cred, td);
		if (error)
			return (error);
		return (EJUSTRETURN);
	}
	return (ENOENT);
}

#if 0
struct vop_lookup_args {
	struct vop_generic_args a_gen;
	struct vnode *a_dvp;
	struct vnode **a_vpp;
	struct componentname *a_cnp;
};
#endif

/*
 * vnode lookup operation
 */
static int
mqfs_lookup(struct vop_cachedlookup_args *ap)
{
	int rc;

	rc = mqfs_lookupx(ap);
	return (rc);
}

#ifdef SIX
static int
mqfs_lookup_private(struct vop_lookup_args *ap)
{
	struct componentname *cnp = ap->a_cnp;
	struct vnode *dvp = ap->a_dvp;
	struct mqueue_admission admission;
	int error;

	*ap->a_vpp = NULL;
	if (dvp->v_type != VDIR)
		return (ENOTDIR);
	if ((cnp->cn_flags & ISLASTCN) != 0 &&
	    (dvp->v_mount->mnt_flag & MNT_RDONLY) != 0 &&
	    (cnp->cn_nameiop == DELETE || cnp->cn_nameiop == RENAME))
		return (EROFS);
	error = mqueue_admission_enter(curthread, cnp->cn_cred, &admission);
	if (error == 0)
		error = vn_dir_check_exec(dvp, cnp);
	if (error == 0)
		error = VOP_CACHEDLOOKUP(dvp, ap->a_vpp, cnp);
	mqueue_admission_exit(&admission);
	return (error);
}
#endif

#if 0
struct vop_create_args {
	struct vnode *a_dvp;
	struct vnode **a_vpp;
	struct componentname *a_cnp;
	struct vattr *a_vap;
};
#endif

/*
 * vnode creation operation
 */
static int
mqfs_create(struct vop_create_args *ap)
{
	struct mqfs_info *mqfs = VFSTOMQFS(ap->a_dvp->v_mount);
	struct componentname *cnp = ap->a_cnp;
	struct mqfs_node *pd;
	struct mqfs_node *pn;
	struct mqueue *mq;
	struct six_domain_charge *queue_memory = NULL, *node_memory = NULL;
	int error, mflags;
#ifdef SIX
	struct mqueue_admission admission;
	struct mqfs_node *existing;
#endif

	pd = VTON(ap->a_dvp);
	if (pd->mn_type != mqfstype_root && pd->mn_type != mqfstype_dir)
		return (ENOTDIR);
	mq = NULL;
	mflags = M_WAITOK;
#ifdef SIX
	error = mqueue_admission_enter(curthread, cnp->cn_cred, &admission);
	if (error != 0)
		goto out;
	if (admission.ma_domain != NULL) {
		error = six_domain_charge_try_acquire(admission.ma_domain,
		    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*mq),
		    admission.ma_effect.sde_generation, &queue_memory);
		if (error == 0)
			error = six_domain_charge_try_acquire(admission.ma_domain,
			    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*pn),
			    admission.ma_effect.sde_generation, &node_memory);
		if (error != 0)
			goto out;
		mflags = M_NOWAIT;
	}
#endif
	mq = mqueue_alloc(NULL, mflags, queue_memory);
	if (mq == NULL) {
		error = EAGAIN;
		goto out;
	}
	queue_memory = NULL;
#ifdef SIX
	error = mqueue_resource_init(mq, cnp->cn_cred, &admission);
	if (error != 0)
		goto out;
#endif
	sx_xlock(&mqfs->mi_lock);
#ifdef SIX
	error = mqfs_search(pd, cnp->cn_nameptr, cnp->cn_namelen,
	    cnp->cn_cred, &existing);
	if (error != 0 || existing != NULL) {
		sx_xunlock(&mqfs->mi_lock);
		if (error == 0)
			error = EEXIST;
		goto out;
	}
#endif
	pn = mqfs_create_file(pd, cnp->cn_nameptr, cnp->cn_namelen,
	    cnp->cn_cred, ap->a_vap->va_mode, mflags, node_memory);
	if (pn == NULL) {
		sx_xunlock(&mqfs->mi_lock);
		error = ENOSPC;
	} else {
		node_memory = NULL;
		pn->mn_data = mq;
#ifdef SIX
		mq->mq_node = pn;
		LIST_INSERT_HEAD(&mqfs->mi_queues, pn, mn_queue_link);
		pn->mn_queue_registered = true;
		mqfs_namespace_changed(pn, IN_CREATE);
#endif
		mq = NULL;
		mqnode_addref(pn);
		sx_xunlock(&mqfs->mi_lock);
		error = mqfs_allocv(ap->a_dvp->v_mount, ap->a_vpp, pn);
		sx_xlock(&mqfs->mi_lock);
		if (error != 0 && !pn->mn_deleted)
			(void)do_unlink(pn, cnp->cn_cred);
		mqnode_release(pn);
		sx_xunlock(&mqfs->mi_lock);
	}
out:
	if (mq != NULL)
		mqueue_free(mq);
#ifdef SIX
	six_domain_charge_release(queue_memory);
	six_domain_charge_release(node_memory);
	mqueue_admission_exit(&admission);
#endif
	return (error);
}

/*
 * Remove an entry
 */
static int
do_unlink(struct mqfs_node *pn, struct ucred *ucred)
{
	int error = 0;

	sx_assert(&pn->mn_info->mi_lock, SX_LOCKED);

	if (ucred->cr_uid != pn->mn_uid &&
	    (error = priv_check_cred(ucred, PRIV_MQ_ADMIN)) != 0)
		error = EACCES;
	else if (!pn->mn_deleted)
		mqfs_unlink_node(pn);
	else
		error = ENOENT;
	return (error);
}

static void
mqfs_unlink_node(struct mqfs_node *pn)
{
	struct mqfs_node *parent;
	struct mqfs_vdata *vd;

	sx_assert(&pn->mn_info->mi_lock, SX_XLOCKED);
	KASSERT(!pn->mn_deleted && pn->mn_parent != NULL,
	    ("unlinking detached MQ namespace entry"));
	parent = pn->mn_parent;
#ifdef SIX
	mqfs_namespace_changed(pn, IN_DELETE);
	mqfs_node_inotify(pn, IN_ATTRIB);
	mqfs_node_inotify(pn, IN_DELETE_SELF);
#endif
	pn->mn_parent = NULL;
	pn->mn_deleted = 1;
	LIST_REMOVE(pn, mn_sibling);
	LIST_FOREACH(vd, &pn->mn_vnodes, mv_link) {
#ifdef SIX
		mqfs_vnode_notify(vd, NOTE_DELETE);
#endif
		cache_purge(vd->mv_vnode);
#ifndef SIX
		vhold(vd->mv_vnode);
		taskqueue_enqueue(taskqueue_thread, &vd->mv_task);
#endif
	}
	mqnode_release(pn);
	mqnode_release(parent);
}

#if 0
struct vop_remove_args {
	struct vnode *a_dvp;
	struct vnode *a_vp;
	struct componentname *a_cnp;
};
#endif

/*
 * vnode removal operation
 */
static int
mqfs_remove(struct vop_remove_args *ap)
{
	struct mqfs_info *mqfs = VFSTOMQFS(ap->a_dvp->v_mount);
	struct mqfs_node *pn;
	int error;
#ifdef SIX
	struct mqueue_admission admission;
#endif

	if (ap->a_vp->v_type == VDIR)
                return (EPERM);
	pn = VTON(ap->a_vp);
	sx_xlock(&mqfs->mi_lock);
	error = 0;
#ifdef SIX
	error = mqueue_operation_enter(curthread, ap->a_cnp->cn_cred,
	    pn->mn_data, MAC_SIX_RESOURCE_MUTATE, &admission);
#endif
	if (error == 0)
		error = do_unlink(pn, ap->a_cnp->cn_cred);
	sx_xunlock(&mqfs->mi_lock);
#ifdef SIX
	mqueue_admission_exit(&admission);
#endif
	return (error);
}

#if 0
struct vop_inactive_args {
	struct vnode *a_vp;
	struct thread *a_td;
};
#endif

static int
mqfs_inactive(struct vop_inactive_args *ap)
{
	struct mqfs_node *pn = VTON(ap->a_vp);
#ifdef SIX
	struct mqfs_vdata *vd = ap->a_vp->v_data;
	bool recycle;

	sx_xlock(&pn->mn_info->mi_lock);
	recycle = pn->mn_deleted ||
	    (vd->mv_view != NULL && vd->mv_view->mw_retired);
	sx_xunlock(&pn->mn_info->mi_lock);
	if (recycle)
#else
	if (pn->mn_deleted)
#endif
		vrecycle(ap->a_vp);
	return (0);
}

#if 0
struct vop_reclaim_args {
	struct vop_generic_args a_gen;
	struct vnode *a_vp;
};
#endif

static int
mqfs_reclaim(struct vop_reclaim_args *ap)
{
	struct mqfs_info *mqfs = VFSTOMQFS(ap->a_vp->v_mount);
	struct vnode *vp = ap->a_vp;
	struct mqfs_node *pn;
	struct mqfs_vdata *vd;

	vd = vp->v_data;
	pn = vd->mv_node;
	sx_xlock(&mqfs->mi_lock);
	vp->v_data = NULL;
	LIST_REMOVE(vd, mv_link);
#ifdef SIX
	if (vd->mv_event_queued) {
		LIST_REMOVE(vd, mv_event_link);
		vd->mv_events = 0;
		vd->mv_event_queued = false;
		vdrop(vp);
	}
	if (vd->mv_view != NULL)
		mqfs_view_release(vd->mv_view);
#endif
	mqnode_release(pn);
	sx_xunlock(&mqfs->mi_lock);
	mqvdata_free(vd);
	return (0);
}

#if 0
struct vop_open_args {
	struct vop_generic_args a_gen;
	struct vnode *a_vp;
	int a_mode;
	struct ucred *a_cred;
	struct thread *a_td;
	struct file *a_fp;
};
#endif

static int
mqfs_open(struct vop_open_args *ap)
{
#ifdef SIX
	struct mqueue_admission admission;
	struct mqfs_node *node = VTON(ap->a_vp);
	int error;

	if (node->mn_type == mqfstype_file)
		error = mqueue_operation_enter(ap->a_td, ap->a_cred,
		    node->mn_data, MAC_SIX_RESOURCE_STAT |
		    ((ap->a_mode & FWRITE) != 0 ? MAC_SIX_RESOURCE_MUTATE : 0),
		    &admission);
	else
		error = mqueue_admission_enter(ap->a_td, ap->a_cred, &admission);
	mqueue_admission_exit(&admission);
	return (error);
#else
	return (0);
#endif
}

#if 0
struct vop_close_args {
	struct vop_generic_args a_gen;
	struct vnode *a_vp;
	int a_fflag;
	struct ucred *a_cred;
	struct thread *a_td;
};
#endif

static int
mqfs_close(struct vop_close_args *ap)
{
	return (0);
}

#if 0
struct vop_access_args {
	struct vop_generic_args a_gen;
	struct vnode *a_vp;
	accmode_t a_accmode;
	struct ucred *a_cred;
	struct thread *a_td;
};
#endif

/*
 * Verify permissions
 */
static int
mqfs_access(struct vop_access_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct vattr vattr;
	int error;

	error = VOP_GETATTR(vp, &vattr, ap->a_cred);
	if (error)
		return (error);
	error = vaccess(vp->v_type, vattr.va_mode, vattr.va_uid, vattr.va_gid,
	    ap->a_accmode, ap->a_cred);
	return (error);
}

#if 0
struct vop_getattr_args {
	struct vop_generic_args a_gen;
	struct vnode *a_vp;
	struct vattr *a_vap;
	struct ucred *a_cred;
};
#endif

/*
 * Get file attributes
 */
static int
mqfs_getattr(struct vop_getattr_args *ap)
{
	struct vnode *vp = ap->a_vp;
	struct mqfs_node *pn = VTON(vp);
	struct vattr *vap = ap->a_vap;
	int error = 0;
	bool locked;
#ifdef SIX
	struct mqueue_admission admission;

	if (pn->mn_type == mqfstype_file)
		error = mqueue_operation_enter(curthread, ap->a_cred,
		    pn->mn_data, MAC_SIX_RESOURCE_STAT, &admission);
	else
		error = mqueue_admission_enter(curthread, ap->a_cred, &admission);
	if (error != 0) {
		mqueue_admission_exit(&admission);
		return (error);
	}
#endif

	locked = sx_xlocked(&pn->mn_info->mi_lock);
	if (!locked)
		sx_xlock(&pn->mn_info->mi_lock);

	vap->va_type = vp->v_type;
	vap->va_mode = pn->mn_mode;
	vap->va_nlink = 1;
#ifdef SIX
	if (pn->mn_deleted)
		vap->va_nlink = 0;
#endif
	vap->va_uid = pn->mn_uid;
	vap->va_gid = pn->mn_gid;
	vap->va_fsid = vp->v_mount->mnt_stat.f_fsid.val[0];
	vap->va_fileid = pn->mn_fileno;
	vap->va_size = 0;
	vap->va_blocksize = PAGE_SIZE;
	vap->va_bytes = vap->va_size = 0;
	vap->va_atime = pn->mn_atime;
	vap->va_mtime = pn->mn_mtime;
	vap->va_ctime = pn->mn_ctime;
	vap->va_birthtime = pn->mn_birth;
#ifdef SIX
	if (((struct mqfs_vdata *)vp->v_data)->mv_managed) {
		struct mqfs_vdata *vd = vp->v_data;

		vap->va_atime = vd->mv_view->mw_atime;
		vap->va_mtime = vd->mv_view->mw_mtime;
		vap->va_ctime = vd->mv_view->mw_ctime;
		vap->va_birthtime = vd->mv_view->mw_birth;
	}
#endif
	vap->va_gen = 0;
	vap->va_flags = 0;
	vap->va_rdev = NODEV;
	vap->va_bytes = 0;
	vap->va_filerev = 0;
	if (!locked)
		sx_xunlock(&pn->mn_info->mi_lock);
#ifdef SIX
	mqueue_admission_exit(&admission);
#endif
	return (error);
}

#if 0
struct vop_setattr_args {
	struct vop_generic_args a_gen;
	struct vnode *a_vp;
	struct vattr *a_vap;
	struct ucred *a_cred;
};
#endif
/*
 * Set attributes
 */
static int
mqfs_setattr(struct vop_setattr_args *ap)
{
	struct mqfs_node *pn;
	struct vattr *vap;
	struct vnode *vp;
	struct thread *td;
	int c, error;
	uid_t uid;
	gid_t gid;
#ifdef SIX
	struct mqueue_admission admission;
#endif

	td = curthread;
	vap = ap->a_vap;
	vp = ap->a_vp;
	if (vap->va_type != VNON ||
	    vap->va_nlink != VNOVAL ||
	    vap->va_fsid != VNOVAL ||
	    vap->va_fileid != VNOVAL ||
	    vap->va_blocksize != VNOVAL ||
	    (vap->va_flags != VNOVAL && vap->va_flags != 0) ||
	    vap->va_rdev != VNOVAL ||
	    (int)vap->va_bytes != VNOVAL ||
	    vap->va_gen != VNOVAL) {
		return (EINVAL);
	}

	pn = VTON(vp);
#ifdef SIX
	/* Namespace directories are shared storage, not caller-owned state. */
	if (pn->mn_type != mqfstype_file && mac_six_cred_managed(ap->a_cred))
		return (EACCES);
	if (pn->mn_type == mqfstype_file)
		error = mqueue_operation_enter(td, ap->a_cred, pn->mn_data,
		    MAC_SIX_RESOURCE_MUTATE, &admission);
	else
		error = mqueue_admission_enter(td, ap->a_cred, &admission);
	if (error != 0) {
		mqueue_admission_exit(&admission);
		return (error);
	}
#endif
	sx_xlock(&pn->mn_info->mi_lock);

	error = c = 0;
	if (vap->va_uid == (uid_t)VNOVAL)
		uid = pn->mn_uid;
	else
		uid = vap->va_uid;
	if (vap->va_gid == (gid_t)VNOVAL)
		gid = pn->mn_gid;
	else
		gid = vap->va_gid;

	if (uid != pn->mn_uid || gid != pn->mn_gid) {
		/*
		 * To modify the ownership of a file, must possess VADMIN
		 * for that file.
		 */
		if ((error = VOP_ACCESS(vp, VADMIN, ap->a_cred, td)))
			goto out;

		/*
		 * XXXRW: Why is there a privilege check here: shouldn't the
		 * check in VOP_ACCESS() be enough?  Also, are the group bits
		 * below definitely right?
		 */
		if ((ap->a_cred->cr_uid != pn->mn_uid || uid != pn->mn_uid ||
		    (gid != pn->mn_gid && !groupmember(gid, ap->a_cred))) &&
		    (error = priv_check(td, PRIV_MQ_ADMIN)) != 0)
			goto out;
		pn->mn_uid = uid;
		pn->mn_gid = gid;
		c = 1;
	}

	if (vap->va_mode != (mode_t)VNOVAL) {
		if (ap->a_cred->cr_uid != pn->mn_uid &&
		    (error = priv_check(td, PRIV_MQ_ADMIN)))
			goto out;
		pn->mn_mode = vap->va_mode;
		c = 1;
	}

	if (vap->va_atime.tv_sec != VNOVAL || vap->va_mtime.tv_sec != VNOVAL) {
		/* See the comment in ufs_vnops::ufs_setattr(). */
		if ((error = VOP_ACCESS(vp, VADMIN, ap->a_cred, td)) &&
		    ((vap->va_vaflags & VA_UTIMES_NULL) == 0 ||
		    (error = VOP_ACCESS(vp, VWRITE, ap->a_cred, td))))
			goto out;
		if (vap->va_atime.tv_sec != VNOVAL) {
			pn->mn_atime = vap->va_atime;
		}
		if (vap->va_mtime.tv_sec != VNOVAL) {
			pn->mn_mtime = vap->va_mtime;
		}
		c = 1;
	}
	if (c) {
		vfs_timestamp(&pn->mn_ctime);
	}
out:
#ifdef SIX
	if (c) {
		mqfs_node_notify(pn, NOTE_ATTRIB);
		mqfs_node_inotify(pn, IN_ATTRIB);
		if (pn->mn_type == mqfstype_file)
			mqfs_parent_inotify(pn, IN_ATTRIB);
	}
#endif
	sx_xunlock(&pn->mn_info->mi_lock);
#ifdef SIX
	mqueue_admission_exit(&admission);
#endif
	return (error);
}

#if 0
struct vop_read_args {
	struct vop_generic_args a_gen;
	struct vnode *a_vp;
	struct uio *a_uio;
	int a_ioflag;
	struct ucred *a_cred;
};
#endif

/*
 * Read from a file
 */
static int
mqfs_read(struct vop_read_args *ap)
{
	char buf[80];
	struct vnode *vp = ap->a_vp;
	struct uio *uio = ap->a_uio;
	struct mqueue *mq;
	int len, error;
#ifdef SIX
	struct mqueue_admission admission;
#endif

	if (vp->v_type != VREG)
		return (EINVAL);

	mq = VTOMQ(vp);
#ifdef SIX
	error = mqueue_operation_enter(curthread, ap->a_cred, mq,
	    MAC_SIX_RESOURCE_STAT, &admission);
	if (error != 0) {
		mqueue_admission_exit(&admission);
		return (error);
	}
#endif
	mtx_lock(&mq->mq_mutex);
	snprintf(buf, sizeof(buf),
	    "QSIZE:%-10ld MAXMSG:%-10ld CURMSG:%-10ld MSGSIZE:%-10ld\n",
	    mq->mq_totalbytes,
	    mq->mq_maxmsg,
	    mq->mq_curmsgs,
	    mq->mq_msgsize);
	mtx_unlock(&mq->mq_mutex);
	buf[sizeof(buf)-1] = '\0';
	len = strlen(buf);
	error = uiomove_frombuf(buf, len, uio);
#ifdef SIX
	mqueue_admission_exit(&admission);
#endif
	return (error);
}

#if 0
struct vop_readdir_args {
	struct vop_generic_args a_gen;
	struct vnode *a_vp;
	struct uio *a_uio;
	struct ucred *a_cred;
	int *a_eofflag;
	int *a_ncookies;
	uint64_t **a_cookies;
};
#endif

/*
 * Return directory entries.
 */
static int
mqfs_readdir(struct vop_readdir_args *ap)
{
	struct vnode *vp;
	struct mqfs_info *mi;
	struct mqfs_node *pd;
	struct mqfs_node *pn;
	struct dirent entry;
	struct uio *uio;
	const void *pr_root;
	int *tmp_ncookies = NULL;
	off_t offset;
	int error, i;
#ifdef SIX
	struct mqueue_admission admission;
	struct mqfs_namespace namespace;
	struct six_resource_guard guard = { 0 };
#endif

	vp = ap->a_vp;
	mi = VFSTOMQFS(vp->v_mount);
	pd = VTON(vp);
	uio = ap->a_uio;

	if (vp->v_type != VDIR)
		return (ENOTDIR);

	if (uio->uio_offset < 0)
		return (EINVAL);
#ifdef SIX
	error = mqueue_admission_enter(curthread, ap->a_cred, &admission);
	if (error == 0)
		error = mqfs_namespace_enter(ap->a_cred, &namespace);
	if (error != 0) {
		mqueue_admission_exit(&admission);
		return (error);
	}
#endif

	if (ap->a_ncookies != NULL) {
		tmp_ncookies = ap->a_ncookies;
		*ap->a_ncookies = 0;
		ap->a_ncookies = NULL;
        }

	error = 0;
	offset = 0;

	pr_root = ap->a_cred->cr_prison->pr_root;
	sx_xlock(&mi->mi_lock);
#ifdef SIX
	if (((struct mqfs_vdata *)vp->v_data)->mv_managed)
		vfs_timestamp(&((struct mqfs_vdata *)vp->v_data)->mv_view->mw_atime);
#endif

	LIST_FOREACH(pn, &pd->mn_children, mn_sibling) {
#ifdef SIX
		six_resource_guard_exit(&guard);
#endif
		entry.d_reclen = sizeof(entry);

		/*
		 * Only show names within the same prison root directory
		 * (or not associated with a prison, e.g. "." and "..").
		 */
		if (pn->mn_pr_root != NULL && pn->mn_pr_root != pr_root)
			continue;
#ifdef SIX
		if (!mqfs_namespace_match(pn, &namespace))
			continue;
		if (pn->mn_type == mqfstype_file) {
			error = mqueue_resource_enter(pn->mn_data, ap->a_cred,
			    MAC_SIX_RESOURCE_STAT, &guard);
			if (error == EACCES || error == ENOTCAPABLE ||
			    error == ECANCELED || error == ESTALE || error == EAUTH) {
				error = 0;
				continue;
			}
			if (error != 0)
				break;
		}
#endif
		if (!pn->mn_fileno)
			mqfs_fileno_alloc(mi, pn);
		entry.d_fileno = pn->mn_fileno;
		entry.d_off = offset + entry.d_reclen;
		for (i = 0; i < MQFS_NAMELEN - 1 && pn->mn_name[i] != '\0'; ++i)
			entry.d_name[i] = pn->mn_name[i];
		entry.d_namlen = i;
		switch (pn->mn_type) {
		case mqfstype_root:
		case mqfstype_dir:
		case mqfstype_this:
		case mqfstype_parent:
			entry.d_type = DT_DIR;
			break;
		case mqfstype_file:
			entry.d_type = DT_REG;
			break;
		case mqfstype_symlink:
			entry.d_type = DT_LNK;
			break;
		default:
			panic("%s has unexpected node type: %d", pn->mn_name,
				pn->mn_type);
		}
		dirent_terminate(&entry);
		if (entry.d_reclen > uio->uio_resid)
                        break;
		if (offset >= uio->uio_offset) {
			error = vfs_read_dirent(ap, &entry, offset);
                        if (error)
                                break;
                }
                offset += entry.d_reclen;
	}
	sx_xunlock(&mi->mi_lock);
#ifdef SIX
	six_resource_guard_exit(&guard);
	mqueue_admission_exit(&admission);
#endif

	uio->uio_offset = offset;

	if (tmp_ncookies != NULL)
		ap->a_ncookies = tmp_ncookies;

	return (error);
}

#ifdef SIX
/* Success returns a held, locked vnode and active publication admission. */
static int
mqfs_watch_prepare(struct vnode *vp, struct proc *p, struct ucred *cred,
    const struct mqueue_admission *source, struct mqfs_watch **watchp)
{
	struct mqueue_admission admission = { 0 };
	struct six_domain_charge *memory = NULL;
	struct mqfs_watch *watch;
	struct mqfs_vdata *vd;
	struct six_resource_tag *tag;
	int error, mflags;

	*watchp = NULL;
	vn_lock(vp, LK_EXCLUSIVE | LK_RETRY);
	if (vp->v_type == VBAD || vp->v_data == NULL) {
		error = ENOENT;
		goto out;
	}
	error = mqueue_admission_enter_proc(p, cred, &admission);
	if (error != 0)
		goto out;
	vd = vp->v_data;
	if (source != NULL) {
		if (vd->mv_node->mn_type == mqfstype_file) {
			if (source->ma_tag !=
			    ((struct mqueue *)vd->mv_node->mn_data)->mq_tag)
				error = ESTALE;
		} else if (source->ma_tag != NULL) {
			tag = NULL;
			error = mac_six_vnode_resource_hold(vp, SIX_RESOURCE_FILE,
			    &tag);
			if (error == 0 && tag != source->ma_tag)
				error = ESTALE;
			six_resource_tag_drop(tag);
		} else if (vd->mv_managed)
			error = EACCES;
		if (error == 0)
			error = mqueue_admission_copy_bind(&admission, source, cred);
	} else if (vd->mv_node->mn_type == mqfstype_file) {
		error = mqueue_admission_bind(&admission, vd->mv_node->mn_data,
		    cred, MAC_SIX_RESOURCE_POLL);
	} else if (mac_six_cred_managed(cred)) {
		error = mac_six_vnode_resource_hold(vp, SIX_RESOURCE_FILE,
		    &admission.ma_tag);
		if (error == 0) {
			admission.ma_cred = crhold(cred);
			admission.ma_rights = SIX_RIGHT_FILE_STAT;
			error = six_resource_guard_lookup(admission.ma_tag, cred,
			    admission.ma_rights, &admission.ma_resource);
			if (error == 0) {
				admission.ma_grant = admission.ma_resource.srg_grant;
				six_resource_grant_hold(admission.ma_grant);
			}
		}
	} else if (vd->mv_managed) {
		error = EACCES;
	}
	if (error != 0)
		goto out;
	mflags = M_WAITOK;
	if (admission.ma_domain != NULL) {
		error = six_domain_charge_try_acquire(admission.ma_domain,
		    SIX_DOMAIN_CHARGE_MEMORY, malloc_size(sizeof(*watch)),
		    admission.ma_generation, &memory);
		if (error != 0)
			goto out;
		mflags = M_NOWAIT;
	}
	watch = malloc(sizeof(*watch), M_MQUEUEDATA, mflags | M_ZERO);
	if (watch == NULL) {
		error = ENOMEM;
		goto out;
	}
	watch->mw_vnode = vp;
	watch->mw_admission = admission;
	watch->mw_memory = memory;
	vhold(vp);
	*watchp = watch;
	return (0);
out:
	VOP_UNLOCK(vp);
	mqueue_admission_exit(&admission);
	six_domain_charge_release(memory);
	return (error);
}

static void
mqfs_watch_free(struct mqfs_watch *watch)
{
	struct six_domain_charge *memory = watch->mw_memory;
	struct vnode *vp = watch->mw_vnode;

	mqueue_admission_exit(&watch->mw_admission);
	free(watch, M_MQUEUEDATA);
	six_domain_charge_release(memory);
	vdrop(vp);
}

static void
filt_mqfsdetach(struct knote *kn)
{

	if (kn->kn_knlist != NULL)
		knlist_remove(kn->kn_knlist, kn, 0);
	if (kn->kn_hook != NULL) {
		mqfs_watch_free(kn->kn_hook);
		kn->kn_hook = NULL;
	}
}

static int
filt_mqfscopy(struct knote *kn, struct proc *p)
{
	struct mqfs_watch *old = kn->kn_hook, *watch;
	struct ucred *cred;
	int error;

	/* The copied hook borrows the parent record until this callback returns. */
	kn->kn_hook = NULL;
	PROC_LOCK(p);
	cred = crhold(p->p_ucred);
	PROC_UNLOCK(p);
	error = mqfs_watch_prepare(old->mw_vnode, p, cred, &old->mw_admission,
	    &watch);
	crfree(cred);
	if (error != 0)
		return (error);
	mqueue_admission_pause(&watch->mw_admission);
	VOP_UNLOCK(watch->mw_vnode);
	kn->kn_hook = watch;
	return (0);
}

static int
filt_mqfsenter(struct knote *kn, struct thread *td,
    struct six_event_delivery *delivery)
{
	struct mqfs_watch *watch = kn->kn_hook;

	if (watch == NULL)
		return (EAUTH);
	return (mqueue_binding_enter(&watch->mw_admission, td->td_ucred,
	    &delivery->sed_resource));
}

static bool
filt_mqfsretired(const struct knote *kn)
{
	const struct mqfs_watch *watch = kn->kn_hook;

	return (watch == NULL ||
	    mqueue_admission_retired(&watch->mw_admission));
}

static int
filt_mqfsevent(struct knote *kn, long hint)
{
	struct mqfs_watch *watch = kn->kn_hook;
	struct vnode *vp = watch->mw_vnode;
	int error, ready;

	ASSERT_VOP_LOCKED(vp, "filt_mqfsevent");
	error = mqueue_admission_resume(&watch->mw_admission);
	if (error != 0) {
		mqueue_admission_pause(&watch->mw_admission);
		if (error == EAGAIN || error == EOVERFLOW)
			return (0);
		kn->kn_flags |= EV_EOF | EV_ONESHOT;
		kn->kn_fflags = error;
		kn->kn_data = 0;
		return (1);
	}
	VI_LOCK(vp);
	if (kn->kn_filter == EVFILT_VNODE && (kn->kn_sfflags & hint) != 0)
		kn->kn_fflags |= hint;
	if (hint == NOTE_REVOKE || (hint == 0 && vp->v_type == VBAD)) {
		kn->kn_flags |= EV_EOF;
		if (kn->kn_filter != EVFILT_VNODE)
			kn->kn_flags |= EV_ONESHOT;
		ready = 1;
	} else if (kn->kn_filter == EVFILT_VNODE) {
		ready = kn->kn_fflags != 0;
	} else if (kn->kn_filter == EVFILT_READ) {
		/* Queue filesystem metadata retains its native zero-size contract. */
		kn->kn_data = -kn->kn_fp->f_offset;
		ready = (kn->kn_sfflags & NOTE_FILE_POLL) != 0 || kn->kn_data != 0;
	} else {
		kn->kn_data = 0;
		ready = 1;
	}
	VI_UNLOCK(vp);
	mqueue_admission_pause(&watch->mw_admission);
	return (ready);
}

static const struct filterops mqfs_filtops = {
	.f_isfd = 1,
	.f_detach = filt_mqfsdetach,
	.f_event = filt_mqfsevent,
	.f_copy = filt_mqfscopy,
	.f_six_enter = filt_mqfsenter,
	.f_six_retired = filt_mqfsretired,
	.f_six_dump_enter = filt_mqfsenter,
};

static int
mqfs_kqfilter(struct vop_kqfilter_args *ap)
{
	struct mqfs_watch *watch;
	struct vnode *vp = ap->a_vp;
	struct knote *kn = ap->a_kn;
	int error;

	if (kn->kn_filter != EVFILT_READ && kn->kn_filter != EVFILT_WRITE &&
	    kn->kn_filter != EVFILT_VNODE)
		return (EINVAL);
	error = mqfs_watch_prepare(vp, curthread->td_proc, curthread->td_ucred,
	    NULL, &watch);
	if (error != 0)
		return (error);
	error = v_addpollinfo(vp, curthread);
	if (error != 0) {
		VOP_UNLOCK(vp);
		mqfs_watch_free(watch);
		return (error);
	}
	kn->kn_fop = &mqfs_filtops;
	kn->kn_hook = watch;
	knlist_add(&vp->v_pollinfo->vpi_selinfo.si_note, kn, 1);
	mqueue_admission_pause(&watch->mw_admission);
	VOP_UNLOCK(vp);
	return (0);
}
#endif

#ifdef notyet

#if 0
struct vop_mkdir_args {
	struct vnode *a_dvp;
	struvt vnode **a_vpp;
	struvt componentname *a_cnp;
	struct vattr *a_vap;
};
#endif

/*
 * Create a directory.
 */
static int
mqfs_mkdir(struct vop_mkdir_args *ap)
{
	struct mqfs_info *mqfs = VFSTOMQFS(ap->a_dvp->v_mount);
	struct componentname *cnp = ap->a_cnp;
	struct mqfs_node *pd = VTON(ap->a_dvp);
	struct mqfs_node *pn;
	int error;

	if (pd->mn_type != mqfstype_root && pd->mn_type != mqfstype_dir)
		return (ENOTDIR);
	sx_xlock(&mqfs->mi_lock);
	pn = mqfs_create_dir(pd, cnp->cn_nameptr, cnp->cn_namelen,
		ap->a_vap->cn_cred, ap->a_vap->va_mode);
	if (pn != NULL)
		mqnode_addref(pn);
	sx_xunlock(&mqfs->mi_lock);
	if (pn == NULL) {
		error = ENOSPC;
	} else {
		error = mqfs_allocv(ap->a_dvp->v_mount, ap->a_vpp, pn);
		mqnode_release(pn);
	}
	return (error);
}

#if 0
struct vop_rmdir_args {
	struct vnode *a_dvp;
	struct vnode *a_vp;
	struct componentname *a_cnp;
};
#endif

/*
 * Remove a directory.
 */
static int
mqfs_rmdir(struct vop_rmdir_args *ap)
{
	struct mqfs_info *mqfs = VFSTOMQFS(ap->a_dvp->v_mount);
	struct mqfs_node *pn = VTON(ap->a_vp);
	struct mqfs_node *pt;

	if (pn->mn_type != mqfstype_dir)
		return (ENOTDIR);

	sx_xlock(&mqfs->mi_lock);
	if (pn->mn_deleted) {
		sx_xunlock(&mqfs->mi_lock);
		return (ENOENT);
	}

	pt = LIST_FIRST(&pn->mn_children);
	pt = LIST_NEXT(pt, mn_sibling);
	pt = LIST_NEXT(pt, mn_sibling);
	if (pt != NULL) {
		sx_xunlock(&mqfs->mi_lock);
		return (ENOTEMPTY);
	}
	pt = pn->mn_parent;
	pn->mn_parent = NULL;
	pn->mn_deleted = 1;
	LIST_REMOVE(pn, mn_sibling);
	mqnode_release(pn);
	mqnode_release(pt);
	sx_xunlock(&mqfs->mi_lock);
	cache_purge(ap->a_vp);
	return (0);
}

#endif /* notyet */

/*
 * See if this prison root is obsolete, and clean up associated queues if it is.
 */
static int
mqfs_prison_remove(void *obj, void *data __unused)
{
	const struct prison *pr = obj;
	struct prison *tpr;
	struct mqfs_node *pn, *tpn;
	struct vnode *pr_root;

	pr_root = pr->pr_root;
	if (pr->pr_parent->pr_root == pr_root)
		return (0);
	TAILQ_FOREACH(tpr, &allprison, pr_list) {
		if (tpr != pr && tpr->pr_root == pr_root)
			return (0);
	}
	/*
	 * No jails are rooted in this directory anymore,
	 * so no queues should be either.
	 */
	sx_xlock(&mqfs_data.mi_lock);
	LIST_FOREACH_SAFE(pn, &mqfs_data.mi_root->mn_children,
	    mn_sibling, tpn) {
		if (pn->mn_pr_root == pr_root)
			(void)do_unlink(pn, curthread->td_ucred);
	}
	sx_xunlock(&mqfs_data.mi_lock);
	return (0);
}

/*
 * Allocate a message queue
 */
static struct mqueue *
mqueue_alloc(const struct mq_attr *attr, int mflags,
    struct six_domain_charge *memory)
{
	struct mqueue *mq;
	u_int count;

	count = atomic_fetchadd_int(&curmq, 1);
	if (maxmq <= 0 || count >= (u_int)maxmq) {
		atomic_subtract_int(&curmq, 1);
		return (NULL);
	}
	mq = uma_zalloc(mqueue_zone, mflags | M_ZERO);
	if (mq == NULL) {
		atomic_subtract_int(&curmq, 1);
		return (NULL);
	}
	mq->mq_memory = memory;
	TAILQ_INIT(&mq->mq_msgq);
	if (attr != NULL) {
		mq->mq_maxmsg = attr->mq_maxmsg;
		mq->mq_msgsize = attr->mq_msgsize;
	} else {
		mq->mq_maxmsg = default_maxmsg;
		mq->mq_msgsize = default_msgsize;
	}
	mtx_init(&mq->mq_mutex, "mqueue lock", NULL, MTX_DEF);
	knlist_init_mtx(&mq->mq_rsel.si_note, &mq->mq_mutex);
	knlist_init_mtx(&mq->mq_wsel.si_note, &mq->mq_mutex);
	return (mq);
}

/*
 * Destroy a message queue
 */
static void
mqueue_free(struct mqueue *mq)
{
	struct mqueue_msg *msg;
#ifdef SIX
	struct six_domain_charge *memory = mq->mq_memory;
#endif

	while ((msg = TAILQ_FIRST(&mq->mq_msgq)) != NULL) {
		TAILQ_REMOVE(&mq->mq_msgq, msg, msg_link);
		mqueue_freemsg(msg);
	}

	mtx_destroy(&mq->mq_mutex);
	seldrain(&mq->mq_rsel);
	seldrain(&mq->mq_wsel);
	knlist_destroy(&mq->mq_rsel.si_note);
	knlist_destroy(&mq->mq_wsel.si_note);
#ifdef SIX
	six_resource_grant_drop(mq->mq_root);
	six_resource_tag_drop(mq->mq_tag);
#endif
	uma_zfree(mqueue_zone, mq);
	atomic_add_int(&curmq, -1);
#ifdef SIX
	six_domain_charge_release(memory);
#endif
}

/*
 * Load a message from user space
 */
static int
mqueue_loadmsg(const char *msg_ptr, size_t msg_size, int msg_prio,
    struct mqueue_msg **msgp)
{
	struct mqueue_msg *msg;
	size_t len;
	int error, mflags;
#ifdef SIX
	struct mqueue_admission admission;
	struct six_domain_charge *memory = NULL;
#endif

	*msgp = NULL;
	len = sizeof(struct mqueue_msg) + msg_size;
	mflags = M_WAITOK;
#ifdef SIX
	error = mqueue_admission_enter(curthread, curthread->td_ucred,
	    &admission);
	if (error != 0)
		goto out;
	if (admission.ma_domain != NULL) {
		error = six_domain_charge_try_acquire(admission.ma_domain,
		    SIX_DOMAIN_CHARGE_MEMORY, malloc_size(len),
		    admission.ma_effect.sde_generation, &memory);
		if (error != 0)
			goto out;
		mflags = M_NOWAIT;
	}
#endif
	msg = malloc(len, M_MQUEUEDATA, mflags);
	if (msg == NULL) {
		error = ENOMEM;
#ifdef SIX
		goto out;
#else
		return (error);
#endif
	}
	msg->msg_memory = NULL;
	msg->msg_generation = 0;
	msg->msg_policy_epoch = 0;
#ifdef SIX
	msg->msg_memory = memory;
	memory = NULL;
	msg->msg_generation = admission.ma_effect.sde_generation;
	msg->msg_policy_epoch = admission.ma_effect.sde_policy_epoch;
#endif
	error = copyin(msg_ptr, ((char *)msg) + sizeof(struct mqueue_msg),
	    msg_size);
	if (error) {
		mqueue_freemsg(msg);
	} else {
		msg->msg_size = msg_size;
		msg->msg_prio = msg_prio;
		*msgp = msg;
	}
#ifdef SIX
out:
	six_domain_charge_release(memory);
	mqueue_admission_exit(&admission);
#endif
	return (error);
}

/*
 * Save a message to user space
 */
static int
mqueue_savemsg(struct mqueue_msg *msg, char *msg_ptr, int *msg_prio)
{
	int error;

	error = copyout(((char *)msg) + sizeof(*msg), msg_ptr,
		msg->msg_size);
	if (error == 0 && msg_prio != NULL)
		error = copyout(&msg->msg_prio, msg_prio, sizeof(int));
	return (error);
}

/*
 * Free a message's memory
 */
static void
mqueue_freemsg(struct mqueue_msg *msg)
{
#ifdef SIX
	struct six_domain_charge *memory;

	memory = msg->msg_memory;
#endif

	free(msg, M_MQUEUEDATA);
#ifdef SIX
	six_domain_charge_release(memory);
#endif
}

/*
 * Send a message. if waitok is false, thread will not be
 * blocked if there is no data in queue, otherwise, absolute
 * time will be checked.
 */
int
mqueue_send(struct mqueue *mq, const char *msg_ptr,
	size_t msg_len, unsigned msg_prio, int waitok,
	const struct timespec *abs_timeout)
{
	struct mqueue_msg *msg;
	struct timespec ts, ts2;
	struct timeval tv;
	int error;

	if (msg_prio >= MQ_PRIO_MAX)
		return (EINVAL);
	if (msg_len > mq->mq_msgsize)
		return (EMSGSIZE);
	error = mqueue_loadmsg(msg_ptr, msg_len, msg_prio, &msg);
	if (error != 0)
		return (error);

	/* O_NONBLOCK case */
	if (!waitok) {
		error = _mqueue_send(mq, msg, -1);
		if (error)
			goto bad;
		return (0);
	}

	/* we allow a null timeout (wait forever) */
	if (abs_timeout == NULL) {
		error = _mqueue_send(mq, msg, 0);
		if (error)
			goto bad;
		return (0);
	}

	/* send it before checking time */
	error = _mqueue_send(mq, msg, -1);
	if (error == 0)
		return (0);

	if (error != EAGAIN)
		goto bad;

	if (abs_timeout->tv_nsec >= 1000000000 || abs_timeout->tv_nsec < 0) {
		error = EINVAL;
		goto bad;
	}
	for (;;) {
		getnanotime(&ts);
		timespecsub(abs_timeout, &ts, &ts2);
		if (ts2.tv_sec < 0 || (ts2.tv_sec == 0 && ts2.tv_nsec <= 0)) {
			error = ETIMEDOUT;
			break;
		}
		TIMESPEC_TO_TIMEVAL(&tv, &ts2);
		error = _mqueue_send(mq, msg, tvtohz(&tv));
		if (error != ETIMEDOUT)
			break;
	}
	if (error == 0)
		return (0);
bad:
	mqueue_freemsg(msg);
	return (error);
}

/*
 * Common routine to send a message
 */
static int
_mqueue_send(struct mqueue *mq, struct mqueue_msg *msg, int timo)
{	
	struct mqueue_msg *msg2;
	int error = 0;
#ifdef SIX
	struct mqueue_admission admission = { 0 };
	struct mqueue_wait wait;
	struct mqfs_info *mi;
	sbintime_t deadline;
	bool namespace_locked;

	if (msg->msg_memory != NULL) {
		admission.ma_domain = six_domain_charge_domain(msg->msg_memory);
		six_domain_hold(admission.ma_domain);
		admission.ma_generation = msg->msg_generation;
		admission.ma_policy_epoch = msg->msg_policy_epoch;
	}
	error = mqueue_admission_bind(&admission, mq, curthread->td_ucred,
	    MAC_SIX_RESOURCE_WRITE);
	mqueue_admission_pause(&admission);
	mqueue_wait_init(&wait, &mq->mq_senders, &admission);
	deadline = timo > 0 ? sbinuptime() +
	    (sbintime_t)timo * (SBT_1S / hz) : 0;
	mi = mq->mq_node->mn_info;
	sx_xlock(&mi->mi_lock);
	namespace_locked = true;
#endif

	mtx_lock(&mq->mq_mutex);
#ifdef SIX
	if (error != 0)
		goto out;
again:
#endif
	while (mq->mq_curmsgs >= mq->mq_maxmsg && error == 0) {
#ifdef SIX
		if (namespace_locked) {
			sx_xunlock(&mi->mi_lock);
			namespace_locked = false;
		}
		if (wait.mw_active) {
			six_waiter_prepare(&wait.mw_waiter);
			error = mqueue_admission_resume(&admission);
			mqueue_admission_pause(&admission);
			if (error != 0)
				goto out;
		}
#endif
		if (timo < 0) {
			error = EAGAIN;
			goto out;
		}
		mq->mq_senders++;
#ifdef SIX
		if (wait.mw_active) {
			mtx_unlock(&mq->mq_mutex);
			error = six_waiter_sleep(&wait.mw_waiter, deadline);
			mtx_lock(&mq->mq_mutex);
		} else if (timo > 0) {
			error = msleep_sbt(&mq->mq_senders, &mq->mq_mutex,
			    PCATCH, "mqsend", deadline, 0, C_ABSOLUTE);
		} else
#endif
			error = msleep(&mq->mq_senders, &mq->mq_mutex,
			    PCATCH, "mqsend", timo);
		mq->mq_senders--;
		if (error == EAGAIN)
			error = ETIMEDOUT;
	}
	if (mq->mq_curmsgs >= mq->mq_maxmsg)
		goto out;
#ifdef SIX
	if (!namespace_locked) {
		/* Drop the queue mutex before reacquiring namespace order. */
		mtx_unlock(&mq->mq_mutex);
		sx_xlock(&mi->mi_lock);
		namespace_locked = true;
		mtx_lock(&mq->mq_mutex);
		goto again;
	}
#endif
	error = 0;
#ifdef SIX
	error = mqueue_admission_resume(&admission);
	if (error != 0)
		goto out;
#endif
	if (TAILQ_EMPTY(&mq->mq_msgq)) {
		TAILQ_INSERT_HEAD(&mq->mq_msgq, msg, msg_link);
	} else {
		if (msg->msg_prio <= TAILQ_LAST(&mq->mq_msgq, msgq)->msg_prio) {
			TAILQ_INSERT_TAIL(&mq->mq_msgq, msg, msg_link);
		} else {
			TAILQ_FOREACH(msg2, &mq->mq_msgq, msg_link) {
				if (msg2->msg_prio < msg->msg_prio)
					break;
			}
			TAILQ_INSERT_BEFORE(msg2, msg, msg_link);
		}
	}
	mq->mq_curmsgs++;
	mq->mq_totalbytes += msg->msg_size;
	if (mq->mq_receivers)
		wakeup_one(&mq->mq_receivers);
	else if (mq->mq_notifier != NULL)
		mqueue_send_notification(mq);
#ifdef SIX
	six_wait_notify(&mq->mq_receivers);
#endif
	if (mq->mq_flags & MQ_RSEL) {
		mq->mq_flags &= ~MQ_RSEL;
		selwakeup(&mq->mq_rsel);
	}
	KNOTE_LOCKED(&mq->mq_rsel.si_note, 0);
out:
	mtx_unlock(&mq->mq_mutex);
#ifdef SIX
	if (error == 0)
		mqueue_payload_changed_locked(mq, IN_MODIFY);
	if (namespace_locked)
		sx_xunlock(&mi->mi_lock);
	mqueue_admission_pause(&admission);
	mqueue_wait_destroy(&wait);
	mqueue_admission_exit(&admission);
#endif
	return (error);
}

/*
 * Send realtime a signal to process which registered itself
 * successfully by mq_notify.
 */
static void
mqueue_send_notification(struct mqueue *mq)
{
	struct mqueue_notifier *nt;
	struct thread *td;
	struct proc *p;
#ifdef SIX
	struct six_domain_effect effect = { 0 };
	struct mac_six_effect_guard mac_guard = { 0 };
#endif
	int error;

	mtx_assert(&mq->mq_mutex, MA_OWNED);
	nt = mq->mq_notifier;
#ifdef SIX
	if (nt->nt_domain != NULL) {
		error = six_domain_effect_enter(nt->nt_domain, nt->nt_generation,
		    nt->nt_policy_epoch, &effect);
		if (error != 0)
			goto out;
		error = mac_six_effect_guard_enter(
		    six_domain_grant_set(nt->nt_domain), nt->nt_generation,
		    nt->nt_policy_epoch, &mac_guard);
		if (error != 0)
			goto out;
	}
#endif
	if (nt->nt_sigev.sigev_notify != SIGEV_NONE) {
		p = nt->nt_proc;
		error = sigev_findtd(p, &nt->nt_sigev, &td);
		if (error)
			goto out;
		if (!KSI_ONQ(&nt->nt_ksi)) {
			ksiginfo_set_sigev(&nt->nt_ksi, &nt->nt_sigev);
			tdsendsignal(p, td, nt->nt_ksi.ksi_signo, &nt->nt_ksi);
		}
		PROC_UNLOCK(p);
	}
out:
	mq->mq_notifier = NULL;
#ifdef SIX
	mac_six_effect_guard_exit(&mac_guard);
	six_domain_effect_exit(&effect);
#endif
}

/*
 * Get a message. if waitok is false, thread will not be
 * blocked if there is no data in queue, otherwise, absolute
 * time will be checked.
 */
int
mqueue_receive(struct mqueue *mq, char *msg_ptr,
	size_t msg_len, unsigned *msg_prio, int waitok,
	const struct timespec *abs_timeout)
{
	struct mqueue_msg *msg;
	struct timespec ts, ts2;
	struct timeval tv;
	struct mqueue_admission *admissionp = NULL;
	int error;
#ifdef SIX
	struct mqueue_admission admission;
#endif

	if (msg_len < mq->mq_msgsize)
		return (EMSGSIZE);
#ifdef SIX
	admissionp = &admission;
	error = mqueue_operation_enter(curthread, curthread->td_ucred, mq,
	    MAC_SIX_RESOURCE_READ, admissionp);
	mqueue_admission_pause(admissionp);
	if (error != 0)
		goto out;
#endif

	/* O_NONBLOCK case */
	if (!waitok) {
		error = _mqueue_recv(mq, &msg, -1, admissionp);
		if (error)
			goto out;
		goto received;
	}

	/* we allow a null timeout (wait forever). */
	if (abs_timeout == NULL) {
		error = _mqueue_recv(mq, &msg, 0, admissionp);
		if (error)
			goto out;
		goto received;
	}

	/* try to get a message before checking time */
	error = _mqueue_recv(mq, &msg, -1, admissionp);
	if (error == 0)
		goto received;

	if (error != EAGAIN)
		goto out;

	if (abs_timeout->tv_nsec >= 1000000000 || abs_timeout->tv_nsec < 0) {
		error = EINVAL;
		goto out;
	}

	for (;;) {
		getnanotime(&ts);
		timespecsub(abs_timeout, &ts, &ts2);
		if (ts2.tv_sec < 0 || (ts2.tv_sec == 0 && ts2.tv_nsec <= 0)) {
			error = ETIMEDOUT;
			goto out;
		}
		TIMESPEC_TO_TIMEVAL(&tv, &ts2);
		error = _mqueue_recv(mq, &msg, tvtohz(&tv), admissionp);
		if (error == 0)
			break;
		if (error != ETIMEDOUT)
			goto out;
	}

received:
	error = mqueue_savemsg(msg, msg_ptr, msg_prio);
	if (error == 0) {
		curthread->td_retval[0] = msg->msg_size;
		curthread->td_retval[1] = 0;
	}
	mqueue_freemsg(msg);
out:
#ifdef SIX
	mqueue_admission_exit(admissionp);
#endif
	return (error);
}

/*
 * Common routine to receive a message
 */
static int
_mqueue_recv(struct mqueue *mq, struct mqueue_msg **msg, int timo,
    struct mqueue_admission *admission __unused)
{	
	int error = 0;
#ifdef SIX
	struct mqueue_wait wait;
	struct mqfs_info *mi;
	sbintime_t deadline;
	bool namespace_locked;

	mqueue_wait_init(&wait, &mq->mq_receivers, admission);
	deadline = timo > 0 ? sbinuptime() +
	    (sbintime_t)timo * (SBT_1S / hz) : 0;
	mi = mq->mq_node->mn_info;
	sx_xlock(&mi->mi_lock);
	namespace_locked = true;
#endif

	mtx_lock(&mq->mq_mutex);
#ifdef SIX
again:
#endif
	while ((*msg = TAILQ_FIRST(&mq->mq_msgq)) == NULL && error == 0) {
#ifdef SIX
		if (namespace_locked) {
			sx_xunlock(&mi->mi_lock);
			namespace_locked = false;
		}
		if (wait.mw_active) {
			six_waiter_prepare(&wait.mw_waiter);
			error = mqueue_admission_resume(admission);
			mqueue_admission_pause(admission);
			if (error != 0)
				goto out;
		}
#endif
		if (timo < 0) {
			error = EAGAIN;
			goto out;
		}
		mq->mq_receivers++;
#ifdef SIX
		if (wait.mw_active) {
			mtx_unlock(&mq->mq_mutex);
			error = six_waiter_sleep(&wait.mw_waiter, deadline);
			mtx_lock(&mq->mq_mutex);
		} else if (timo > 0) {
			error = msleep_sbt(&mq->mq_receivers, &mq->mq_mutex,
			    PCATCH, "mqrecv", deadline, 0, C_ABSOLUTE);
		} else
#endif
			error = msleep(&mq->mq_receivers, &mq->mq_mutex,
			    PCATCH, "mqrecv", timo);
		mq->mq_receivers--;
		if (error == EAGAIN)
			error = ETIMEDOUT;
	}
	if (*msg != NULL) {
#ifdef SIX
		if (!namespace_locked) {
			mtx_unlock(&mq->mq_mutex);
			sx_xlock(&mi->mi_lock);
			namespace_locked = true;
			mtx_lock(&mq->mq_mutex);
			goto again;
		}
#endif
		error = 0;
#ifdef SIX
		error = mqueue_admission_resume(admission);
		if (error != 0)
			goto out;
#endif
		TAILQ_REMOVE(&mq->mq_msgq, *msg, msg_link);
		mq->mq_curmsgs--;
		mq->mq_totalbytes -= (*msg)->msg_size;
		if (mq->mq_senders)
			wakeup_one(&mq->mq_senders);
#ifdef SIX
		six_wait_notify(&mq->mq_senders);
#endif
		if (mq->mq_flags & MQ_WSEL) {
			mq->mq_flags &= ~MQ_WSEL;
			selwakeup(&mq->mq_wsel);
		}
		KNOTE_LOCKED(&mq->mq_wsel.si_note, 0);
	}
out:
#ifdef SIX
	if (error != 0)
		mqueue_admission_pause(admission);
#endif
	if (mq->mq_notifier != NULL && mq->mq_receivers == 0 &&
	    !TAILQ_EMPTY(&mq->mq_msgq)) {
		mqueue_send_notification(mq);
	}
	mtx_unlock(&mq->mq_mutex);
#ifdef SIX
	if (error == 0)
		mqueue_payload_changed_locked(mq, IN_ACCESS);
	if (namespace_locked)
		sx_xunlock(&mi->mi_lock);
	mqueue_wait_destroy(&wait);
#endif
	return (error);
}

static int
notifier_alloc(struct six_domain *domain __unused,
    uint64_t generation __unused, struct mqueue_notifier **ntp)
{
	struct mqueue_notifier *nt;
	struct six_domain_charge *memory = NULL;
	int mflags;
#ifdef SIX
	int error;
#endif

	*ntp = NULL;
	mflags = M_WAITOK;
#ifdef SIX
	if (domain != NULL) {
		error = six_domain_charge_try_acquire(domain,
		    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*nt), generation, &memory);
		if (error != 0)
			return (error);
		mflags = M_NOWAIT;
	}
#endif
	nt = uma_zalloc(mqnoti_zone, mflags | M_ZERO);
	if (nt == NULL) {
#ifdef SIX
		six_domain_charge_release(memory);
#endif
		return (ENOMEM);
	}
	nt->nt_memory = memory;
	*ntp = nt;
	return (0);
}

static __inline void
notifier_free(struct mqueue_notifier *p)
{
#ifdef SIX
	struct six_domain_charge *memory;
	struct six_domain *domain;

	memory = p->nt_memory;
	domain = p->nt_domain;
#endif
	uma_zfree(mqnoti_zone, p);
#ifdef SIX
	six_domain_charge_release(memory);
	if (domain != NULL)
		six_domain_drop(domain);
#endif
}

static struct mqueue_notifier *
notifier_search(struct proc *p, int fd)
{
	struct mqueue_notifier *nt;

	LIST_FOREACH(nt, &p->p_mqnotifier, nt_link) {
		if (nt->nt_ksi.ksi_mqd == fd)
			break;
	}
	return (nt);
}

static __inline void
notifier_insert(struct proc *p, struct mqueue_notifier *nt)
{
	LIST_INSERT_HEAD(&p->p_mqnotifier, nt, nt_link);
}

static __inline void
notifier_delete(struct proc *p, struct mqueue_notifier *nt)
{
	LIST_REMOVE(nt, nt_link);
	notifier_free(nt);
}

static void
notifier_remove(struct proc *p, struct mqueue *mq, int fd)
{
	struct mqueue_notifier *nt;

	mtx_assert(&mq->mq_mutex, MA_OWNED);
	PROC_LOCK(p);
	nt = notifier_search(p, fd);
	if (nt != NULL) {
		if (mq->mq_notifier == nt)
			mq->mq_notifier = NULL;
		sigqueue_take(&nt->nt_ksi);
		notifier_delete(p, nt);
	}
	PROC_UNLOCK(p);
}

int
kern_kmq_open(struct thread *td, const char *upath, int flags, mode_t mode,
    const struct mq_attr *attr)
{
	char *path, pathbuf[MQFS_NAMELEN + 1];
	struct mqfs_node *pn;
	struct pwddesc *pdp;
	struct file *fp;
	struct mqueue *mq;
	struct six_domain_charge *queue_memory = NULL, *node_memory = NULL;
	int fd, error, len, cmode, mflags;
#ifdef SIX
	struct mqueue_admission admission;
	struct six_domain_charge *file_memory = NULL;
	struct mqfs_namespace namespace;
	struct mqfs_view *newview = NULL;
#endif

	AUDIT_ARG_FFLAGS(flags);
	AUDIT_ARG_MODE(mode);

	pdp = td->td_proc->p_pd;
	cmode = ((mode & ~pdp->pd_cmask) & ALLPERMS) & ~S_ISTXT;
	mq = NULL;
	if ((flags & O_CREAT) != 0 && attr != NULL) {
		if (attr->mq_maxmsg <= 0 || attr->mq_maxmsg > maxmsg)
			return (EINVAL);
		if (attr->mq_msgsize <= 0 || attr->mq_msgsize > maxmsgsize)
			return (EINVAL);
	}

	path = pathbuf;
	error = copyinstr(upath, path, MQFS_NAMELEN + 1, NULL);
        if (error)
		return (error);

	/*
	 * The first character of name may be a slash (/) character
	 * and the remaining characters of name cannot include any slash
	 * characters. 
	 */
	len = strlen(path);
	if (len < 2 || strchr(path + 1, '/') != NULL)
		return (EINVAL);
	if (path[0] == '/') {
		path++;
		len--;
	}
	/*
	 * "." and ".." are magic directories, populated on the fly, and cannot
	 * be opened as queues.
	 */
	if (strcmp(path, ".") == 0 || strcmp(path, "..") == 0)
		return (EINVAL);
	AUDIT_ARG_UPATH1_CANON(pathbuf);

	fp = NULL;
	mflags = M_WAITOK;
#ifdef SIX
	error = mqueue_admission_enter(td, td->td_ucred, &admission);
	if (error != 0)
		goto out;
	if (admission.ma_domain != NULL) {
		error = six_domain_charge_try_acquire(admission.ma_domain,
		    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*fp),
		    admission.ma_effect.sde_generation, &file_memory);
		if (error != 0)
			goto out;
		mflags = M_NOWAIT;
		error = falloc_noinstall_nowait(td, &fp);
	} else
#endif
		error = falloc_noinstall(td, &fp);
	if (error != 0)
		goto out;

	sx_xlock(&mqfs_data.mi_lock);
	error = mqfs_search(mqfs_data.mi_root, path, len, td->td_ucred, &pn);
	if (error != 0)
		goto unlock;
	if (pn == NULL) {
		if (!(flags & O_CREAT)) {
			error = ENOENT;
		} else {
#ifdef SIX
			if (admission.ma_domain != NULL) {
				error = six_domain_charge_try_acquire(
				    admission.ma_domain, SIX_DOMAIN_CHARGE_MEMORY,
				    sizeof(*mq), admission.ma_effect.sde_generation,
				    &queue_memory);
				if (error == 0)
					error = six_domain_charge_try_acquire(
					    admission.ma_domain,
					    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*pn),
					    admission.ma_effect.sde_generation,
					    &node_memory);
				if (error != 0)
					goto unlock;
			}
#endif
			mq = mqueue_alloc(attr, mflags, queue_memory);
			if (mq == NULL) {
				error = ENFILE;
			} else {
				queue_memory = NULL;
#ifdef SIX
				error = mqueue_resource_init(mq, td->td_ucred,
				    &admission);
				if (error != 0)
					goto unlock;
				if (mq->mq_tag != NULL) {
					namespace.mn_subject = mq->mq_subject;
					namespace.mn_pr_root =
					    td->td_ucred->cr_prison->pr_root;
					namespace.mn_managed = true;
					if (mqfs_view_find(mqfs_data.mi_root,
					    &namespace) == NULL) {
						error = mqfs_view_alloc(&namespace,
						    &admission, &newview);
						if (error != 0)
							goto unlock;
					}
				}
#endif
				pn = mqfs_create_file(mqfs_data.mi_root,
				    path, len, td->td_ucred, cmode, mflags,
				    node_memory);
				if (pn == NULL) {
					error = ENOSPC;
				} else {
					node_memory = NULL;
				}
			}
		}

		if (error == 0) {
			pn->mn_data = mq;
#ifdef SIX
			mq->mq_node = pn;
			LIST_INSERT_HEAD(&mqfs_data.mi_queues, pn, mn_queue_link);
			pn->mn_queue_registered = true;
			if (newview != NULL) {
				newview->mw_node = mqfs_data.mi_root;
				LIST_INSERT_HEAD(&mqfs_data.mi_root->mn_views,
				    newview, mw_link);
				newview = NULL;
			}
			mqfs_namespace_changed(pn, IN_CREATE);
#endif
			mq = NULL;
		}
	} else {
#ifdef SIX
		error = mqueue_admission_bind(&admission, pn->mn_data,
		    td->td_ucred,
		    ((flags & FREAD) != 0 ? MAC_SIX_RESOURCE_READ : 0) |
		    ((flags & FWRITE) != 0 ? MAC_SIX_RESOURCE_WRITE : 0));
		if (error != 0)
			goto unlock;
#endif
		if ((flags & (O_CREAT | O_EXCL)) == (O_CREAT | O_EXCL)) {
			error = EEXIST;
		} else {
			accmode_t accmode = 0;

			if (flags & FREAD)
				accmode |= VREAD;
			if (flags & FWRITE)
				accmode |= VWRITE;
			error = vaccess(VREG, pn->mn_mode, pn->mn_uid,
			    pn->mn_gid, accmode, td->td_ucred);
		}
	}

unlock:
	if (error != 0) {
		sx_xunlock(&mqfs_data.mi_lock);
		goto out;
	}

	mqnode_addref(pn);
#ifdef SIX
	mqfs_node_inotify(pn, IN_OPEN);
	mqfs_parent_inotify(pn, IN_OPEN);
#endif
	sx_xunlock(&mqfs_data.mi_lock);

	finit(fp, flags & (FREAD | FWRITE | O_NONBLOCK), DTYPE_MQUEUE, pn,
	    &mqueueops);
#ifdef SIX
	fp->f_six_memory = file_memory;
	file_memory = NULL;
#endif
	error = finstall(td, fp, &fd, O_CLOEXEC, NULL);

	if (error == 0)
		td->td_retval[0] = fd;
out:
	if (fp != NULL)
		fdrop(fp, td);
	if (mq != NULL)
		mqueue_free(mq);
#ifdef SIX
	if (newview != NULL)
		mqfs_view_free(newview);
	six_domain_charge_release(queue_memory);
	six_domain_charge_release(node_memory);
	six_domain_charge_release(file_memory);
	mqueue_admission_exit(&admission);
#endif
	return (error);
}

/*
 * Syscall to open a message queue.
 */
int
sys_kmq_open(struct thread *td, struct kmq_open_args *uap)
{
	struct mq_attr attr;
	int flags, error;

	if ((uap->flags & O_ACCMODE) == O_ACCMODE || uap->flags & O_EXEC)
		return (EINVAL);
	flags = FFLAGS(uap->flags);
	if ((flags & O_CREAT) != 0 && uap->attr != NULL) {
		error = copyin(uap->attr, &attr, sizeof(attr));
		if (error)
			return (error);
	}
	return (kern_kmq_open(td, uap->path, flags, uap->mode,
	    uap->attr != NULL ? &attr : NULL));
}

/*
 * Syscall to unlink a message queue.
 */
int
sys_kmq_unlink(struct thread *td, struct kmq_unlink_args *uap)
{
	char *path, pathbuf[MQFS_NAMELEN + 1];
	struct mqfs_node *pn;
	int error, len;
#ifdef SIX
	struct mqueue_admission admission = { 0 };
#endif

	path = pathbuf;
	error = copyinstr(uap->path, path, MQFS_NAMELEN + 1, NULL);
        if (error)
		return (error);

	len = strlen(path);
	if (len < 2 || strchr(path + 1, '/') != NULL)
		return (EINVAL);
	if (path[0] == '/') {
		path++;
		len--;
	}
	if (strcmp(path, ".") == 0 || strcmp(path, "..") == 0)
		return (EINVAL);
	AUDIT_ARG_UPATH1_CANON(pathbuf);

	sx_xlock(&mqfs_data.mi_lock);
	error = mqfs_search(mqfs_data.mi_root, path, len, td->td_ucred, &pn);
	if (error == 0 && pn != NULL) {
		error = 0;
#ifdef SIX
		error = mqueue_operation_enter(td, td->td_ucred, pn->mn_data,
		    MAC_SIX_RESOURCE_MUTATE, &admission);
#endif
		if (error == 0)
			error = do_unlink(pn, td->td_ucred);
	} else if (error == 0)
		error = ENOENT;
	sx_xunlock(&mqfs_data.mi_lock);
#ifdef SIX
	mqueue_admission_exit(&admission);
#endif
	return (error);
}

typedef int (*_fgetf)(struct thread *, int, const cap_rights_t *,
    struct file **);

/*
 * Get message queue by giving file slot
 */
static int
_getmq(struct thread *td, int fd, const cap_rights_t *rightsp, _fgetf func,
       struct file **fpp, struct mqfs_node **ppn, struct mqueue **pmq)
{
	struct mqfs_node *pn;
	int error;
#ifdef SIX
	struct mqueue_admission admission;
	uint64_t rights;
#endif

	error = func(td, fd, rightsp, fpp);
	if (error)
		return (error);
	if (&mqueueops != (*fpp)->f_ops) {
		fdrop(*fpp, td);
		return (EBADF);
	}
	pn = (*fpp)->f_data;
#ifdef SIX
	rights = func == fget_read ? MAC_SIX_RESOURCE_READ :
	    func == fget_write ? MAC_SIX_RESOURCE_WRITE : 0;
	if (rights != 0) {
		error = mqueue_operation_enter(td, td->td_ucred, pn->mn_data,
		    rights, &admission);
		mqueue_admission_exit(&admission);
		if (error != 0) {
			fdrop(*fpp, td);
			*fpp = NULL;
			return (error);
		}
	}
#endif
	if (ppn)
		*ppn = pn;
	if (pmq)
		*pmq = pn->mn_data;
	return (0);
}

static __inline int
getmq(struct thread *td, int fd, struct file **fpp, struct mqfs_node **ppn,
	struct mqueue **pmq)
{

	return _getmq(td, fd, &cap_event_rights, fget,
	    fpp, ppn, pmq);
}

static __inline int
getmq_read(struct thread *td, int fd, struct file **fpp,
	 struct mqfs_node **ppn, struct mqueue **pmq)
{

	return _getmq(td, fd, &cap_read_rights, fget_read,
	    fpp, ppn, pmq);
}

static __inline int
getmq_write(struct thread *td, int fd, struct file **fpp,
	struct mqfs_node **ppn, struct mqueue **pmq)
{

	return _getmq(td, fd, &cap_write_rights, fget_write,
	    fpp, ppn, pmq);
}

int
kern_kmq_setattr(struct thread *td, int mqd, const struct mq_attr *attr,
    struct mq_attr *oattr)
{
	struct mqueue *mq;
	struct file *fp;
	u_int oflag, flag;
	int error;
#ifdef SIX
	struct mqueue_admission admission;
#endif

	AUDIT_ARG_FD(mqd);
	if (attr != NULL && (attr->mq_flags & ~O_NONBLOCK) != 0)
		return (EINVAL);
	error = getmq(td, mqd, &fp, NULL, &mq);
	if (error)
		return (error);
#ifdef SIX
	error = mqueue_operation_enter(td, td->td_ucred, mq,
	    MAC_SIX_RESOURCE_STAT |
	    (attr != NULL ? MAC_SIX_RESOURCE_CONTROL : 0), &admission);
	if (error != 0)
		goto out;
#endif
	oattr->mq_maxmsg  = mq->mq_maxmsg;
	oattr->mq_msgsize = mq->mq_msgsize;
	oattr->mq_curmsgs = mq->mq_curmsgs;
	if (attr != NULL) {
		do {
			oflag = flag = fp->f_flag;
			flag &= ~O_NONBLOCK;
			flag |= (attr->mq_flags & O_NONBLOCK);
		} while (atomic_cmpset_int(&fp->f_flag, oflag, flag) == 0);
	} else
		oflag = fp->f_flag;
	oattr->mq_flags = (O_NONBLOCK & oflag);
#ifdef SIX
out:
	mqueue_admission_exit(&admission);
#endif
	fdrop(fp, td);
	return (error);
}

int
sys_kmq_setattr(struct thread *td, struct kmq_setattr_args *uap)
{
	struct mq_attr attr, oattr;
	int error;

	if (uap->attr != NULL) {
		error = copyin(uap->attr, &attr, sizeof(attr));
		if (error != 0)
			return (error);
	}
	error = kern_kmq_setattr(td, uap->mqd, uap->attr != NULL ? &attr : NULL,
	    &oattr);
	if (error == 0 && uap->oattr != NULL) {
		bzero(oattr.__reserved, sizeof(oattr.__reserved));
		error = copyout(&oattr, uap->oattr, sizeof(oattr));
	}
	return (error);
}

int
kern_kmq_timedreceive(struct thread *td, int mqd, char *msg_ptr,
	size_t msg_len, unsigned int *msg_prio, const struct timespec *abs_timeout)
{
	struct mqueue *mq;
	struct file *fp;
	int error, waitok;

	AUDIT_ARG_FD(mqd);
	error = getmq_read(td, mqd, &fp, NULL, &mq);
	if (error != 0)
		return (error);
	waitok = (fp->f_flag & O_NONBLOCK) == 0;
	error = mqueue_receive(mq, msg_ptr, msg_len, msg_prio, waitok,
	    abs_timeout);
	fdrop(fp, td);
	return (error);
}

int
sys_kmq_timedreceive(struct thread *td, struct kmq_timedreceive_args *uap)
{
	struct timespec *abs_timeout, ets;
	int error;

	if (uap->abs_timeout != NULL) {
		error = copyin(uap->abs_timeout, &ets, sizeof(ets));
		if (error != 0)
			return (error);
		abs_timeout = &ets;
	} else
		abs_timeout = NULL;

	return (kern_kmq_timedreceive(td, uap->mqd, uap->msg_ptr, uap->msg_len,
		uap->msg_prio, abs_timeout));
}

int
kern_kmq_timedsend(struct thread *td, int mqd, const char *msg_ptr,
	size_t msg_len, unsigned int msg_prio, const struct timespec *abs_timeout)
{
	struct mqueue *mq;
	struct file *fp;
	int error, waitok;

	AUDIT_ARG_FD(mqd);
	error = getmq_write(td, mqd, &fp, NULL, &mq);
	if (error != 0)
		return (error);
	waitok = (fp->f_flag & O_NONBLOCK) == 0;
	error = mqueue_send(mq, msg_ptr, msg_len, msg_prio, waitok,
		abs_timeout);
	fdrop(fp, td);
	return (error);
}

int
sys_kmq_timedsend(struct thread *td, struct kmq_timedsend_args *uap)
{
	struct timespec *abs_timeout, ets;
	int error;

	if (uap->abs_timeout != NULL) {
		error = copyin(uap->abs_timeout, &ets, sizeof(ets));
		if (error != 0)
			return (error);
		abs_timeout = &ets;
	} else
		abs_timeout = NULL;

	return (kern_kmq_timedsend(td, uap->mqd, uap->msg_ptr, uap->msg_len,
		uap->msg_prio, abs_timeout));
}

int
kern_kmq_notify(struct thread *td, int mqd, struct sigevent *sigev)
{
	struct filedesc *fdp;
	struct proc *p;
	struct mqueue *mq;
	struct file *fp, *fp2;
	struct mqueue_notifier *nt, *newnt = NULL;
	struct six_domain *domain = NULL;
	uint64_t generation = 0;
#ifdef SIX
	struct mqueue_admission admission = { 0 };
	struct six_domain *old_domain;
#endif
	int error;

	AUDIT_ARG_FD(mqd);
	if (sigev != NULL) {
		if (sigev->sigev_notify != SIGEV_SIGNAL &&
		    sigev->sigev_notify != SIGEV_THREAD_ID &&
		    sigev->sigev_notify != SIGEV_NONE)
			return (EINVAL);
		if ((sigev->sigev_notify == SIGEV_SIGNAL ||
		    sigev->sigev_notify == SIGEV_THREAD_ID) &&
		    !_SIG_VALID(sigev->sigev_signo))
			return (EINVAL);
	}
	p = td->td_proc;
	fdp = td->td_proc->p_fd;
	error = getmq(td, mqd, &fp, NULL, &mq);
	if (error)
		return (error);
#ifdef SIX
	error = mqueue_operation_enter(td, td->td_ucred, mq,
	    MAC_SIX_RESOURCE_READ | MAC_SIX_RESOURCE_POLL, &admission);
	if (error != 0)
		goto out;
	domain = admission.ma_domain;
	generation = admission.ma_effect.sde_generation;
#endif
again:
	FILEDESC_SLOCK(fdp);
	fp2 = fget_noref(fdp, mqd);
	if (fp2 == NULL) {
		FILEDESC_SUNLOCK(fdp);
		error = EBADF;
		goto out;
	}
#ifdef CAPABILITIES
	error = cap_check(cap_rights(fdp, mqd), &cap_event_rights);
	if (error) {
		FILEDESC_SUNLOCK(fdp);
		goto out;
	}
#endif
	if (fp2 != fp) {
		FILEDESC_SUNLOCK(fdp);
		error = EBADF;
		goto out;
	}
	mtx_lock(&mq->mq_mutex);
	FILEDESC_SUNLOCK(fdp);
	if (sigev != NULL) {
		if (mq->mq_notifier != NULL) {
			error = EBUSY;
		} else {
			PROC_LOCK(p);
			nt = notifier_search(p, mqd);
			if (nt == NULL) {
				if (newnt == NULL) {
					PROC_UNLOCK(p);
					mtx_unlock(&mq->mq_mutex);
					error = notifier_alloc(domain, generation,
					    &newnt);
					if (error != 0)
						goto out;
					goto again;
				}
			}

			if (nt != NULL) {
				sigqueue_take(&nt->nt_ksi);
				if (newnt != NULL) {
					notifier_free(newnt);
					newnt = NULL;
				}
			} else {
				nt = newnt;
				newnt = NULL;
				ksiginfo_init(&nt->nt_ksi);
				nt->nt_ksi.ksi_flags |= KSI_INS | KSI_EXT;
				nt->nt_ksi.ksi_code = SI_MESGQ;
				nt->nt_proc = p;
				nt->nt_ksi.ksi_mqd = mqd;
				notifier_insert(p, nt);
			}
#ifdef SIX
			old_domain = nt->nt_domain;
			if (domain != NULL)
				six_domain_hold(domain);
			nt->nt_domain = domain;
			nt->nt_generation = generation;
			nt->nt_policy_epoch = admission.ma_effect.sde_policy_epoch;
			if (old_domain != NULL)
				six_domain_drop(old_domain);
#endif
			nt->nt_sigev = *sigev;
			mq->mq_notifier = nt;
			PROC_UNLOCK(p);
			/*
			 * if there is no receivers and message queue
			 * is not empty, we should send notification
			 * as soon as possible.
			 */
			if (mq->mq_receivers == 0 &&
			    !TAILQ_EMPTY(&mq->mq_msgq))
				mqueue_send_notification(mq);
		}
	} else {
		notifier_remove(p, mq, mqd);
	}
	mtx_unlock(&mq->mq_mutex);

out:
	fdrop(fp, td);
	if (newnt != NULL)
		notifier_free(newnt);
#ifdef SIX
	mqueue_admission_exit(&admission);
#endif
	if (error == EDQUOT)
		error = ENOMEM;
	return (error);
}

int
sys_kmq_notify(struct thread *td, struct kmq_notify_args *uap)
{
	struct sigevent ev, *evp;
	int error;

	if (uap->sigev == NULL) {
		evp = NULL;
	} else {
		error = copyin(uap->sigev, &ev, sizeof(ev));
		if (error != 0)
			return (error);
		evp = &ev;
	}
	return (kern_kmq_notify(td, uap->mqd, evp));
}

static void
mq_proc_exit(void *arg __unused, struct proc *p)
{
	struct filedesc *fdp;
	struct file *fp;
	struct mqueue *mq;
	int i;

	fdp = p->p_fd;
	FILEDESC_SLOCK(fdp);
	for (i = 0; i < fdp->fd_nfiles; ++i) {
		fp = fget_noref(fdp, i);
		if (fp != NULL && fp->f_ops == &mqueueops) {
			mq = FPTOMQ(fp);
			mtx_lock(&mq->mq_mutex);
			notifier_remove(p, FPTOMQ(fp), i);
			mtx_unlock(&mq->mq_mutex);
		}
	}
	FILEDESC_SUNLOCK(fdp);
	KASSERT(LIST_EMPTY(&p->p_mqnotifier), ("mq notifiers left"));
}

static int
mqf_poll(struct file *fp, int events, struct ucred *active_cred,
	struct thread *td)
{
	struct mqueue *mq = FPTOMQ(fp);
	int revents = 0;
#ifdef SIX
	struct mqueue_admission admission;
	int error;

	error = mqueue_operation_enter(td, active_cred, mq,
	    MAC_SIX_RESOURCE_POLL, &admission);
	if (error != 0) {
		mqueue_admission_exit(&admission);
		return (POLLERR | (error != EAGAIN && error != EOVERFLOW ?
		    POLLHUP : 0));
	}
#endif

	mtx_lock(&mq->mq_mutex);
	if (events & (POLLIN | POLLRDNORM)) {
		if (mq->mq_curmsgs) {
			revents |= events & (POLLIN | POLLRDNORM);
		} else {
			mq->mq_flags |= MQ_RSEL;
			selrecord(td, &mq->mq_rsel);
 		}
	}
	if (events & POLLOUT) {
		if (mq->mq_curmsgs < mq->mq_maxmsg)
			revents |= POLLOUT;
		else {
			mq->mq_flags |= MQ_WSEL;
			selrecord(td, &mq->mq_wsel);
		}
	}
	mtx_unlock(&mq->mq_mutex);
#ifdef SIX
	mqueue_admission_exit(&admission);
#endif
	return (revents);
}

static int
mqf_close(struct file *fp, struct thread *td)
{
	struct mqfs_node *pn;
#ifdef SIX
	int event;
#endif

	fp->f_ops = &badfileops;
	pn = fp->f_data;
	fp->f_data = NULL;
	sx_xlock(&mqfs_data.mi_lock);
#ifdef SIX
	event = (fp->f_flag & FWRITE) != 0 ? IN_CLOSE_WRITE : IN_CLOSE_NOWRITE;
	mqfs_node_inotify(pn, event);
	mqfs_parent_inotify(pn, event);
#endif
	mqnode_release(pn);
	sx_xunlock(&mqfs_data.mi_lock);
	return (0);
}

static void
mqf_fdclose(struct file *fp, int fd, struct thread *td)
{
	struct mqueue *mq;
#ifdef INVARIANTS
	struct filedesc *fdp;

	fdp = td->td_proc->p_fd;
	FILEDESC_LOCK_ASSERT(fdp);
#endif

	mq = FPTOMQ(fp);
	mtx_lock(&mq->mq_mutex);
	notifier_remove(td->td_proc, mq, fd);

	/* have to wakeup thread in same process */
	if (mq->mq_flags & MQ_RSEL) {
		mq->mq_flags &= ~MQ_RSEL;
		selwakeup(&mq->mq_rsel);
	}
	if (mq->mq_flags & MQ_WSEL) {
		mq->mq_flags &= ~MQ_WSEL;
		selwakeup(&mq->mq_wsel);
	}
	mtx_unlock(&mq->mq_mutex);
}

static int
mqf_stat(struct file *fp, struct stat *st, struct ucred *active_cred)
{
	struct mqfs_node *pn = fp->f_data;
#ifdef SIX
	struct mqueue_admission admission;
	int error;

	error = mqueue_operation_enter(curthread, active_cred, pn->mn_data,
	    MAC_SIX_RESOURCE_STAT, &admission);
	if (error != 0) {
		mqueue_admission_exit(&admission);
		return (error);
	}
#endif

	bzero(st, sizeof *st);
	sx_xlock(&mqfs_data.mi_lock);
	st->st_atim = pn->mn_atime;
	st->st_mtim = pn->mn_mtime;
	st->st_ctim = pn->mn_ctime;
	st->st_birthtim = pn->mn_birth;
	st->st_uid = pn->mn_uid;
	st->st_gid = pn->mn_gid;
	st->st_mode = S_IFIFO | pn->mn_mode;
	sx_xunlock(&mqfs_data.mi_lock);
#ifdef SIX
	mqueue_admission_exit(&admission);
#endif
	return (0);
}

static int
mqf_chmod(struct file *fp, mode_t mode, struct ucred *active_cred,
    struct thread *td)
{
	struct mqfs_node *pn;
	int error;
#ifdef SIX
	struct mqueue_admission admission;
#endif

	error = 0;
	pn = fp->f_data;
#ifdef SIX
	error = mqueue_operation_enter(td, active_cred, pn->mn_data,
	    MAC_SIX_RESOURCE_MUTATE, &admission);
	if (error != 0) {
		mqueue_admission_exit(&admission);
		return (error);
	}
#endif
	sx_xlock(&mqfs_data.mi_lock);
	error = vaccess(VREG, pn->mn_mode, pn->mn_uid, pn->mn_gid, VADMIN,
	    active_cred);
	if (error != 0)
		goto out;
	if (pn->mn_mode != (mode & ACCESSPERMS)) {
		pn->mn_mode = mode & ACCESSPERMS;
#ifdef SIX
		vfs_timestamp(&pn->mn_ctime);
		mqfs_node_notify(pn, NOTE_ATTRIB);
		mqfs_node_inotify(pn, IN_ATTRIB);
		mqfs_parent_inotify(pn, IN_ATTRIB);
#endif
	}
out:
	sx_xunlock(&mqfs_data.mi_lock);
#ifdef SIX
	mqueue_admission_exit(&admission);
#endif
	return (error);
}

static int
mqf_chown(struct file *fp, uid_t uid, gid_t gid, struct ucred *active_cred,
    struct thread *td)
{
	struct mqfs_node *pn;
	int error;
#ifdef SIX
	struct mqueue_admission admission;
#endif

	error = 0;
	pn = fp->f_data;
#ifdef SIX
	error = mqueue_operation_enter(td, active_cred, pn->mn_data,
	    MAC_SIX_RESOURCE_MUTATE, &admission);
	if (error != 0) {
		mqueue_admission_exit(&admission);
		return (error);
	}
#endif
	sx_xlock(&mqfs_data.mi_lock);
	if (uid == (uid_t)-1)
		uid = pn->mn_uid;
	if (gid == (gid_t)-1)
		gid = pn->mn_gid;
	if (((uid != pn->mn_uid && uid != active_cred->cr_uid) ||
	    (gid != pn->mn_gid && !groupmember(gid, active_cred))) &&
	    (error = priv_check_cred(active_cred, PRIV_VFS_CHOWN)))
		goto out;
	if (pn->mn_uid != uid || pn->mn_gid != gid) {
		pn->mn_uid = uid;
		pn->mn_gid = gid;
#ifdef SIX
		vfs_timestamp(&pn->mn_ctime);
		mqfs_node_notify(pn, NOTE_ATTRIB);
		mqfs_node_inotify(pn, IN_ATTRIB);
		mqfs_parent_inotify(pn, IN_ATTRIB);
#endif
	}
out:
	sx_xunlock(&mqfs_data.mi_lock);
#ifdef SIX
	mqueue_admission_exit(&admission);
#endif
	return (error);
}

#ifdef SIX
static int
mqueue_watch_alloc(struct mqueue *mq, struct proc *p, struct ucred *cred,
    const struct mqueue_admission *source, struct mqueue_watch **watchp)
{
	struct mqueue_admission admission = { 0 };
	struct six_domain_charge *memory = NULL;
	struct mqueue_watch *watch;
	int error, mflags;

	*watchp = NULL;
	error = mqueue_admission_enter_proc(p, cred, &admission);
	if (error == 0) {
		if (source != NULL) {
			if (source->ma_tag != mq->mq_tag)
				error = ESTALE;
			else
				error = mqueue_admission_copy_bind(&admission, source,
				    cred);
		} else
			error = mqueue_admission_bind(&admission, mq, cred,
			    MAC_SIX_RESOURCE_POLL);
	}
	if (error != 0)
		goto out;
	mflags = M_WAITOK;
	if (admission.ma_domain != NULL) {
		error = six_domain_charge_try_acquire(admission.ma_domain,
		    SIX_DOMAIN_CHARGE_MEMORY, malloc_size(sizeof(*watch)),
		    admission.ma_generation, &memory);
		if (error != 0)
			goto out;
		mflags = M_NOWAIT;
	}
	watch = malloc(sizeof(*watch), M_MQUEUEDATA, mflags | M_ZERO);
	if (watch == NULL) {
		error = ENOMEM;
		goto out;
	}
	watch->mw_admission = admission;
	watch->mw_memory = memory;
	*watchp = watch;
	return (0);
out:
	mqueue_admission_exit(&admission);
	six_domain_charge_release(memory);
	return (error);
}

static void
mqueue_watch_free(struct mqueue_watch *watch)
{
	struct six_domain_charge *memory = watch->mw_memory;

	mqueue_admission_exit(&watch->mw_admission);
	free(watch, M_MQUEUEDATA);
	six_domain_charge_release(memory);
}
#endif

static int
mqf_kqfilter(struct file *fp, struct knote *kn)
{
	struct mqueue *mq = FPTOMQ(fp);
	int error = 0;
#ifdef SIX
	struct mqueue_watch *watch;

	if (kn->kn_filter != EVFILT_READ && kn->kn_filter != EVFILT_WRITE)
		return (EINVAL);
	error = mqueue_watch_alloc(mq, curthread->td_proc,
	    curthread->td_ucred, NULL, &watch);
	if (error != 0)
		return (error);
	kn->kn_hook = watch;
#endif

	if (kn->kn_filter == EVFILT_READ) {
		kn->kn_fop = &mq_rfiltops;
		knlist_add(&mq->mq_rsel.si_note, kn, 0);
	} else if (kn->kn_filter == EVFILT_WRITE) {
		kn->kn_fop = &mq_wfiltops;
		knlist_add(&mq->mq_wsel.si_note, kn, 0);
	} else
		error = EINVAL;
#ifdef SIX
	mqueue_admission_pause(&watch->mw_admission);
#endif
	return (error);
}

static void
filt_mqdetach(struct knote *kn)
{
	struct mqueue *mq = FPTOMQ(kn->kn_fp);

	if (kn->kn_knlist != NULL) {
		if (kn->kn_filter == EVFILT_READ)
			knlist_remove(&mq->mq_rsel.si_note, kn, 0);
		else if (kn->kn_filter == EVFILT_WRITE)
			knlist_remove(&mq->mq_wsel.si_note, kn, 0);
		else
			panic("filt_mqdetach");
	}
#ifdef SIX
	if (kn->kn_hook != NULL) {
		mqueue_watch_free(kn->kn_hook);
		kn->kn_hook = NULL;
	}
#endif
}

#ifdef SIX
static bool
filt_mqretired(const struct knote *kn)
{
	const struct mqueue_watch *watch = kn->kn_hook;

	return (watch == NULL ||
	    mqueue_admission_retired(&watch->mw_admission));
}

static int
filt_mqenter(struct knote *kn, struct thread *td,
    struct six_event_delivery *delivery)
{
	struct mqueue_watch *watch = kn->kn_hook;

	if (watch == NULL)
		return (EAUTH);
	return (mqueue_binding_enter(&watch->mw_admission, td->td_ucred,
	    &delivery->sed_resource));
}

static int
filt_mqcopy(struct knote *kn, struct proc *p)
{
	struct mqueue_watch *old = kn->kn_hook, *watch;
	struct ucred *cred;
	int error;

	/* Child admission retains the original grant, not a replacement. */
	kn->kn_hook = NULL;
	PROC_LOCK(p);
	cred = crhold(p->p_ucred);
	PROC_UNLOCK(p);
	error = mqueue_watch_alloc(FPTOMQ(kn->kn_fp), p, cred,
	    &old->mw_admission, &watch);
	crfree(cred);
	if (error != 0)
		return (error);
	mqueue_admission_pause(&watch->mw_admission);
	kn->kn_hook = watch;
	return (0);
}

static int
filt_mqready(struct knote *kn, bool write)
{
	struct mqueue *mq = FPTOMQ(kn->kn_fp);
	struct mqueue_watch *watch = kn->kn_hook;
	int error;
	bool ready;

	error = mqueue_admission_resume(&watch->mw_admission);
	if (error != 0) {
		mqueue_admission_pause(&watch->mw_admission);
		if (error == EAGAIN || error == EOVERFLOW)
			return (0);
		kn->kn_flags |= EV_EOF;
		kn->kn_fflags = error;
		return (1);
	}
	ready = write ? mq->mq_curmsgs < mq->mq_maxmsg : mq->mq_curmsgs != 0;
	mqueue_admission_pause(&watch->mw_admission);
	return (ready);
}
#endif

static int
filt_mqread(struct knote *kn, long hint)
{
	struct mqueue *mq __diagused = FPTOMQ(kn->kn_fp);

	mtx_assert(&mq->mq_mutex, MA_OWNED);
#ifdef SIX
	return (filt_mqready(kn, false));
#else
	return (mq->mq_curmsgs != 0);
#endif
}

static int
filt_mqwrite(struct knote *kn, long hint)
{
	struct mqueue *mq __diagused = FPTOMQ(kn->kn_fp);

	mtx_assert(&mq->mq_mutex, MA_OWNED);
#ifdef SIX
	return (filt_mqready(kn, true));
#else
	return (mq->mq_curmsgs < mq->mq_maxmsg);
#endif
}

static int
mqf_fill_kinfo(struct file *fp, struct kinfo_file *kif, struct filedesc *fdp)
{

	kif->kf_type = KF_TYPE_MQUEUE;
	return (0);
}

static const struct fileops mqueueops = {
	.fo_read		= invfo_rdwr,
	.fo_write		= invfo_rdwr,
	.fo_truncate		= invfo_truncate,
	.fo_ioctl		= invfo_ioctl,
	.fo_poll		= mqf_poll,
	.fo_kqfilter		= mqf_kqfilter,
	.fo_stat		= mqf_stat,
	.fo_close		= mqf_close,
	.fo_fdclose		= mqf_fdclose,
	.fo_chmod		= mqf_chmod,
	.fo_chown		= mqf_chown,
	.fo_sendfile		= invfo_sendfile,
	.fo_fill_kinfo		= mqf_fill_kinfo,
	.fo_cmp			= file_kcmp_generic,
	.fo_flags		= DFLAG_PASSABLE,
};

static struct vop_vector mqfs_vnodeops = {
	.vop_default 		= &default_vnodeops,
	.vop_access		= mqfs_access,
	.vop_cachedlookup	= mqfs_lookup,
#ifdef SIX
	.vop_lookup		= mqfs_lookup_private,
	.vop_kqfilter		= mqfs_kqfilter,
	.vop_inotify		= mqfs_inotify,
	.vop_inotify_add_watch	= mqfs_inotify_add_watch,
#else
	.vop_lookup		= vfs_cache_lookup,
#endif
	.vop_reclaim		= mqfs_reclaim,
	.vop_create		= mqfs_create,
	.vop_remove		= mqfs_remove,
	.vop_inactive		= mqfs_inactive,
	.vop_open		= mqfs_open,
	.vop_close		= mqfs_close,
	.vop_getattr		= mqfs_getattr,
	.vop_setattr		= mqfs_setattr,
	.vop_read		= mqfs_read,
	.vop_write		= VOP_EOPNOTSUPP,
	.vop_readdir		= mqfs_readdir,
	.vop_mkdir		= VOP_EOPNOTSUPP,
	.vop_rmdir		= VOP_EOPNOTSUPP
};
VFS_VOP_VECTOR_REGISTER(mqfs_vnodeops);

static struct vfsops mqfs_vfsops = {
	.vfs_init 		= mqfs_init,
	.vfs_uninit		= mqfs_uninit,
	.vfs_mount		= mqfs_mount,
	.vfs_unmount		= mqfs_unmount,
	.vfs_root		= mqfs_root,
	.vfs_statfs		= mqfs_statfs,
};

static struct vfsconf mqueuefs_vfsconf = {
	.vfc_version = VFS_VERSION,
	.vfc_name = "mqueuefs",
	.vfc_vfsops = &mqfs_vfsops,
	.vfc_typenum = -1,
	.vfc_flags = VFCF_SYNTHETIC
};

static struct syscall_helper_data mq_syscalls[] = {
	SYSCALL_INIT_HELPER(kmq_open),
	SYSCALL_INIT_HELPER_F(kmq_setattr, SYF_CAPENABLED),
	SYSCALL_INIT_HELPER_F(kmq_timedsend, SYF_CAPENABLED),
	SYSCALL_INIT_HELPER_F(kmq_timedreceive, SYF_CAPENABLED),
	SYSCALL_INIT_HELPER_F(kmq_notify, SYF_CAPENABLED),
	SYSCALL_INIT_HELPER(kmq_unlink),
	SYSCALL_INIT_LAST
};

#ifdef COMPAT_FREEBSD32
#include <compat/freebsd32/freebsd32.h>
#include <compat/freebsd32/freebsd32_proto.h>
#include <compat/freebsd32/freebsd32_signal.h>
#include <compat/freebsd32/freebsd32_syscall.h>
#include <compat/freebsd32/freebsd32_util.h>

static void
mq_attr_from32(const struct mq_attr32 *from, struct mq_attr *to)
{

	to->mq_flags = from->mq_flags;
	to->mq_maxmsg = from->mq_maxmsg;
	to->mq_msgsize = from->mq_msgsize;
	to->mq_curmsgs = from->mq_curmsgs;
}

static void
mq_attr_to32(const struct mq_attr *from, struct mq_attr32 *to)
{

	to->mq_flags = from->mq_flags;
	to->mq_maxmsg = from->mq_maxmsg;
	to->mq_msgsize = from->mq_msgsize;
	to->mq_curmsgs = from->mq_curmsgs;
}

int
freebsd32_kmq_open(struct thread *td, struct freebsd32_kmq_open_args *uap)
{
	struct mq_attr attr;
	struct mq_attr32 attr32;
	int flags, error;

	if ((uap->flags & O_ACCMODE) == O_ACCMODE || uap->flags & O_EXEC)
		return (EINVAL);
	flags = FFLAGS(uap->flags);
	if ((flags & O_CREAT) != 0 && uap->attr != NULL) {
		error = copyin(uap->attr, &attr32, sizeof(attr32));
		if (error)
			return (error);
		mq_attr_from32(&attr32, &attr);
	}
	return (kern_kmq_open(td, uap->path, flags, uap->mode,
	    uap->attr != NULL ? &attr : NULL));
}

int
freebsd32_kmq_setattr(struct thread *td, struct freebsd32_kmq_setattr_args *uap)
{
	struct mq_attr attr, oattr;
	struct mq_attr32 attr32, oattr32;
	int error;

	if (uap->attr != NULL) {
		error = copyin(uap->attr, &attr32, sizeof(attr32));
		if (error != 0)
			return (error);
		mq_attr_from32(&attr32, &attr);
	}
	error = kern_kmq_setattr(td, uap->mqd, uap->attr != NULL ? &attr : NULL,
	    &oattr);
	if (error == 0 && uap->oattr != NULL) {
		mq_attr_to32(&oattr, &oattr32);
		bzero(oattr32.__reserved, sizeof(oattr32.__reserved));
		error = copyout(&oattr32, uap->oattr, sizeof(oattr32));
	}
	return (error);
}

int
freebsd32_kmq_timedsend(struct thread *td,
    struct freebsd32_kmq_timedsend_args *uap)
{
	struct timespec32 ets32;
	struct timespec *abs_timeout, ets;
	int error;

	if (uap->abs_timeout != NULL) {
		error = copyin(uap->abs_timeout, &ets32, sizeof(ets32));
		if (error != 0)
			return (error);
		CP(ets32, ets, tv_sec);
		CP(ets32, ets, tv_nsec);
		abs_timeout = &ets;
	} else
		abs_timeout = NULL;

	return (kern_kmq_timedsend(td, uap->mqd, uap->msg_ptr, uap->msg_len,
		uap->msg_prio, abs_timeout));
}

int
freebsd32_kmq_timedreceive(struct thread *td,
    struct freebsd32_kmq_timedreceive_args *uap)
{
	struct timespec32 ets32;
	struct timespec *abs_timeout, ets;
	int error;

	if (uap->abs_timeout != NULL) {
		error = copyin(uap->abs_timeout, &ets32, sizeof(ets32));
		if (error != 0)
			return (error);
		CP(ets32, ets, tv_sec);
		CP(ets32, ets, tv_nsec);
		abs_timeout = &ets;
	} else
		abs_timeout = NULL;

	return (kern_kmq_timedreceive(td, uap->mqd, uap->msg_ptr, uap->msg_len,
		uap->msg_prio, abs_timeout));
}

int
freebsd32_kmq_notify(struct thread *td, struct freebsd32_kmq_notify_args *uap)
{
	struct sigevent ev, *evp;
	struct sigevent32 ev32;
	int error;

	if (uap->sigev == NULL) {
		evp = NULL;
	} else {
		error = copyin(uap->sigev, &ev32, sizeof(ev32));
		if (error != 0)
			return (error);
		error = convert_sigevent32(&ev32, &ev);
		if (error != 0)
			return (error);
		evp = &ev;
	}
	return (kern_kmq_notify(td, uap->mqd, evp));
}

static struct syscall_helper_data mq32_syscalls[] = {
	SYSCALL32_INIT_HELPER(freebsd32_kmq_open),
	SYSCALL32_INIT_HELPER_F(freebsd32_kmq_setattr, SYF_CAPENABLED),
	SYSCALL32_INIT_HELPER_F(freebsd32_kmq_timedsend, SYF_CAPENABLED),
	SYSCALL32_INIT_HELPER_F(freebsd32_kmq_timedreceive, SYF_CAPENABLED),
	SYSCALL32_INIT_HELPER_F(freebsd32_kmq_notify, SYF_CAPENABLED),
	SYSCALL32_INIT_HELPER_COMPAT(kmq_unlink),
	SYSCALL_INIT_LAST
};
#endif

static int
mqinit(void)
{
	int error;

	error = syscall_helper_register(mq_syscalls, SY_THR_STATIC_KLD);
	if (error != 0)
		return (error);
#ifdef COMPAT_FREEBSD32
	error = syscall32_helper_register(mq32_syscalls, SY_THR_STATIC_KLD);
	if (error != 0)
		return (error);
#endif
	return (0);
}

static int
mqunload(void)
{

#ifdef COMPAT_FREEBSD32
	syscall32_helper_unregister(mq32_syscalls);
#endif
	syscall_helper_unregister(mq_syscalls);
	return (0);
}

static int
mq_modload(struct module *module, int cmd, void *arg)
{
	int error = 0;

	error = vfs_modevent(module, cmd, arg);
	if (error != 0)
		return (error);

	switch (cmd) {
	case MOD_LOAD:
		error = mqinit();
		if (error != 0)
			mqunload();
		break;
	case MOD_UNLOAD:
		error = mqunload();
		break;
	default:
		break;
	}
	return (error);
}

static moduledata_t mqueuefs_mod = {
	"mqueuefs",
	mq_modload,
	&mqueuefs_vfsconf
};
DECLARE_MODULE(mqueuefs, mqueuefs_mod, SI_SUB_VFS, SI_ORDER_MIDDLE);
MODULE_VERSION(mqueuefs, 1);
