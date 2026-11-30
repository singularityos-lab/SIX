/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include "opt_six.h"
#include "opt_inet.h"

#include <sys/param.h>
#include <sys/errno.h>
#include <sys/eventhandler.h>
#include <sys/jail.h>
#include <sys/fcntl.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/mount.h>
#include <sys/mutex.h>
#include <sys/namei.h>
#include <sys/proc.h>
#include <sys/socket.h>
#include <sys/sockio.h>
#include <sys/sx.h>
#include <sys/systm.h>
#include <sys/taskqueue.h>
#include <sys/ucred.h>
#include <sys/vnode.h>

#include <net/if.h>
#include <net/if_types.h>
#include <net/if_var.h>
#include <net/vnet.h>
#ifdef INET
#include <netinet/in.h>
#include <netinet/in_var.h>
#endif

#include <security/mac_six/mac_six.h>
#include <six/six_boot.h>

struct six_boot_mount {
	const char	*path;
	const char	*type;
	const char	*size;
	uint64_t	flags;
};

static const struct six_boot_mount six_linux_mounts[] = {
	{ "/compat/linux/proc", "linprocfs", NULL, MNT_RDONLY | MNT_EMPTYDIR },
	{ "/compat/linux/sys", "linsysfs", NULL, MNT_RDONLY | MNT_EMPTYDIR },
	{ "/dev/fd", "fdescfs", NULL, MNT_RDONLY },
	{ "/dev/shm", "tmpfs", "67108864", 0 },
	{ "/tmp", "tmpfs", "268435456", MNT_EMPTYDIR },
	{ "/compat/linux/dev/fd", "fdescfs", NULL, MNT_RDONLY | MNT_EMPTYDIR },
	{ "/compat/linux/dev/shm", "tmpfs", "67108864", MNT_EMPTYDIR },
	{ "/compat/linux/run", "tmpfs", "67108864", MNT_EMPTYDIR },
	{ "/compat/linux/var", "tmpfs", "268435456", MNT_EMPTYDIR },
};

struct six_boot_request {
	struct task	task;
	uint64_t	principal;
	uint64_t	domain;
	uint64_t	generation;
	uint64_t	epoch;
	int		error;
};

static struct sx six_boot_lock;
SX_SYSINIT(six_boot_lock, &six_boot_lock, "six boot runtime");
static struct mount *six_boot_mounts[nitems(six_linux_mounts)];
static fsid_t six_boot_fsids[nitems(six_linux_mounts)];
static struct vnode *six_boot_covered[nitems(six_linux_mounts)];
static uint64_t six_boot_principal, six_boot_domain;
static uint64_t six_boot_generation, six_boot_epoch;
static bool six_boot_ready, six_boot_failed;

static void
six_boot_shutdown(void *context __unused, int howto __unused)
{
	u_int i;

	/* Release covered-vnode references before the normal VFS shutdown. */
	sx_xlock(&six_boot_lock);
	for (i = 0; i < nitems(six_linux_mounts); i++) {
		if (six_boot_covered[i] != NULL)
			vrele(six_boot_covered[i]);
		six_boot_covered[i] = NULL;
		six_boot_mounts[i] = NULL;
	}
	six_boot_ready = false;
	six_boot_failed = true;
	sx_xunlock(&six_boot_lock);
}
EVENTHANDLER_DEFINE(shutdown_pre_sync, six_boot_shutdown, NULL,
    SHUTDOWN_PRI_FIRST);

static int
six_boot_loopback(bool initialize)
{
#ifdef INET
	struct epoch_tracker et;
	struct in_aliasreq request;
	struct ifreq flags;
	struct ifaddr *ifa;
	struct ifnet *ifp;
	bool present, conflict;
	int error;

	CURVNET_SET_QUIET(TD_TO_VNET(curthread));
	ifp = ifunit_ref("lo0");
	if (ifp == NULL) {
		error = ENXIO;
		goto out_vnet;
	}
	if ((if_getflags(ifp) & IFF_LOOPBACK) == 0 ||
	    if_gettype(ifp) != IFT_LOOP) {
		error = EAUTH;
		goto out_ifp;
	}
	memset(&request, 0, sizeof(request));
	strlcpy(request.ifra_name, "lo0", sizeof(request.ifra_name));
	request.ifra_addr.sin_len = sizeof(request.ifra_addr);
	request.ifra_addr.sin_family = AF_INET;
	request.ifra_addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
	request.ifra_mask.sin_len = sizeof(request.ifra_mask);
	request.ifra_mask.sin_family = AF_INET;
	request.ifra_mask.sin_addr.s_addr = htonl(IN_LOOPBACK_MASK_DFLT);
	NET_EPOCH_ENTER(et);
	ifa = ifa_ifwithaddr((const struct sockaddr *)&request.ifra_addr);
	present = ifa != NULL;
	conflict = present && ifa->ifa_ifp != ifp;
	NET_EPOCH_EXIT(et);
	if (conflict || (!present && !initialize)) {
		error = conflict ? EAUTH : ESTALE;
		goto out_ifp;
	}
	error = 0;
	if (!present)
		error = in_control(NULL, SIOCAIFADDR, &request, ifp, curthread);
	if (error != 0)
		goto out_ifp;
	if (initialize && (if_getflags(ifp) & IFF_UP) == 0) {
		memset(&flags, 0, sizeof(flags));
		strlcpy(flags.ifr_name, "lo0", sizeof(flags.ifr_name));
		flags.ifr_flags = if_getflags(ifp) | IFF_UP;
		flags.ifr_flagshigh = if_getflags(ifp) >> 16;
		error = ifhwioctl(SIOCSIFFLAGS, ifp, (caddr_t)&flags,
		    curthread);
		if (error != 0)
			goto out_ifp;
	}
	NET_EPOCH_ENTER(et);
	ifa = ifa_ifwithaddr((const struct sockaddr *)&request.ifra_addr);
	if (ifa == NULL || ifa->ifa_ifp != ifp ||
	    (if_getflags(ifp) & IFF_UP) == 0)
		error = ESTALE;
	NET_EPOCH_EXIT(et);
out_ifp:
	if_rele(ifp);
out_vnet:
	CURVNET_RESTORE();
	return (error);
#else
	(void)initialize;
	return (EAFNOSUPPORT);
#endif
}

static int
six_boot_mountpoint(const char *path, struct vnode **vpp)
{
	struct nameidata nd;
	struct vnode *vp;
	struct vattr attr;
	char prefix[MAXPATHLEN];
	size_t end, length;
	bool device;
	int error;

	*vpp = NULL;
	length = strlcpy(prefix, path, sizeof(prefix));
	if (length >= sizeof(prefix))
		return (ENAMETOOLONG);
	device = strncmp(path, "/dev/", 5) == 0;
	for (end = 1; end <= length; end++) {
		if (end != length && path[end] != '/')
			continue;
		prefix[end] = '\0';
		NDINIT(&nd, LOOKUP, NOFOLLOW | LOCKLEAF, UIO_SYSSPACE, prefix);
		error = namei(&nd);
		prefix[end] = path[end];
		if (error != 0)
			return (error);
		NDFREE_PNBUF(&nd);
		vp = nd.ni_vp;
		VATTR_NULL(&attr);
		error = VOP_GETATTR(vp, &attr, curthread->td_ucred);
		if (error == 0 && (vp->v_type != VDIR || attr.va_uid != 0))
			error = EAUTH;
		if (error == 0 && vp->v_mount != rootvnode->v_mount &&
		    (!device || strcmp(vp->v_mount->mnt_stat.f_fstypename,
		    "devfs") != 0 || strcmp(vp->v_mount->mnt_stat.f_mntonname,
		    "/dev") != 0))
			error = EAUTH;
		if (error == 0 && device && end >= 4 &&
		    vp->v_mount == rootvnode->v_mount)
			error = EAUTH;
		if (error == 0 && vp->v_mount == rootvnode->v_mount &&
		    (vp->v_mount->mnt_flag & MNT_RDONLY) == 0)
			error = EAUTH;
		if (error == 0 && vp->v_mount != rootvnode->v_mount &&
		    (attr.va_mode & 022) != 0)
			error = EAUTH;
		if (error == 0 && end == length) {
			VI_LOCK(vp);
			if (vp->v_mountedhere != NULL ||
			    (vp->v_vflag & VV_ROOT) != 0)
				error = EBUSY;
			VI_UNLOCK(vp);
		}
		if (error != 0 || end != length) {
#ifdef SIX_DEVELOPMENT_NATIVE
			if (error == EAUTH)
				printf("SIX_BOOT_LINUX_POINT_ERROR path=%s "
				    "prefix=%zu uid=%u mode=%o type=%u readonly=%u "
				    "root=%u fs=%s\n", path, end, attr.va_uid,
				    attr.va_mode, vp->v_type,
				    (vp->v_mount->mnt_flag & MNT_RDONLY) != 0,
				    vp->v_mount == rootvnode->v_mount,
				    vp->v_mount->mnt_stat.f_fstypename);
#endif
			vput(vp);
			if (error != 0)
				return (error);
		} else {
			VOP_UNLOCK(vp);
			*vpp = vp;
		}
	}
	return (0);
}

static int
six_boot_graph_check(const struct six_boot_request *request)
{
	struct mount *mp;
	struct vnode *vp;
	u_int i;
	bool valid;

	if (request->principal != six_boot_principal ||
	    request->domain != six_boot_domain ||
	    request->generation != six_boot_generation ||
	    request->epoch != six_boot_epoch)
		return (ESTALE);
	for (i = 0; i < nitems(six_linux_mounts); i++) {
		vp = six_boot_covered[i];
		if (vp == NULL || six_boot_mounts[i] == NULL)
			return (ESTALE);
		VI_LOCK(vp);
		mp = vp->v_mountedhere;
		if (mp != NULL)
			vfs_ref(mp);
		VI_UNLOCK(vp);
		if (mp == NULL)
			return (ESTALE);
		valid = mp == six_boot_mounts[i] &&
		    bcmp(&mp->mnt_stat.f_fsid, &six_boot_fsids[i],
		    sizeof(fsid_t)) == 0;
		MNT_ILOCK(mp);
		valid = valid && (mp->mnt_kern_flag & MNTK_UNMOUNT) == 0 &&
		    mp->mnt_vnodecovered == vp &&
		    (mp->mnt_flag & (MNT_RDONLY | MNT_NOSUID | MNT_NOEXEC)) ==
		    ((six_linux_mounts[i].flags & MNT_RDONLY) |
		    MNT_NOSUID | MNT_NOEXEC);
		MNT_IUNLOCK(mp);
		valid = valid && strcmp(mp->mnt_stat.f_fstypename,
		    six_linux_mounts[i].type) == 0 &&
		    strcmp(mp->mnt_stat.f_mntonname, six_linux_mounts[i].path) == 0;
		vfs_rel(mp);
		if (!valid)
			return (ESTALE);
	}
	return (0);
}

static void
six_boot_mount_worker(void *context, int pending __unused)
{
	struct six_boot_request *request;
	struct vfsconf *types[nitems(six_linux_mounts)];
	struct mntarg *args;
	struct mount *mp;
	u_int i, mounted;
	int error, cleanup_error;

	request = context;
	memset(types, 0, sizeof(types));
	/* Only this fixed kernel boot service uses the worker's credentials. */
	if ((curthread->td_proc->p_flag & P_KPROC) == 0 ||
	    curthread->td_ucred->cr_uid != 0 ||
	    mac_six_cred_managed(curthread->td_ucred)) {
#ifdef SIX_DEVELOPMENT_NATIVE
		printf("SIX_BOOT_LINUX_ERROR stage=worker-identity error=%d\n",
		    EAUTH);
#endif
		request->error = EAUTH;
		return;
	}
	sx_xlock(&six_boot_lock);
	if (six_boot_failed) {
		error = EIO;
		goto out;
	}
	if (six_boot_ready) {
		error = six_boot_graph_check(request);
		if (error == 0)
			error = six_boot_loopback(false);
		goto out;
	}
	mounted = 0;
	for (i = 0; i < nitems(six_linux_mounts); i++) {
		/* Retain every VFS type so kernel_mount cannot autoload one. */
		types[i] = vfs_byname(six_linux_mounts[i].type);
		if (types[i] == NULL) {
			error = ENODEV;
#ifdef SIX_DEVELOPMENT_NATIVE
			printf("SIX_BOOT_LINUX_ERROR stage=vfs-type path=%s "
			    "error=%d\n", six_linux_mounts[i].path, error);
#endif
			goto unwind;
		}
		error = six_boot_mountpoint(six_linux_mounts[i].path,
		    &six_boot_covered[i]);
		if (error != 0) {
#ifdef SIX_DEVELOPMENT_NATIVE
			printf("SIX_BOOT_LINUX_ERROR stage=mountpoint path=%s "
			    "error=%d\n", six_linux_mounts[i].path, error);
#endif
			goto unwind;
		}
	}
	for (i = 0; i < nitems(six_linux_mounts); i++) {
		args = mount_arg(NULL, "fstype", six_linux_mounts[i].type, -1);
		args = mount_arg(args, "fspath", six_linux_mounts[i].path, -1);
		args = mount_arg(args, "from", "six-linux-runtime", -1);
		if (strcmp(six_linux_mounts[i].type, "fdescfs") == 0)
			args = mount_arg(args, "linrdlnk", NULL, 0);
		if (six_linux_mounts[i].size != NULL) {
			args = mount_arg(args, "size", six_linux_mounts[i].size, -1);
			args = mount_arg(args, "inodes", "16384", -1);
			args = mount_arg(args, "mode", "1777", -1);
			args = mount_arg(args, "uid", "0", -1);
			args = mount_arg(args, "gid", "0", -1);
		}
		error = kernel_mount(args, six_linux_mounts[i].flags |
		    MNT_NOSUID | MNT_NOEXEC | MNT_NOCOVER);
		if (error != 0) {
#ifdef SIX_DEVELOPMENT_NATIVE
			printf("SIX_BOOT_LINUX_ERROR stage=mount path=%s "
			    "error=%d\n", six_linux_mounts[i].path, error);
#endif
			goto unwind;
		}
		VI_LOCK(six_boot_covered[i]);
		mp = six_boot_covered[i]->v_mountedhere;
		if (mp != NULL)
			vfs_ref(mp);
		VI_UNLOCK(six_boot_covered[i]);
		KASSERT(mp != NULL, ("SIX boot mount lost its covered vnode"));
		six_boot_mounts[i] = mp;
		six_boot_fsids[i] = mp->mnt_stat.f_fsid;
		vfs_rel(mp);
		mounted++;
	}
	six_boot_principal = request->principal;
	six_boot_domain = request->domain;
	six_boot_generation = request->generation;
	six_boot_epoch = request->epoch;
	error = six_boot_graph_check(request);
	if (error == 0)
		error = six_boot_loopback(true);
	if (error != 0) {
#ifdef SIX_DEVELOPMENT_NATIVE
		printf("SIX_BOOT_LINUX_ERROR stage=graph error=%d\n", error);
#endif
		goto unwind;
	}
	six_boot_ready = true;
	goto release_types;
unwind:
	while (mounted != 0) {
		i = --mounted;
		VI_LOCK(six_boot_covered[i]);
		mp = six_boot_covered[i]->v_mountedhere;
		if (mp != NULL)
			vfs_ref(mp);
		VI_UNLOCK(six_boot_covered[i]);
		if (mp != six_boot_mounts[i] || mp == NULL ||
		    bcmp(&mp->mnt_stat.f_fsid, &six_boot_fsids[i],
		    sizeof(fsid_t)) != 0) {
			if (mp != NULL)
				vfs_rel(mp);
			six_boot_failed = true;
			error = ESTALE;
			continue;
		}
		cleanup_error = dounmount(mp, 0, curthread);
		if (cleanup_error != 0) {
			six_boot_failed = true;
			error = cleanup_error;
			continue;
		}
		six_boot_mounts[i] = NULL;
	}
	for (i = 0; i < nitems(six_linux_mounts); i++) {
		if (six_boot_mounts[i] == NULL && six_boot_covered[i] != NULL) {
			vrele(six_boot_covered[i]);
			six_boot_covered[i] = NULL;
		}
	}
release_types:
	for (i = 0; i < nitems(types); i++)
		if (types[i] != NULL)
			vfs_unref_vfsconf(types[i]);
out:
	sx_xunlock(&six_boot_lock);
	request->error = error;
}

int
six_boot_linux_mounts(uint64_t principal, uint64_t domain, uint64_t generation,
    uint64_t epoch, const struct mac_six_effect_guard *guard)
{
	struct six_boot_request request;
	int error;

	if (principal == 0 || domain == 0 || generation == 0 || epoch == 0 ||
	    guard == NULL || !guard->meg_active || guard->meg_grant_set == NULL)
		return (EAUTH);
	memset(&request, 0, sizeof(request));
	request.principal = principal;
	request.domain = domain;
	request.generation = generation;
	request.epoch = epoch;
	request.error = EIO;
	TASK_INIT(&request.task, 0, six_boot_mount_worker, &request);
	error = taskqueue_enqueue(taskqueue_thread, &request.task);
	if (error != 0)
		return (error);
	taskqueue_drain(taskqueue_thread, &request.task);
	return (request.error);
}
