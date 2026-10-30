/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * SIX Linux personality: per-system-call confinement.
 *
 * The 64-bit Linuxulator publishes the entire Linux system-call table to any
 * process that carries the Linux personality.  Most of that table is harmless
 * under SIX -- futex, epoll and ordinary file calls run inside
 * the SIX domain that already contains the process.  A confined process must
 * however never be able to reach the handful of Linux calls that would let it
 * manufacture its own kernel-visible isolation, load code into the kernel, or
 * step outside the domain that holds it:
 *
 *   - namespaces:   unshare, setns, clone/clone3 with any CLONE_NEW* flag
 *   - filtering:    seccomp, prctl(PR_SET_SECCOMP), bpf
 *   - fs topology:  mount, umount2, pivot_root, chroot
 *   - kernel image: kexec_load, kexec_file_load,
 *                   init_module, finit_module, delete_module
 *   - inspection:   ptrace, process_vm_readv, process_vm_writev
 *   - handoff:      userfaultfd, io_uring_setup
 *   - devices:      ioctl requests outside a small terminal/descriptor allowlist
 *   - networking:   sockets outside AF_UNIX, which must pass through a service
 *
 * Local sockets stay available because Wayland, D-Bus and every toolkit built
 * on them need AF_UNIX.  Creation is the only point where the family is
 * visible here; the socket itself is then labelled for the domain that made it
 * and every later operation on it passes through the MAC policy, which refuses
 * a socket the caller holds no grant for.
 *
 * Per the SIX charter a workload that genuinely needs Linux cgroups,
 * namespaces, seccomp or an unsupported ioctl must run in a signed guest, not
 * on the host.  This file is the deny-set that enforces that boundary.  It is
 * evaluated for every Linux system call issued by a process whose credential
 * carries CRED_FLAG_SIX_SHADOW; unconfined Linux processes are untouched and
 * fall through to the ordinary Linuxulator entry points.
 *
 * The discriminator is deliberately *not* privilege.  A confined native SIX
 * task is also stripped of privilege (priv_check_cred_pre denies every
 * privilege to a shadow credential), yet it is still allowed to attempt the
 * FreeBSD equivalents of these operations.  What a confined *Linux* task must
 * additionally lose is the Linux syscall table's own escape hatches, and that
 * is a property of the table, not of the credential's privilege set.  Denial
 * is therefore reported as EPERM at the syscall gate, before the Linuxulator
 * handler ever runs, which is observably distinct from the ENOSYS that the
 * Linuxulator returns for the same call when it is left unimplemented on the
 * host.
 */

#include "opt_six.h"

#include <sys/param.h>
#include <sys/kernel.h>
#include <sys/systm.h>
#include <sys/proc.h>
#include <sys/sysent.h>
#include <sys/syslog.h>
#include <sys/ucred.h>
#include <sys/six_abi.h>

#include <machine/../linux/linux.h>
#include <machine/../linux/linux_syscall.h>
#ifdef __amd64__
#include <amd64/linux32/linux32_syscall.h>
#endif

#include <compat/linux/linux_fork.h>
#include <compat/linux/linux_ioctl.h>
#include <compat/linux/linux_misc.h>

#include <six/six_linux_policy.h>

/*
 * Every CLONE_NEW* flag -- the namespace-creating bits of clone(2)/clone3(2).
 * Presence of any of these turns an otherwise ordinary thread/process
 * creation into a request for a new namespace, which is denied.
 */
#define	SIX_LINUX_CLONE_NS_MASK						\
	((uint64_t)(LINUX_CLONE_NEWTIME | LINUX_CLONE_NEWNS |		\
	    LINUX_CLONE_NEWCGROUP | LINUX_CLONE_NEWUTS |		\
	    LINUX_CLONE_NEWIPC | LINUX_CLONE_NEWUSER |			\
	    LINUX_CLONE_NEWPID | LINUX_CLONE_NEWNET))

#define	SIX_LINUX_IOCTL_TYPE(request)	(((request) >> 8) & 0xff)

/*
 * ioctl(2) requests a confined Linux process may still issue.  The set is
 * intentionally minimal and fail-closed: ordinary terminal sizing/attribute
 * and per-descriptor control calls that unprivileged programs rely on, plus
 * the DRM and dma-buf request families a Wayland client and Mesa issue on a
 * render node.  Those families reach a device only through a descriptor the
 * MAC policy already admitted when the node was opened.  Any request outside
 * this set -- device configuration, networking, KVM, /dev/mem and friends --
 * is denied and must be performed inside a signed guest.
 */
static bool
six_linux_ioctl_allowed(uint64_t request)
{

	if ((request >> 32) == 0) {
		switch (SIX_LINUX_IOCTL_TYPE(request)) {
		case 'd':
		case 'b':
			return (true);
		default:
			break;
		}
	}
	switch (request) {
	case LINUX_TCGETS:
	case LINUX_TCSETS:
	case LINUX_TIOCGWINSZ:
	case LINUX_TIOCSWINSZ:
	case LINUX_TIOCGPGRP:
	case LINUX_TIOCSPGRP:
	case LINUX_TIOCGPTN:
	case LINUX_FIONREAD:
	case LINUX_FIONBIO:
	case LINUX_FIOCLEX:
	case LINUX_FIONCLEX:
		return (true);
	default:
		return (false);
	}
}

/*
 * Pure deny-set decision on a syscall number and the first two register
 * arguments.  No process state or user memory is touched, which lets the
 * kernel selftest drive it with a static table.  Returns 0 to allow or EPERM
 * to deny.  clone3(2) is handled separately because its flags live behind a
 * user pointer (see six_linux_clone3_decision()).
 */
int
six_linux_policy_arg_decision(u_int code, uint64_t arg0, uint64_t arg1)
{

	switch (code) {
	/* Namespaces and confinement escape. */
	case LINUX_SYS_linux_unshare:
	case LINUX_SYS_linux_setns:
	/* System-call filtering and eBPF. */
	case LINUX_SYS_linux_seccomp:
	case LINUX_SYS_linux_bpf:
	/* Filesystem topology. */
	case LINUX_SYS_linux_mount:
#ifdef LINUX_SYS_linux_umount
	case LINUX_SYS_linux_umount:
#else
	case 39:	/* arm64 umount2 is unimplemented in the Linuxulator. */
#endif
	case LINUX_SYS_linux_pivot_root:
	case LINUX_SYS_chroot:
	/* Kernel image and module control. */
	case LINUX_SYS_linux_kexec_load:
	case LINUX_SYS_linux_kexec_file_load:
	case LINUX_SYS_linux_init_module:
	case LINUX_SYS_linux_finit_module:
	case LINUX_SYS_linux_delete_module:
	/* Cross-process inspection. */
	case LINUX_SYS_linux_ptrace:
	case LINUX_SYS_linux_process_vm_readv:
	case LINUX_SYS_linux_process_vm_writev:
	/* Page-fault handoff and asynchronous I/O rings. */
	case LINUX_SYS_linux_userfaultfd:
	case LINUX_SYS_linux_io_uring_setup:
		return (EPERM);
	case LINUX_SYS_linux_socket:
	case LINUX_SYS_linux_socketpair:
		/* Network families belong to a native SIX service. */
		if (arg0 != LINUX_AF_UNIX)
			return (EPERM);
		return (0);
	case LINUX_SYS_linux_clone:
		/* Legacy clone: flags are the first register argument. */
		if ((arg0 & SIX_LINUX_CLONE_NS_MASK) != 0)
			return (EPERM);
		return (0);
	case LINUX_SYS_linux_prctl:
		/* Only the seccomp installer is denied; other prctls pass. */
		if (arg0 == LINUX_PR_SET_SECCOMP)
			return (EPERM);
		return (0);
	case LINUX_SYS_linux_ioctl:
		/* arg1 is the request; deny anything off the allowlist. */
		if (!six_linux_ioctl_allowed(arg1))
			return (EPERM);
		return (0);
	default:
		return (0);
	}
}

/*
 * clone3(2) takes a pointer to struct clone_args and its size.  The flags are
 * the first 64-bit field of that structure, so read them from user space and
 * apply the same namespace test as legacy clone(2).  A confined process that
 * is merely creating a thread (CLONE_VM|CLONE_THREAD|... without CLONE_NEW*)
 * is allowed, so threaded Linux programs keep working.  If the argument cannot
 * be read the decision defers to the real handler, which will report the
 * fault or size error itself.
 */
static int
six_linux_clone3_decision(const register_t *args)
{
	uint64_t flags;
	int error;

	if ((uint64_t)args[1] < sizeof(flags))
		return (0);
	error = copyin((const void *)(uintptr_t)args[0], &flags, sizeof(flags));
	if (error != 0)
		return (0);
	if ((flags & SIX_LINUX_CLONE_NS_MASK) != 0)
		return (EPERM);
	return (0);
}

/*
 * Emit a rate-limited notice when a confined process is denied so the denial
 * is diagnosable without letting a hostile workload flood the log.
 */
static void
six_linux_policy_report(struct thread *td, u_int code)
{
	static struct timeval lasttime;
	static int curpps;

	if (ppsratecheck(&lasttime, &curpps, 1))
		log(LOG_NOTICE,
		    "six: confined Linux pid %d (%s) denied syscall %u "
		    "(status 0x%x)\n", td->td_proc->p_pid, td->td_proc->p_comm,
		    code, SIX_STATUS_LINUX_DENIED);
}

/*
 * Syscall-entry gate.  Called from the Linux sysvec sv_fetch_syscall_args
 * wrapper after the arguments have been fetched.  Unconfined Linux processes
 * (no shadow credential) are always allowed here; only a SIX-confined process
 * is measured against the deny-set.  A nonzero return aborts the system call
 * in syscallenter() before the handler runs and is delivered to user space as
 * the corresponding Linux errno.
 */
int
six_linux_policy_check(struct thread *td)
{
	struct syscall_args *sa;
	int error;

	if ((td->td_ucred->cr_flags & CRED_FLAG_SIX_SHADOW) == 0)
		return (0);

	sa = &td->td_sa;
	if (sa->code == LINUX_SYS_linux_clone3)
		error = six_linux_clone3_decision(sa->args);
	else
		error = six_linux_policy_arg_decision(sa->code,
		    (uint64_t)sa->args[0], (uint64_t)sa->args[1]);

	if (error != 0)
		six_linux_policy_report(td, sa->code);
	return (error);
}

#ifdef __amd64__
int
six_linux32_policy_arg_decision(u_int code, uint32_t arg0, uint32_t arg1)
{

	switch (code) {
	case LINUX32_SYS_linux_socketcall:
	case LINUX32_SYS_linux_unshare:
	case LINUX32_SYS_linux_setns:
	case LINUX32_SYS_linux_seccomp:
	case LINUX32_SYS_linux_bpf:
	case LINUX32_SYS_linux_mount:
	case LINUX32_SYS_linux_oldumount:
	case LINUX32_SYS_linux_umount:
	case LINUX32_SYS_linux_pivot_root:
	case LINUX32_SYS_chroot:
	case LINUX32_SYS_linux_kexec_load:
	case LINUX32_SYS_linux_init_module:
	case LINUX32_SYS_linux_finit_module:
	case LINUX32_SYS_linux_delete_module:
	case LINUX32_SYS_linux_ptrace:
	case LINUX32_SYS_linux_process_vm_readv:
	case LINUX32_SYS_linux_process_vm_writev:
	case LINUX32_SYS_linux_userfaultfd:
	case LINUX32_SYS_linux_io_uring_setup:
		return (EPERM);
	case LINUX32_SYS_linux_socket:
		return (six_linux_policy_arg_decision(LINUX_SYS_linux_socket,
		    arg0, arg1));
	case LINUX32_SYS_linux_socketpair:
		return (six_linux_policy_arg_decision(
		    LINUX_SYS_linux_socketpair, arg0, arg1));
	case LINUX32_SYS_linux_clone:
		return (six_linux_policy_arg_decision(LINUX_SYS_linux_clone,
		    arg0, arg1));
	case LINUX32_SYS_linux_prctl:
		return (six_linux_policy_arg_decision(LINUX_SYS_linux_prctl,
		    arg0, arg1));
	case LINUX32_SYS_linux_ioctl:
		return (six_linux_policy_arg_decision(LINUX_SYS_linux_ioctl,
		    arg0, arg1));
	default:
		return (0);
	}
}

int
six_linux32_policy_check(struct thread *td)
{
	struct syscall_args *sa;
	register_t args[2];
	int error;

	if ((td->td_ucred->cr_flags & CRED_FLAG_SIX_SHADOW) == 0)
		return (0);
	sa = &td->td_sa;
	if (sa->code == LINUX32_SYS_linux_clone3) {
		args[0] = (uint32_t)sa->args[0];
		args[1] = (uint32_t)sa->args[1];
		error = six_linux_clone3_decision(args);
	} else {
		error = six_linux32_policy_arg_decision(sa->code,
		    (uint32_t)sa->args[0], (uint32_t)sa->args[1]);
	}
	if (error != 0)
		six_linux_policy_report(td, sa->code);
	return (error);
}

#ifdef SIX_DEVELOPMENT_NATIVE
static void
six_linux32_policy_test(void *arg __unused)
{
	static const u_int denied[] = {
		21, 22, 26, 52, 61, 102, 128, 129, 217, 283, 310,
		346, 347, 348, 350, 354, 357, 374, 425
	};
	static const struct {
		u_int code;
		uint32_t arg0;
		uint32_t arg1;
	} allowed[] = {
		{ 3, 0, 0 }, { 4, 0, 0 }, { 20, 0, 0 },
		{ 295, 0, 0 }, { 240, 0, 0 }, { 329, 0, 0 },
		{ 120, LINUX_CLONE_VM | LINUX_CLONE_THREAD, 0 },
		{ 172, LINUX_PR_SET_NAME, 0 }, { 54, 0, LINUX_TCGETS },
		{ 359, LINUX_AF_UNIX, 1 }, { 360, LINUX_AF_UNIX, 1 },
		{ 361, 0, 0 }, { 362, 0, 0 }, { 370, 0, 0 },
		{ 372, 0, 0 }, { 337, 0, 0 }, { 345, 0, 0 }
	};
	uint32_t bit;
	u_int ndeny;
	size_t i;

	for (i = 0; i < nitems(allowed); i++) {
		if (six_linux32_policy_arg_decision(allowed[i].code,
		    allowed[i].arg0, allowed[i].arg1) != 0)
			goto fail;
	}
	for (i = 0; i < nitems(denied); i++) {
		if (six_linux32_policy_arg_decision(denied[i], 0, 0) !=
		    EPERM)
			goto fail;
	}
	ndeny = nitems(denied);
	for (bit = 1; bit != 0; bit <<= 1) {
		if ((bit & SIX_LINUX_CLONE_NS_MASK) == 0)
			continue;
		if (six_linux32_policy_arg_decision(120, bit, 0) != EPERM)
			goto fail;
		ndeny++;
	}
	if (six_linux32_policy_arg_decision(172, LINUX_PR_SET_SECCOMP,
	    0) != EPERM || six_linux32_policy_arg_decision(54, 0,
	    0x8912) != EPERM || six_linux32_policy_arg_decision(359,
	    LINUX_AF_INET, 1) != EPERM || six_linux32_policy_arg_decision(360,
	    LINUX_AF_INET, 1) != EPERM)
		goto fail;
	ndeny += 4;
	printf("SIX_L2_LINUX32_POLICY_OK allowed=%zu denied=%u\n",
	    nitems(allowed), ndeny);
	return;
fail:
	printf("SIX_L2_LINUX32_POLICY_FAIL case=%zu\n", i);
}
SYSINIT(six_linux32_policy, SI_SUB_KTHREAD_INIT, SI_ORDER_ANY,
    six_linux32_policy_test, NULL);
#endif
#endif
