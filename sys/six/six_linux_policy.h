/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * Per-syscall confinement policy for the SIX Linux personality.
 */

#ifndef _SIX_SIX_LINUX_POLICY_H_
#define	_SIX_SIX_LINUX_POLICY_H_

struct thread;

/*
 * Evaluate the deny-set against a Linux system-call number and the first
 * two register arguments.  This is the pure decision used by the kernel
 * selftest; it does not touch process state or user memory.  Returns 0 to
 * allow the call or a BSD errno (EPERM) to deny it.
 */
int	six_linux_policy_arg_decision(u_int code, uint64_t arg0, uint64_t arg1);

/*
 * Gate invoked from the Linux sysvec sv_fetch_syscall_args wrapper for every
 * Linux system call.  Confinement is applied only to credentials carrying
 * CRED_FLAG_SIX_SHADOW; an unconfined Linux process is always allowed here
 * and reaches the ordinary Linuxulator entry point.  Returns 0 to allow, or
 * a BSD errno to fail the call before it executes.
 */
int	six_linux_policy_check(struct thread *td);

#ifdef __amd64__
int	six_linux32_policy_arg_decision(u_int, uint32_t, uint32_t);
int	six_linux32_policy_check(struct thread *);
#endif

#endif /* _SIX_SIX_LINUX_POLICY_H_ */
