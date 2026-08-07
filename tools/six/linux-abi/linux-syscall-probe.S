/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * Parametric Linux-personality deny-set probe.
 *
 * Assembled once per deny-set system call with -DSYSNR (and optional
 * -DARG0/-DARG1/-DARG2), producing a freestanding, statically linked Linux
 * ELF binary.  The probe issues exactly one Linux system call and classifies
 * the raw kernel return -- Linux reports errors as a negative errno in %rax --
 * into a distinct process exit code, mirroring tools/six/native-abi/compat-
 * freebsd.S:
 *
 *   0  denied-as-specified   the call returned -EPERM, i.e. the SIX Linux
 *                            deny-set refused it at the syscall gate
 *   1  reached-linuxulator   the call returned -ENOSYS, i.e. it was NOT
 *                            intercepted by SIX and fell through to the
 *                            Linuxulator's unimplemented stub (the expected
 *                            result of the UNCONFINED control for a syscall
 *                            the host Linuxulator does not implement)
 *   2  succeeded             the call returned success -- it must not when
 *                            confined
 *   3  wrong-errno           the call failed with some other errno (e.g. the
 *                            EINVAL/EBADF an UNCONFINED implemented call gives)
 *
 * A CONFINED run (launched under a SIX compat ticket, shadow credential) must
 * exit 0 for every deny-set probe.  The paired UNCONFINED run (the identical
 * binary executed as a plain Linux process, no ticket, no shadow) must exit
 * non-zero -- 1 or 3 depending on the call -- which proves the EPERM seen when
 * confined is produced by SIX and not by the Linuxulator or by privilege.
 */

#ifndef SYSNR
#error "define SYSNR (the Linux system-call number under test)"
#endif
#ifndef ARG0
#define	ARG0 0
#endif
#ifndef ARG1
#define	ARG1 0
#endif
#ifndef ARG2
#define	ARG2 0
#endif

#define	LINUX_EPERM	1
#define	LINUX_ENOSYS	38
#define	LINUX_SYS_exit	60

	.text
	.globl	_start
	.type	_start,@function
_start:
	movq	$SYSNR, %rax
	movq	$ARG0, %rdi
	movq	$ARG1, %rsi
	movq	$ARG2, %rdx
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	syscall

	testq	%rax, %rax
	jns	.Lsucceeded		/* rax >= 0: the call succeeded */
	cmpq	$-LINUX_EPERM, %rax
	je	.Ldenied		/* rax == -EPERM: denied by SIX */
	cmpq	$-LINUX_ENOSYS, %rax
	je	.Lenosys		/* rax == -ENOSYS: reached Linuxulator */
	movl	$3, %edi		/* other errno: wrong-errno */
	jmp	.Lexit
.Ldenied:
	xorl	%edi, %edi		/* 0 */
	jmp	.Lexit
.Lenosys:
	movl	$1, %edi		/* 1 */
	jmp	.Lexit
.Lsucceeded:
	movl	$2, %edi		/* 2 */
.Lexit:
	movq	$LINUX_SYS_exit, %rax
	syscall
	ud2
	.size	_start, .-_start

	.section .note.GNU-stack,"",@progbits
