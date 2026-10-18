/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <amd64/linux/linux_syscall.h>

	.text
	.globl	_start
	.type	_start,@function
_start:
#ifdef SIX_DEVELOPER_LINUX
	movl	$LINUX_SYS_linux_getuid, %eax
	syscall
	cmpq	$1002, %rax
	jne	.Lbad_identity
	movl	$LINUX_SYS_linux_getgid, %eax
	syscall
	cmpq	$1002, %rax
	jne	.Lbad_identity
	movl	$LINUX_SYS_setuid, %eax
	xorl	%edi, %edi
	syscall
	cmpq	$-1, %rax
	jne	.Lbad_identity
	movl	$LINUX_SYS_linux_execve, %eax
	leaq	.Lnative(%rip), %rdi
	leaq	.Lnative_argv(%rip), %rsi
	leaq	.Lnative_env(%rip), %rdx
	syscall
	cmpq	$-6, %rax
	jne	.Lbad_identity
	movq	%rsp, %r15
	andq	$-16, %rsp
	call	six_linux_pipe_probe
	testl	%eax, %eax
	jnz	.Lmemory_done
	call	six_linux_memory_probe
.Lmemory_done:
	movq	%r15, %rsp
	testl	%eax, %eax
	jz	.Lpipe_ready
	movl	%eax, %edi
	jmp	.Lexit
.Lpipe_ready:
#endif
	/* The same ELF is the control when given a second argument. */
	xorl	%r14d, %r14d
	cmpq	$1, (%rsp)
	je	.Lmode_ready
	cmpq	$2, (%rsp)
	jne	.Lbad_arguments
	movl	$8, %r14d
.Lmode_ready:
	leaq	.Lcases(%rip), %r12
	xorl	%r13d, %r13d
.Lnext:
	movq	0(%r12), %rax
	movq	8(%r12), %rdi
	movq	16(%r12), %rsi
	movq	24(%r12), %rdx
	xorl	%r10d, %r10d
	xorl	%r8d, %r8d
	xorl	%r9d, %r9d
	syscall
	movl	$2, %ebx
	testq	%rax, %rax
	jns	.Lclassify
	xorl	%ebx, %ebx
	cmpq	$-1, %rax
	je	.Lclassify
	movl	$1, %ebx
	cmpq	$-38, %rax
	je	.Lclassify
	movl	$3, %ebx
.Lclassify:
	cmpq	32(%r12,%r14), %rbx
	jne	.Lfailed
	addq	$48, %r12
	incl	%r13d
	leaq	.Lend(%rip), %rax
	cmpq	%rax, %r12
	jb	.Lnext
	xorl	%edi, %edi
	jmp	.Lexit
.Lfailed:
	leal	10(%r13), %edi
	jmp	.Lexit
.Lbad_arguments:
	movl	$100, %edi
	jmp	.Lexit
#ifdef SIX_DEVELOPER_LINUX
.Lbad_identity:
	movl	$101, %edi
#endif
.Lexit:
	movl	$LINUX_SYS_linux_exit, %eax
	syscall
	ud2
	.size	_start, .-_start

	.section .rodata
	.balign	8
.Lcases:
#include "linux-matrix.inc"
.Lend:
#ifdef SIX_DEVELOPER_LINUX
.Lnative:
	.asciz	"/usr/local/libexec/six-native-root"
	.balign	8
.Lnative_argv:
	.quad	.Lnative, 0
.Lnative_env:
	.quad	0
#endif
	.section .note.GNU-stack,"",@progbits
