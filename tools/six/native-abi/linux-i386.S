/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <i386/linux/linux_syscall.h>

	.text
	.globl	_start
	.type	_start,@function
_start:
#ifdef SIX_DEVELOPER_LINUX
	movl	$LINUX_SYS_linux_getuid, %eax
	int	$0x80
	cmpl	$1002, %eax
	jne	.Lbad_identity
	movl	$LINUX_SYS_linux_getgid, %eax
	int	$0x80
	cmpl	$1002, %eax
	jne	.Lbad_identity
	movl	$LINUX_SYS_setuid, %eax
	xorl	%ebx, %ebx
	int	$0x80
	cmpl	$-1, %eax
	jne	.Lbad_identity
	movl	$LINUX_SYS_linux_execve, %eax
	movl	$.Lnative, %ebx
	movl	$.Lnative_argv, %ecx
	movl	$.Lnative_env, %edx
	int	$0x80
	cmpl	$-6, %eax
	jne	.Lbad_identity
	movl	%esp, %edi
	andl	$-16, %esp
	call	six_linux_pipe_probe
	testl	%eax, %eax
	jnz	.Lmemory_done
	call	six_linux_memory_probe
.Lmemory_done:
	movl	%edi, %esp
	testl	%eax, %eax
	jz	.Lpipe_ready
	movl	%eax, %ebx
	jmp	.Lexit
.Lpipe_ready:
#endif
	xorl	%eax, %eax
	cmpl	$1, (%esp)
	je	.Lmode_ready
	cmpl	$2, (%esp)
	jne	.Lbad_arguments
	movl	$4, %eax
.Lmode_ready:
	subl	$12, %esp
	movl	%eax, 0(%esp)
	movl	$0, 4(%esp)
	movl	$.Lcases, 8(%esp)
.Lnext:
	movl	8(%esp), %edi
	movl	0(%edi), %eax
	movl	4(%edi), %ebx
	movl	8(%edi), %ecx
	movl	12(%edi), %edx
	xorl	%esi, %esi
	xorl	%edi, %edi
	xorl	%ebp, %ebp
	int	$0x80
	movl	$2, %ebx
	testl	%eax, %eax
	jns	.Lclassify
	xorl	%ebx, %ebx
	cmpl	$-1, %eax
	je	.Lclassify
	movl	$1, %ebx
	cmpl	$-38, %eax
	je	.Lclassify
	movl	$3, %ebx
.Lclassify:
	movl	8(%esp), %edi
	movl	0(%esp), %ecx
	cmpl	16(%edi,%ecx), %ebx
	jne	.Lfailed
	addl	$24, 8(%esp)
	incl	4(%esp)
	cmpl	$.Lend, 8(%esp)
	jb	.Lnext
	xorl	%ebx, %ebx
	jmp	.Lexit
.Lfailed:
	movl	4(%esp), %ebx
	addl	$10, %ebx
	jmp	.Lexit
.Lbad_arguments:
	movl	$100, %ebx
	jmp	.Lexit
#ifdef SIX_DEVELOPER_LINUX
.Lbad_identity:
	movl	$101, %ebx
#endif
.Lexit:
	movl	$LINUX_SYS_linux_exit, %eax
	int	$0x80
	ud2
	.size	_start, .-_start

	.section .rodata
	.balign	4
.Lcases:
#include "linux32-matrix.inc"
.Lend:
#ifdef SIX_DEVELOPER_LINUX
.Lnative:
	.asciz	"/usr/local/libexec/six-native-root"
	.balign	4
.Lnative_argv:
	.long	.Lnative, 0
.Lnative_env:
	.long	0
#endif
	.section .note.GNU-stack,"",@progbits
