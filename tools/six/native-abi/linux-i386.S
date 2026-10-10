/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <i386/linux/linux_syscall.h>

	.text
	.globl	_start
	.type	_start,@function
_start:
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
	.section .note.GNU-stack,"",@progbits
