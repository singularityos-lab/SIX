/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#if defined(__amd64__)
	.text
	.globl	_start
	.type	_start,@function
_start:
	movl	$4, %eax
	movl	$1, %edi
	leaq	probe(%rip), %rsi
	movl	$1, %edx
	syscall
	jnc	.Lfd_not_closed
	cmpl	$9, %eax
	jne	.Lfailed
	xorl	%edi, %edi
	jmp	.Lexit
.Lfd_not_closed:
	movl	$2, %edi
	jmp	.Lexit
.Lfailed:
	movl	$3, %edi
.Lexit:
	movl	$1, %eax
	syscall
	ud2
	.size	_start, .-_start
#elif defined(__aarch64__)
	.text
	.globl	_start
	.type	_start,%function
_start:
	mov	x0, #1
	adrp	x1, probe
	add	x1, x1, :lo12:probe
	mov	x2, #1
	mov	x8, #4
	svc	#0
	b.cc	.Lfd_not_closed
	cmp	x0, #9
	b.ne	.Lfailed
	mov	x0, #0
	b	.Lexit
.Lfd_not_closed:
	mov	x0, #2
	b	.Lexit
.Lfailed:
	mov	x0, #3
.Lexit:
	mov	x8, #1
	svc	#0
	brk	#0
	.size	_start, .-_start
#else
#error unsupported compatibility target architecture
#endif

	.section .rodata
probe:
	.byte	0

	.section .note.GNU-stack,"",@progbits
