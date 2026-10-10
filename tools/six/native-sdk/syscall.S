/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#if defined(__amd64__) && !defined(__aarch64__)
	.text
	.globl	__six_syscall4
	.hidden	__six_syscall4
	.type	__six_syscall4,@function
__six_syscall4:
	pushq	%r12
	movq	%r9, %r12
	movq	%rdi, %rax
	movq	%rsi, %rdi
	movq	%rdx, %rsi
	movq	%rcx, %rdx
	movq	%r8, %r10
	syscall
	jc	1f
	testq	%r12, %r12
	je	2f
	movq	%rax, (%r12)
2:
	xorl	%eax, %eax
1:
	popq	%r12
	ret
	.size	__six_syscall4, .-__six_syscall4

	.globl	__six_syscall5
	.hidden	__six_syscall5
	.type	__six_syscall5,@function
__six_syscall5:
	pushq	%r12
	movq	16(%rsp), %r12
	movq	%rdi, %rax
	movq	%rsi, %rdi
	movq	%rdx, %rsi
	movq	%rcx, %rdx
	movq	%r8, %r10
	movq	%r9, %r8
	syscall
	jc	3f
	testq	%r12, %r12
	je	4f
	movq	%rax, (%r12)
4:
	xorl	%eax, %eax
3:
	popq	%r12
	ret
	.size	__six_syscall5, .-__six_syscall5
#elif defined(__aarch64__) && !defined(__amd64__)
	.text
	.globl	__six_syscall4
	.hidden	__six_syscall4
	.type	__six_syscall4,%function
__six_syscall4:
	mov	x8, x0
	mov	x0, x1
	mov	x1, x2
	mov	x2, x3
	mov	x3, x4
	svc	#0
	b.cs	1f
	cbz	x5, 2f
	str	x0, [x5]
2:
	mov	w0, #0
1:
	ret
	.size	__six_syscall4, .-__six_syscall4

	.globl	__six_syscall5
	.hidden	__six_syscall5
	.type	__six_syscall5,%function
__six_syscall5:
	mov	x8, x0
	mov	x0, x1
	mov	x1, x2
	mov	x2, x3
	mov	x3, x4
	mov	x4, x5
	svc	#0
	b.cs	3f
	cbz	x6, 4f
	str	x0, [x6]
4:
	mov	w0, #0
3:
	ret
	.size	__six_syscall5, .-__six_syscall5
#else
#error unsupported SIX native SDK architecture
#endif

#if defined(__amd64__)
	.section .note.GNU-stack,"",@progbits
#else
	.section .note.GNU-stack,"",%progbits
#endif
