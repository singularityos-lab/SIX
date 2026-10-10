/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <sys/six_abi.h>
#include <sys/six_syscall.h>

#ifndef SIX_NOTE_EPOCH
#define	SIX_NOTE_EPOCH		SIX_ABI_EPOCH
#endif
#ifndef SIX_NOTE_STRUCT_SIZE
#define	SIX_NOTE_STRUCT_SIZE	SIX_ABI_NOTE_SIZE
#endif
#ifndef SIX_NOTE_HEADER_DESCSZ
#define	SIX_NOTE_HEADER_DESCSZ	SIX_ABI_NOTE_SIZE
#endif
#ifndef SIX_NOTE_FEATURES
#define	SIX_NOTE_FEATURES	SIX_ABI_SUPPORTED_FEATURES
#endif
#ifndef SIX_NOTE_MIN_BUILD_ID
#define	SIX_NOTE_MIN_BUILD_ID	SIX_ABI_KERNEL_BUILD_ID
#endif
#ifndef SIX_NOTE_RESERVED0
#define	SIX_NOTE_RESERVED0	0
#endif

	.macro	six_emit_note
	.long	SIX_ABI_NOTE_NAMESZ
	.long	SIX_NOTE_HEADER_DESCSZ
	.long	NT_SIX_ABI
	.asciz	SIX_ABI_NOTE_VENDOR
	.balign	SIX_ABI_NOTE_ALIGN
	.long	SIX_NOTE_EPOCH
	.long	SIX_NOTE_STRUCT_SIZE
	.quad	SIX_NOTE_FEATURES
	.quad	SIX_NOTE_MIN_BUILD_ID
	.quad	SIX_NOTE_RESERVED0
	.quad	0
	.endm

#ifndef SIX_OMIT_NOTE
	.section .note.six,"a",@note
	.balign	SIX_ABI_NOTE_ALIGN
	six_emit_note
#ifdef SIX_NOTE_DUPLICATE
	six_emit_note
#endif
#endif

#ifndef SIX_AUTHORITY_START
	.text
	.globl	_start
	.type	_start,@function
_start:
	leaq	six_info(%rip), %rdi
	movl	$SIX_ABI_INFO_SIZE, %esi
	movl	$SIX_SYS_six_abi_query, %eax
	syscall
	jc	.Lquery_failed
	testq	%rax, %rax
	jne	.Lquery_failed

	cmpl	$SIX_ABI_INFO_SIZE, SIX_ABI_INFO_SIZE_OFFSET(%rdi)
	jne	.Lbad_size
	cmpl	$SIX_ABI_EPOCH, SIX_ABI_INFO_EPOCH_OFFSET(%rdi)
	jne	.Lbad_epoch
	movabsq	$SIX_ABI_SUPPORTED_FEATURES, %rax
	cmpq	%rax, SIX_ABI_INFO_FEATURES_OFFSET(%rdi)
	jne	.Lbad_features
	movabsq	$SIX_ABI_KERNEL_BUILD_ID, %rax
	cmpq	%rax, SIX_ABI_INFO_BUILD_ID_OFFSET(%rdi)
	jne	.Lbad_build_id
	cmpl	$SIX_PERSONALITY_NATIVE, SIX_ABI_INFO_PERSONALITY_OFFSET(%rdi)
	jne	.Lbad_personality
	cmpl	$0, SIX_ABI_INFO_RESERVED0_OFFSET(%rdi)
	jne	.Lbad_reserved
	cmpq	$0, SIX_ABI_INFO_RESERVED_OFFSET(%rdi)
	jne	.Lbad_reserved
	cmpq	$0, SIX_ABI_INFO_RESERVED_OFFSET + 8(%rdi)
	jne	.Lbad_reserved

	movl	$SIX_SYS_MAXSYSCALL, %eax
	syscall
	jnc	.Lunknown_accepted
	cmpl	$SIX_STATUS_NOT_SUPPORTED, %eax
	jne	.Lunknown_errno

	movl	$SIX_SYS_six_task_exit, %edi
	xorl	%eax, %eax
	syscall
	jnc	.Lreserved_accepted
	cmpl	$SIX_STATUS_NOT_SUPPORTED, %eax
	jne	.Lreserved_errno

	xorl	%edi, %edi
	jmp	.Lexit

.Lquery_failed:
	movl	$11, %edi
	jmp	.Lexit
.Lbad_size:
	movl	$12, %edi
	jmp	.Lexit
.Lbad_epoch:
	movl	$13, %edi
	jmp	.Lexit
.Lbad_features:
	movl	$14, %edi
	jmp	.Lexit
.Lbad_build_id:
	movl	$15, %edi
	jmp	.Lexit
.Lbad_personality:
	movl	$16, %edi
	jmp	.Lexit
.Lbad_reserved:
	movl	$17, %edi
	jmp	.Lexit
.Lunknown_accepted:
	movl	$18, %edi
	jmp	.Lexit
.Lunknown_errno:
	movl	$19, %edi
	jmp	.Lexit
.Lreserved_accepted:
	movl	$20, %edi
	jmp	.Lexit
.Lreserved_errno:
	movl	$21, %edi
.Lexit:
	movl	$SIX_SYS_six_task_exit, %eax
	syscall
	ud2
	.size	_start, .-_start

	.bss
	.balign	8
six_info:
	.zero	SIX_ABI_INFO_SIZE
#endif

	.section .note.GNU-stack,"",@progbits
