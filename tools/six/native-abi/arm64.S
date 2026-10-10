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
	.section .note.six,"a",%note
	.balign	SIX_ABI_NOTE_ALIGN
	six_emit_note
#ifdef SIX_NOTE_DUPLICATE
	six_emit_note
#endif
#endif

#ifndef SIX_AUTHORITY_START
	.text
	.globl	_start
	.type	_start,%function
_start:
	adrp	x9, six_info
	add	x9, x9, :lo12:six_info
	mov	x0, x9
	mov	w1, #SIX_ABI_INFO_SIZE
	mov	x8, #SIX_SYS_six_abi_query
	svc	#0
	b.cs	.Lquery_failed
	cbnz	x0, .Lquery_failed

	ldr	w2, [x9, #SIX_ABI_INFO_SIZE_OFFSET]
	cmp	w2, #SIX_ABI_INFO_SIZE
	b.ne	.Lbad_size
	ldr	w2, [x9, #SIX_ABI_INFO_EPOCH_OFFSET]
	cmp	w2, #SIX_ABI_EPOCH
	b.ne	.Lbad_epoch
	ldr	x2, [x9, #SIX_ABI_INFO_FEATURES_OFFSET]
	ldr	x3, =SIX_ABI_SUPPORTED_FEATURES
	cmp	x2, x3
	b.ne	.Lbad_features
	ldr	x2, [x9, #SIX_ABI_INFO_BUILD_ID_OFFSET]
	ldr	x3, =SIX_ABI_KERNEL_BUILD_ID
	cmp	x2, x3
	b.ne	.Lbad_build_id
	ldr	w2, [x9, #SIX_ABI_INFO_PERSONALITY_OFFSET]
	cmp	w2, #SIX_PERSONALITY_NATIVE
	b.ne	.Lbad_personality
	ldr	w2, [x9, #SIX_ABI_INFO_RESERVED0_OFFSET]
	cbnz	w2, .Lbad_reserved
	ldr	x2, [x9, #SIX_ABI_INFO_RESERVED_OFFSET]
	cbnz	x2, .Lbad_reserved
	ldr	x2, [x9, #(SIX_ABI_INFO_RESERVED_OFFSET + 8)]
	cbnz	x2, .Lbad_reserved

	mov	x8, #SIX_SYS_MAXSYSCALL
	svc	#0
	b.cc	.Lunknown_accepted
	mov	x3, #SIX_STATUS_NOT_SUPPORTED
	cmp	x0, x3
	b.ne	.Lunknown_errno

	mov	x0, #SIX_SYS_six_task_exit
	mov	x8, #0
	svc	#0
	b.cc	.Lreserved_accepted
	mov	x3, #SIX_STATUS_NOT_SUPPORTED
	cmp	x0, x3
	b.ne	.Lreserved_errno

	mov	w0, #0
	b	.Lexit

.Lquery_failed:
	mov	w0, #11
	b	.Lexit
.Lbad_size:
	mov	w0, #12
	b	.Lexit
.Lbad_epoch:
	mov	w0, #13
	b	.Lexit
.Lbad_features:
	mov	w0, #14
	b	.Lexit
.Lbad_build_id:
	mov	w0, #15
	b	.Lexit
.Lbad_personality:
	mov	w0, #16
	b	.Lexit
.Lbad_reserved:
	mov	w0, #17
	b	.Lexit
.Lunknown_accepted:
	mov	w0, #18
	b	.Lexit
.Lunknown_errno:
	mov	w0, #19
	b	.Lexit
.Lreserved_accepted:
	mov	w0, #20
	b	.Lexit
.Lreserved_errno:
	mov	w0, #21
.Lexit:
	mov	x8, #SIX_SYS_six_task_exit
	svc	#0
	brk	#0
	.size	_start, .-_start

	.bss
	.balign	8
six_info:
	.zero	SIX_ABI_INFO_SIZE
#endif

	.section .note.GNU-stack,"",%progbits
