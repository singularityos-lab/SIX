/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <arm64/linux/linux_syscall.h>

	.text
	.globl	_start
	.type	_start,%function
_start:
	mov	x21, #32
	ldr	x0, [sp]
	cmp	x0, #1
	b.eq	.Lmode_ready
	cmp	x0, #2
	b.ne	.Lbad_arguments
	mov	x21, #40
.Lmode_ready:
	adr	x19, .Lcases
	mov	w20, #0
.Lnext:
	ldp	x8, x0, [x19]
	ldp	x1, x2, [x19, #16]
	mov	x3, #0
	mov	x4, #0
	mov	x5, #0
	svc	#0
	mov	x9, #2
	tbz	x0, #63, .Lclassify
	mov	x9, #0
	cmn	x0, #1
	b.eq	.Lclassify
	mov	x9, #1
	cmn	x0, #38
	b.eq	.Lclassify
	mov	x9, #3
.Lclassify:
	ldr	x10, [x19, x21]
	cmp	x9, x10
	b.ne	.Lfailed
	add	x19, x19, #48
	add	w20, w20, #1
	adr	x9, .Lend
	cmp	x19, x9
	b.lo	.Lnext
	mov	x0, #0
	b	.Lexit
.Lfailed:
	add	w0, w20, #10
	b	.Lexit
.Lbad_arguments:
	mov	x0, #100
.Lexit:
	mov	x8, #LINUX_SYS_linux_exit
	svc	#0
	brk	#0
	.size	_start, .-_start

	.section .rodata
	.balign	8
.Lcases:
#include "linux-matrix.inc"
.Lend:
	.section .note.GNU-stack,"",%progbits
