/*
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2016 Kip Macy
 * Copyright (c) 2018 Johannes Lundberg
 */

#ifndef _LINUXKPI_LINUX_BITS_H_
#define	_LINUXKPI_LINUX_BITS_H_

#define	BIT(nr)			(1UL << (nr))
#define	BIT_ULL(nr)		(1ULL << (nr))
#define	BITS_PER_LONG		(__SIZEOF_LONG__ * __CHAR_BIT__)
#define	BITS_PER_LONG_LONG	(__SIZEOF_LONG_LONG__ * __CHAR_BIT__)

#define	GENMASK(h, l)		(((~0UL) >> (BITS_PER_LONG - (h) - 1)) & ((~0UL) << (l)))
#define	GENMASK_ULL(h, l)	(((~0ULL) >> (BITS_PER_LONG_LONG - (h) - 1)) & ((~0ULL) << (l)))

#ifndef __ASSEMBLER__
#include <sys/types.h>

#include <linux/build_bug.h>

#define	__BIT_FITS(t, n)						\
	BUILD_BUG_ON_ZERO(__builtin_choose_expr(__builtin_constant_p(n),	\
	    (unsigned long long)(n) >= sizeof(t) * __CHAR_BIT__, 0))
#define	__GENMASK_ORDER(h, l)						\
	BUILD_BUG_ON_ZERO(__builtin_choose_expr(				\
	    __builtin_constant_p(h) && __builtin_constant_p(l),		\
	    (l) > (h), 0))
#define	__BIT_TYPED(t, n)	((t)(BIT_ULL(n) + __BIT_FITS(t, n)))
#define	__GENMASK_TYPED(t, h, l)					\
	((t)(GENMASK_ULL(h, l) + __BIT_FITS(t, h) + __BIT_FITS(t, l) +	\
	    __GENMASK_ORDER(h, l)))

#define	BIT_U8(n)		__BIT_TYPED(uint8_t, n)
#define	BIT_U16(n)		__BIT_TYPED(uint16_t, n)
#define	BIT_U32(n)		__BIT_TYPED(uint32_t, n)
#define	BIT_U64(n)		__BIT_TYPED(uint64_t, n)
#define	GENMASK_U8(h, l)	__GENMASK_TYPED(uint8_t, h, l)
#define	GENMASK_U16(h, l)	__GENMASK_TYPED(uint16_t, h, l)
#define	GENMASK_U32(h, l)	__GENMASK_TYPED(uint32_t, h, l)
#define	GENMASK_U64(h, l)	__GENMASK_TYPED(uint64_t, h, l)
#endif

#endif /* _LINUXKPI_LINUX_BITS_H_ */
