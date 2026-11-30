/* SPDX-License-Identifier: BSD-2-Clause */

#ifndef _LINUXKPI_LINUX_ARGS_H_
#define	_LINUXKPI_LINUX_ARGS_H_

#include <sys/cdefs.h>

#define	CONCATENATE(a, b)	__CONCAT(a, b)

/* Return the number of arguments in a list of up to 15. */
#define	_LINUXKPI_ARG_COUNT(_0, _1, _2, _3, _4, _5, _6, _7, _8, _9,	\
    _10, _11, _12, _13, _14, _15, _n, ...)	_n
#define	COUNT_ARGS(...)							\
	_LINUXKPI_ARG_COUNT(, ##__VA_ARGS__, 15, 14, 13, 12, 11, 10, 9,	\
	    8, 7, 6, 5, 4, 3, 2, 1, 0)

#endif /* _LINUXKPI_LINUX_ARGS_H_ */
