/* SPDX-License-Identifier: BSD-2-Clause */

#ifndef _LINUXKPI_LINUX_PAGEWALK_H_
#define	_LINUXKPI_LINUX_PAGEWALK_H_

#include <linux/mm.h>

enum page_walk_action {
	ACTION_SUBTREE = 0,
	ACTION_CONTINUE = 1,
	ACTION_AGAIN = 2,
};

#endif /* _LINUXKPI_LINUX_PAGEWALK_H_ */
