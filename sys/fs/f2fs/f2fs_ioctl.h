/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * fscrypt requests, reached from the Linux FS_IOC_* encryption ioctls.
 */

#ifndef _FS_F2FS_IOCTL_H_
#define	_FS_F2FS_IOCTL_H_

#include <sys/ioccom.h>

struct f2fs_add_key {
	uint32_t	len;
	uint8_t		id[16];
	uint8_t		raw[64];
};

struct f2fs_key_id {
	uint8_t		id[16];
	int		status;
};

struct f2fs_policy {
	uint8_t		contents;
	uint8_t		filenames;
	uint8_t		flags;
	uint8_t		id[16];
};

struct f2fs_tier_map {
	uint32_t	*blocks;
	uint64_t	nblocks;
	void		*consumer;
};

#define	F2FSIO_ADD_KEY		_IOWR('F', 200, struct f2fs_add_key)
#define	F2FSIO_REMOVE_KEY	_IOW('F', 201, struct f2fs_key_id)
#define	F2FSIO_KEY_STATUS	_IOWR('F', 202, struct f2fs_key_id)
#define	F2FSIO_SET_POLICY	_IOW('F', 203, struct f2fs_policy)
#define	F2FSIO_GET_POLICY	_IOR('F', 204, struct f2fs_policy)
#define	F2FSIO_TIER_MAP		_IOWR('F', 205, struct f2fs_tier_map)
#define	F2FSIO_TIER_UNMAP	_IOW('F', 206, struct f2fs_tier_map)

#endif
