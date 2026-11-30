/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * On-disk EROFS layout reader, shared by the kernel and the test tool.
 */

#ifndef _FS_EROFS_FMT_H_
#define	_FS_EROFS_FMT_H_

#include <sys/types.h>

#define	EROFS_SB_OFFSET		1024
#define	EROFS_MAGIC		0xe0f5e1e2u
#define	EROFS_ROOT_ERROR	(-1)

#define	EROFS_LAYOUT_FLAT	0
#define	EROFS_LAYOUT_ZFULL	1
#define	EROFS_LAYOUT_INLINE	2
#define	EROFS_LAYOUT_ZCOMPACT	3
#define	EROFS_LAYOUT_CHUNK	4

#define	EROFS_FT_DIR		2

#define	EROFS_ZCACHE_SLOTS	16

typedef int erofs_read_t(void *ctx, uint64_t off, uint32_t len, void *dst);

struct erofs_zslot {
	uint64_t	pa;
	uint32_t	len;
	uint32_t	stamp;
	uint8_t		*data;
};

struct erofs_sb {
	erofs_read_t	*read;
	void		*ctx;
	uint32_t	blkbits;
	uint32_t	blksz;
	uint64_t	root_nid;
	uint64_t	inos;
	uint64_t	build_time;
	uint64_t	meta_off;
	uint32_t	blocks;
	uint32_t	incompat;
	uint32_t	stamp;
	struct erofs_zslot zcache[EROFS_ZCACHE_SLOTS];
};

struct erofs_inode {
	uint64_t	nid;
	uint64_t	loc;
	uint64_t	size;
	uint64_t	mtime;
	uint32_t	mtime_nsec;
	uint32_t	ino;
	uint32_t	uid;
	uint32_t	gid;
	uint32_t	nlink;
	uint32_t	rdev;
	uint32_t	raw;
	uint32_t	isize;
	uint32_t	xsize;
	uint16_t	mode;
	uint8_t		layout;

	uint8_t		z_ready;
	uint8_t		z_inline;
	uint8_t		z_compact2;
	uint8_t		z_lbits;
	uint64_t	z_ebase;
	uint64_t	z_idata;
	uint32_t	z_idatalen;
	uint64_t	z_taillcn;
};

struct erofs_dirent {
	uint64_t	nid;
	uint8_t		type;
	uint16_t	namelen;
	char		name[256];
};

int	erofs_mount(struct erofs_sb *sb, erofs_read_t *rd, void *ctx);
void	erofs_unmount(struct erofs_sb *sb);
int	erofs_inode_read(struct erofs_sb *sb, uint64_t nid, struct erofs_inode *ip);
int	erofs_file_read(struct erofs_sb *sb, struct erofs_inode *ip, uint64_t off,
	    uint32_t len, void *dst);
int	erofs_dir_next(struct erofs_sb *sb, struct erofs_inode *ip, uint64_t *pos,
	    struct erofs_dirent *de);
int	erofs_lz4(const uint8_t *src, uint32_t slen, uint8_t *dst, uint32_t dlen);

#endif
