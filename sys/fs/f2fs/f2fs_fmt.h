/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * On-disk F2FS layout, shared by the kernel and the test tool.
 */

#ifndef _FS_F2FS_FMT_H_
#define	_FS_F2FS_FMT_H_

#include <sys/types.h>

#define	F2FS_MAGIC		0xf2f52010u
#define	F2FS_I_EXT		348
#define	F2FS_I_EXT_SIZE		12
#define	F2FS_BLKSIZE		4096
#define	F2FS_BLKBITS		12
#define	F2FS_NAT_PER_BLK	455
#define	F2FS_NIDS_PER_BLK	1018
#define	F2FS_ADDRS_PER_BLK	1018
#define	F2FS_ADDRS_INODE	923
#define	F2FS_NULL_ADDR		0u
#define	F2FS_NEW_ADDR		0xffffffffu
#define	F2FS_NAME_LEN		255

#define	F2FS_INL_XATTR		0x01
#define	F2FS_INL_DATA		0x02
#define	F2FS_INL_DENTRY		0x04
#define	F2FS_INL_DOTS		0x10
#define	F2FS_INL_EXTRA		0x20
#define	F2FS_INL_COMPRESSED	0x80

#define	F2FS_ADV_ENCRYPT	0x04
#define	F2FS_ADV_ENC_NAME	0x08
#define	F2FS_COMPR_FL		0x00000004u

#define	F2FS_FEAT_ENCRYPT	0x0001
#define	F2FS_FEAT_EXTRA_ATTR	0x0008
#define	F2FS_FEAT_FLEX_INLINE	0x0040

#define	F2FS_NAT_JOURNAL_MAX	38

#ifndef __DECONST
#define	__DECONST(t, a)	((t)(uintptr_t)(a))
#endif

#define	F2FS_NR_CURSEG		6
#define	F2FS_XATTR_ENCRYPTION	9

#define	F2FS_GC_BACKOFF	256

typedef int f2fs_read_t(void *ctx, uint64_t off, uint32_t len, void *dst);
typedef int f2fs_write_t(void *ctx, uint64_t off, uint32_t len,
    const void *src);
typedef int f2fs_flush_t(void *ctx);

#define	F2FS_NDB	1024
#define	F2FS_DB_HASH	256

struct f2fs_dbuf {
	struct f2fs_dbuf *next;
	uint32_t	ino;
	uint64_t	lblk;
	uint8_t		data[F2FS_BLKSIZE];
};

struct f2fs_seginfo {
	uint16_t	vblocks;
	uint8_t		type;
	uint8_t		flags;
	uint64_t	mtime;
	uint8_t		map[64];
};

struct f2fs_curseg {
	uint32_t	segno;
	uint32_t	off;
	uint8_t		ckpt[64];
	uint8_t		*sum;
};

struct f2fs_nbuf {
	struct f2fs_nbuf *next;
	uint32_t	nid;
	uint8_t		log;
	uint8_t		data[F2FS_BLKSIZE];
};

struct f2fs_natd {
	uint32_t	nid;
	uint32_t	ino;
	uint32_t	blk;
	uint8_t		ver;
	uint8_t		used;
	uint8_t		born;
};

#define	F2FS_NBUF_HASH		4096
#define	F2FS_DIRTY_MAX		8192
#define	F2FS_DIRTY_MIN		256

struct f2fs_nat_journal {
	uint32_t	nid;
	uint32_t	blk;
	uint32_t	ino;
};

struct f2fs_sb {
	f2fs_read_t	*read;
	void		*ctx;
	uint32_t	feature;
	uint32_t	log_bps;
	uint32_t	bps;
	uint64_t	block_count;
	uint32_t	seg_count_main;
	uint32_t	seg_count_nat;
	uint32_t	cp_blkaddr;
	uint32_t	sit_blkaddr;
	uint32_t	nat_blkaddr;
	uint32_t	ssa_blkaddr;
	uint32_t	main_blkaddr;
	uint32_t	root_ino;
	uint32_t	node_ino;
	uint32_t	meta_ino;
	uint64_t	cp_ver;
	uint64_t	valid_blocks;
	uint64_t	user_blocks;
	uint32_t	valid_inodes;
	uint32_t	nat_bm_size;
	uint8_t		*nat_bm;
	int		nnat;
	struct f2fs_nat_journal nat[F2FS_NAT_JOURNAL_MAX];

	f2fs_write_t	*write;
	f2fs_flush_t	*flush;
	uint64_t	cp_start;
	uint32_t	cp_flags;
	uint32_t	cp_payload;
	uint32_t	seg_count_sit;
	uint32_t	sit_bm_size;
	uint8_t		*sit_bm;
	uint8_t		*cpblk;
	uint8_t		*payload;
	struct f2fs_seginfo *seg;
	uint8_t		*sit_dirty;
	uint32_t	free_segs;
	uint32_t	seg_cursor;
	uint32_t	next_nid;
	uint32_t	max_nid;
	uint32_t	valid_nodes;
	uint64_t	mtime_base;
	uint32_t	ndirty;
	struct f2fs_curseg cur[F2FS_NR_CURSEG];
	struct f2fs_nbuf *nb[F2FS_NBUF_HASH];
	struct f2fs_natd *natd;
	uint32_t	natd_cap;
	uint32_t	natd_used;
	uint32_t	*orphan;
	uint32_t	norphan;
	uint32_t	orphan_cap;
	uint8_t		dirty;
	uint8_t		ingc;
	uint32_t	gc_wait;
	uint32_t	gc_segs;
	uint32_t	rsvd_segs;
	struct f2fs_inode *(*ip_find)(void *ctx, uint32_t ino);
	void		(*ext_inval)(void *ctx, struct f2fs_inode *ip);
	f2fs_flush_t	*drain;
	f2fs_write_t	*nwrite;
	struct f2fs_dbuf *db[F2FS_DB_HASH];
	uint32_t	ndb;
	uint32_t	ftail;
};

#define	F2FS_NEXT	8

struct f2fs_ext {
	uint64_t	lbn;
	uint32_t	addr;
	uint32_t	len;
};

struct f2fs_inode {
	uint32_t	ino;
	uint16_t	mode;
	uint8_t		inl;
	uint8_t		advise;
	uint32_t	uid;
	uint32_t	gid;
	uint32_t	nlink;
	uint64_t	size;
	uint64_t	blocks;
	uint64_t	atime;
	uint64_t	ctime;
	uint64_t	mtime;
	uint32_t	atime_ns;
	uint32_t	ctime_ns;
	uint32_t	mtime_ns;
	uint32_t	gen;
	uint32_t	xattr_nid;
	uint32_t	flags;
	uint32_t	pino;
	uint32_t	extra_words;
	uint32_t	xattr_words;
	uint32_t	addrs;
	uint32_t	dir_level;
	uint64_t	dsize;
	int		ordered;
	int		dying;
	uint64_t	mod_ver;
	uint32_t	ext_next;
	struct f2fs_ext	ext[F2FS_NEXT];
	uint8_t		raw[F2FS_BLKSIZE];
};

struct f2fs_dirent {
	uint32_t	ino;
	uint32_t	hash;
	uint16_t	namelen;
	uint8_t		type;
	uint8_t		name[F2FS_NAME_LEN + 1];
};

int	f2fs_mount(struct f2fs_sb *sb, f2fs_read_t *rd, void *ctx);
void	f2fs_unmount(struct f2fs_sb *sb);
int	f2fs_nat_lookup(struct f2fs_sb *sb, uint32_t nid, uint32_t *blk,
	    uint32_t *ino);
int	f2fs_inode_read(struct f2fs_sb *sb, uint32_t ino, struct f2fs_inode *ip);
int	f2fs_bmap_run(struct f2fs_sb *sb, const struct f2fs_inode *ip, uint64_t lblk,
	    uint32_t *addr, uint32_t *run);
struct f2fs_dbuf *f2fs_dbuf_find(struct f2fs_sb *sb, uint32_t ino, uint64_t lblk);
int	f2fs_dir_flush(struct f2fs_sb *sb, uint32_t ino);
int	f2fs_data_alloc(struct f2fs_sb *sb, struct f2fs_inode *ip, uint64_t lblk,
	    uint32_t *blk);
int	f2fs_bmap(struct f2fs_sb *sb, const struct f2fs_inode *ip, uint64_t lblk,
	    uint32_t *addr);
int	f2fs_file_read(struct f2fs_sb *sb, const struct f2fs_inode *ip,
	    uint64_t off, uint32_t len, void *dst);
int	f2fs_dir_next(struct f2fs_sb *sb, const struct f2fs_inode *ip,
	    uint64_t *pos, struct f2fs_dirent *de);
int	f2fs_xattr_get(struct f2fs_sb *sb, const struct f2fs_inode *ip,
	    uint8_t index, const char *name, void *val, uint32_t size,
	    uint32_t *len);
int	f2fs_wr_mount(struct f2fs_sb *sb, f2fs_write_t *wr, f2fs_flush_t *fl);
void	f2fs_wr_unmount(struct f2fs_sb *sb);
int	f2fs_checkpoint(struct f2fs_sb *sb);
int	f2fs_inode_flush(struct f2fs_sb *sb, struct f2fs_inode *ip);
int	f2fs_fsync_nodes(struct f2fs_sb *sb, struct f2fs_inode *ip);
int	f2fs_file_write(struct f2fs_sb *sb, struct f2fs_inode *ip, uint64_t off,
	    uint32_t len, const void *src);
int	f2fs_truncate(struct f2fs_sb *sb, struct f2fs_inode *ip, uint64_t size);
int	f2fs_truncate_raw(struct f2fs_sb *sb, struct f2fs_inode *ip, uint64_t size);
int	f2fs_data_write(struct f2fs_sb *sb, struct f2fs_inode *ip, uint64_t lblk,
	    const void *src);
int	f2fs_inline_convert(struct f2fs_sb *sb, struct f2fs_inode *ip);
int	f2fs_gc(struct f2fs_sb *sb, uint32_t want);
void	f2fs_seg_pin(struct f2fs_sb *sb, uint32_t blk, int pin);
int	f2fs_reserve(struct f2fs_sb *sb);
int	f2fs_create(struct f2fs_sb *sb, struct f2fs_inode *dip, const uint8_t *name,
	    uint32_t len, uint16_t mode, uint32_t uid, uint32_t gid, int inlined,
	    struct f2fs_inode *ip);
int	f2fs_dir_add(struct f2fs_sb *sb, struct f2fs_inode *dip, const uint8_t *name,
	    uint32_t len, uint32_t ino, uint16_t mode);
int	f2fs_dir_remove(struct f2fs_sb *sb, struct f2fs_inode *dip,
	    const uint8_t *name, uint32_t len);
int	f2fs_dir_retarget(struct f2fs_sb *sb, struct f2fs_inode *dip,
	    const uint8_t *name, uint32_t len, uint32_t ino, uint16_t mode);
int	f2fs_dir_find(struct f2fs_sb *sb, const struct f2fs_inode *dip,
	    const uint8_t *name, uint32_t len, struct f2fs_dirent *de);
int	f2fs_dir_empty(struct f2fs_sb *sb, const struct f2fs_inode *dip);
void	f2fs_orphan_add(struct f2fs_sb *sb, uint32_t ino);
void	f2fs_orphan_del(struct f2fs_sb *sb, uint32_t ino);
int	f2fs_inode_free(struct f2fs_sb *sb, struct f2fs_inode *ip);
int	f2fs_xattr_set(struct f2fs_sb *sb, struct f2fs_inode *ip, uint8_t index,
	    const char *name, const void *val, uint32_t size);
uint32_t f2fs_crc32(const void *buf, uint32_t len);
uint32_t f2fs_dentry_hash(const uint8_t *name, uint32_t len);

#endif
