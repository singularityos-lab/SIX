/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * F2FS writer.  It keeps the log structured rules Linux relies on: a block
 * valid at the last checkpoint is never overwritten, dirty nodes live in
 * memory until the checkpoint, and a checkpoint writes NAT and SIT to the
 * alternate copies before the new pack goes to the alternate slot.
 */

#ifdef _KERNEL
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/malloc.h>
#include <sys/stat.h>
#include <sys/time.h>
MALLOC_DECLARE(M_F2FS);
#define	F2FS_ALLOC(n)	malloc((n), M_F2FS, M_WAITOK)
#define	F2FS_ZALLOC(n)	malloc((n), M_F2FS, M_WAITOK | M_ZERO)
#define	F2FS_FREE(p)	free((p), M_F2FS)
#define	F2FS_NOW()	((uint64_t)time_second)
#else
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <time.h>
#define	F2FS_ALLOC(n)	malloc(n)
#define	F2FS_ZALLOC(n)	calloc(1, (n))
#define	F2FS_FREE(p)	free(p)
#define	F2FS_NOW()	((uint64_t)time(NULL))
#endif

#include "f2fs_fmt.h"

#define	CP_UMOUNT	0x00000001u
#define	CP_ORPHAN	0x00000002u
#define	CP_COMPACT_SUM	0x00000004u
#define	CP_NAT_BITS	0x00000080u
#define	CP_FASTBOOT	0x00000020u
#define	CP_TRIMMED	0x00000100u
#define	CP_DISABLED	0x00001000u

#define	SEG_DIRTYFREE	0x01
#define	SEG_PINNED	0x02

#define	SIT_PER_BLK	55
#define	SIT_ENTRY_SIZE	74

#define	SUM_JOURNAL_SIZE	507
#define	SUM_ENTRIES_SIZE	(512 * 7)
#define	SUM_FOOTER_OFF		(SUM_ENTRIES_SIZE + SUM_JOURNAL_SIZE)
#define	NODE_FOOTER_NID		4072

#define	LOG_HOT_DATA	0
#define	LOG_WARM_DATA	1
#define	LOG_COLD_DATA	2
#define	LOG_HOT_NODE	3
#define	LOG_WARM_NODE	4
#define	LOG_COLD_NODE	5

#define	FT_OFF_NID	4072
#define	FT_OFF_INO	4076
#define	FT_OFF_FLAG	4080
#define	FT_OFF_CPVER	4084
#define	FT_OFF_NEXT	4092

#define	DENTRY_SLOTS	214
#define	DENTRY_BITMAP	27
#define	DENTRY_RESERVED	3
#define	DENTRY_SIZE	11
#define	SLOT_LEN	8
#define	DENTRY_D	(DENTRY_BITMAP + DENTRY_RESERVED)
#define	DENTRY_N	(DENTRY_D + DENTRY_SLOTS * DENTRY_SIZE)
#define	MAX_DIR_DEPTH	63

#define	EXTRA_ISIZE	36
#define	INLINE_XATTR_WORDS 50
#define	XATTR_MAGIC	0xf2f9e000u
#define	XATTR_HDR	24
#define	XATTR_NODE_LEN	(FT_OFF_NID - XATTR_HDR)

#define	NFT_REG		1
#define	NFT_DIR		2
#define	NFT_CHR		3
#define	NFT_BLK		4
#define	NFT_FIFO	5
#define	NFT_SOCK	6
#define	NFT_LNK		7

static uint16_t
g16(const void *p)
{
	const uint8_t *b = p;

	return (b[0] | (uint16_t)b[1] << 8);
}

static uint32_t
g32(const void *p)
{
	const uint8_t *b = p;

	return (b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 |
	    (uint32_t)b[3] << 24);
}

static uint64_t
g64(const void *p)
{
	const uint8_t *b = p;

	return (g32(b) | (uint64_t)g32(b + 4) << 32);
}

static void
p16(void *p, uint16_t v)
{
	uint8_t *b = p;

	b[0] = v;
	b[1] = v >> 8;
}

static void
p32(void *p, uint32_t v)
{
	uint8_t *b = p;

	b[0] = v;
	b[1] = v >> 8;
	b[2] = v >> 16;
	b[3] = v >> 24;
}

static void
p64(void *p, uint64_t v)
{
	p32(p, (uint32_t)v);
	p32((uint8_t *)p + 4, (uint32_t)(v >> 32));
}

static int
msb_test(const uint8_t *m, uint32_t i)
{
	return ((m[i >> 3] & (0x80 >> (i & 7))) != 0);
}

static void
msb_set(uint8_t *m, uint32_t i)
{
	m[i >> 3] |= 0x80 >> (i & 7);
}

static void
msb_clear(uint8_t *m, uint32_t i)
{
	m[i >> 3] &= ~(0x80 >> (i & 7));
}

static uint32_t
seg_of(struct f2fs_sb *sb, uint32_t blk)
{
	return ((blk - sb->main_blkaddr) >> sb->log_bps);
}

static int
rd_blk(struct f2fs_sb *sb, uint64_t blk, void *d)
{
	return (sb->read(sb->ctx, blk << F2FS_BLKBITS, F2FS_BLKSIZE, d));
}

static int
wr_blk(struct f2fs_sb *sb, uint64_t blk, const void *d)
{
	return (sb->write(sb->ctx, blk << F2FS_BLKBITS, F2FS_BLKSIZE, d));
}

/* Node blocks may take a path of their own that batches neighbours. */
static int
wr_node(struct f2fs_sb *sb, uint64_t blk, const void *d)
{
	if (sb->nwrite != NULL)
		return (sb->nwrite(sb->ctx, blk << F2FS_BLKBITS, F2FS_BLKSIZE,
		    d));
	return (wr_blk(sb, blk, d));
}

struct f2fs_nbuf *f2fs_nbuf_find(struct f2fs_sb *sb, uint32_t nid);

struct f2fs_nbuf *
f2fs_nbuf_find(struct f2fs_sb *sb, uint32_t nid)
{
	struct f2fs_nbuf *n;

	for (n = sb->nb[nid % F2FS_NBUF_HASH]; n != NULL; n = n->next)
		if (n->nid == nid)
			return (n);
	return (NULL);
}

static int
natd_grow(struct f2fs_sb *sb)
{
	struct f2fs_natd *old = sb->natd, *nw;
	uint32_t i, h, cap = sb->natd_cap, ncap = cap ? cap * 2 : 1024;

	nw = F2FS_ZALLOC(ncap * sizeof(*nw));
	for (i = 0; i < cap; i++) {
		if (!old[i].used)
			continue;
		h = (old[i].nid * 2654435761u) & (ncap - 1);
		while (nw[h].used)
			h = (h + 1) & (ncap - 1);
		nw[h] = old[i];
	}
	sb->natd = nw;
	sb->natd_cap = ncap;
	if (old != NULL)
		F2FS_FREE(old);
	return (0);
}

static int
nat_raw(struct f2fs_sb *sb, uint32_t nid, uint8_t *ver, uint32_t *ino,
    uint32_t *blk)
{
	uint8_t e[9];
	uint64_t addr;
	uint32_t bo, seg;
	int error;

	bo = nid / F2FS_NAT_PER_BLK;
	seg = bo >> sb->log_bps;
	if (bo >= sb->nat_bm_size * 8)
		return (EIO);
	addr = sb->nat_blkaddr + ((uint64_t)seg << (sb->log_bps + 1)) +
	    (bo & (sb->bps - 1));
	if (msb_test(sb->nat_bm, bo))
		addr += sb->bps;
	error = sb->read(sb->ctx, (addr << F2FS_BLKBITS) +
	    (nid % F2FS_NAT_PER_BLK) * 9, 9, e);
	if (error != 0)
		return (error);
	*ver = e[0];
	*ino = g32(e + 1);
	*blk = g32(e + 5);
	return (0);
}

static int
nat_set(struct f2fs_sb *sb, uint32_t nid, uint32_t ino, uint32_t blk, int bump)
{
	struct f2fs_natd *d;
	uint32_t h, oi, ob;
	uint8_t ov;
	int error;

	if (sb->natd_cap == 0 || (sb->natd_used + 1) * 4 > sb->natd_cap * 3)
		natd_grow(sb);
	h = (nid * 2654435761u) & (sb->natd_cap - 1);
	while (sb->natd[h].used && sb->natd[h].nid != nid)
		h = (h + 1) & (sb->natd_cap - 1);
	d = &sb->natd[h];
	if (!d->used) {
		if ((error = nat_raw(sb, nid, &ov, &oi, &ob)) != 0)
			return (error);
		d->used = 1;
		d->born = 0;
		d->nid = nid;
		d->ver = ov;
		sb->natd_used++;
	}
	d->ino = ino;
	d->blk = blk;
	if (bump)
		d->ver++;
	sb->dirty = 1;
	return (0);
}

static uint8_t
nat_ver(struct f2fs_sb *sb, uint32_t nid)
{
	uint32_t h, oi, ob;
	uint8_t ov = 0;

	if (sb->natd_cap != 0) {
		h = (nid * 2654435761u) & (sb->natd_cap - 1);
		while (sb->natd[h].used) {
			if (sb->natd[h].nid == nid)
				return (sb->natd[h].ver);
			h = (h + 1) & (sb->natd_cap - 1);
		}
	}
	(void)nat_raw(sb, nid, &ov, &oi, &ob);
	return (ov);
}

static struct f2fs_natd *
natd_find(struct f2fs_sb *sb, uint32_t nid)
{
	uint32_t h;

	if (sb->natd_cap == 0)
		return (NULL);
	h = (nid * 2654435761u) & (sb->natd_cap - 1);
	while (sb->natd[h].used) {
		if (sb->natd[h].nid == nid)
			return (&sb->natd[h]);
		h = (h + 1) & (sb->natd_cap - 1);
	}
	return (NULL);
}

/* A node is born when it got its nid after the last checkpoint. */
static int
nat_born(struct f2fs_sb *sb, uint32_t nid)
{
	struct f2fs_natd *d = natd_find(sb, nid);

	return (d != NULL && d->born);
}

static void
sit_touch(struct f2fs_sb *sb, uint32_t segno)
{
	sb->sit_dirty[(segno / SIT_PER_BLK) >> 3] |=
	    1u << ((segno / SIT_PER_BLK) & 7);
	sb->dirty = 1;
}

static void
blk_invalidate(struct f2fs_sb *sb, uint32_t blk)
{
	struct f2fs_seginfo *s;
	uint32_t segno, off;

	if (blk < sb->main_blkaddr || blk == F2FS_NEW_ADDR ||
	    blk >= sb->main_blkaddr + ((uint64_t)sb->seg_count_main << sb->log_bps))
		return;
	segno = seg_of(sb, blk);
	off = (blk - sb->main_blkaddr) & (sb->bps - 1);
	s = &sb->seg[segno];
	if (!msb_test(s->map, off))
		return;
	msb_clear(s->map, off);
	s->vblocks--;
	s->flags |= SEG_DIRTYFREE;
	sit_touch(sb, segno);
}

static int
seg_is_cur(struct f2fs_sb *sb, uint32_t segno)
{
	int i;

	for (i = 0; i < F2FS_NR_CURSEG; i++)
		if (sb->cur[i].segno == segno)
			return (1);
	return (0);
}

static int
seg_pick(struct f2fs_sb *sb, uint32_t *out)
{
	uint32_t i, s;

	for (i = 0; i < sb->seg_count_main; i++) {
		s = (sb->seg_cursor + i) % sb->seg_count_main;
		if (sb->seg[s].vblocks != 0 ||
		    (sb->seg[s].flags & SEG_DIRTYFREE) || seg_is_cur(sb, s))
			continue;
		*out = s;
		sb->seg_cursor = (s + 1) % sb->seg_count_main;
		return (0);
	}
	return (ENOSPC);
}

static int
sum_flush(struct f2fs_sb *sb, int log)
{
	return (wr_blk(sb, (uint64_t)sb->ssa_blkaddr + sb->cur[log].segno,
	    sb->cur[log].sum));
}

/* Moves the log to the block its next allocation will take. */
static int
log_seek(struct f2fs_sb *sb, int log)
{
	struct f2fs_curseg *c = &sb->cur[log];
	uint32_t segno;
	int error;

	for (;;) {
		while (c->off < sb->bps &&
		    (msb_test(sb->seg[c->segno].map, c->off) ||
		    msb_test(c->ckpt, c->off)))
			c->off++;
		if (c->off < sb->bps)
			break;
		if ((error = sum_flush(sb, log)) != 0)
			return (error);
		if ((error = seg_pick(sb, &segno)) != 0)
			return (error);
		if (sb->free_segs > 0)
			sb->free_segs--;
		c->segno = segno;
		c->off = 0;
		memset(c->ckpt, 0, sizeof(c->ckpt));
		memset(c->sum, 0, F2FS_BLKSIZE);
		c->sum[SUM_FOOTER_OFF] = log >= LOG_HOT_NODE;
		sb->seg[segno].type = log;
		sit_touch(sb, segno);
	}
	return (0);
}

static uint32_t
log_addr(struct f2fs_sb *sb, int log)
{
	return (sb->main_blkaddr + (sb->cur[log].segno << sb->log_bps) +
	    sb->cur[log].off);
}

static int
blk_alloc(struct f2fs_sb *sb, int log, uint32_t *blk, uint32_t nid, uint8_t ver,
    uint16_t ofs)
{
	struct f2fs_curseg *c = &sb->cur[log];
	struct f2fs_seginfo *s;
	uint8_t *e;
	int error;

	if ((error = log_seek(sb, log)) != 0)
		return (error);
	s = &sb->seg[c->segno];
	msb_set(s->map, c->off);
	s->vblocks++;
	s->type = log;
	s->mtime = sb->mtime_base + F2FS_NOW();
	sit_touch(sb, c->segno);
	e = c->sum + c->off * 7;
	p32(e, nid);
	e[4] = ver;
	p16(e + 5, ofs);
	*blk = sb->main_blkaddr + (c->segno << sb->log_bps) + c->off;
	c->off++;
	sb->dirty = 1;
	return (0);
}

static struct f2fs_nbuf *
nbuf_add(struct f2fs_sb *sb, uint32_t nid, int log)
{
	struct f2fs_nbuf *n;

	n = F2FS_ZALLOC(sizeof(*n));
	n->nid = nid;
	n->log = log;
	n->next = sb->nb[nid % F2FS_NBUF_HASH];
	sb->nb[nid % F2FS_NBUF_HASH] = n;
	sb->ndirty++;
	sb->dirty = 1;
	return (n);
}

static void
nbuf_drop(struct f2fs_sb *sb, uint32_t nid)
{
	struct f2fs_nbuf **pp, *n;

	for (pp = &sb->nb[nid % F2FS_NBUF_HASH]; (n = *pp) != NULL;
	    pp = &n->next) {
		if (n->nid == nid) {
			*pp = n->next;
			F2FS_FREE(n);
			sb->ndirty--;
			return;
		}
	}
}

static int
nbuf_get(struct f2fs_sb *sb, uint32_t nid, int log, struct f2fs_nbuf **out)
{
	struct f2fs_nbuf *n;
	uint32_t blk, ino;
	int error;

	if ((n = f2fs_nbuf_find(sb, nid)) != NULL) {
		*out = n;
		return (0);
	}
	if ((error = f2fs_nat_lookup(sb, nid, &blk, &ino)) != 0)
		return (error);
	if (blk == F2FS_NULL_ADDR || blk == F2FS_NEW_ADDR)
		return (EIO);
	n = nbuf_add(sb, nid, log);
	if ((error = rd_blk(sb, blk, n->data)) != 0) {
		nbuf_drop(sb, nid);
		return (error);
	}
	if (g32(n->data + FT_OFF_NID) != nid) {
		nbuf_drop(sb, nid);
		return (EIO);
	}
	*out = n;
	return (0);
}

static int
nid_alloc(struct f2fs_sb *sb, uint32_t *out)
{
	uint32_t i, nid, blk, ino;
	int error;

	for (i = 0; i < sb->max_nid; i++) {
		nid = sb->next_nid + i;
		if (nid >= sb->max_nid)
			nid = nid - sb->max_nid + 4;
		if (nid < 4 || nid == sb->node_ino || nid == sb->meta_ino ||
		    nid == sb->root_ino)
			continue;
		if (f2fs_nbuf_find(sb, nid) != NULL)
			continue;
		if ((error = f2fs_nat_lookup(sb, nid, &blk, &ino)) != 0)
			return (error);
		if (blk != F2FS_NULL_ADDR)
			continue;
		sb->next_nid = nid + 1;
		*out = nid;
		return (0);
	}
	return (ENOSPC);
}

static struct f2fs_nbuf *
node_new(struct f2fs_sb *sb, uint32_t nid, uint32_t ino, uint32_t nofs, int log)
{
	struct f2fs_nbuf *n;

	n = nbuf_add(sb, nid, log);
	p32(n->data + FT_OFF_NID, nid);
	p32(n->data + FT_OFF_INO, ino);
	p32(n->data + FT_OFF_FLAG, nofs << 3);
	(void)nat_set(sb, nid, ino, F2FS_NEW_ADDR, 0);
	if (natd_find(sb, nid) != NULL)
		natd_find(sb, nid)->born = 1;
	sb->valid_nodes++;
	sb->valid_blocks++;
	return (n);
}

static int
node_free(struct f2fs_sb *sb, uint32_t nid)
{
	uint32_t blk, ino;
	int error;

	if ((error = f2fs_nat_lookup(sb, nid, &blk, &ino)) != 0)
		return (error);
	nbuf_drop(sb, nid);
	blk_invalidate(sb, blk);
	(void)nat_set(sb, nid, 0, F2FS_NULL_ADDR, 1);
	if (sb->valid_nodes > 0)
		sb->valid_nodes--;
	if (sb->valid_blocks > 0)
		sb->valid_blocks--;
	return (0);
}

static void
ip_refresh(struct f2fs_inode *ip)
{
	uint8_t *r = ip->raw;

	p16(r, ip->mode);
	r[2] = ip->advise;
	r[3] = ip->inl;
	p32(r + 4, ip->uid);
	p32(r + 8, ip->gid);
	p32(r + 12, ip->nlink);
	p64(r + 16, ip->ordered ? ip->dsize : ip->size);
	p64(r + 24, ip->blocks);
	p64(r + 32, ip->atime);
	p64(r + 40, ip->ctime);
	p64(r + 48, ip->mtime);
	p32(r + 56, ip->atime_ns);
	p32(r + 60, ip->ctime_ns);
	p32(r + 64, ip->mtime_ns);
	p32(r + 68, ip->gen);
	p32(r + 76, ip->xattr_nid);
	p32(r + 80, ip->flags);
	p32(r + 84, ip->pino);
	r[347] = ip->dir_level;
	memset(r + F2FS_I_EXT, 0, F2FS_I_EXT_SIZE);
}

int
f2fs_inode_flush(struct f2fs_sb *sb, struct f2fs_inode *ip)
{
	struct f2fs_nbuf *n;
	int error;

	if (ip->dying)
		return (0);
	ip->mod_ver = sb->cp_ver;
	ip_refresh(ip);
	error = nbuf_get(sb, ip->ino, S_ISDIR(ip->mode) ? LOG_HOT_NODE :
	    LOG_COLD_NODE, &n);
	if (error != 0)
		return (error);
	memcpy(n->data, ip->raw, FT_OFF_NID);
	return (0);
}

static int
node_log(const struct f2fs_inode *ip)
{
	return (S_ISDIR(ip->mode) ? LOG_HOT_NODE : LOG_WARM_NODE);
}

/*
 * Walk to the direct node of lblk.  With alloc set missing nodes are created.
 * The returned slot is an offset into the inode raw block or the node buffer.
 */
struct dnpos {
	struct f2fs_nbuf *n;
	uint32_t	nid;
	uint32_t	idx;
	uint32_t	nofs;
	int		ininode;
};

static int
dn_get(struct f2fs_sb *sb, struct f2fs_inode *ip, uint64_t lblk, int alloc,
    struct dnpos *dp)
{
	uint8_t *slot;
	struct f2fs_nbuf *n = NULL;
	uint64_t b;
	uint32_t off[4], noff[4], nid;
	const uint32_t D = F2FS_ADDRS_PER_BLK, N = F2FS_NIDS_PER_BLK;
	int lev, i, error, log;

	memset(dp, 0, sizeof(*dp));
	if (lblk < ip->addrs) {
		dp->ininode = 1;
		dp->idx = (uint32_t)lblk;
		return (0);
	}
	b = lblk - ip->addrs;
	if (b < D) {
		lev = 1;
		off[0] = 0;
		noff[1] = 1;
		off[1] = (uint32_t)b;
	} else if ((b -= D) < D) {
		lev = 1;
		off[0] = 1;
		noff[1] = 2;
		off[1] = (uint32_t)b;
	} else if ((b -= D) < (uint64_t)D * N) {
		lev = 2;
		off[0] = 2;
		noff[1] = 3;
		off[1] = (uint32_t)(b / D);
		noff[2] = 4 + off[1];
		off[2] = (uint32_t)(b % D);
	} else if ((b -= (uint64_t)D * N) < (uint64_t)D * N) {
		lev = 2;
		off[0] = 3;
		noff[1] = 4 + N;
		off[1] = (uint32_t)(b / D);
		noff[2] = 5 + N + off[1];
		off[2] = (uint32_t)(b % D);
	} else if ((b -= (uint64_t)D * N) < (uint64_t)D * N * N) {
		lev = 3;
		off[0] = 4;
		noff[1] = 5 + 2 * N;
		off[1] = (uint32_t)(b / ((uint64_t)D * N));
		off[2] = (uint32_t)((b / D) % N);
		noff[2] = 6 + 2 * N + off[1] * (N + 1);
		noff[3] = 7 + 2 * N + off[1] * (N + 1) + off[2];
		off[3] = (uint32_t)(b % D);
	} else {
		return (EFBIG);
	}
	slot = ip->raw + 4052 + off[0] * 4;
	for (i = 1; i <= lev; i++) {
		nid = g32(slot);
		log = i == lev ? node_log(ip) : LOG_COLD_NODE;
		if (nid == 0) {
			if (!alloc)
				return (ENOENT);
			if ((error = nid_alloc(sb, &nid)) != 0)
				return (error);
			p32(slot, nid);
			n = node_new(sb, nid, ip->ino, noff[i], log);
			ip->blocks++;
		} else if (!alloc) {
			struct f2fs_nbuf *f = f2fs_nbuf_find(sb, nid);

			if (f != NULL) {
				n = f;
			} else {
				if ((error = nbuf_get(sb, nid, log, &n)) != 0)
					return (error);
			}
		} else if ((error = nbuf_get(sb, nid, log, &n)) != 0) {
			return (error);
		}
		dp->nid = nid;
		dp->nofs = noff[i];
		if (i < lev)
			slot = n->data + off[i] * 4;
		else
			dp->idx = off[i];
	}
	dp->n = n;
	return (0);
}

static uint8_t *
dn_slot(struct f2fs_inode *ip, struct dnpos *dp)
{
	if (dp->ininode)
		return (ip->raw + 360 + (ip->extra_words + dp->idx) * 4);
	return (dp->n->data + dp->idx * 4);
}

static int
data_place(struct f2fs_sb *sb, struct f2fs_inode *ip, uint64_t lblk,
    const void *src, uint32_t *out)
{
	struct dnpos dp;
	uint8_t *slot;
	uint32_t old, blk, nid;
	uint16_t ofs;
	int error;

	ip->mod_ver = sb->cp_ver;
	if ((error = dn_get(sb, ip, lblk, 1, &dp)) != 0)
		return (error);
	slot = dn_slot(ip, &dp);
	old = g32(slot);
	nid = dp.ininode ? ip->ino : dp.nid;
	ofs = (uint16_t)dp.idx;
	error = blk_alloc(sb, S_ISDIR(ip->mode) ? LOG_HOT_DATA : LOG_WARM_DATA,
	    &blk, nid, nat_ver(sb, nid), ofs);
	if (error != 0)
		return (error);
	if (src != NULL && (error = wr_blk(sb, blk, src)) != 0)
		return (error);
	if (old == F2FS_NULL_ADDR || old == F2FS_NEW_ADDR) {
		if (sb->valid_blocks + 1 > sb->user_blocks) {
			blk_invalidate(sb, blk);
			return (ENOSPC);
		}
		ip->blocks++;
		sb->valid_blocks++;
	} else {
		blk_invalidate(sb, old);
		if (sb->ext_inval != NULL)
			sb->ext_inval(sb->ctx, ip);
	}
	p32(slot, blk);
	if (out != NULL)
		*out = blk;
	return (0);
}

static int
data_alloc_write(struct f2fs_sb *sb, struct f2fs_inode *ip, uint64_t lblk,
    const void *src)
{
	return (data_place(sb, ip, lblk, src, NULL));
}

/* Maps a block for a caller that writes the contents itself. */
int
f2fs_data_alloc(struct f2fs_sb *sb, struct f2fs_inode *ip, uint64_t lblk,
    uint32_t *blk)
{
	return (data_place(sb, ip, lblk, NULL, blk));
}

int
f2fs_data_write(struct f2fs_sb *sb, struct f2fs_inode *ip, uint64_t lblk,
    const void *src)
{
	return (data_alloc_write(sb, ip, lblk, src));
}

static int
inline_to_block(struct f2fs_sb *sb, struct f2fs_inode *ip)
{
	uint8_t *b;
	uint8_t *r = ip->raw + 360 + (ip->extra_words + 1) * 4;
	uint32_t max = (ip->addrs - 1) * 4;
	int error;

	b = F2FS_ZALLOC(F2FS_BLKSIZE);
	memcpy(b, r, ip->size < max ? (uint32_t)ip->size : max);
	memset(r - 4, 0, max + 4);
	ip->inl &= ~(F2FS_INL_DATA | 0x08);
	error = ip->size != 0 ? data_alloc_write(sb, ip, 0, b) : 0;
	F2FS_FREE(b);
	return (error);
}

int
f2fs_inline_convert(struct f2fs_sb *sb, struct f2fs_inode *ip)
{
	return (inline_to_block(sb, ip));
}

int
f2fs_file_write(struct f2fs_sb *sb, struct f2fs_inode *ip, uint64_t off,
    uint32_t len, const void *src)
{
	const uint8_t *s = src;
	uint8_t *b;
	uint32_t in, n, addr;
	int error = 0;

	if (ip->inl & F2FS_INL_DATA) {
		uint32_t max = (ip->addrs - 1) * 4;

		if (off + len <= max) {
			memcpy(ip->raw + 360 + (ip->extra_words + 1) * 4 + off,
			    s, len);
			if (off + len > ip->size)
				ip->size = off + len;
			ip->inl |= 0x08;
			return (f2fs_inode_flush(sb, ip));
		}
		if ((error = inline_to_block(sb, ip)) != 0)
			return (error);
	}
	b = F2FS_ALLOC(F2FS_BLKSIZE);
	while (len > 0) {
		in = off & (F2FS_BLKSIZE - 1);
		n = F2FS_BLKSIZE - in;
		if (n > len)
			n = len;
		if (n != F2FS_BLKSIZE) {
			if ((error = f2fs_bmap(sb, ip, off >> F2FS_BLKBITS,
			    &addr)) != 0)
				break;
			if (addr == F2FS_NULL_ADDR || addr == F2FS_NEW_ADDR)
				memset(b, 0, F2FS_BLKSIZE);
			else if ((error = rd_blk(sb, addr, b)) != 0)
				break;
			memcpy(b + in, s, n);
			error = data_alloc_write(sb, ip, off >> F2FS_BLKBITS, b);
		} else {
			error = data_alloc_write(sb, ip, off >> F2FS_BLKBITS, s);
		}
		if (error != 0)
			break;
		s += n;
		off += n;
		len -= n;
		if (off > ip->size)
			ip->size = off;
	}
	F2FS_FREE(b);
	if (error == 0)
		error = f2fs_inode_flush(sb, ip);
	return (error);
}

static int
free_addrs(struct f2fs_sb *sb, struct f2fs_inode *ip, uint8_t *slots,
    uint32_t count)
{
	uint32_t i, a;

	for (i = 0; i < count; i++) {
		a = g32(slots + i * 4);
		if (a == F2FS_NULL_ADDR)
			continue;
		if (a != F2FS_NEW_ADDR)
			blk_invalidate(sb, a);
		p32(slots + i * 4, 0);
		if (ip->blocks > 0)
			ip->blocks--;
		if (sb->valid_blocks > 0)
			sb->valid_blocks--;
	}
	return (0);
}

static int
free_tree(struct f2fs_sb *sb, struct f2fs_inode *ip, uint32_t nid, int lev,
    uint64_t first, uint64_t span_per_child, int *gone)
{
	struct f2fs_nbuf *n;
	uint32_t i, c;
	int error, live = 0, g;

	*gone = 0;
	if ((error = nbuf_get(sb, nid, lev == 0 ? node_log(ip) : LOG_COLD_NODE,
	    &n)) != 0)
		return (error);
	if (lev == 0) {
		if (first < F2FS_ADDRS_PER_BLK)
			free_addrs(sb, ip, n->data + first * 4,
			    F2FS_ADDRS_PER_BLK - (uint32_t)first);
		for (i = 0; i < F2FS_ADDRS_PER_BLK; i++)
			if (g32(n->data + i * 4) != 0)
				live = 1;
	} else {
		for (i = 0; i < F2FS_NIDS_PER_BLK; i++) {
			uint64_t end = ((uint64_t)i + 1) * span_per_child;
			uint64_t start = (uint64_t)i * span_per_child;
			uint64_t sub;

			c = g32(n->data + i * 4);
			if (c == 0)
				continue;
			if (first >= end) {
				live = 1;
				continue;
			}
			sub = first > start ? first - start : 0;
			error = free_tree(sb, ip, c, lev - 1, sub,
			    span_per_child / F2FS_NIDS_PER_BLK, &g);
			if (error != 0)
				return (error);
			if (g)
				p32(n->data + i * 4, 0);
			else
				live = 1;
		}
	}
	if (!live) {
		if ((error = node_free(sb, nid)) != 0)
			return (error);
		if (ip->blocks > 0)
			ip->blocks--;
		*gone = 1;
	}
	return (0);
}

static int trunc_common(struct f2fs_sb *, struct f2fs_inode *, uint64_t, int);

int
f2fs_truncate(struct f2fs_sb *sb, struct f2fs_inode *ip, uint64_t size)
{
	return (trunc_common(sb, ip, size, 1));
}

int
f2fs_truncate_raw(struct f2fs_sb *sb, struct f2fs_inode *ip, uint64_t size)
{
	return (trunc_common(sb, ip, size, 0));
}

static int
trunc_common(struct f2fs_sb *sb, struct f2fs_inode *ip, uint64_t size, int zero)
{
	const uint64_t D = F2FS_ADDRS_PER_BLK, N = F2FS_NIDS_PER_BLK;
	struct {
		uint32_t off;
		int lev;
		uint64_t start, span, child;
	} t[5];
	uint8_t *z;
	uint64_t first, end;
	uint32_t in;
	int i, error, gone;

	if (ip->ordered && size < ip->dsize)
		ip->dsize = size;
	if (sb->ext_inval != NULL)
		sb->ext_inval(sb->ctx, ip);
	if (ip->inl & F2FS_INL_DATA) {
		uint32_t max = (ip->addrs - 1) * 4;
		uint8_t *r = ip->raw + 360 + (ip->extra_words + 1) * 4;

		if (size <= max) {
			if (size < ip->size)
				memset(r + size, 0, ip->size - size);
			ip->size = size;
			return (f2fs_inode_flush(sb, ip));
		}
		if ((error = inline_to_block(sb, ip)) != 0)
			return (error);
	}
	if (zero && size < ip->size && (in = size & (F2FS_BLKSIZE - 1)) != 0) {
		uint32_t a;

		if ((error = f2fs_bmap(sb, ip, size >> F2FS_BLKBITS, &a)) != 0)
			return (error);
		if (a != F2FS_NULL_ADDR && a != F2FS_NEW_ADDR) {
			z = F2FS_ALLOC(F2FS_BLKSIZE);
			if (sb->drain != NULL)
				(void)sb->drain(sb->ctx);
			if ((error = rd_blk(sb, a, z)) == 0) {
				memset(z + in, 0, F2FS_BLKSIZE - in);
				error = data_alloc_write(sb, ip,
				    size >> F2FS_BLKBITS, z);
			}
			F2FS_FREE(z);
			if (error != 0)
				return (error);
		}
	}
	if (size >= ip->size) {
		ip->size = size;
		return (f2fs_inode_flush(sb, ip));
	}
	first = (size + F2FS_BLKSIZE - 1) >> F2FS_BLKBITS;
	if (first < ip->addrs)
		free_addrs(sb, ip, ip->raw + 360 + (ip->extra_words + first) * 4,
		    ip->addrs - (uint32_t)first);
	t[0] = (typeof(t[0])){ 0, 0, ip->addrs, D, 0 };
	t[1] = (typeof(t[0])){ 1, 0, ip->addrs + D, D, 0 };
	t[2] = (typeof(t[0])){ 2, 1, ip->addrs + 2 * D, D * N, D };
	t[3] = (typeof(t[0])){ 3, 1, ip->addrs + 2 * D + D * N, D * N, D };
	t[4] = (typeof(t[0])){ 4, 2, ip->addrs + 2 * D + 2 * D * N, D * N * N,
	    D * N };
	for (i = 0; i < 5; i++) {
		uint8_t *slot = ip->raw + 4052 + t[i].off * 4;
		uint32_t nid = g32(slot);

		if (nid == 0)
			continue;
		end = t[i].start + t[i].span;
		if (first >= end)
			continue;
		error = free_tree(sb, ip, nid, t[i].lev,
		    first > t[i].start ? first - t[i].start : 0, t[i].child,
		    &gone);
		if (error != 0)
			return (error);
		if (gone)
			p32(slot, 0);
	}
	ip->size = size;
	return (f2fs_inode_flush(sb, ip));
}

static void
xattr_header(uint8_t *h)
{
	p32(h, XATTR_MAGIC);
	p32(h + 4, 1);
}

static uint32_t
xattr_used(const uint8_t *p, uint32_t len)
{
	uint32_t off = 0;

	while (off + 4 <= len && p[off] != 0)
		off += (4 + p[off + 1] + g16(p + off + 2) + 3) & ~3u;
	return (off);
}

static void
xattr_remove(uint8_t *p, uint32_t len, uint8_t index, const char *name,
    uint32_t nl)
{
	uint32_t off = 0, sz;

	while (off + 4 <= len && p[off] != 0) {
		sz = (4 + p[off + 1] + g16(p + off + 2) + 3) & ~3u;
		if (p[off] == index && p[off + 1] == nl &&
		    memcmp(p + off + 4, name, nl) == 0) {
			memmove(p + off, p + off + sz, len - off - sz);
			memset(p + len - sz, 0, sz);
			return;
		}
		off += sz;
	}
}

static void
xattr_put(uint8_t *p, uint32_t at, uint8_t index, const char *name,
    uint32_t nl, const void *val, uint32_t size)
{
	p[at] = index;
	p[at + 1] = nl;
	p16(p + at + 2, size);
	memcpy(p + at + 4, name, nl);
	memcpy(p + at + 4 + nl, val, size);
}

int
f2fs_xattr_set(struct f2fs_sb *sb, struct f2fs_inode *ip, uint8_t index,
    const char *name, const void *val, uint32_t size)
{
	struct f2fs_nbuf *n = NULL;
	uint8_t *ih = NULL;
	uint32_t ilen = 0, nl = 0, need, used, nid;
	int error;

	while (name[nl] != '\0')
		nl++;
	need = (4 + nl + size + 3) & ~3u;
	if (ip->xattr_words * 4 > XATTR_HDR) {
		ih = ip->raw + 360 + (F2FS_ADDRS_INODE - ip->xattr_words) * 4;
		ilen = ip->xattr_words * 4 - XATTR_HDR;
		xattr_remove(ih + XATTR_HDR, ilen, index, name, nl);
	}
	if (ip->xattr_nid != 0) {
		if ((error = nbuf_get(sb, ip->xattr_nid, LOG_COLD_NODE, &n)) != 0)
			return (error);
		xattr_remove(n->data + XATTR_HDR, XATTR_NODE_LEN, index, name, nl);
	}
	if (val == NULL)
		return (f2fs_inode_flush(sb, ip));
	if (ih != NULL) {
		used = xattr_used(ih + XATTR_HDR, ilen);
		if (used + need + 4 <= ilen) {
			xattr_header(ih);
			xattr_put(ih + XATTR_HDR, used, index, name, nl, val, size);
			return (f2fs_inode_flush(sb, ip));
		}
	}
	if (n == NULL) {
		if ((error = nid_alloc(sb, &nid)) != 0)
			return (error);
		n = node_new(sb, nid, ip->ino, 0, LOG_COLD_NODE);
		p32(n->data + FT_OFF_FLAG, 0);
		ip->xattr_nid = nid;
		ip->blocks++;
		xattr_header(n->data);
	}
	used = xattr_used(n->data + XATTR_HDR, XATTR_NODE_LEN);
	if (used + need + 4 > XATTR_NODE_LEN)
		return (ENOSPC);
	xattr_put(n->data + XATTR_HDR, used, index, name, nl, val, size);
	return (f2fs_inode_flush(sb, ip));
}

static uint8_t
nfile_type(uint16_t mode)
{
	switch (mode & S_IFMT) {
	case S_IFREG:
		return (NFT_REG);
	case S_IFDIR:
		return (NFT_DIR);
	case S_IFCHR:
		return (NFT_CHR);
	case S_IFBLK:
		return (NFT_BLK);
	case S_IFIFO:
		return (NFT_FIFO);
	case S_IFSOCK:
		return (NFT_SOCK);
	case S_IFLNK:
		return (NFT_LNK);
	}
	return (0);
}

struct dgeom {
	uint8_t		*bm;
	uint8_t		*d;
	uint8_t		*n;
	uint32_t	slots;
};

static void
inline_geom(struct f2fs_inode *ip, struct dgeom *g)
{
	uint8_t *r = ip->raw + 360 + (ip->extra_words + 1) * 4;
	uint32_t max = (ip->addrs - 1) * 4;
	uint32_t nr = max * 8 / ((DENTRY_SIZE + SLOT_LEN) * 8 + 1);
	uint32_t bmsz = (nr + 7) / 8;
	uint32_t rsv = max - (nr * (DENTRY_SIZE + SLOT_LEN) + bmsz);

	g->bm = r;
	g->d = r + bmsz + rsv;
	g->n = g->d + nr * DENTRY_SIZE;
	g->slots = nr;
}

static int
lsb_test(const uint8_t *m, uint32_t i)
{
	return ((m[i >> 3] & (1u << (i & 7))) != 0);
}

static int
room_find(const struct dgeom *g, uint32_t need, uint32_t *at)
{
	uint32_t s = 0, run;

	while (s + need <= g->slots) {
		for (run = 0; run < need; run++)
			if (lsb_test(g->bm, s + run))
				break;
		if (run == need) {
			*at = s;
			return (1);
		}
		s += run + 1;
	}
	return (0);
}

static void
dent_put(const struct dgeom *g, uint32_t at, const uint8_t *name, uint32_t len,
    uint32_t hash, uint32_t ino, uint8_t type)
{
	uint32_t need = (len + SLOT_LEN - 1) / SLOT_LEN, i;
	uint8_t *e = g->d + at * DENTRY_SIZE;

	p32(e, hash);
	p32(e + 4, ino);
	p16(e + 8, len);
	e[10] = type;
	memset(g->n + at * SLOT_LEN, 0, need * SLOT_LEN);
	memcpy(g->n + at * SLOT_LEN, name, len);
	for (i = 0; i < need; i++)
		g->bm[(at + i) >> 3] |= 1u << ((at + i) & 7);
}

static void
blk_geom(uint8_t *b, struct dgeom *g)
{
	g->bm = b;
	g->d = b + DENTRY_D;
	g->n = b + DENTRY_N;
	g->slots = DENTRY_SLOTS;
}

/* Directory blocks change on every entry, so they reach the disk at checkpoints. */
static int
dir_load(struct f2fs_sb *sb, const struct f2fs_inode *dip, uint64_t lblk,
    uint8_t *b)
{
	struct f2fs_dbuf *d;
	uint32_t addr;
	int error;

	if ((d = f2fs_dbuf_find(sb, dip->ino, lblk)) != NULL) {
		memcpy(b, d->data, F2FS_BLKSIZE);
		return (0);
	}
	if ((error = f2fs_bmap(sb, dip, lblk, &addr)) != 0)
		return (error);
	if (addr == F2FS_NULL_ADDR || addr == F2FS_NEW_ADDR)
		return (ENOENT);
	return (rd_blk(sb, addr, b));
}

static int
dir_flush_ip(struct f2fs_sb *sb, uint32_t ino, struct f2fs_inode *dip)
{
	struct f2fs_dbuf **pp, *d;
	struct f2fs_inode *ip;
	uint32_t h;
	int error;

	for (h = 0; h < F2FS_DB_HASH; h++) {
		pp = &sb->db[h];
		while ((d = *pp) != NULL) {
			if (ino != 0 && d->ino != ino) {
				pp = &d->next;
				continue;
			}
			ip = dip;
			if (ip == NULL && sb->ip_find != NULL)
				ip = sb->ip_find(sb->ctx, d->ino);
			if (ip == NULL)
				return (EIO);
			error = data_alloc_write(sb, ip, d->lblk, d->data);
			if (error == 0)
				error = f2fs_inode_flush(sb, ip);
			if (error != 0)
				return (error);
			*pp = d->next;
			sb->ndb--;
			F2FS_FREE(d);
		}
	}
	return (0);
}

int
f2fs_dir_flush(struct f2fs_sb *sb, uint32_t ino)
{
	return (dir_flush_ip(sb, ino, NULL));
}

static void
dir_forget(struct f2fs_sb *sb, uint32_t ino)
{
	struct f2fs_dbuf **pp, *d;
	uint32_t h;

	if (sb->ndb == 0)
		return;
	for (h = 0; h < F2FS_DB_HASH; h++) {
		pp = &sb->db[h];
		while ((d = *pp) != NULL) {
			if (d->ino == ino) {
				*pp = d->next;
				sb->ndb--;
				F2FS_FREE(d);
			} else {
				pp = &d->next;
			}
		}
	}
}

static int
dir_store(struct f2fs_sb *sb, struct f2fs_inode *dip, uint64_t lblk,
    const uint8_t *b)
{
	struct f2fs_dbuf *d;
	uint32_t addr, h;
	int error;

	if ((d = f2fs_dbuf_find(sb, dip->ino, lblk)) != NULL) {
		memcpy(d->data, b, F2FS_BLKSIZE);
		return (0);
	}
	if ((error = f2fs_bmap(sb, dip, lblk, &addr)) != 0)
		return (error);
	if (addr == F2FS_NULL_ADDR || addr == F2FS_NEW_ADDR)
		return (data_alloc_write(sb, dip, lblk, b));
	if (sb->ndb >= F2FS_NDB && (error = f2fs_dir_flush(sb, 0)) != 0)
		return (error);
	d = F2FS_ALLOC(sizeof(*d));
	d->ino = dip->ino;
	d->lblk = lblk;
	memcpy(d->data, b, F2FS_BLKSIZE);
	h = (dip->ino ^ lblk) % F2FS_DB_HASH;
	d->next = sb->db[h];
	sb->db[h] = d;
	sb->ndb++;
	sb->dirty = 1;
	return (0);
}

static int
inline_dent_convert(struct f2fs_sb *sb, struct f2fs_inode *ip)
{
	struct dgeom ig, bg;
	uint8_t *b;
	uint8_t *r = ip->raw + 360 + (ip->extra_words + 1) * 4;
	uint32_t i, max = (ip->addrs - 1) * 4;
	int error;

	b = F2FS_ZALLOC(F2FS_BLKSIZE);
	inline_geom(ip, &ig);
	blk_geom(b, &bg);
	for (i = 0; i < ig.slots && i < DENTRY_SLOTS; i++) {
		if (lsb_test(ig.bm, i)) {
			bg.bm[i >> 3] |= 1u << (i & 7);
			memcpy(bg.d + i * DENTRY_SIZE, ig.d + i * DENTRY_SIZE,
			    DENTRY_SIZE);
			memcpy(bg.n + i * SLOT_LEN, ig.n + i * SLOT_LEN,
			    SLOT_LEN);
		}
	}
	memset(r - 4, 0, max + 4);
	ip->inl &= ~(F2FS_INL_DENTRY | F2FS_INL_DOTS);
	ip->size = F2FS_BLKSIZE;
	p32(ip->raw + 72, 1);
	error = data_alloc_write(sb, ip, 0, b);
	F2FS_FREE(b);
	return (error);
}

static uint32_t
dir_buckets(uint32_t level, uint32_t dir_level)
{
	if (level + dir_level < MAX_DIR_DEPTH / 2)
		return (1u << (level + dir_level));
	return (1u << ((MAX_DIR_DEPTH / 2) - 1));
}

static uint32_t
bucket_blocks(uint32_t level)
{
	return (level < MAX_DIR_DEPTH / 2 ? 2 : 4);
}

static uint64_t
dir_bidx(uint32_t level, uint32_t dir_level, uint32_t idx)
{
	uint64_t b = 0;
	uint32_t i;

	for (i = 0; i < level; i++)
		b += (uint64_t)dir_buckets(i, dir_level) * bucket_blocks(i);
	b += (uint64_t)idx * bucket_blocks(level);
	return (b);
}

int
f2fs_dir_add(struct f2fs_sb *sb, struct f2fs_inode *dip, const uint8_t *name,
    uint32_t len, uint32_t ino, uint16_t mode)
{
	struct dgeom g;
	uint8_t *b;
	uint64_t bidx;
	uint32_t hash, need, at, level, i, depth;
	int error = 0;

	hash = f2fs_dentry_hash(name, len);
	need = (len + SLOT_LEN - 1) / SLOT_LEN;
	if (dip->inl & F2FS_INL_DENTRY) {
		inline_geom(dip, &g);
		if (room_find(&g, need, &at)) {
			dent_put(&g, at, name, len, hash, ino, nfile_type(mode));
			return (f2fs_inode_flush(sb, dip));
		}
		if ((error = inline_dent_convert(sb, dip)) != 0)
			return (error);
	}
	b = F2FS_ALLOC(F2FS_BLKSIZE);
	depth = g32(dip->raw + 72);
	for (level = 0; level < MAX_DIR_DEPTH; level++) {
		bidx = dir_bidx(level, dip->dir_level,
		    hash % dir_buckets(level, dip->dir_level));
		for (i = 0; i < bucket_blocks(level); i++, bidx++) {
			if (bidx << F2FS_BLKBITS >= dip->size) {
				memset(b, 0, F2FS_BLKSIZE);
			} else if ((error = dir_load(sb, dip, bidx, b)) != 0) {
				if (error != ENOENT)
					goto out;
				error = 0;
				memset(b, 0, F2FS_BLKSIZE);
			}
			blk_geom(b, &g);
			if (!room_find(&g, need, &at))
				continue;
			dent_put(&g, at, name, len, hash, ino, nfile_type(mode));
			if ((error = dir_store(sb, dip, bidx, b)) != 0)
				goto out;
			if ((bidx + 1) << F2FS_BLKBITS > dip->size)
				dip->size = (bidx + 1) << F2FS_BLKBITS;
			if (level + 1 > depth)
				p32(dip->raw + 72, level + 1);
			error = f2fs_inode_flush(sb, dip);
			goto out;
		}
	}
	error = ENOSPC;
out:
	F2FS_FREE(b);
	return (error);
}

static int
dir_locate(struct f2fs_sb *sb, const struct f2fs_inode *dip, const uint8_t *name,
    uint32_t len, uint64_t *bidx, uint32_t *slot, uint8_t *b)
{
	struct dgeom g;
	uint64_t i;
	uint32_t depth, hash, k, level, s, l;
	int error;

	hash = f2fs_dentry_hash(name, len);
	depth = g32(dip->raw + 72);
	if (depth == 0)
		depth = 1;
	for (level = 0; level < depth && level < MAX_DIR_DEPTH; level++) {
		i = dir_bidx(level, dip->dir_level,
		    hash % dir_buckets(level, dip->dir_level));
		for (k = 0; k < bucket_blocks(level); k++, i++) {
			if (i << F2FS_BLKBITS >= dip->size)
				break;
			if ((error = dir_load(sb, dip, i, b)) != 0) {
				if (error == ENOENT)
					continue;
				return (error);
			}
			blk_geom(b, &g);
			for (s = 0; s < g.slots; s++) {
				if (!lsb_test(g.bm, s))
					continue;
				l = g16(g.d + s * DENTRY_SIZE + 8);
				if (l == len && g32(g.d + s * DENTRY_SIZE) == hash &&
				    memcmp(g.n + s * SLOT_LEN, name, len) == 0) {
					*bidx = i;
					*slot = s;
					return (0);
				}
				if (l > SLOT_LEN)
					s += (l + SLOT_LEN - 1) / SLOT_LEN - 1;
			}
		}
	}
	return (ENOENT);
}

static int
inline_locate(struct f2fs_inode *dip, const uint8_t *name, uint32_t len,
    struct dgeom *g, uint32_t *slot)
{
	uint32_t s, l;

	inline_geom(dip, g);
	for (s = 0; s < g->slots; s++) {
		if (!lsb_test(g->bm, s))
			continue;
		l = g16(g->d + s * DENTRY_SIZE + 8);
		if (l == len && memcmp(g->n + s * SLOT_LEN, name, len) == 0) {
			*slot = s;
			return (0);
		}
		if (l > SLOT_LEN)
			s += (l + SLOT_LEN - 1) / SLOT_LEN - 1;
	}
	return (ENOENT);
}

int
f2fs_dir_find(struct f2fs_sb *sb, const struct f2fs_inode *dip,
    const uint8_t *name, uint32_t len, struct f2fs_dirent *de)
{
	struct dgeom g;
	uint8_t *b, *e;
	uint64_t bidx;
	uint32_t slot;
	int error;

	if (dip->inl & F2FS_INL_DENTRY) {
		if ((error = inline_locate(__DECONST(struct f2fs_inode *, dip),
		    name, len, &g, &slot)) != 0)
			return (error);
		e = g.d + slot * DENTRY_SIZE;
		de->ino = g32(e + 4);
		de->type = e[10];
		de->namelen = len;
		return (0);
	}
	b = F2FS_ALLOC(F2FS_BLKSIZE);
	error = dir_locate(sb, dip, name, len, &bidx, &slot, b);
	if (error == 0) {
		e = b + DENTRY_D + slot * DENTRY_SIZE;
		de->ino = g32(e + 4);
		de->type = e[10];
		de->namelen = len;
	}
	F2FS_FREE(b);
	return (error);
}

static void
dent_clear(struct dgeom *g, uint32_t slot, uint32_t len)
{
	uint32_t need = (len + SLOT_LEN - 1) / SLOT_LEN, i;

	for (i = 0; i < need; i++)
		g->bm[(slot + i) >> 3] &= ~(1u << ((slot + i) & 7));
}

int
f2fs_dir_remove(struct f2fs_sb *sb, struct f2fs_inode *dip, const uint8_t *name,
    uint32_t len)
{
	struct dgeom g;
	uint8_t *b;
	uint64_t bidx;
	uint32_t slot;
	int error;

	if (dip->inl & F2FS_INL_DENTRY) {
		if ((error = inline_locate(dip, name, len, &g, &slot)) != 0)
			return (error);
		dent_clear(&g, slot, len);
		return (f2fs_inode_flush(sb, dip));
	}
	b = F2FS_ALLOC(F2FS_BLKSIZE);
	if ((error = dir_locate(sb, dip, name, len, &bidx, &slot, b)) == 0) {
		blk_geom(b, &g);
		dent_clear(&g, slot, len);
		if ((error = dir_store(sb, dip, bidx, b)) == 0)
			error = f2fs_inode_flush(sb, dip);
	}
	F2FS_FREE(b);
	return (error);
}

int
f2fs_dir_retarget(struct f2fs_sb *sb, struct f2fs_inode *dip,
    const uint8_t *name, uint32_t len, uint32_t ino, uint16_t mode)
{
	struct dgeom g;
	uint8_t *b, *e;
	uint64_t bidx;
	uint32_t slot;
	int error;

	if (dip->inl & F2FS_INL_DENTRY) {
		if ((error = inline_locate(dip, name, len, &g, &slot)) != 0)
			return (error);
		e = g.d + slot * DENTRY_SIZE;
		p32(e + 4, ino);
		e[10] = nfile_type(mode);
		return (f2fs_inode_flush(sb, dip));
	}
	b = F2FS_ALLOC(F2FS_BLKSIZE);
	if ((error = dir_locate(sb, dip, name, len, &bidx, &slot, b)) == 0) {
		e = b + DENTRY_D + slot * DENTRY_SIZE;
		p32(e + 4, ino);
		e[10] = nfile_type(mode);
		if ((error = dir_store(sb, dip, bidx, b)) == 0)
			error = f2fs_inode_flush(sb, dip);
	}
	F2FS_FREE(b);
	return (error);
}

int
f2fs_dir_empty(struct f2fs_sb *sb, const struct f2fs_inode *dip)
{
	struct f2fs_dirent *de;
	uint64_t pos = 0;
	int error, empty = 1;

	de = F2FS_ALLOC(sizeof(*de));
	while ((error = f2fs_dir_next(sb, dip, &pos, de)) == 0) {
		if ((de->namelen == 1 && de->name[0] == '.') ||
		    (de->namelen == 2 && de->name[0] == '.' &&
		    de->name[1] == '.'))
			continue;
		empty = 0;
		break;
	}
	F2FS_FREE(de);
	return (empty);
}

int
f2fs_create(struct f2fs_sb *sb, struct f2fs_inode *dip, const uint8_t *name,
    uint32_t len, uint16_t mode, uint32_t uid, uint32_t gid, int inlined,
    struct f2fs_inode *ip)
{
	struct f2fs_nbuf *n;
	uint8_t *r;
	uint64_t now = F2FS_NOW();
	uint32_t nid;
	int error, log;

	if ((error = nid_alloc(sb, &nid)) != 0)
		return (error);
	log = S_ISDIR(mode) ? LOG_HOT_NODE : LOG_COLD_NODE;
	n = node_new(sb, nid, nid, 0, log);
	memset(ip, 0, sizeof(*ip));
	ip->mod_ver = sb->cp_ver;
	r = ip->raw;
	ip->ino = nid;
	ip->mode = mode;
	ip->uid = uid;
	ip->gid = gid;
	ip->nlink = S_ISDIR(mode) ? 2 : 1;
	ip->blocks = 1;
	ip->atime = ip->ctime = ip->mtime = now;
	ip->gen = (uint32_t)(sb->cp_ver ^ nid);
	ip->pino = dip->ino;
	ip->inl = F2FS_INL_XATTR;
	ip->extra_words = 0;
	if (sb->feature & F2FS_FEAT_EXTRA_ATTR) {
		ip->inl |= F2FS_INL_EXTRA;
		p16(r + 360, EXTRA_ISIZE);
		ip->extra_words = EXTRA_ISIZE / 4;
	}
	ip->xattr_words = INLINE_XATTR_WORDS;
	ip->addrs = F2FS_ADDRS_INODE - ip->extra_words - ip->xattr_words;
	if (S_ISDIR(mode)) {
		struct dgeom g;

		ip->inl |= F2FS_INL_DENTRY;
		ip->size = F2FS_BLKSIZE;
		p32(r + 72, 1);
		inline_geom(ip, &g);
		dent_put(&g, 0, (const uint8_t *)".", 1, 0, nid, NFT_DIR);
		dent_put(&g, 1, (const uint8_t *)"..", 2, 0, dip->ino, NFT_DIR);
	} else if (S_ISREG(mode) || S_ISLNK(mode)) {
		if (inlined)
			ip->inl |= F2FS_INL_DATA;
	}
	p32(r + 88, len);
	memcpy(r + 92, name, len < F2FS_NAME_LEN ? len : F2FS_NAME_LEN);
	ip_refresh(ip);
	memcpy(n->data, r, FT_OFF_NID);
	sb->valid_inodes++;
	if ((error = f2fs_dir_add(sb, dip, name, len, nid, mode)) != 0)
		return (error);
	if (S_ISDIR(mode)) {
		dip->nlink++;
		error = f2fs_inode_flush(sb, dip);
	}
	return (error);
}

void
f2fs_orphan_add(struct f2fs_sb *sb, uint32_t ino)
{
	uint32_t *nw;

	if (sb->norphan == sb->orphan_cap) {
		uint32_t cap = sb->orphan_cap ? sb->orphan_cap * 2 : 64;

		nw = F2FS_ALLOC(cap * sizeof(*nw));
		if (sb->orphan != NULL) {
			memcpy(nw, sb->orphan, sb->norphan * sizeof(*nw));
			F2FS_FREE(sb->orphan);
		}
		sb->orphan = nw;
		sb->orphan_cap = cap;
	}
	sb->orphan[sb->norphan++] = ino;
	sb->dirty = 1;
}

void
f2fs_orphan_del(struct f2fs_sb *sb, uint32_t ino)
{
	uint32_t i;

	for (i = 0; i < sb->norphan; i++) {
		if (sb->orphan[i] == ino) {
			sb->orphan[i] = sb->orphan[--sb->norphan];
			sb->dirty = 1;
			return;
		}
	}
}

int
f2fs_inode_free(struct f2fs_sb *sb, struct f2fs_inode *ip)
{
	int error;

	ip->dying = 1;
	dir_forget(sb, ip->ino);
	if (ip->inl & (F2FS_INL_DATA | F2FS_INL_DENTRY)) {
		memset(ip->raw + 360 + ip->extra_words * 4, 0, ip->addrs * 4);
		ip->inl &= ~(F2FS_INL_DATA | F2FS_INL_DENTRY);
		ip->size = 0;
	}
	ip->size = ip->size ? ip->size : 1;
	if ((error = f2fs_truncate(sb, ip, 0)) != 0)
		return (error);
	if (ip->xattr_nid != 0) {
		if ((error = node_free(sb, ip->xattr_nid)) != 0)
			return (error);
		ip->xattr_nid = 0;
	}
	if ((error = node_free(sb, ip->ino)) != 0)
		return (error);
	ip->dying = 0;
	if (sb->valid_inodes > 0)
		sb->valid_inodes--;
	f2fs_orphan_del(sb, ip->ino);
	return (0);
}

static int
sit_load(struct f2fs_sb *sb, const uint8_t *cp)
{
	uint8_t *b, *j;
	uint64_t addr, sum;
	uint32_t bo, seg, i, s, nblk, n;
	int error = 0;

	sb->seg = F2FS_ZALLOC(sb->seg_count_main * sizeof(*sb->seg));
	sb->sit_dirty = F2FS_ZALLOC(sb->seg_count_sit * sb->bps / 8 + 1);
	sb->sit_bm = F2FS_ALLOC(sb->sit_bm_size);
	if (sb->cp_payload > 0) {
		uint32_t got = 0, k;

		b = F2FS_ALLOC(F2FS_BLKSIZE);
		for (k = 0; k < sb->cp_payload && got < sb->sit_bm_size; k++) {
			if ((error = rd_blk(sb, sb->cp_start + 1 + k, b)) != 0)
				break;
			n = sb->sit_bm_size - got;
			if (n > F2FS_BLKSIZE)
				n = F2FS_BLKSIZE;
			memcpy(sb->sit_bm + got, b, n);
			got += n;
		}
		F2FS_FREE(b);
		if (error != 0)
			return (error);
	} else {
		memcpy(sb->sit_bm, cp + 192, sb->sit_bm_size);
	}
	b = F2FS_ALLOC(F2FS_BLKSIZE);
	nblk = (sb->seg_count_main + SIT_PER_BLK - 1) / SIT_PER_BLK;
	for (bo = 0; bo < nblk; bo++) {
		seg = bo >> sb->log_bps;
		addr = sb->sit_blkaddr + ((uint64_t)seg << (sb->log_bps + 1)) +
		    (bo & (sb->bps - 1));
		if (msb_test(sb->sit_bm, bo))
			addr += sb->bps;
		if ((error = rd_blk(sb, addr, b)) != 0)
			goto out;
		for (i = 0; i < SIT_PER_BLK; i++) {
			const uint8_t *e = b + i * SIT_ENTRY_SIZE;

			s = bo * SIT_PER_BLK + i;
			if (s >= sb->seg_count_main)
				break;
			sb->seg[s].vblocks = g16(e) & 0x3ff;
			sb->seg[s].type = g16(e) >> 10;
			memcpy(sb->seg[s].map, e + 2, 64);
			sb->seg[s].mtime = g64(e + 66);
		}
	}
	sum = sb->cp_start + g32(cp + 140);
	if (sb->cp_flags & CP_COMPACT_SUM) {
		if ((error = rd_blk(sb, sum, b)) != 0)
			goto out;
		j = b + SUM_JOURNAL_SIZE;
	} else {
		if ((error = rd_blk(sb, sum + 2, b)) != 0)
			goto out;
		j = b + SUM_ENTRIES_SIZE;
	}
	n = g16(j);
	for (i = 0; i < n && i * 78 + 2 + 78 <= SUM_JOURNAL_SIZE; i++) {
		const uint8_t *e = j + 2 + i * 78;

		s = g32(e);
		if (s >= sb->seg_count_main) {
			error = EIO;
			goto out;
		}
		sb->seg[s].vblocks = g16(e + 4) & 0x3ff;
		sb->seg[s].type = g16(e + 4) >> 10;
		memcpy(sb->seg[s].map, e + 6, 64);
		sb->seg[s].mtime = g64(e + 70);
		sit_touch(sb, s);
	}
out:
	F2FS_FREE(b);
	return (error);
}

/*
 * After a checkpoint without CP_UMOUNT the summary of an open node segment is
 * on no disk block: its entries have to be rebuilt from the node footers.
 */
static int
node_sum_restore(struct f2fs_sb *sb, struct f2fs_curseg *c)
{
	uint8_t *b;
	uint64_t base;
	uint32_t j;
	int error = 0;

	memset(c->sum, 0, F2FS_BLKSIZE);
	b = F2FS_ALLOC(F2FS_BLKSIZE);
	base = (uint64_t)sb->main_blkaddr + ((uint64_t)c->segno << sb->log_bps);
	for (j = 0; j < sb->bps; j++) {
		if (!msb_test(sb->seg[c->segno].map, j))
			continue;
		if ((error = rd_blk(sb, base + j, b)) != 0)
			break;
		memcpy(c->sum + j * 7, b + NODE_FOOTER_NID, 4);
	}
	F2FS_FREE(b);
	return (error);
}

static int
curseg_load(struct f2fs_sb *sb, const uint8_t *cp)
{
	uint8_t *b = NULL;
	uint64_t sum, nsum;
	int i, error = 0;

	sum = sb->cp_start + g32(cp + 140);
	nsum = sb->cp_start + g32(cp + 136) - 4;
	for (i = 0; i < F2FS_NR_CURSEG; i++) {
		struct f2fs_curseg *c = &sb->cur[i];

		if (i < 3) {
			c->segno = g32(cp + 84 + i * 4);
			c->off = g16(cp + 116 + i * 2);
		} else {
			c->segno = g32(cp + 36 + (i - 3) * 4);
			c->off = g16(cp + 68 + (i - 3) * 2);
		}
		c->sum = F2FS_ZALLOC(F2FS_BLKSIZE);
		if (c->segno >= sb->seg_count_main)
			return (EIO);
		memcpy(c->ckpt, sb->seg[c->segno].map, 64);
	}
	if (sb->cp_flags & CP_COMPACT_SUM) {
		uint32_t off = SUM_JOURNAL_SIZE * 2, blk = 0, j;

		b = F2FS_ALLOC(F2FS_BLKSIZE);
		if ((error = rd_blk(sb, sum, b)) != 0)
			goto out;
		for (i = 0; i < 3; i++) {
			struct f2fs_curseg *c = &sb->cur[i];
			uint32_t cnt = c->off;

			if (sb->cur[i].segno != 0xffffffffu &&
			    (sb->seg[c->segno].type == i) && cnt > sb->bps)
				cnt = sb->bps;
			for (j = 0; j < sb->bps; j++) {
				if (j >= cnt)
					break;
				if (off + 7 > F2FS_BLKSIZE - 5) {
					blk++;
					off = 0;
					if ((error = rd_blk(sb, sum + blk,
					    b)) != 0)
						goto out;
				}
				memcpy(c->sum + j * 7, b + off, 7);
				off += 7;
			}
		}
	} else {
		for (i = 0; i < 3; i++) {
			if ((error = rd_blk(sb, sum + i, sb->cur[i].sum)) != 0)
				goto out;
			memset(sb->cur[i].sum + SUM_ENTRIES_SIZE, 0,
			    SUM_JOURNAL_SIZE);
		}
	}
	for (i = 3; i < F2FS_NR_CURSEG; i++) {
		struct f2fs_curseg *c = &sb->cur[i];

		if (sb->cp_flags & CP_UMOUNT)
			error = rd_blk(sb, nsum + (i - 3), c->sum);
		else
			error = node_sum_restore(sb, c);
		if (error != 0)
			goto out;
		memset(c->sum + SUM_ENTRIES_SIZE, 0, SUM_JOURNAL_SIZE);
	}
	for (i = 0; i < F2FS_NR_CURSEG; i++)
		sb->cur[i].sum[SUM_FOOTER_OFF] = i >= LOG_HOT_NODE;
out:
	if (b != NULL)
		F2FS_FREE(b);
	return (error);
}

/*
 * Roll forward.  Between checkpoints an fsync writes the direct nodes of the
 * file to the warm node log with the fsync mark, chained through the footers
 * from the position the checkpoint recorded, the way Linux does.  The mount
 * after a crash walks that chain and puts back every file up to its last
 * fsync mark, whichever system wrote it.
 */
#define	FT_COLD		0x1u
#define	FT_FSYNC	0x2u
#define	FT_DENT		0x4u
#define	CP_CRC_RECOVERY	0x00000040u
#define	F2FS_FSYNC_MAX	64
#define	F2FS_RF_MAX	65536

static uint64_t
rf_ver(struct f2fs_sb *sb)
{
	uint64_t v = sb->cp_ver;

	if (sb->cp_flags & CP_CRC_RECOVERY)
		v |= (uint64_t)g32(sb->cpblk + g32(sb->cpblk + 164)) << 32;
	return (v);
}

static uint32_t
rf_tail(struct f2fs_sb *sb)
{
	struct f2fs_curseg *c = &sb->cur[LOG_WARM_NODE];

	if (c->off >= sb->bps || msb_test(sb->seg[c->segno].map, c->off))
		return (0);
	return (log_addr(sb, LOG_WARM_NODE));
}

static int
ofs_is_dnode(uint32_t ofs)
{
	const uint32_t N = F2FS_NIDS_PER_BLK;

	if (ofs == 3 || ofs == 4 + N || ofs == 5 + 2 * N)
		return (0);
	if (ofs >= 6 + 2 * N && (ofs - (6 + 2 * N)) % (N + 1) == 0)
		return (0);
	return (1);
}

/*
 * Returns EAGAIN when the file needs a checkpoint instead: not a plain file
 * with one name, created since the checkpoint, or with dirty nodes that only
 * a checkpoint can place.
 */
int
f2fs_fsync_nodes(struct f2fs_sb *sb, struct f2fs_inode *ip)
{
	struct f2fs_nbuf *n, *list[F2FS_FSYNC_MAX];
	uint32_t i, k = 0, ofs, flag, blk, old, ino, next = 0;
	uint64_t ver;
	int error;

	if (!S_ISREG(ip->mode) || ip->nlink != 1 || ip->dying ||
	    nat_born(sb, ip->ino) || sb->ftail == 0)
		return (EAGAIN);
	if ((error = f2fs_inode_flush(sb, ip)) != 0)
		return (error);
	for (i = 0; i < sb->natd_cap; i++)
		if (sb->natd[i].used && sb->natd[i].ino == ip->ino &&
		    sb->natd[i].blk == F2FS_NULL_ADDR)
			return (EAGAIN);
	for (i = 0; i < F2FS_NBUF_HASH; i++) {
		for (n = sb->nb[i]; n != NULL; n = n->next) {
			if (g32(n->data + FT_OFF_INO) != ip->ino)
				continue;
			ofs = g32(n->data + FT_OFF_FLAG) >> 3;
			if (k == F2FS_FSYNC_MAX || n->nid == ip->xattr_nid ||
			    !ofs_is_dnode(ofs))
				return (EAGAIN);
			if (n->nid != ip->ino && nat_born(sb, n->nid) &&
			    ofs != 1 && ofs != 2)
				return (EAGAIN);
			list[k++] = n;
		}
	}
	if (k == 0)
		return (0);
	for (i = 0; i + 1 < k; i++) {
		if (list[i]->nid == ip->ino) {
			n = list[i];
			list[i] = list[k - 1];
			list[k - 1] = n;
			break;
		}
	}
	if (sb->drain != NULL)
		(void)sb->drain(sb->ctx);
	if ((error = log_seek(sb, LOG_WARM_NODE)) != 0)
		return (error);
	if (log_addr(sb, LOG_WARM_NODE) != sb->ftail)
		return (EAGAIN);
	ver = rf_ver(sb);
	for (i = 0; i < k; i++) {
		n = list[i];
		if ((error = f2fs_nat_lookup(sb, n->nid, &old, &ino)) != 0)
			return (error);
		error = blk_alloc(sb, LOG_WARM_NODE, &blk, n->nid, 0, 0);
		if (error == 0)
			error = log_seek(sb, LOG_WARM_NODE);
		if (error != 0)
			return (error);
		next = log_addr(sb, LOG_WARM_NODE);
		flag = (g32(n->data + FT_OFF_FLAG) & ~(FT_FSYNC | FT_DENT)) |
		    FT_COLD;
		if (i == k - 1)
			flag |= FT_FSYNC;
		p32(n->data + FT_OFF_FLAG, flag);
		p64(n->data + FT_OFF_CPVER, ver);
		p32(n->data + FT_OFF_NEXT, next);
		if ((error = wr_blk(sb, blk, n->data)) != 0)
			return (error);
		blk_invalidate(sb, old);
		if ((error = nat_set(sb, n->nid, g32(n->data + FT_OFF_INO), blk,
		    0)) != 0)
			return (error);
		nbuf_drop(sb, n->nid);
	}
	sb->ftail = next;
	ip->mod_ver = sb->cp_ver - 1;
	return (sb->flush(sb->ctx));
}

struct rfent {
	uint32_t	blk;
	uint32_t	nid;
	uint32_t	ino;
	uint32_t	flag;
	uint32_t	last;
};

static void
rf_geom(struct f2fs_sb *sb, const uint8_t *r, uint32_t *base, uint32_t *count)
{
	uint32_t ew = 0, xw = 0;

	if (r[3] & (F2FS_INL_DATA | F2FS_INL_DENTRY)) {
		*base = 360;
		*count = 0;
		return;
	}
	if (r[3] & F2FS_INL_EXTRA)
		ew = g16(r + 360) / 4;
	if (r[3] & F2FS_INL_XATTR) {
		xw = INLINE_XATTR_WORDS;
		if ((r[3] & F2FS_INL_EXTRA) && (sb->feature & F2FS_FEAT_FLEX_INLINE))
			xw = g16(r + 362);
	}
	if (ew + xw > F2FS_ADDRS_INODE) {
		*base = 360;
		*count = 0;
		return;
	}
	*base = 360 + ew * 4;
	*count = F2FS_ADDRS_INODE - ew - xw;
}

static int
blk_in_main(struct f2fs_sb *sb, uint32_t blk)
{
	return (blk >= sb->main_blkaddr && blk != F2FS_NEW_ADDR &&
	    blk < sb->main_blkaddr + ((uint64_t)sb->seg_count_main << sb->log_bps));
}

static int
sum_set(struct f2fs_sb *sb, uint32_t blk, uint32_t nid, uint8_t ver,
    uint16_t ofs)
{
	uint8_t *b, *e;
	uint32_t segno = seg_of(sb, blk), off;
	int i, error;

	off = (blk - sb->main_blkaddr) & (sb->bps - 1);
	for (i = 0; i < F2FS_NR_CURSEG; i++) {
		if (sb->cur[i].segno == segno) {
			e = sb->cur[i].sum + off * 7;
			p32(e, nid);
			e[4] = ver;
			p16(e + 5, ofs);
			return (0);
		}
	}
	b = F2FS_ALLOC(F2FS_BLKSIZE);
	error = rd_blk(sb, (uint64_t)sb->ssa_blkaddr + segno, b);
	if (error == 0) {
		e = b + off * 7;
		p32(e, nid);
		e[4] = ver;
		p16(e + 5, ofs);
		error = wr_blk(sb, (uint64_t)sb->ssa_blkaddr + segno, b);
	}
	F2FS_FREE(b);
	return (error);
}

static int
rf_take(struct f2fs_sb *sb, uint32_t blk, uint32_t nid, uint8_t ver,
    uint16_t ofs)
{
	struct f2fs_seginfo *s;
	uint32_t segno, off;

	if (!blk_in_main(sb, blk))
		return (0);
	segno = seg_of(sb, blk);
	off = (blk - sb->main_blkaddr) & (sb->bps - 1);
	s = &sb->seg[segno];
	if (!msb_test(s->map, off)) {
		msb_set(s->map, off);
		s->vblocks++;
		sit_touch(sb, segno);
		sb->valid_blocks++;
	}
	return (sum_set(sb, blk, nid, ver, ofs));
}

static void
rf_drop(struct f2fs_sb *sb, uint32_t blk)
{
	uint32_t off;

	if (!blk_in_main(sb, blk))
		return;
	off = (blk - sb->main_blkaddr) & (sb->bps - 1);
	if (!msb_test(sb->seg[seg_of(sb, blk)].map, off))
		return;
	blk_invalidate(sb, blk);
	if (sb->valid_blocks > 0)
		sb->valid_blocks--;
}

static void
rf_dentry(struct f2fs_sb *sb, const uint8_t *r, uint32_t ino)
{
	struct f2fs_inode *dip;
	struct f2fs_dirent *de;
	uint32_t pino = g32(r + 84), len = g32(r + 88);
	int error;

	if (len == 0 || len > F2FS_NAME_LEN) {
		f2fs_orphan_add(sb, ino);
		return;
	}
	dip = F2FS_ALLOC(sizeof(*dip));
	de = F2FS_ALLOC(sizeof(*de));
	error = f2fs_inode_read(sb, pino, dip);
	if (error == 0 && !S_ISDIR(dip->mode))
		error = ENOTDIR;
	if (error == 0) {
		if (f2fs_dir_find(sb, dip, r + 92, len, de) == 0) {
			if (de->ino != ino)
				error = f2fs_dir_retarget(sb, dip, r + 92, len,
				    ino, g16(r));
		} else {
			error = f2fs_dir_add(sb, dip, r + 92, len, ino, g16(r));
		}
	}
	if (error == 0)
		error = dir_flush_ip(sb, dip->ino, dip);
	if (error == 0)
		error = f2fs_inode_flush(sb, dip);
	if (error != 0) {
#ifdef _KERNEL
		printf("f2fs: inode %u kept its data but not its name: %d\n",
		    ino, error);
#endif
		f2fs_orphan_add(sb, ino);
	}
	F2FS_FREE(de);
	F2FS_FREE(dip);
}

static int
rf_apply(struct f2fs_sb *sb, const struct rfent *e, uint8_t *nb, uint8_t *ob)
{
	uint32_t cur, cino, ib, nbase, ncnt, obase, ocnt, i, j, a, oa;
	int live, isino = e->nid == e->ino, error;
	uint8_t ver;

	if ((error = f2fs_nat_lookup(sb, e->nid, &cur, &cino)) != 0)
		return (error);
	if (cur == e->blk)
		return (0);
	live = cur != F2FS_NULL_ADDR && cur != F2FS_NEW_ADDR;
	if (!live && isino && !(e->flag & FT_DENT))
		return (0);
	if (!live && !isino) {
		if ((error = f2fs_nat_lookup(sb, e->ino, &ib, &cino)) != 0 ||
		    !blk_in_main(sb, ib) || (error = rd_blk(sb, ib, ob)) != 0)
			return (error);
		if (g32(ob + 4052) != e->nid && g32(ob + 4056) != e->nid)
			return (0);
	}
	if ((error = rd_blk(sb, e->blk, nb)) != 0)
		return (error);
	if (live) {
		if ((error = rd_blk(sb, cur, ob)) != 0)
			return (error);
	} else {
		memset(ob, 0, F2FS_BLKSIZE);
	}
	if (isino) {
		rf_geom(sb, nb, &nbase, &ncnt);
		rf_geom(sb, ob, &obase, &ocnt);
		if (!live)
			ocnt = 0;
	} else {
		nbase = obase = 0;
		ncnt = F2FS_ADDRS_PER_BLK;
		ocnt = live ? F2FS_ADDRS_PER_BLK : 0;
	}
	ver = nat_ver(sb, e->nid);
	for (i = 0; i < ncnt; i++) {
		a = g32(nb + nbase + i * 4);
		if (!blk_in_main(sb, a))
			continue;
		if (nbase == obase && i < ocnt && g32(ob + obase + i * 4) == a)
			continue;
		if ((error = rf_take(sb, a, e->nid, ver, (uint16_t)i)) != 0)
			return (error);
	}
	for (j = 0; j < ocnt; j++) {
		oa = g32(ob + obase + j * 4);
		if (!blk_in_main(sb, oa))
			continue;
		for (i = 0; i < ncnt; i++)
			if (g32(nb + nbase + i * 4) == oa)
				break;
		if (i == ncnt)
			rf_drop(sb, oa);
	}
	if ((error = rf_take(sb, e->blk, e->nid, 0, 0)) != 0)
		return (error);
	if (live) {
		rf_drop(sb, cur);
	} else {
		sb->valid_nodes++;
		if (isino)
			sb->valid_inodes++;
	}
	if ((error = nat_set(sb, e->nid, e->ino, e->blk, 0)) != 0)
		return (error);
	if (!live && isino)
		rf_dentry(sb, nb, e->ino);
	return (0);
}

static int
f2fs_roll_forward(struct f2fs_sb *sb)
{
	struct rfent *ent = NULL;
	uint8_t *nb, *ob;
	uint64_t ver;
	uint32_t blk, n = 0, cap = 0, i, j, done = 0, files = 0;
	int error = 0, pass;

	if ((blk = rf_tail(sb)) == 0)
		return (0);
	ver = rf_ver(sb);
	nb = F2FS_ALLOC(F2FS_BLKSIZE);
	ob = F2FS_ALLOC(F2FS_BLKSIZE);
	while (blk_in_main(sb, blk) && n < F2FS_RF_MAX) {
		if ((error = rd_blk(sb, blk, nb)) != 0)
			goto out;
		if (g64(nb + FT_OFF_CPVER) != ver)
			break;
		if (n == cap) {
			struct rfent *t;

			cap = cap ? cap * 2 : 256;
			t = F2FS_ALLOC(cap * sizeof(*t));
			if (ent != NULL) {
				memcpy(t, ent, n * sizeof(*t));
				F2FS_FREE(ent);
			}
			ent = t;
		}
		ent[n].blk = blk;
		ent[n].nid = g32(nb + FT_OFF_NID);
		ent[n].ino = g32(nb + FT_OFF_INO);
		ent[n].flag = g32(nb + FT_OFF_FLAG);
		ent[n].last = 0;
		n++;
		blk = g32(nb + FT_OFF_NEXT);
	}
	if (n == 0)
		goto out;
	/* A node counts only up to the last fsync mark of its file. */
	for (i = n; i-- > 0;) {
		if (!(ent[i].flag & FT_FSYNC))
			continue;
		for (j = i + 1; j < n; j++)
			if (ent[j].ino == ent[i].ino && ent[j].last)
				break;
		if (j == n) {
			ent[i].last = 1;
			files++;
		}
	}
	for (i = 0; i < n; i++) {
		for (j = i; j < n; j++)
			if (ent[j].ino == ent[i].ino && ent[j].last)
				break;
		if (j == n)
			ent[i].flag |= 0x80000000u;
	}
	/* The newest copy of a node wins; inodes go first so a new direct
	   node can be checked against the inode that points to it. */
	for (pass = 0; pass < 2 && error == 0; pass++) {
		for (i = 0; i < n && error == 0; i++) {
			if ((ent[i].flag & 0x80000000u) ||
			    (pass == 0) != (ent[i].nid == ent[i].ino))
				continue;
			for (j = i + 1; j < n; j++)
				if (ent[j].nid == ent[i].nid &&
				    !(ent[j].flag & 0x80000000u))
					break;
			if (j < n)
				continue;
			if ((error = rf_apply(sb, &ent[i], nb, ob)) == 0)
				done++;
		}
	}
	/* A log must not hold valid blocks past its write position. */
	for (pass = 0; pass < F2FS_NR_CURSEG && error == 0; pass++) {
		struct f2fs_curseg *c = &sb->cur[pass];

		for (i = c->off; i < sb->bps; i++)
			if (msb_test(sb->seg[c->segno].map, i))
				break;
		if (i < sb->bps) {
			c->off = sb->bps;
			error = log_seek(sb, pass);
		}
	}
	if (error == 0) {
#ifdef _KERNEL
		if (done > 0)
			printf("f2fs: rolled forward %u nodes of %u fsynced "
			    "files\n", done, files);
#endif
		sb->dirty = 1;
		error = f2fs_checkpoint(sb);
	}
out:
	if (ent != NULL)
		F2FS_FREE(ent);
	F2FS_FREE(nb);
	F2FS_FREE(ob);
	return (error);
}

int
f2fs_wr_mount(struct f2fs_sb *sb, f2fs_write_t *wr, f2fs_flush_t *fl)
{
	uint8_t *cp;
	uint32_t i, ni, nb, *orph = NULL, norph = 0;
	int error;

	sb->write = wr;
	sb->flush = fl;
	cp = F2FS_ALLOC(F2FS_BLKSIZE);
	if ((error = rd_blk(sb, sb->cp_start, cp)) != 0)
		goto out;
	sb->cpblk = cp;
	if (sb->cp_flags & (CP_DISABLED)) {
		error = EOPNOTSUPP;
		goto out;
	}
	sb->valid_nodes = g32(cp + 144);
	sb->next_nid = g32(cp + 152);
	sb->max_nid = (sb->seg_count_nat / 2) << sb->log_bps;
	sb->max_nid *= F2FS_NAT_PER_BLK;
	if (sb->max_nid > sb->nat_bm_size * 8 * F2FS_NAT_PER_BLK)
		sb->max_nid = sb->nat_bm_size * 8 * F2FS_NAT_PER_BLK;
	sb->free_segs = g32(cp + 32);
	sb->rsvd_segs = g32(cp + 24);
	if (sb->cp_payload > 0) {
		sb->payload = F2FS_ALLOC(sb->cp_payload * F2FS_BLKSIZE);
		for (i = 0; i < sb->cp_payload; i++)
			if ((error = rd_blk(sb, sb->cp_start + 1 + i,
			    sb->payload + i * F2FS_BLKSIZE)) != 0)
				goto out;
	}
	if ((error = sit_load(sb, cp)) != 0)
		goto out;
	if ((error = curseg_load(sb, cp)) != 0)
		goto out;
	for (i = 0; i < (uint32_t)sb->nnat; i++) {
		error = nat_set(sb, sb->nat[i].nid, sb->nat[i].ino,
		    sb->nat[i].blk, 0);
		if (error != 0)
			goto out;
	}
	sb->nnat = 0;
	sb->mtime_base = 0;
	if (sb->cp_flags & CP_ORPHAN) {
		uint8_t *o = F2FS_ALLOC(F2FS_BLKSIZE);
		uint32_t k, c;

		nb = g32(cp + 140) - 1 - sb->cp_payload;
		for (i = 0; i < nb; i++) {
			if ((error = rd_blk(sb, sb->cp_start + 1 +
			    sb->cp_payload + i, o)) != 0)
				break;
			c = g32(o + 4092 - 4);
			for (k = 0; k < c && k < 1020; k++) {
				ni = g32(o + k * 4);
				if ((norph % 64) == 0) {
					uint32_t *t = F2FS_ALLOC((norph + 64) *
					    sizeof(*t));

					if (orph != NULL) {
						memcpy(t, orph, norph *
						    sizeof(*t));
						F2FS_FREE(orph);
					}
					orph = t;
				}
				orph[norph++] = ni;
			}
		}
		F2FS_FREE(o);
		if (error != 0)
			goto out;
		if (norph > 0) {
			struct f2fs_inode *ip = F2FS_ALLOC(sizeof(*ip));

			for (i = 0; i < norph && error == 0; i++)
				if ((error = f2fs_inode_read(sb, orph[i], ip)) == 0)
					error = f2fs_inode_free(sb, ip);
			F2FS_FREE(ip);
		}
		if (orph != NULL)
			F2FS_FREE(orph);
		if (error != 0)
			goto out;
	}
	if ((error = f2fs_roll_forward(sb)) != 0)
		goto out;
	sb->ftail = rf_tail(sb);
	if (sb->cp_flags & CP_FASTBOOT)
		sb->cp_flags &= ~CP_FASTBOOT;
	sb->dirty = sb->dirty || !(sb->cp_flags & CP_UMOUNT);
	return (0);
out:
	return (error);
}

void
f2fs_wr_unmount(struct f2fs_sb *sb)
{
	struct f2fs_nbuf *n;
	int i;

	for (i = 0; i < F2FS_NBUF_HASH; i++) {
		while ((n = sb->nb[i]) != NULL) {
			sb->nb[i] = n->next;
			F2FS_FREE(n);
		}
	}
	for (i = 0; i < F2FS_NR_CURSEG; i++) {
		if (sb->cur[i].sum != NULL)
			F2FS_FREE(sb->cur[i].sum);
		sb->cur[i].sum = NULL;
	}
#define	FREEP(p) do { if ((p) != NULL) { F2FS_FREE(p); (p) = NULL; } } while (0)
	FREEP(sb->seg);
	FREEP(sb->sit_dirty);
	FREEP(sb->sit_bm);
	FREEP(sb->cpblk);
	FREEP(sb->payload);
	FREEP(sb->natd);
	FREEP(sb->orphan);
#undef FREEP
	sb->natd_cap = sb->natd_used = 0;
}

/*
 * One node log at a time, so that each log's blocks leave as one run.  The
 * last pass takes whatever is left.
 */
static int
nodes_flush(struct f2fs_sb *sb)
{
	struct f2fs_nbuf *n, **pp;
	uint32_t blk, old, ino;
	int i, pass, error;

	for (pass = LOG_HOT_NODE; pass <= F2FS_NR_CURSEG; pass++) {
		for (i = 0; i < F2FS_NBUF_HASH; i++) {
			pp = &sb->nb[i];
			while ((n = *pp) != NULL) {
				if (pass < F2FS_NR_CURSEG && n->log != pass) {
					pp = &n->next;
					continue;
				}
				error = f2fs_nat_lookup(sb, n->nid, &old, &ino);
				if (error != 0)
					return (error);
				ino = g32(n->data + FT_OFF_INO);
				error = blk_alloc(sb, n->log, &blk, n->nid, 0, 0);
				if (error != 0)
					return (error);
				p64(n->data + FT_OFF_CPVER, sb->cp_ver);
				p32(n->data + FT_OFF_NEXT, blk + 1);
				if ((error = wr_node(sb, blk, n->data)) != 0)
					return (error);
				blk_invalidate(sb, old);
				if ((error = nat_set(sb, n->nid, ino, blk, 0)) != 0)
					return (error);
				*pp = n->next;
				F2FS_FREE(n);
				sb->ndirty--;
			}
		}
	}
	return (0);
}

static int
nat_flush(struct f2fs_sb *sb)
{
	uint8_t *o, *c;
	uint8_t *seen;
	uint64_t a, na;
	uint32_t i, j, bo, seg, nblks;
	int error = 0;

	if (sb->natd_cap == 0)
		return (0);
	o = F2FS_ALLOC(F2FS_BLKSIZE);
	c = F2FS_ALLOC(F2FS_BLKSIZE);
	nblks = sb->nat_bm_size * 8;
	seen = F2FS_ZALLOC(nblks / 8 + 1);
	for (i = 0; i < sb->natd_cap; i++) {
		if (!sb->natd[i].used)
			continue;
		bo = sb->natd[i].nid / F2FS_NAT_PER_BLK;
		if (seen[bo >> 3] & (1u << (bo & 7)))
			continue;
		seen[bo >> 3] |= 1u << (bo & 7);
		seg = bo >> sb->log_bps;
		a = sb->nat_blkaddr + ((uint64_t)seg << (sb->log_bps + 1)) +
		    (bo & (sb->bps - 1));
		na = a;
		if (msb_test(sb->nat_bm, bo))
			a += sb->bps;
		else
			na += sb->bps;
		if ((error = rd_blk(sb, a, o)) != 0)
			goto out;
		memcpy(c, o, F2FS_BLKSIZE);
		for (j = i; j < sb->natd_cap; j++) {
			struct f2fs_natd *d = &sb->natd[j];
			uint8_t *e;

			if (!d->used || d->nid / F2FS_NAT_PER_BLK != bo)
				continue;
			e = c + (d->nid % F2FS_NAT_PER_BLK) * 9;
			e[0] = d->ver;
			p32(e + 1, d->ino);
			p32(e + 5, d->blk);
		}
		if ((error = wr_blk(sb, na, c)) != 0)
			goto out;
		if (msb_test(sb->nat_bm, bo))
			msb_clear(sb->nat_bm, bo);
		else
			msb_set(sb->nat_bm, bo);
	}
out:
	F2FS_FREE(seen);
	F2FS_FREE(o);
	F2FS_FREE(c);
	return (error);
}

static int
sit_flush(struct f2fs_sb *sb)
{
	uint8_t *b;
	uint64_t a, na;
	uint32_t bo, seg, nblk, i, s;
	int error = 0;

	b = F2FS_ZALLOC(F2FS_BLKSIZE);
	nblk = (sb->seg_count_main + SIT_PER_BLK - 1) / SIT_PER_BLK;
	for (bo = 0; bo < nblk; bo++) {
		if (!(sb->sit_dirty[bo >> 3] & (1u << (bo & 7))))
			continue;
		seg = bo >> sb->log_bps;
		a = sb->sit_blkaddr + ((uint64_t)seg << (sb->log_bps + 1)) +
		    (bo & (sb->bps - 1));
		na = a;
		if (msb_test(sb->sit_bm, bo))
			a += sb->bps;
		else
			na += sb->bps;
		memset(b, 0, F2FS_BLKSIZE);
		for (i = 0; i < SIT_PER_BLK; i++) {
			uint8_t *e = b + i * SIT_ENTRY_SIZE;

			s = bo * SIT_PER_BLK + i;
			if (s >= sb->seg_count_main)
				break;
			p16(e, sb->seg[s].vblocks |
			    (uint16_t)sb->seg[s].type << 10);
			memcpy(e + 2, sb->seg[s].map, 64);
			p64(e + 66, sb->seg[s].mtime);
		}
		if ((error = wr_blk(sb, na, b)) != 0)
			break;
		if (msb_test(sb->sit_bm, bo))
			msb_clear(sb->sit_bm, bo);
		else
			msb_set(sb->sit_bm, bo);
		sb->sit_dirty[bo >> 3] &= ~(1u << (bo & 7));
	}
	F2FS_FREE(b);
	return (error);
}

static uint32_t
free_count(struct f2fs_sb *sb)
{
	uint32_t i, n = 0;

	for (i = 0; i < sb->seg_count_main; i++)
		if (sb->seg[i].vblocks == 0 && !seg_is_cur(sb, i))
			n++;
	return (n);
}

static int
ext_drop(struct f2fs_sb *sb, uint32_t ino)
{
	struct f2fs_inode *ip;
	struct f2fs_nbuf *n;
	int error;

	ip = sb->ip_find != NULL ? sb->ip_find(sb->ctx, ino) : NULL;
	if (ip != NULL) {
		if (sb->ext_inval != NULL)
			sb->ext_inval(sb->ctx, ip);
		return (f2fs_inode_flush(sb, ip));
	}
	if ((error = nbuf_get(sb, ino, LOG_COLD_NODE, &n)) != 0)
		return (error);
	memset(n->data + F2FS_I_EXT, 0, F2FS_I_EXT_SIZE);
	return (0);
}

/*
 * The owner recorded in the summary no longer points at this block, so nothing
 * can read it.  Dropping it reclaims the space a crash left marked as valid.
 */
static int
gc_stale(struct f2fs_sb *sb, uint32_t blk, uint32_t nid)
{
#ifdef _KERNEL
	printf("f2fs: reclaiming block %u not referenced by node %u\n", blk, nid);
#endif
	blk_invalidate(sb, blk);
	return (0);
}

static int
gc_move_data(struct f2fs_sb *sb, uint32_t oldblk, const uint8_t *e, int log)
{
	struct f2fs_nbuf *n = NULL;
	struct f2fs_inode *oip = NULL;
	uint8_t *slot, *d;
	uint32_t nid = g32(e), ofs = g16(e + 5), blk, nb, ni;
	int error, isino;

	if ((error = f2fs_nat_lookup(sb, nid, &nb, &ni)) != 0)
		return (error);
	if (nb == F2FS_NULL_ADDR)
		return (gc_stale(sb, oldblk, nid));
	isino = nid == ni;
	if (isino && sb->ip_find != NULL)
		oip = sb->ip_find(sb->ctx, ni);
	if (oip != NULL) {
		slot = oip->raw + 360 + (oip->extra_words + ofs) * 4;
	} else {
		if ((error = nbuf_get(sb, nid, isino ? LOG_COLD_NODE :
		    LOG_WARM_NODE, &n)) != 0)
			return (error);
		if (isino) {
			uint32_t ew = (n->data[3] & F2FS_INL_EXTRA) ?
			    g16(n->data + 360) / 4 : 0;

			slot = n->data + 360 + (ew + ofs) * 4;
		} else {
			slot = n->data + ofs * 4;
		}
	}
	if (g32(slot) != oldblk)
		return (gc_stale(sb, oldblk, nid));
	d = F2FS_ALLOC(F2FS_BLKSIZE);
	error = rd_blk(sb, oldblk, d);
	if (error == 0)
		error = blk_alloc(sb, log, &blk, nid, nat_ver(sb, nid), ofs);
	if (error == 0)
		error = wr_blk(sb, blk, d);
	F2FS_FREE(d);
	if (error != 0)
		return (error);
	p32(slot, blk);
	blk_invalidate(sb, oldblk);
	if (oip != NULL) {
		if (sb->ext_inval != NULL)
			sb->ext_inval(sb->ctx, oip);
		return (f2fs_inode_flush(sb, oip));
	}
	return (ext_drop(sb, ni));
}

static int
gc_segment(struct f2fs_sb *sb, uint32_t segno)
{
	struct f2fs_seginfo *s = &sb->seg[segno];
	struct f2fs_nbuf *n;
	uint8_t *sum;
	uint32_t i, blk;
	int error = 0, isnode;

	sum = F2FS_ALLOC(F2FS_BLKSIZE);
	if (sb->drain != NULL)
		(void)sb->drain(sb->ctx);
	if ((error = rd_blk(sb, (uint64_t)sb->ssa_blkaddr + segno, sum)) != 0)
		goto out;
	isnode = sum[SUM_FOOTER_OFF] & 1;
	for (i = 0; i < sb->bps; i++) {
		if (msb_test(s->map, i) && (g32(sum + i * 7) == 0 ||
		    isnode != (s->type >= LOG_HOT_NODE))) {
#ifdef _KERNEL
			printf("f2fs: segment %u has no usable summary, left in place\n",
			    segno);
#endif
			s->flags |= SEG_PINNED;
			goto out;
		}
	}
	for (i = 0; i < sb->bps; i++) {
		if (!msb_test(s->map, i))
			continue;
		blk = sb->main_blkaddr + (segno << sb->log_bps) + i;
		if (isnode) {
			uint32_t nid = g32(sum + i * 7), cur, ino;

			if ((error = f2fs_nat_lookup(sb, nid, &cur, &ino)) != 0)
				break;
			if (cur != blk && f2fs_nbuf_find(sb, nid) == NULL) {
				error = gc_stale(sb, blk, nid);
				if (error != 0)
					break;
				continue;
			}
			error = nbuf_get(sb, nid, s->type >= LOG_HOT_NODE ?
			    s->type : LOG_COLD_NODE, &n);
		} else {
			error = gc_move_data(sb, blk, sum + i * 7, s->type <=
			    LOG_COLD_DATA ? s->type : LOG_COLD_DATA);
		}
		if (error != 0)
			break;
	}
out:
	F2FS_FREE(sum);
	return (error);
}

/*
 * Called between operations, never inside one, because it checkpoints.  Dirty
 * nodes are written out early so that the checkpoint always finds room.
 *
 * Free space bounds the dirty nodes only through the checkpoint, which alone
 * can release the blocks they replace.  Past the memory bound with space to
 * spare the nodes go out on their own, the way node writeback does: they
 * carry no fsync mark, so roll-forward never applies them.
 */
int
f2fs_reserve(struct f2fs_sb *sb)
{
	uint32_t floor_ = F2FS_NR_CURSEG * 2 + 2, room;
	int error;

	/* Writing the dirty nodes out must always find free segments. */
	room = sb->free_segs > floor_ ? (sb->free_segs - floor_) * sb->bps / 2 : 0;
	if (sb->ndirty > MAX(F2FS_DIRTY_MIN, room)) {
		if ((error = f2fs_checkpoint(sb)) != 0)
			return (error);
	} else if (sb->ndirty > F2FS_DIRTY_MAX) {
		if ((error = nodes_flush(sb)) != 0)
			return (error);
	}
	return (f2fs_gc(sb, 0));
}

/*
 * Free whole segments when few are left.  With want == 0 it runs only below
 * the reserve; a segment emptied here becomes usable after the checkpoint.
 */
void
f2fs_seg_pin(struct f2fs_sb *sb, uint32_t blk, int pin)
{
	uint32_t segno;

	segno = (blk - sb->main_blkaddr) >> sb->log_bps;
	if (pin)
		sb->seg[segno].flags |= SEG_PINNED;
	else
		sb->seg[segno].flags &= ~SEG_PINNED;
}

int
f2fs_gc(struct f2fs_sb *sb, uint32_t want)
{
	uint32_t i, best, bestv, need, limit, floor_, n = 0;
	int error;

	if (sb->ingc)
		return (0);
	limit = sb->rsvd_segs / 2 + F2FS_NR_CURSEG * 2 + 2;
	floor_ = F2FS_NR_CURSEG * 2 + 2;
	need = want != 0 ? want : limit;
	if (want == 0 && sb->free_segs >= limit)
		return (0);
	if (want == 0 && sb->free_segs >= floor_ && sb->gc_wait > 0) {
		sb->gc_wait--;
		return (0);
	}
	sb->ingc = 1;
	if ((error = f2fs_checkpoint(sb)) != 0)
		goto out;
	sb->free_segs = free_count(sb);
	while (sb->free_segs < need) {
		best = sb->seg_count_main;
		bestv = sb->bps;
		for (i = 0; i < sb->seg_count_main; i++) {
			if (seg_is_cur(sb, i) || sb->seg[i].vblocks == 0 ||
			    (sb->seg[i].flags & (SEG_DIRTYFREE | SEG_PINNED)))
				continue;
			if (sb->seg[i].vblocks < bestv) {
				bestv = sb->seg[i].vblocks;
				best = i;
			}
		}
		if (best == sb->seg_count_main) {
			error = want == 0 && sb->free_segs > 0 ? 0 : ENOSPC;
			break;
		}
		if (want == 0 && sb->free_segs >= floor_ &&
		    bestv > sb->bps / 4 * 3) {
			error = 0;
			break;
		}
		if ((error = gc_segment(sb, best)) != 0)
			break;
		sb->gc_segs++;
		if (++n % 8 == 0 || sb->free_segs < floor_ + 8) {
			if ((error = f2fs_checkpoint(sb)) != 0)
				break;
			sb->free_segs = free_count(sb);
		}
	}
	if (n % 8 != 0 && error == 0) {
		error = f2fs_checkpoint(sb);
		sb->free_segs = free_count(sb);
	}
out:
	sb->ingc = 0;
	if (want == 0 && sb->free_segs < limit)
		sb->gc_wait = F2FS_GC_BACKOFF;
	if (want == 0 && error != 0 && sb->free_segs >= floor_) {
#ifdef _KERNEL
		printf("f2fs: background clean failed: %d\n", error);
#endif
		error = 0;
	}
	return (error);
}

int
f2fs_checkpoint(struct f2fs_sb *sb)
{
	uint8_t *cp, *s;
	uint64_t ver, slot;
	uint32_t i, flags, total, cko, nor, orph_blk, p;
	int error;

	if (!sb->dirty && sb->ndirty == 0 && sb->ndb == 0)
		return (0);
	s = F2FS_ALLOC(F2FS_BLKSIZE);
	if ((error = f2fs_dir_flush(sb, 0)) != 0)
		goto out;
	if ((error = nodes_flush(sb)) != 0)
		goto out;
	if ((error = log_seek(sb, LOG_WARM_NODE)) != 0)
		goto out;
	for (i = 0; i < F2FS_NR_CURSEG; i++)
		if ((error = sum_flush(sb, i)) != 0)
			goto out;
	if ((error = nat_flush(sb)) != 0)
		goto out;
	if ((error = sit_flush(sb)) != 0)
		goto out;
	cp = sb->cpblk;
	ver = sb->cp_ver + 1;
	flags = sb->cp_flags;
	flags &= ~(CP_COMPACT_SUM | CP_NAT_BITS | CP_ORPHAN | CP_FASTBOOT |
	    CP_TRIMMED);
	flags |= CP_UMOUNT;
	nor = sb->norphan;
	orph_blk = (nor + 1019) / 1020;
	if (nor > 0)
		flags |= CP_ORPHAN;
	total = 2 + sb->cp_payload + orph_blk + 3 + 3;
	if (total > sb->bps) {
		error = ENOSPC;
		goto out;
	}
	p64(cp, ver);
	p64(cp + 16, sb->valid_blocks);
	p32(cp + 32, free_count(sb));
	for (i = 0; i < 3; i++) {
		p32(cp + 36 + i * 4, sb->cur[LOG_HOT_NODE + i].segno);
		p16(cp + 68 + i * 2, sb->cur[LOG_HOT_NODE + i].off);
		p32(cp + 84 + i * 4, sb->cur[i].segno);
		p16(cp + 116 + i * 2, sb->cur[i].off);
	}
	p32(cp + 132, flags);
	p32(cp + 136, total);
	p32(cp + 140, 1 + sb->cp_payload + orph_blk);
	p32(cp + 144, sb->valid_nodes);
	p32(cp + 148, sb->valid_inodes);
	p32(cp + 152, sb->next_nid);
	if (sb->cp_payload > 0) {
		memcpy(sb->payload, sb->sit_bm, sb->sit_bm_size);
		memcpy(cp + 192, sb->nat_bm, sb->nat_bm_size);
	} else {
		memcpy(cp + 192, sb->sit_bm, sb->sit_bm_size);
		memcpy(cp + 192 + sb->sit_bm_size, sb->nat_bm, sb->nat_bm_size);
	}
	cko = g32(cp + 164);
	p32(cp + cko, f2fs_crc32(cp, cko));
	slot = sb->cp_blkaddr;
	if (sb->cp_start == slot)
		slot += sb->bps;
	if ((error = wr_blk(sb, slot, cp)) != 0)
		goto out;
	p = 1;
	for (i = 0; i < sb->cp_payload; i++, p++)
		if ((error = wr_blk(sb, slot + p,
		    sb->payload + i * F2FS_BLKSIZE)) != 0)
			goto out;
	for (i = 0; i < orph_blk; i++, p++) {
		uint32_t k, c = nor - i * 1020;

		if (c > 1020)
			c = 1020;
		memset(s, 0, F2FS_BLKSIZE);
		for (k = 0; k < c; k++)
			p32(s + k * 4, sb->orphan[i * 1020 + k]);
		p16(s + 4080 + 4 + 0, i + 1);
		p16(s + 4084 + 2, orph_blk);
		p32(s + 4088, c);
		p32(s + 4092, f2fs_crc32(s, 4092));
		if ((error = wr_blk(sb, slot + p, s)) != 0)
			goto out;
	}
	for (i = 0; i < 3; i++, p++) {
		memcpy(s, sb->cur[i].sum, F2FS_BLKSIZE);
		memset(s + SUM_ENTRIES_SIZE, 0, SUM_JOURNAL_SIZE);
		if ((error = wr_blk(sb, slot + p, s)) != 0)
			goto out;
	}
	for (i = 3; i < 6; i++, p++) {
		memcpy(s, sb->cur[i].sum, F2FS_BLKSIZE);
		memset(s + SUM_ENTRIES_SIZE, 0, SUM_JOURNAL_SIZE);
		if ((error = wr_blk(sb, slot + p, s)) != 0)
			goto out;
	}
	if ((error = sb->flush(sb->ctx)) != 0)
		goto out;
	if ((error = wr_blk(sb, slot + total - 1, cp)) != 0)
		goto out;
	if ((error = sb->flush(sb->ctx)) != 0)
		goto out;
	sb->cp_start = slot;
	sb->cp_ver = ver;
	sb->cp_flags = flags;
	for (i = 0; i < sb->seg_count_main; i++)
		sb->seg[i].flags &= ~SEG_DIRTYFREE;
	for (i = 0; i < F2FS_NR_CURSEG; i++)
		memcpy(sb->cur[i].ckpt, sb->seg[sb->cur[i].segno].map, 64);
	sb->free_segs = free_count(sb);
	{
		uint32_t k;

		for (k = 0; k < sb->natd_cap; k++)
			sb->natd[k].used = 0;
		sb->natd_used = 0;
	}
	sb->dirty = 0;
	sb->ftail = rf_tail(sb);
out:
	F2FS_FREE(s);
	return (error);
}
