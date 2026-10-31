/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * EROFS layout reader: inodes, directories, flat, inline and chunked files,
 * LZ4 clusters with full and compact indexes and tail packing.
 */

#ifdef _KERNEL
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/malloc.h>
MALLOC_DECLARE(M_EROFS);
#define	EROFS_ALLOC(n)	malloc((n), M_EROFS, M_WAITOK)
#define	EROFS_FREE(p)	free((p), M_EROFS)
#else
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#define	EROFS_ALLOC(n)	malloc(n)
#define	EROFS_FREE(p)	free(p)
#endif

#include "erofs_fmt.h"

#define	FEATURE_0PADDING	0x00000001u
#define	ADVISE_COMPACTED_2B	0x0001
#define	ADVISE_BIG_1		0x0002
#define	ADVISE_BIG_2		0x0004
#define	ADVISE_INLINE		0x0008
#define	ADVISE_INTERLACED	0x0010
#define	ADVISE_FRAGMENT		0x0020

#define	LC_PLAIN	0
#define	LC_HEAD1	1
#define	LC_NONHEAD	2
#define	LC_HEAD2	3

#define	ROUNDUP8(x)	(((x) + 7) & ~(uint64_t)7)

struct lmap {
	uint8_t		type;
	uint16_t	clusterofs;
	uint16_t	delta0;
	uint64_t	pblk;
	uint64_t	nextpack;
};

struct extent {
	uint64_t	la;
	uint64_t	end;
	uint64_t	pa;
	uint32_t	plen;
	uint8_t		compressed;
};

static uint16_t
le16(const uint8_t *p)
{
	return (p[0] | (uint16_t)p[1] << 8);
}

static uint32_t
le32(const uint8_t *p)
{
	return (p[0] | (uint32_t)p[1] << 8 | (uint32_t)p[2] << 16 |
	    (uint32_t)p[3] << 24);
}

static uint64_t
le64(const uint8_t *p)
{
	return (le32(p) | (uint64_t)le32(p + 4) << 32);
}

int
erofs_lz4(const uint8_t *src, uint32_t slen, uint8_t *dst, uint32_t dlen)
{
	uint32_t si = 0, di = 0, lit, mlen, off;
	uint8_t tok, b;

	while (si < slen && di < dlen) {
		tok = src[si++];
		lit = tok >> 4;
		if (lit == 15) {
			do {
				if (si >= slen)
					return (-1);
				b = src[si++];
				lit += b;
			} while (b == 255);
		}
		if (lit > slen - si)
			return (-1);
		if (lit > dlen - di)
			lit = dlen - di;
		memcpy(dst + di, src + si, lit);
		di += lit;
		si += lit;
		if (si >= slen || di >= dlen)
			break;
		if (slen - si < 2)
			return (-1);
		off = le16(src + si);
		si += 2;
		if (off == 0 || off > di)
			return (-1);
		mlen = tok & 15;
		if (mlen == 15) {
			do {
				if (si >= slen)
					return (-1);
				b = src[si++];
				mlen += b;
			} while (b == 255);
		}
		mlen += 4;
		if (mlen > dlen - di)
			mlen = dlen - di;
		while (mlen-- > 0) {
			dst[di] = dst[di - off];
			di++;
		}
	}
	return ((int)di);
}

int
erofs_mount(struct erofs_sb *sb, erofs_read_t *rd, void *ctx)
{
	uint8_t b[128];
	int error;

	memset(sb, 0, sizeof(*sb));
	sb->read = rd;
	sb->ctx = ctx;
	if ((error = rd(ctx, EROFS_SB_OFFSET, sizeof(b), b)) != 0)
		return (error);
	if (le32(b) != EROFS_MAGIC)
		return (EINVAL);
	sb->blkbits = b[12];
	if (sb->blkbits < 9 || sb->blkbits > 16)
		return (EINVAL);
	sb->blksz = 1u << sb->blkbits;
	sb->root_nid = le16(b + 14);
	sb->inos = le64(b + 16);
	sb->build_time = le64(b + 24);
	sb->blocks = le32(b + 36);
	sb->meta_off = (uint64_t)le32(b + 40) << sb->blkbits;
	sb->incompat = le32(b + 80);
	return (0);
}

void
erofs_unmount(struct erofs_sb *sb)
{
	int i;

	for (i = 0; i < EROFS_ZCACHE_SLOTS; i++)
		if (sb->zcache[i].data != NULL)
			EROFS_FREE(sb->zcache[i].data);
	memset(sb->zcache, 0, sizeof(sb->zcache));
}

int
erofs_inode_read(struct erofs_sb *sb, uint64_t nid, struct erofs_inode *ip)
{
	uint8_t b[64];
	uint16_t fmt, xcount;
	int error;

	memset(ip, 0, sizeof(*ip));
	ip->nid = nid;
	ip->loc = sb->meta_off + nid * 32;
	if ((error = sb->read(sb->ctx, ip->loc, 32, b)) != 0)
		return (error);
	fmt = le16(b);
	xcount = le16(b + 2);
	ip->mode = le16(b + 4);
	ip->layout = (fmt >> 1) & 7;
	ip->xsize = xcount != 0 ? 12 + (xcount - 1) * 4 : 0;
	if (fmt & 1) {
		if ((error = sb->read(sb->ctx, ip->loc, 64, b)) != 0)
			return (error);
		ip->isize = 64;
		ip->size = le64(b + 8);
		ip->raw = le32(b + 16);
		ip->ino = le32(b + 20);
		ip->uid = le32(b + 24);
		ip->gid = le32(b + 28);
		ip->mtime = le64(b + 32);
		ip->mtime_nsec = le32(b + 40);
		ip->nlink = le32(b + 44);
	} else {
		ip->isize = 32;
		ip->nlink = le16(b + 6);
		ip->size = le32(b + 8);
		ip->raw = le32(b + 16);
		ip->ino = le32(b + 20);
		ip->uid = le16(b + 24);
		ip->gid = le16(b + 26);
		ip->mtime = sb->build_time;
	}
	ip->rdev = ip->raw;
	return (0);
}

static int
z_lmap(struct erofs_sb *sb, struct erofs_inode *ip, uint64_t lcn,
    struct lmap *m)
{
	uint8_t b[32];
	uint64_t total, pos, ebase, base, initial, c2b, pack;
	uint32_t lobits, encodebits, vcnt, amort, i, v, lo, bit;
	int nblk, j, error;

	ebase = ip->z_ebase;
	memset(m, 0, sizeof(*m));
	if (ip->layout == EROFS_LAYOUT_ZFULL) {
		pos = ebase + lcn * 8;
		if ((error = sb->read(sb->ctx, pos, 8, b)) != 0)
			return (error);
		m->type = le16(b) & 3;
		m->clusterofs = le16(b + 2);
		m->delta0 = le16(b + 4);
		m->pblk = le32(b + 4);
		m->nextpack = pos + 8;
		return (0);
	}
	total = (ip->size + (1ull << ip->z_lbits) - 1) >> ip->z_lbits;
	if (lcn >= total)
		return (EIO);
	initial = (32 - ebase % 32) / 4;
	if (initial == 8)
		initial = 0;
	c2b = 0;
	if (ip->z_compact2 && initial < total) {
		c2b = (total - initial) & ~(uint64_t)15;
	}
	pos = ebase;
	amort = 2;
	if (lcn < initial) {
		pos += lcn * 4;
	} else {
		pos += initial * 4;
		lcn -= initial;
		if (lcn < c2b) {
			amort = 1;
			pos += lcn * 2;
		} else {
			pos += c2b * 2;
			lcn -= c2b;
			pos += lcn * 4;
		}
	}
	vcnt = amort == 1 ? 16 : 2;
	pack = (uint64_t)vcnt << amort;
	base = pos & ~(pack - 1);
	if ((pos & ~(uint64_t)(sb->blksz - 1)) != ((base + pack - 1) &
	    ~(uint64_t)(sb->blksz - 1)))
		return (EIO);
	if ((error = sb->read(sb->ctx, base, (uint32_t)pack, b)) != 0)
		return (error);
	encodebits = (uint32_t)((pack - 4) * 8 / vcnt);
	lobits = ip->z_lbits > 12 ? ip->z_lbits : 12;
	i = (uint32_t)((pos - base) >> amort);
	bit = encodebits * i;
	v = le32(b + bit / 8) >> (bit % 8);
	lo = v & ((1u << lobits) - 1);
	m->type = (v >> lobits) & 3;
	m->nextpack = base + pack;
	if (m->type == LC_NONHEAD) {
		m->clusterofs = 1u << ip->z_lbits;
		if (i + 1 != vcnt) {
			m->delta0 = lo;
			return (0);
		}
		bit = encodebits * (i - 1);
		v = le32(b + bit / 8) >> (bit % 8);
		lo = ((v >> lobits) & 3) == LC_NONHEAD ?
		    v & ((1u << lobits) - 1) : 0;
		m->delta0 = lo + 1;
		return (0);
	}
	m->clusterofs = lo;
	nblk = 1;
	j = (int)i;
	while (j > 0) {
		j--;
		bit = encodebits * j;
		v = le32(b + bit / 8) >> (bit % 8);
		if (((v >> lobits) & 3) == LC_NONHEAD)
			j -= (int)(v & ((1u << lobits) - 1));
		if (j >= 0)
			nblk++;
	}
	m->pblk = le32(b + pack - 4) + nblk;
	return (0);
}

static int
z_init(struct erofs_sb *sb, struct erofs_inode *ip)
{
	struct lmap m;
	uint8_t b[8];
	uint64_t lcn, total;
	uint16_t advise;
	int error;

	if (ip->z_ready)
		return (0);
	ip->z_ebase = ROUNDUP8(ip->loc + ip->isize + ip->xsize) + 8;
	if ((error = sb->read(sb->ctx, ip->z_ebase - 8, 8, b)) != 0)
		return (error);
	advise = le16(b + 4);
	if (advise & (ADVISE_FRAGMENT | ADVISE_INTERLACED | ADVISE_BIG_1 |
	    ADVISE_BIG_2) || (b[6] & 15) > 1)
		return (EOPNOTSUPP);
	ip->z_lbits = (b[7] & 7) + sb->blkbits;
	ip->z_compact2 = (advise & ADVISE_COMPACTED_2B) != 0;
	ip->z_idatalen = le16(b + 2);
	ip->z_inline = (advise & ADVISE_INLINE) != 0;
	if (ip->z_inline) {
		total = (ip->size + (1ull << ip->z_lbits) - 1) >> ip->z_lbits;
		lcn = total - 1;
		if ((error = z_lmap(sb, ip, lcn, &m)) != 0)
			return (error);
		ip->z_idata = m.nextpack;
		if (m.type != LC_NONHEAD && ((ip->size - 1) &
		    ((1u << ip->z_lbits) - 1)) < m.clusterofs) {
			if (lcn == 0)
				return (EIO);
			lcn--;
			if ((error = z_lmap(sb, ip, lcn, &m)) != 0)
				return (error);
		}
		while (m.type == LC_NONHEAD) {
			if (m.delta0 == 0 || m.delta0 > lcn)
				return (EIO);
			lcn -= m.delta0;
			if ((error = z_lmap(sb, ip, lcn, &m)) != 0)
				return (error);
		}
		ip->z_taillcn = lcn;
	}
	ip->z_ready = 1;
	return (0);
}

static int
z_map(struct erofs_sb *sb, struct erofs_inode *ip, uint64_t la,
    struct extent *ex)
{
	struct lmap m;
	uint64_t lcn, total, i;
	uint32_t lmask = (1u << ip->z_lbits) - 1;
	int error;

	lcn = la >> ip->z_lbits;
	total = (ip->size + lmask) >> ip->z_lbits;
	if ((error = z_lmap(sb, ip, lcn, &m)) != 0)
		return (error);
	if (m.type != LC_NONHEAD && (la & lmask) < m.clusterofs) {
		if (lcn == 0)
			return (EIO);
		lcn--;
		if ((error = z_lmap(sb, ip, lcn, &m)) != 0)
			return (error);
	}
	while (m.type == LC_NONHEAD) {
		if (m.delta0 == 0 || m.delta0 > lcn)
			return (EIO);
		lcn -= m.delta0;
		if ((error = z_lmap(sb, ip, lcn, &m)) != 0)
			return (error);
	}
	ex->la = (lcn << ip->z_lbits) + m.clusterofs;
	ex->compressed = m.type != LC_PLAIN;
	if (ip->z_inline && lcn == ip->z_taillcn) {
		ex->pa = ip->z_idata;
		ex->plen = ip->z_idatalen;
	} else {
		ex->pa = (uint64_t)m.pblk << sb->blkbits;
		ex->plen = 1u << ip->z_lbits;
	}
	ex->end = ip->size;
	for (i = lcn + 1; i < total; i++) {
		struct lmap n;

		if ((error = z_lmap(sb, ip, i, &n)) != 0)
			return (error);
		if (n.type != LC_NONHEAD) {
			ex->end = (i << ip->z_lbits) + n.clusterofs;
			break;
		}
	}
	return (0);
}

static int
z_decode(struct erofs_sb *sb, const struct extent *ex, uint8_t **out)
{
	struct erofs_zslot *s, *lru;
	uint8_t *in, *dec;
	uint32_t dlen = (uint32_t)(ex->end - ex->la), skip = 0;
	int i, n, error;

	lru = &sb->zcache[0];
	for (i = 0; i < EROFS_ZCACHE_SLOTS; i++) {
		s = &sb->zcache[i];
		if (s->data != NULL && s->pa == ex->pa && s->len == dlen) {
			s->stamp = ++sb->stamp;
			*out = s->data;
			return (0);
		}
		if (s->stamp < lru->stamp)
			lru = s;
	}
	in = EROFS_ALLOC(ex->plen);
	dec = EROFS_ALLOC(dlen + 1);
	if ((error = sb->read(sb->ctx, ex->pa, ex->plen, in)) != 0)
		goto fail;
	if (sb->incompat & FEATURE_0PADDING)
		while (skip < ex->plen && in[skip] == 0)
			skip++;
	n = erofs_lz4(in + skip, ex->plen - skip, dec, dlen);
	if (n < 0 || (uint32_t)n != dlen) {
		error = EIO;
		goto fail;
	}
	EROFS_FREE(in);
	if (lru->data != NULL)
		EROFS_FREE(lru->data);
	lru->data = dec;
	lru->pa = ex->pa;
	lru->len = dlen;
	lru->stamp = ++sb->stamp;
	*out = dec;
	return (0);
fail:
	EROFS_FREE(in);
	EROFS_FREE(dec);
	return (error);
}

static int
z_read(struct erofs_sb *sb, struct erofs_inode *ip, uint64_t off, uint32_t len,
    uint8_t *dst)
{
	struct extent ex;
	uint8_t *data;
	uint32_t n;
	int error;

	if ((error = z_init(sb, ip)) != 0)
		return (error);
	while (len > 0) {
		if ((error = z_map(sb, ip, off, &ex)) != 0)
			return (error);
		if (off < ex.la || off >= ex.end)
			return (EIO);
		n = (uint32_t)(ex.end - off);
		if (n > len)
			n = len;
		if (ex.compressed) {
			if ((error = z_decode(sb, &ex, &data)) != 0)
				return (error);
			memcpy(dst, data + (off - ex.la), n);
		} else if ((error = sb->read(sb->ctx, ex.pa + (off - ex.la), n,
		    dst)) != 0) {
			return (error);
		}
		dst += n;
		off += n;
		len -= n;
	}
	return (0);
}

static int
chunk_read(struct erofs_sb *sb, struct erofs_inode *ip, uint64_t off,
    uint32_t len, uint8_t *dst)
{
	uint8_t b[8];
	uint64_t base, c;
	uint32_t bits, n, unit, blk, in;
	int error;

	bits = sb->blkbits + (ip->raw & 31);
	unit = (ip->raw & 0x20) ? 8 : 4;
	base = ip->loc + ip->isize + ip->xsize;
	if (unit == 8)
		base = ROUNDUP8(base);
	while (len > 0) {
		c = off >> bits;
		in = (uint32_t)(off & ((1ull << bits) - 1));
		n = (1u << bits) - in;
		if (n > len)
			n = len;
		if ((error = sb->read(sb->ctx, base + c * unit, unit, b)) != 0)
			return (error);
		blk = unit == 8 ? le32(b + 4) : le32(b);
		if (blk == 0xffffffffu)
			memset(dst, 0, n);
		else if ((error = sb->read(sb->ctx,
		    ((uint64_t)blk << sb->blkbits) + in, n, dst)) != 0)
			return (error);
		dst += n;
		off += n;
		len -= n;
	}
	return (0);
}

int
erofs_file_read(struct erofs_sb *sb, struct erofs_inode *ip, uint64_t off,
    uint32_t len, void *dst)
{
	uint64_t inl, tail;
	uint32_t n;
	uint8_t *d = dst;
	int error;

	if (off >= ip->size)
		return (len == 0 ? 0 : EIO);
	if (len > ip->size - off)
		return (EIO);
	switch (ip->layout) {
	case EROFS_LAYOUT_FLAT:
		return (sb->read(sb->ctx,
		    ((uint64_t)ip->raw << sb->blkbits) + off, len, d));
	case EROFS_LAYOUT_INLINE:
		tail = ip->size & ~(uint64_t)(sb->blksz - 1);
		if (off < tail) {
			n = (uint32_t)(tail - off);
			if (n > len)
				n = len;
			if ((error = sb->read(sb->ctx,
			    ((uint64_t)ip->raw << sb->blkbits) + off, n, d)) != 0)
				return (error);
			d += n;
			off += n;
			len -= n;
		}
		if (len == 0)
			return (0);
		inl = ip->loc + ip->isize + ip->xsize;
		return (sb->read(sb->ctx, inl + (off - tail), len, d));
	case EROFS_LAYOUT_ZFULL:
	case EROFS_LAYOUT_ZCOMPACT:
		return (z_read(sb, ip, off, len, d));
	case EROFS_LAYOUT_CHUNK:
		return (chunk_read(sb, ip, off, len, d));
	default:
		return (EOPNOTSUPP);
	}
}

int
erofs_dir_next(struct erofs_sb *sb, struct erofs_inode *ip, uint64_t *pos,
    struct erofs_dirent *de)
{
	uint8_t b[12], nb[12];
	uint64_t block, off, inblk;
	uint32_t blksz, avail, first, nameoff, nextoff, namelen, idx;
	int error;

	blksz = sb->blksz;
	if (*pos >= ip->size)
		return (ENOENT);
	block = *pos & ~(uint64_t)(blksz - 1);
	inblk = *pos - block;
	avail = ip->size - block < blksz ? (uint32_t)(ip->size - block) : blksz;
	if ((error = erofs_file_read(sb, ip, block, 12, b)) != 0)
		return (error);
	first = le16(b + 8);
	if (first == 0 || first % 12 != 0 || first > avail)
		return (EIO);
	idx = (uint32_t)(inblk / 12);
	if (idx * 12 >= first) {
		*pos = block + blksz;
		return (erofs_dir_next(sb, ip, pos, de));
	}
	off = block + idx * 12;
	if ((error = erofs_file_read(sb, ip, off, 12, b)) != 0)
		return (error);
	nameoff = le16(b + 8);
	if ((idx + 1) * 12 < first) {
		if ((error = erofs_file_read(sb, ip, off + 12, 12, nb)) != 0)
			return (error);
		nextoff = le16(nb + 8);
	} else {
		nextoff = avail;
	}
	if (nameoff >= avail || nextoff > avail || nextoff < nameoff)
		return (EIO);
	namelen = nextoff - nameoff;
	if (namelen > 255)
		namelen = 255;
	if ((error = erofs_file_read(sb, ip, block + nameoff, namelen,
	    de->name)) != 0)
		return (error);
	while (namelen > 0 && de->name[namelen - 1] == '\0')
		namelen--;
	de->name[namelen] = '\0';
	de->namelen = namelen;
	de->nid = le64(b);
	de->type = b[10];
	*pos = off + 12;
	if (*pos >= block + first)
		*pos = block + blksz;
	return (0);
}
