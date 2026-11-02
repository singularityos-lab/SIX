/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * F2FS layout reader: superblock, checkpoint, node address table, inodes,
 * file block maps, inline data, dentry blocks and xattrs.
 */

#ifdef _KERNEL
#include <sys/param.h>
#include <sys/systm.h>
#include <sys/errno.h>
#include <sys/malloc.h>
MALLOC_DECLARE(M_F2FS);
#define	F2FS_ALLOC(n)	malloc((n), M_F2FS, M_WAITOK)
#define	F2FS_FREE(p)	free((p), M_F2FS)
#else
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#define	F2FS_ALLOC(n)	malloc(n)
#define	F2FS_FREE(p)	free(p)
#endif

#include "f2fs_fmt.h"

#define	CP_COMPACT_SUM		0x00000004u
#define	CP_LARGE_NAT_BITMAP	0x00000400u

#define	SUM_JOURNAL_SIZE	507
#define	SUM_ENTRIES_SIZE	(512 * 7)

#define	DENTRY_SLOTS		214
#define	DENTRY_BITMAP		27
#define	DENTRY_RESERVED		3
#define	DENTRY_SIZE		11
#define	SLOT_LEN		8

#define	NODE_FOOTER_NID		4072

struct f2fs_nbuf *f2fs_nbuf_find(struct f2fs_sb *sb, uint32_t nid);

static uint16_t
le16(const void *p)
{
	const uint8_t *b = p;

	return (b[0] | (uint16_t)b[1] << 8);
}

static uint32_t
le32(const void *p)
{
	const uint8_t *b = p;

	return (b[0] | (uint32_t)b[1] << 8 | (uint32_t)b[2] << 16 |
	    (uint32_t)b[3] << 24);
}

static uint64_t
le64(const void *p)
{
	const uint8_t *b = p;

	return (le32(b) | (uint64_t)le32(b + 4) << 32);
}

uint32_t
f2fs_crc32(const void *buf, uint32_t len)
{
	const uint8_t *p = buf;
	uint32_t crc = F2FS_MAGIC;
	int i;

	while (len-- > 0) {
		crc ^= *p++;
		for (i = 0; i < 8; i++)
			crc = (crc >> 1) ^ ((crc & 1) ? 0xedb88320u : 0);
	}
	return (crc);
}

static void
tea_transform(uint32_t buf[2], const uint32_t in[4])
{
	uint32_t sum = 0, b0 = buf[0], b1 = buf[1];
	int n = 16;

	while (n-- > 0) {
		sum += 0x9e3779b9u;
		b0 += ((b1 << 4) + in[0]) ^ (b1 + sum) ^ ((b1 >> 5) + in[1]);
		b1 += ((b0 << 4) + in[2]) ^ (b0 + sum) ^ ((b0 >> 5) + in[3]);
	}
	buf[0] += b0;
	buf[1] += b1;
}

static void
str2hashbuf(const uint8_t *msg, uint32_t len, uint32_t *out, int num)
{
	uint32_t pad, val;
	int i;

	pad = len | len << 8;
	pad |= pad << 16;
	val = pad;
	if (len > (uint32_t)num * 4)
		len = num * 4;
	for (i = 0; (uint32_t)i < len; i++) {
		if (i % 4 == 0)
			val = pad;
		val = msg[i] + (val << 8);
		if (i % 4 == 3) {
			*out++ = val;
			val = pad;
			num--;
		}
	}
	if (--num >= 0)
		*out++ = val;
	while (--num >= 0)
		*out++ = pad;
}

uint32_t
f2fs_dentry_hash(const uint8_t *name, uint32_t len)
{
	uint32_t buf[4] = { 0x67452301u, 0xefcdab89u, 0x98badcfeu, 0x10325476u };
	uint32_t in[8];

	if (len == 1 && name[0] == '.')
		return (0);
	if (len == 2 && name[0] == '.' && name[1] == '.')
		return (0);
	for (;;) {
		str2hashbuf(name, len, in, 4);
		tea_transform(buf, in);
		if (len <= 16)
			break;
		name += 16;
		len -= 16;
	}
	return (buf[0]);
}

static int
rdblk(struct f2fs_sb *sb, uint64_t blk, void *d)
{

	return (sb->read(sb->ctx, blk << F2FS_BLKBITS, F2FS_BLKSIZE, d));
}

static int
cp_valid(struct f2fs_sb *sb, uint64_t start, uint8_t *b, uint64_t *ver)
{
	uint8_t *t;
	uint32_t cko, total;
	uint64_t v;
	int error;

	if ((error = rdblk(sb, start, b)) != 0)
		return (error);
	cko = le32(b + 164);
	if (cko > F2FS_BLKSIZE - 4 || f2fs_crc32(b, cko) != le32(b + cko))
		return (EIO);
	v = le64(b);
	total = le32(b + 136);
	if (total == 0 || total > sb->bps)
		return (EIO);
	t = F2FS_ALLOC(F2FS_BLKSIZE);
	error = rdblk(sb, start + total - 1, t);
	if (error == 0 && (f2fs_crc32(t, cko) != le32(t + cko) || le64(t) != v))
		error = EIO;
	F2FS_FREE(t);
	if (error == 0)
		*ver = v;
	return (error);
}

static void
nat_journal_load(struct f2fs_sb *sb, const uint8_t *j)
{
	int i, n;

	n = le16(j);
	if (n > F2FS_NAT_JOURNAL_MAX)
		n = F2FS_NAT_JOURNAL_MAX;
	sb->nnat = n;
	for (i = 0; i < n; i++) {
		const uint8_t *e = j + 2 + i * 13;

		sb->nat[i].nid = le32(e);
		sb->nat[i].ino = le32(e + 5);
		sb->nat[i].blk = le32(e + 9);
	}
}

int
f2fs_mount(struct f2fs_sb *sb, f2fs_read_t *rd, void *ctx)
{
	uint8_t *b, *s;
	uint64_t v1 = 0, v2 = 0, start, sum;
	uint32_t flags, sbits, payload, feat;
	int e1, e2, error;

	memset(sb, 0, sizeof(*sb));
	sb->read = rd;
	sb->ctx = ctx;
	b = F2FS_ALLOC(F2FS_BLKSIZE);
	s = F2FS_ALLOC(F2FS_BLKSIZE);
	error = rd(ctx, 1024, 3072, s);
	if (error == 0 && le32(s) != F2FS_MAGIC) {
		error = rd(ctx, 4096 + 1024, 3072, s);
		if (error == 0 && le32(s) != F2FS_MAGIC)
			error = EINVAL;
	}
	if (error != 0)
		goto out;
	if (le32(s + 16) != F2FS_BLKBITS || le32(s + 24) != 1 ||
	    le32(s + 28) == 0) {
		error = EOPNOTSUPP;
		goto out;
	}
	sb->log_bps = le32(s + 20);
	sb->bps = 1u << sb->log_bps;
	sb->block_count = le64(s + 36);
	sb->seg_count_nat = le32(s + 60);
	sb->seg_count_main = le32(s + 68);
	sb->cp_blkaddr = le32(s + 76);
	sb->sit_blkaddr = le32(s + 80);
	sb->nat_blkaddr = le32(s + 84);
	sb->ssa_blkaddr = le32(s + 88);
	sb->main_blkaddr = le32(s + 92);
	sb->root_ino = le32(s + 96);
	sb->node_ino = le32(s + 100);
	sb->meta_ino = le32(s + 104);
	payload = le32(s + 1664);
	feat = le32(s + 2180);
	sb->feature = feat;
	if (feat & ~(uint32_t)(F2FS_FEAT_ENCRYPT | F2FS_FEAT_EXTRA_ATTR |
	    F2FS_FEAT_FLEX_INLINE | 0x0200 | 0x0400)) {
		error = EOPNOTSUPP;
		goto out;
	}
	e1 = cp_valid(sb, sb->cp_blkaddr, b, &v1);
	e2 = cp_valid(sb, (uint64_t)sb->cp_blkaddr + sb->bps, b, &v2);
	if (e1 != 0 && e2 != 0) {
		error = EIO;
		goto out;
	}
	start = sb->cp_blkaddr;
	if (e1 != 0 || (e2 == 0 && (int64_t)(v2 - v1) > 0))
		start += sb->bps;
	if ((error = rdblk(sb, start, b)) != 0)
		goto out;
	sb->cp_start = start;
	sb->cp_payload = payload;
	sb->seg_count_sit = le32(s + 56);
	sb->cp_ver = le64(b);
	sb->user_blocks = le64(b + 8);
	sb->valid_blocks = le64(b + 16);
	sb->valid_inodes = le32(b + 148);
	flags = le32(b + 132);
	sbits = le32(b + 156);
	sb->nat_bm_size = le32(b + 160);
	if (sb->nat_bm_size > F2FS_BLKSIZE - 192) {
		error = EOPNOTSUPP;
		goto out;
	}
	sb->nat_bm = F2FS_ALLOC(sb->nat_bm_size);
	if (flags & CP_LARGE_NAT_BITMAP) {
		error = EOPNOTSUPP;
		goto out;
	}
	if (payload > 0)
		memcpy(sb->nat_bm, b + 192, sb->nat_bm_size);
	else
		memcpy(sb->nat_bm, b + 192 + sbits, sb->nat_bm_size);
	sb->cp_flags = flags;
	sb->sit_bm_size = sbits;
	sum = start + le32(b + 140);
	if ((error = rdblk(sb, sum, s)) != 0)
		goto out;
	if (flags & CP_COMPACT_SUM)
		nat_journal_load(sb, s);
	else
		nat_journal_load(sb, s + SUM_ENTRIES_SIZE);
out:
	F2FS_FREE(b);
	F2FS_FREE(s);
	if (error != 0)
		f2fs_unmount(sb);
	return (error);
}

void
f2fs_unmount(struct f2fs_sb *sb)
{

	if (sb->nat_bm != NULL)
		F2FS_FREE(sb->nat_bm);
	sb->nat_bm = NULL;
	f2fs_wr_unmount(sb);
}

int
f2fs_nat_lookup(struct f2fs_sb *sb, uint32_t nid, uint32_t *blk, uint32_t *ino)
{
	uint8_t e[9];
	uint64_t addr;
	uint32_t bo, seg;
	int i, error;

	if (sb->natd != NULL) {
		uint32_t h = (nid * 2654435761u) & (sb->natd_cap - 1);

		while (sb->natd[h].used) {
			if (sb->natd[h].nid == nid) {
				*blk = sb->natd[h].blk;
				*ino = sb->natd[h].ino;
				return (0);
			}
			h = (h + 1) & (sb->natd_cap - 1);
		}
	}
	for (i = 0; i < sb->nnat; i++) {
		if (sb->nat[i].nid == nid) {
			*blk = sb->nat[i].blk;
			*ino = sb->nat[i].ino;
			return (0);
		}
	}
	bo = nid / F2FS_NAT_PER_BLK;
	seg = bo >> sb->log_bps;
	addr = sb->nat_blkaddr + ((uint64_t)seg << (sb->log_bps + 1)) +
	    (bo & (sb->bps - 1));
	if (bo >= sb->nat_bm_size * 8)
		return (EIO);
	if (sb->nat_bm[bo >> 3] & (0x80 >> (bo & 7)))
		addr += sb->bps;
	error = sb->read(sb->ctx, (addr << F2FS_BLKBITS) +
	    (nid % F2FS_NAT_PER_BLK) * 9, 9, e);
	if (error != 0)
		return (error);
	*ino = le32(e + 1);
	*blk = le32(e + 5);
	return (0);
}

struct f2fs_dbuf *
f2fs_dbuf_find(struct f2fs_sb *sb, uint32_t ino, uint64_t lblk)
{
	struct f2fs_dbuf *d;

	for (d = sb->db[(ino ^ lblk) % F2FS_DB_HASH]; d != NULL; d = d->next)
		if (d->ino == ino && d->lblk == lblk)
			return (d);
	return (NULL);
}

static int
node_read(struct f2fs_sb *sb, uint32_t nid, uint8_t *d)
{
	struct f2fs_nbuf *nb;
	uint32_t blk, ino;
	int error;

	if ((nb = f2fs_nbuf_find(sb, nid)) != NULL) {
		memcpy(d, nb->data, F2FS_BLKSIZE);
		return (0);
	}
	if ((error = f2fs_nat_lookup(sb, nid, &blk, &ino)) != 0)
		return (error);
	if (blk == F2FS_NULL_ADDR || blk == F2FS_NEW_ADDR ||
	    blk < sb->main_blkaddr || blk >= sb->block_count)
		return (ENOENT);
	if ((error = rdblk(sb, blk, d)) != 0)
		return (error);
	if (le32(d + NODE_FOOTER_NID) != nid)
		return (EIO);
	return (0);
}

int
f2fs_inode_read(struct f2fs_sb *sb, uint32_t ino, struct f2fs_inode *ip)
{
	uint8_t *r = ip->raw;
	int error;

	if ((error = node_read(sb, ino, r)) != 0)
		return (error);
	ip->ordered = 0;
	ip->dying = 0;
	ip->mod_ver = sb->cp_ver;
	ip->dsize = 0;
	ip->ext_next = 0;
	memset(ip->ext, 0, sizeof(ip->ext));
	if (le32(r + NODE_FOOTER_NID + 4) != ino)
		return (EIO);
	ip->ino = ino;
	ip->mode = le16(r);
	ip->advise = r[2];
	ip->inl = r[3];
	ip->uid = le32(r + 4);
	ip->gid = le32(r + 8);
	ip->nlink = le32(r + 12);
	ip->size = le64(r + 16);
	ip->blocks = le64(r + 24);
	ip->atime = le64(r + 32);
	ip->ctime = le64(r + 40);
	ip->mtime = le64(r + 48);
	ip->atime_ns = le32(r + 56);
	ip->ctime_ns = le32(r + 60);
	ip->mtime_ns = le32(r + 64);
	ip->gen = le32(r + 68);
	ip->xattr_nid = le32(r + 76);
	ip->flags = le32(r + 80);
	ip->pino = le32(r + 84);
	ip->dir_level = r[347];
	ip->extra_words = (ip->inl & F2FS_INL_EXTRA) ? le16(r + 360) / 4 : 0;
	ip->xattr_words = 0;
	if (ip->inl & F2FS_INL_XATTR) {
		ip->xattr_words = 50;
		if ((ip->inl & F2FS_INL_EXTRA) &&
		    (sb->feature & F2FS_FEAT_FLEX_INLINE))
			ip->xattr_words = le16(r + 362);
	}
	if (ip->extra_words + ip->xattr_words > F2FS_ADDRS_INODE)
		return (EIO);
	ip->addrs = F2FS_ADDRS_INODE - ip->extra_words - ip->xattr_words;
	if ((ip->inl & F2FS_INL_COMPRESSED) || (ip->flags & F2FS_COMPR_FL))
		return (EOPNOTSUPP);
	return (0);
}

int
f2fs_bmap(struct f2fs_sb *sb, const struct f2fs_inode *ip, uint64_t lblk,
    uint32_t *addr)
{
	uint32_t run;

	return (f2fs_bmap_run(sb, ip, lblk, addr, &run));
}

/* Also reports how many following blocks are contiguous on disk. */
int
f2fs_bmap_run(struct f2fs_sb *sb, const struct f2fs_inode *ip, uint64_t lblk,
    uint32_t *addr, uint32_t *run)
{
	const uint8_t *in = ip->raw;
	const uint8_t *iaddr = in + 360 + ip->extra_words * 4;
	uint8_t *n;
	uint64_t b;
	uint32_t nid, idx[3], direct1, direct2;
	int lev, i, error = 0;

	*addr = F2FS_NULL_ADDR;
	*run = 1;
	if (lblk < ip->addrs) {
		*addr = le32(iaddr + lblk * 4);
		if (*addr != F2FS_NULL_ADDR && *addr != F2FS_NEW_ADDR)
			while (lblk + *run < ip->addrs &&
			    le32(iaddr + (lblk + *run) * 4) == *addr + *run)
				(*run)++;
		return (0);
	}
	b = lblk - ip->addrs;
	direct1 = F2FS_ADDRS_PER_BLK;
	direct2 = F2FS_ADDRS_PER_BLK * F2FS_NIDS_PER_BLK;
	if (b < 2 * (uint64_t)direct1) {
		lev = 0;
		nid = le32(in + 4052 + (b / direct1) * 4);
		idx[0] = b % direct1;
	} else if ((b -= 2 * (uint64_t)direct1) < 2 * (uint64_t)direct2) {
		lev = 1;
		nid = le32(in + 4060 + (b / direct2) * 4);
		b %= direct2;
		idx[0] = b / direct1;
		idx[1] = b % direct1;
	} else if ((b -= 2 * (uint64_t)direct2) <
	    (uint64_t)direct2 * F2FS_NIDS_PER_BLK) {
		lev = 2;
		nid = le32(in + 4068);
		idx[0] = b / direct2;
		b %= direct2;
		idx[1] = b / direct1;
		idx[2] = b % direct1;
	} else {
		return (EFBIG);
	}
	if (nid == 0)
		return (0);
	n = F2FS_ALLOC(F2FS_BLKSIZE);
	for (i = 0; i <= lev; i++) {
		if ((error = node_read(sb, nid, n)) != 0)
			goto out;
		nid = le32(n + idx[i] * 4);
		if (i < lev && nid == 0)
			goto out;
	}
	*addr = nid;
	if (nid != F2FS_NULL_ADDR && nid != F2FS_NEW_ADDR)
		while (idx[lev] + *run < F2FS_ADDRS_PER_BLK &&
		    le32(n + (idx[lev] + *run) * 4) == nid + *run)
			(*run)++;
out:
	F2FS_FREE(n);
	return (error == ENOENT ? 0 : error);
}

int
f2fs_file_read(struct f2fs_sb *sb, const struct f2fs_inode *ip, uint64_t off,
    uint32_t len, void *dst)
{
	uint8_t *d = dst;
	uint32_t addr, in, n, max;
	int error;

	if (ip->inl & F2FS_INL_DATA) {
		max = (ip->addrs - 1) * 4;
		if (off + len > max)
			return (EIO);
		memcpy(d, ip->raw + 360 + (ip->extra_words + 1) * 4 + off, len);
		return (0);
	}
	while (len > 0) {
		in = off & (F2FS_BLKSIZE - 1);
		n = F2FS_BLKSIZE - in;
		if (n > len)
			n = len;
		error = f2fs_bmap(sb, ip, off >> F2FS_BLKBITS, &addr);
		if (error != 0)
			return (error);
		if (addr == F2FS_NULL_ADDR || addr == F2FS_NEW_ADDR)
			memset(d, 0, n);
		else if ((error = sb->read(sb->ctx,
		    ((uint64_t)addr << F2FS_BLKBITS) + in, n, d)) != 0)
			return (error);
		d += n;
		off += n;
		len -= n;
	}
	return (0);
}

static int
dentry_at(const uint8_t *bm, const uint8_t *dents, const uint8_t *names,
    uint32_t slots, uint32_t *slot, struct f2fs_dirent *de)
{
	uint32_t s, l;

	for (s = *slot; s < slots; s++) {
		if (!(bm[s >> 3] & (1u << (s & 7))))
			continue;
		const uint8_t *e = dents + s * DENTRY_SIZE;

		l = le16(e + 8);
		if (l == 0 || l > F2FS_NAME_LEN ||
		    s + (l + SLOT_LEN - 1) / SLOT_LEN > slots)
			return (EIO);
		de->hash = le32(e);
		de->ino = le32(e + 4);
		de->namelen = l;
		de->type = e[10];
		memcpy(de->name, names + s * SLOT_LEN, l);
		de->name[l] = '\0';
		*slot = s + (l + SLOT_LEN - 1) / SLOT_LEN;
		return (0);
	}
	*slot = slots;
	return (ENOENT);
}

int
f2fs_dir_next(struct f2fs_sb *sb, const struct f2fs_inode *ip, uint64_t *pos,
    struct f2fs_dirent *de)
{
	struct f2fs_dbuf *db;
	uint8_t *b;
	uint64_t blk;
	uint32_t slot, addr, nblk;
	int error;

	if (ip->inl & F2FS_INL_DENTRY) {
		const uint8_t *r = ip->raw + 360 + (ip->extra_words + 1) * 4;
		uint32_t max = (ip->addrs - 1) * 4;
		uint32_t nr = max * 8 / ((DENTRY_SIZE + SLOT_LEN) * 8 + 1);
		uint32_t bmsz = (nr + 7) / 8;
		uint32_t rsv = max - (nr * (DENTRY_SIZE + SLOT_LEN) + bmsz);

		slot = (uint32_t)*pos;
		error = dentry_at(r, r + bmsz + rsv, r + bmsz + rsv +
		    nr * DENTRY_SIZE, nr, &slot, de);
		*pos = slot;
		return (error);
	}
	nblk = (ip->size + F2FS_BLKSIZE - 1) >> F2FS_BLKBITS;
	b = F2FS_ALLOC(F2FS_BLKSIZE);
	blk = *pos / DENTRY_SLOTS;
	slot = *pos % DENTRY_SLOTS;
	error = ENOENT;
	for (; blk < nblk; blk++, slot = 0) {
		if ((db = f2fs_dbuf_find(sb, ip->ino, blk)) != NULL) {
			memcpy(b, db->data, F2FS_BLKSIZE);
		} else {
			if ((error = f2fs_bmap(sb, ip, blk, &addr)) != 0)
				break;
			if (addr == F2FS_NULL_ADDR || addr == F2FS_NEW_ADDR) {
				error = ENOENT;
				continue;
			}
			if ((error = rdblk(sb, addr, b)) != 0)
				break;
		}
		error = dentry_at(b, b + DENTRY_BITMAP + DENTRY_RESERVED,
		    b + DENTRY_BITMAP + DENTRY_RESERVED +
		    DENTRY_SLOTS * DENTRY_SIZE, DENTRY_SLOTS, &slot, de);
		if (error != ENOENT)
			break;
	}
	if (error == 0)
		*pos = blk * DENTRY_SLOTS + slot;
	else if (error == ENOENT)
		*pos = (uint64_t)nblk * DENTRY_SLOTS;
	F2FS_FREE(b);
	return (error);
}

static int
xattr_scan(const uint8_t *p, uint32_t len, uint8_t index, const char *name,
    void *val, uint32_t size, uint32_t *rlen)
{
	uint32_t nl = 0, off = 0, vl;

	while (name[nl] != '\0')
		nl++;
	while (off + 4 <= len && p[off] != 0) {
		uint8_t en = p[off + 1];

		vl = le16(p + off + 2);
		if (off + 4 + en + vl > len)
			return (EIO);
		if (p[off] == index && en == nl &&
		    memcmp(p + off + 4, name, nl) == 0) {
			if (rlen != NULL)
				*rlen = vl;
			if (val != NULL) {
				if (vl > size)
					return (ERANGE);
				memcpy(val, p + off + 4 + en, vl);
			}
			return (0);
		}
		off += (4 + en + vl + 3) & ~3u;
	}
	return (ENOENT);
}

int
f2fs_xattr_get(struct f2fs_sb *sb, const struct f2fs_inode *ip, uint8_t index,
    const char *name, void *val, uint32_t size, uint32_t *len)
{
	uint8_t *n;
	uint32_t ilen;
	int error = ENOENT;

	ilen = ip->xattr_words * 4;
	if (ilen > 24) {
		error = xattr_scan(ip->raw + 360 +
		    (F2FS_ADDRS_INODE - ip->xattr_words) * 4 + 24, ilen - 24,
		    index, name, val, size, len);
		if (error != ENOENT)
			return (error);
	}
	if (ip->xattr_nid == 0)
		return (ENOENT);
	n = F2FS_ALLOC(F2FS_BLKSIZE);
	if ((error = node_read(sb, ip->xattr_nid, n)) == 0)
		error = xattr_scan(n + 24, NODE_FOOTER_NID - 24, index, name,
		    val, size, len);
	F2FS_FREE(n);
	return (error);
}
