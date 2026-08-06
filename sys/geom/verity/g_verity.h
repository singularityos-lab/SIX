/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * Copyright (c) 2026 The Sinty Project
 */

#ifndef _G_VERITY_H_
#define	_G_VERITY_H_

#define	G_VERITY_CLASS_NAME	"VERITY"
#define	G_VERITY_VERSION	1

/*
 * Fixed geometry.  Both block sizes are 4096 and the digest is SHA-256, which
 * is what the signed images use.  The on-disk superblock also records them,
 * but the superblock is NOT covered by the root hash, so it is never trusted
 * for anything that decides how much data is exported.  See the comment above
 * g_verity_geometry() for why that matters.
 */
#define	G_VERITY_BLOCK_SIZE	4096
#define	G_VERITY_DIGEST_LEN	32
#define	G_VERITY_PER_BLOCK	(G_VERITY_BLOCK_SIZE / G_VERITY_DIGEST_LEN)
#define	G_VERITY_MAX_LEVELS	8
#define	G_VERITY_MAX_SALT	64

/*
 * Refuse to pin a tree larger than this.  A 1 GiB root needs 7.41 MiB, so the
 * cap covers roots up to about 4 GiB.  Beyond it the design must change to a
 * cached leaf level, which is deliberately not implemented: a cache is where
 * the concurrency bugs live and it is dead code at the sizes in use.
 */
#define	G_VERITY_MAX_TREE_BYTES	(32 * 1024 * 1024)

#ifdef _KERNEL

#define	G_VERITY_DEBUG(lvl, ...) \
    _GEOM_DEBUG("GEOM_VERITY", g_verity_debug, (lvl), NULL, __VA_ARGS__)
#define	G_VERITY_LOGREQ(bp, ...) \
    _GEOM_DEBUG("GEOM_VERITY", g_verity_debug, 2, (bp), __VA_ARGS__)

struct g_verity_softc {
	struct g_geom	*sc_geom;
	struct g_provider *sc_provider;
	struct g_consumer *sc_data;
	struct g_consumer *sc_hash;

	off_t		 sc_data_blocks;
	u_int		 sc_levels;
	off_t		 sc_level_blocks[G_VERITY_MAX_LEVELS];
	off_t		 sc_level_start[G_VERITY_MAX_LEVELS];

	uint8_t		 sc_salt[G_VERITY_MAX_SALT];
	u_int		 sc_salt_len;
	uint8_t		 sc_root[G_VERITY_DIGEST_LEN];

	/*
	 * Single-payload (taste) mode.  When set, one provider carries
	 * [ data ][ hash tree ][ anchor footer ] and sc_data == sc_hash.
	 * sc_hash_base is the byte offset of the hash region within that one
	 * provider; it is 0 in the two-provider gctl mode, so that path is
	 * unaffected.
	 */
	bool		 sc_single;
	off_t		 sc_hash_base;

	/*
	 * The leaf level, verified against sc_root at attach and immutable
	 * afterwards.  Because it never changes, the read path reads it
	 * without any lock at all.
	 */
	uint8_t		*sc_leaves;
	size_t		 sc_leaves_len;

	struct mtx	 sc_queue_mtx;
	struct bio_queue_head sc_queue;
	struct proc	*sc_worker;
	u_int		 sc_flags;
#define	G_VERITY_SHUTDOWN	0x0001
#define	G_VERITY_EXITING	0x0002

	uint64_t	 sc_reads;
	uint64_t	 sc_failures;
};

/*
 * Root-mount admission predicate (used by vfs_mountroot.c).  True only for a
 * provider this class created in single-payload mode, i.e. one verified against
 * the compiled-in anchor.
 */
bool	g_verity_is_anchored_root(const char *devname);

#endif	/* _KERNEL */

/*
 * On-disk dm-verity superblock, little endian.  Layout confirmed by parsing a
 * real signed image and reproducing its root hash; see the design notes.
 */
struct g_verity_sb {
	uint8_t		vsb_magic[8];		/* "verity\0\0" */
	uint32_t	vsb_version;
	uint32_t	vsb_hash_type;		/* 1 => salt is PREPENDED */
	uint8_t		vsb_uuid[16];
	char		vsb_algorithm[32];
	uint32_t	vsb_data_block_size;
	uint32_t	vsb_hash_block_size;
	uint64_t	vsb_data_blocks;
	uint16_t	vsb_salt_size;
	uint8_t		vsb_pad[6];
	uint8_t		vsb_salt[256];
} __packed;

#define	G_VERITY_SB_MAGIC	"verity\0"	/* 7 bytes plus the NUL */
#define	G_VERITY_HASH_TYPE_PREPEND	1

/*
 * On-disk SIX anchor footer, little endian, occupying the last sector of a
 * single-payload image.  It is untrusted metadata: taste checks it against the
 * compiled-in const anchor (six/six_root_anchor.h) field-for-field, and the
 * values actually used come from the anchor, not from here.  It exists so a
 * payload can announce its own shape (magic + geometry) at a fixed place, and
 * so a mismatch is a clean refusal rather than a misread tree.
 */
struct six_anchor_footer {
	uint8_t		saf_magic[8];		/* "SIXROOT\0" */
	uint32_t	saf_version;
	uint32_t	saf_data_block_size;
	uint32_t	saf_hash_block_size;
	uint32_t	saf_salt_len;
	uint64_t	saf_data_blocks;
	uint8_t		saf_salt[32];
	uint8_t		saf_root_hash[32];
} __packed;

#endif	/* _G_VERITY_H_ */
