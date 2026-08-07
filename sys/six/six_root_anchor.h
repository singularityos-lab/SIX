/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * Copyright (c) 2026 The Sinty Project
 */

#ifndef _SIX_ROOT_ANCHOR_H_
#define	_SIX_ROOT_ANCHOR_H_

/*
 * The compiled-in trust anchor for the single-payload authenticated root.
 *
 * It is a const object linked into the kernel image, NOT a loader tunable, and
 * that distinction is the whole point.  init_dynamic_kenv loads the loader env
 * first and the static (compiled-in) env second, and the duplicate rule gives
 * the plain variable name to the loader value (kern_environment.c:472-474, and
 * the source comment at :417-430 spells it out).  So kern_getenv() of any
 * anchor would return whatever an unsigned loader.conf on the ESP put there.
 * A const symbol has no env path: it is covered only by the kernel image's own
 * Secure Boot signature.  Consequence, stated plainly: the kernel and the root
 * image are co-versioned, exactly as the Linux side already behaves.
 *
 * The anchor pins the SHAPE of the tree, not merely its root, because a root
 * hash alone does not fix the geometry and an attacker who can rewrite the
 * geometry can forge a match.  The on-disk footer must equal this anchor
 * field-for-field or no provider is ever created.
 */

#define	SIX_ANCHOR_MAGIC	"SIXROOT"	/* 7 chars plus the NUL == 8 */
#define	SIX_ANCHOR_MAGIC_LEN	8
#define	SIX_ANCHOR_VERSION	1
#define	SIX_ANCHOR_SALT_LEN	32
#define	SIX_ANCHOR_DIGEST_LEN	32

struct six_root_anchor {
	uint8_t		sra_magic[SIX_ANCHOR_MAGIC_LEN];
	uint32_t	sra_version;
	uint32_t	sra_data_block_size;
	uint32_t	sra_hash_block_size;
	uint32_t	sra_salt_len;
	uint64_t	sra_data_blocks;
	uint8_t		sra_salt[SIX_ANCHOR_SALT_LEN];
	uint8_t		sra_root_hash[SIX_ANCHOR_DIGEST_LEN];
	/*
	 * The release sequence, co-versioned with the kernel image and covered by
	 * the same Secure Boot signature.  It lives in the anchor, NOT in the
	 * on-disk footer, precisely because anti-rollback must compare a value an
	 * attacker cannot rewrite: restoring an old signed kernel restores its old
	 * sra_sequence, which the EFI-variable floor (six_antirollback.c) then
	 * refuses.  It is deliberately outside g_verity's footer field-for-field
	 * check, which only pins the tree geometry.
	 */
	uint64_t	sra_sequence;
};

#ifdef _KERNEL

extern const struct six_root_anchor six_root_anchor;

/*
 * An anchor counts as "configured" only when it carries the magic, the
 * supported version, and a root hash that is not all zero.  The development
 * default (six_root_anchor.c) is all zero, so a kernel built without a
 * burned-in anchor enforces nothing and can be tricked into trusting nothing:
 * there is simply no value to match against.  memcmp is deliberately avoided so
 * this inline is safe to include ahead of <sys/systm.h>.
 */
static __inline bool
six_root_anchor_configured(void)
{
	static const char _magic[SIX_ANCHOR_MAGIC_LEN] = SIX_ANCHOR_MAGIC;
	u_int i;
	bool nonzero;

	for (i = 0; i < SIX_ANCHOR_MAGIC_LEN; i++)
		if (six_root_anchor.sra_magic[i] != (uint8_t)_magic[i])
			return (false);
	if (six_root_anchor.sra_version != SIX_ANCHOR_VERSION)
		return (false);
	nonzero = false;
	for (i = 0; i < SIX_ANCHOR_DIGEST_LEN; i++)
		if (six_root_anchor.sra_root_hash[i] != 0)
			nonzero = true;
	return (nonzero);
}

#endif	/* _KERNEL */

#endif	/* _SIX_ROOT_ANCHOR_H_ */
