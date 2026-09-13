/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * Copyright (c) 2026 The Sinty Project
 */

#ifndef _SIX_ROOT_ANCHOR_H_
#define	_SIX_ROOT_ANCHOR_H_

#ifndef _KERNEL
/*
 * Outside the kernel (a host unit test) the fixed-width and boolean types the
 * struct and the pure formatter below use are not otherwise in scope.  In the
 * kernel they come from <sys/param.h>, which every includer pulls in first.
 */
#include <stddef.h>
#include <stdint.h>
#include <stdbool.h>
#endif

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

/*
 * Format a verified root-hash digest as the string the security.six.root_hash
 * sysctl advertises: lowercase hex of the `digestlen` bytes at `digest` when the
 * anchor is `configured`, or the empty string otherwise (a kernel with no
 * burned-in anchor has no running identity and must advertise none, never a
 * zero hash that could be mistaken for one).
 *
 * It is pure: its output depends ONLY on its arguments and it touches no file,
 * global, or disk.  That is the whole point -- the sysctl reflects the compiled,
 * Secure-Boot-signed anchor the caller hands in and nothing else, so no value
 * from the attacker-writable data partition (e.g. Atom's state.json) can ever
 * appear here.  Defined outside _KERNEL so a host test can prove that property
 * without a boot.  `out` must hold 2 * digestlen + 1 bytes; returns strlen(out).
 */
static __inline size_t
six_root_hash_string(const uint8_t *digest, size_t digestlen, bool configured,
    char *out, size_t outlen)
{
	static const char _hexdigits[] = "0123456789abcdef";
	size_t i;

	if (out == NULL || outlen == 0)
		return (0);
	if (!configured || digest == NULL || outlen < 2 * digestlen + 1) {
		out[0] = '\0';
		return (0);
	}
	for (i = 0; i < digestlen; i++) {
		out[2 * i] = _hexdigits[(digest[i] >> 4) & 0x0f];
		out[2 * i + 1] = _hexdigits[digest[i] & 0x0f];
	}
	out[2 * digestlen] = '\0';
	return (2 * digestlen);
}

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
	if (six_root_anchor.sra_sequence == 0)
		return (false);
	nonzero = false;
	for (i = 0; i < SIX_ANCHOR_DIGEST_LEN; i++)
		if (six_root_anchor.sra_root_hash[i] != 0)
			nonzero = true;
	return (nonzero);
}

#endif	/* _KERNEL */

#endif	/* _SIX_ROOT_ANCHOR_H_ */
