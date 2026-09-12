/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * Copyright (c) 2026 The Sinty Project
 */

/*
 * Development default: an all-zero anchor.
 *
 * A kernel built with this file enforces nothing.  six_root_anchor_configured()
 * returns false, so the single-payload root provider never attaches and the
 * root-mount admission check in vfs_mountroot.c stays inert.  That is the
 * intended behaviour for a development kernel: it must not pretend to trust an
 * image it has no anchor for.
 *
 * A production build includes an anchor generated from independently verified
 * JSON and payload inputs by tools/six/atom-loops/verify-root-anchor.py.  The
 * resulting geometry and root hash are covered by the kernel image's Secure
 * Boot signature.  Do not edit the anchor by hand; regenerate it.
 */

#ifdef SIX_PRODUCTION_ROOT_ANCHOR
#include <six_root_anchor_generated.h>
#else
#include <sys/param.h>

#include <six/six_root_anchor.h>

const struct six_root_anchor six_root_anchor = {
	.sra_magic = { 0 },
	.sra_version = 0,
	.sra_data_block_size = 0,
	.sra_hash_block_size = 0,
	.sra_salt_len = 0,
	.sra_data_blocks = 0,
	.sra_salt = { 0 },
	.sra_root_hash = { 0 },
	.sra_sequence = 0,
};
#endif
