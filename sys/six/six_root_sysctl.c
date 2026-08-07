/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * Copyright (c) 2026 The Sinty Project
 */

/*
 * security.six.root_hash: the root hash the kernel actually verified the
 * running root against, as lowercase hex.
 *
 * The value is taken from the compiled-in, Secure-Boot-signed trust anchor
 * (six_root_anchor.sra_root_hash), NOT from any on-disk state.  That is exactly
 * the value the running root was proven against: g_verity's single-payload taste
 * copies the anchor's root hash into the provider's sc_root and refuses to
 * attach unless the whole tree verifies against it (g_verity.c), and
 * vfs_mountroot.c then panics unless the mounted root IS that anchor-verified
 * provider.  So a kernel that reaches userspace with an anchor configured is,
 * by construction, running the root whose hash this reports; there is no path in
 * which the two differ without the machine having already panicked.
 *
 * Atom (atomslot_freebsd.go) reads this sysctl as the ONLY trustworthy source of
 * the running root's identity and commits a trial boot only when it equals the
 * candidate it activated.  It must therefore never reflect a value an attacker
 * can write: the data partition -- where state.json lives -- is attacker-
 * writable, so identity is read from the signed kernel here, never from there.
 *
 * A development kernel with no burned-in anchor advertises the empty string, so
 * Atom treats the running identity as unknown and refuses to commit.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/sysctl.h>

#include <six/six_root_anchor.h>

static int
six_root_hash_sysctl(SYSCTL_HANDLER_ARGS)
{
	char hex[2 * SIX_ANCHOR_DIGEST_LEN + 1];

	/*
	 * six_root_hash_string() is the single, host-tested formatter: hex of the
	 * anchor's digest when configured, empty otherwise.  Passing the anchor's
	 * own field keeps the reported identity bound to the signed kernel image.
	 */
	(void)six_root_hash_string(six_root_anchor.sra_root_hash,
	    SIX_ANCHOR_DIGEST_LEN, six_root_anchor_configured(), hex,
	    sizeof(hex));

	return (sysctl_handle_string(oidp, hex, sizeof(hex), req));
}

SYSCTL_NODE(_security, OID_AUTO, six, CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
    "SIX native root-of-trust state");
SYSCTL_PROC(_security_six, OID_AUTO, root_hash,
    CTLTYPE_STRING | CTLFLAG_RD | CTLFLAG_MPSAFE, NULL, 0,
    six_root_hash_sysctl, "A",
    "Lowercase hex SHA-256 root hash the kernel verified the running root "
    "against (empty when no anchor is compiled in)");
