/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * Kernel-side launch gate for admitted SIX .sxi application bundles.
 *
 * A .sxi bundle carries a signed manifest and a sanitizer attestation over
 * its native entry binary. The source-side admission pipeline verifies the
 * whole signature chain and the sanitizer attestation before it records the
 * bundle's native entry binary in the veriexec manifest, tagging that entry
 * with VERIEXEC_SIX_LAUNCH_SXI. This module is the kernel counterpart of the
 * native launch-root gate (six_kernel_launch_policy_check in six_handle.c):
 * it refuses to launch anything as an admitted bundle unless veriexec is
 * active, locked and enforcing, the image's fingerprint is valid, and the
 * manifest entry actually carries the admitted-bundle tag. A tampered bundle
 * fails the fingerprint check; an unsigned or un-admitted binary never
 * carries the tag; either way the launch is refused.
 */

#include "opt_six.h"

#include <sys/param.h>
#include <sys/errno.h>
#include <sys/imgact.h>
#include <sys/systm.h>
#include <sys/vnode.h>

#include <security/mac_veriexec/mac_veriexec.h>
#include <security/mac_veriexec/mac_veriexec_internal.h>

#include <six/six_sxi_launch.h>

int
six_sxi_launch_policy_check(struct image_params *imgp)
{
	const int required_state = VERIEXEC_STATE_ACTIVE |
	    VERIEXEC_STATE_LOCKED | VERIEXEC_STATE_ENFORCE;
	int error, flags;

	if ((mac_veriexec_in_state(required_state) & required_state) !=
	    required_state ||
	    mac_veriexec_get_fingerprint_status(imgp->vp) != FINGERPRINT_VALID)
		return (EAUTH);
	error = mac_veriexec_metadata_get_file_flags(imgp->attr->va_fsid,
	    imgp->attr->va_fileid, imgp->attr->va_gen, &flags, 0);
	if (error != 0)
		return (error);
	/*
	 * The admitted-bundle tag is the manifest record that admission
	 * verified this binary's signature chain and sanitizer attestation.
	 * The launch-root tag is reserved for the trusted native root and
	 * must never coexist with a third-party bundle, so an entry carrying
	 * both is rejected rather than trusted.
	 */
	if ((flags & VERIEXEC_SIX_LAUNCH_SXI) == 0 ||
	    (flags & VERIEXEC_SIX_LAUNCH_ROOT) != 0)
		return (EAUTH);
	return (0);
}
