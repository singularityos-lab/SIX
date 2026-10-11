/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * Kernel-side launch gate for admitted SIX .sxi application bundles.
 *
 * The trusted image pipeline emits an admission record after validating the
 * bundle. The record, native entry, manifest and publisher evidence receive
 * distinct entries in the signed veriexec manifest. The kernel reads policy
 * metadata only from that admission record, then binds each referenced vnode
 * and digest to an immutable SXI image object. Launch revalidates every bound
 * object while veriexec is active, locked and enforcing.
 */

#include "opt_six.h"

#include <sys/param.h>
#include <sys/errno.h>
#include <sys/imgact.h>
#include <sys/kernel.h>
#include <sys/libkern.h>
#include <sys/proc.h>
#include <sys/six_abi.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/systm.h>
#include <sys/vnode.h>

#include <security/mac_veriexec/mac_veriexec.h>
#include <security/mac_veriexec/mac_veriexec_internal.h>

#include <six/six_sxi_launch.h>

static uint64_t six_sxi_trust_epoch = 1;

TUNABLE_UINT64("security.six.sxi_trust_epoch", &six_sxi_trust_epoch);
SYSCTL_DECL(_security_six);
SYSCTL_U64(_security_six, OID_AUTO, sxi_trust_epoch,
    CTLFLAG_RD | CTLFLAG_MPSAFE,
    &six_sxi_trust_epoch, 0, "SXI publisher trust epoch");

bool
six_sxi_trust_epoch_valid(uint64_t trust_epoch)
{

	return (trust_epoch != 0 && trust_epoch == six_sxi_trust_epoch);
}

static bool
six_sxi_application_id_valid(
    const char application_id[SIX_SXI_APPLICATION_ID_SIZE])
{
	size_t index, length;
	unsigned char byte;

	length = strnlen(application_id, SIX_SXI_APPLICATION_ID_SIZE);
	if (length == 0 || length == SIX_SXI_APPLICATION_ID_SIZE)
		return (false);
	for (index = 0; index < length; index++) {
		byte = application_id[index];
		if ((byte >= 'a' && byte <= 'z') ||
		    (byte >= '0' && byte <= '9'))
			continue;
		if ((byte == '.' || byte == '-') && index != 0 &&
		    index + 1 != length &&
		    ((application_id[index - 1] >= 'a' &&
		    application_id[index - 1] <= 'z') ||
		    (application_id[index - 1] >= '0' &&
		    application_id[index - 1] <= '9')) &&
		    ((application_id[index + 1] >= 'a' &&
		    application_id[index + 1] <= 'z') ||
		    (application_id[index + 1] >= '0' &&
		    application_id[index + 1] <= '9')))
			continue;
		return (false);
	}
	return (true);
}

static bool
six_sxi_digest_valid(const uint8_t digest[SIX_SXI_DIGEST_SIZE])
{
	size_t index;

	for (index = 0; index < SIX_SXI_DIGEST_SIZE; index++) {
		if (digest[index] != 0)
			return (true);
	}
	return (false);
}

int
six_sxi_admit_desc_check(const struct six_sxi_admit_desc *desc,
    uint64_t policy_epoch)
{
	uint32_t architecture;
	size_t index;

#if defined(__amd64__)
	architecture = SIX_SXI_ARCH_AMD64;
#elif defined(__aarch64__)
	architecture = SIX_SXI_ARCH_ARM64;
#else
#error unsupported SIX SXI architecture
#endif
	if (desc->sad_size != sizeof(*desc) ||
	    (desc->sad_flags & ~SIX_SXI_ADMIT_PUBLISHER_IDENTITY) != 0 ||
	    (((desc->sad_flags & SIX_SXI_ADMIT_PUBLISHER_IDENTITY) != 0) !=
	    six_sxi_digest_valid(desc->sad_publisher_identity)) ||
	    desc->sad_release_sequence == 0 || desc->sad_policy_epoch == 0 ||
	    desc->sad_policy_epoch != policy_epoch ||
	    !six_sxi_trust_epoch_valid(desc->sad_trust_epoch) ||
	    desc->sad_architecture != architecture ||
	    (desc->sad_personality != SIX_PERSONALITY_NATIVE &&
	    desc->sad_personality != SIX_PERSONALITY_BSD &&
	    desc->sad_personality != SIX_PERSONALITY_LINUX) ||
	    ((desc->sad_personality == SIX_PERSONALITY_NATIVE &&
	    desc->sad_abi_epoch != SIX_ABI_EPOCH) ||
	    (desc->sad_personality != SIX_PERSONALITY_NATIVE &&
	    desc->sad_abi_epoch != 0)) ||
	    desc->sad_requested_grants != 0 ||
	    !six_sxi_application_id_valid(desc->sad_application_id) ||
	    !six_sxi_digest_valid(desc->sad_entry_digest) ||
	    !six_sxi_digest_valid(desc->sad_manifest_digest) ||
	    !six_sxi_digest_valid(desc->sad_publisher_digest) ||
	    !six_sxi_digest_valid(desc->sad_release_id) ||
	    desc->sad_entry_path[0] != '/' ||
	    desc->sad_manifest_path[0] != '/' ||
	    desc->sad_publisher_path[0] != '/' ||
	    strnlen(desc->sad_entry_path, sizeof(desc->sad_entry_path)) == 0 ||
	    strnlen(desc->sad_entry_path, sizeof(desc->sad_entry_path)) ==
	    sizeof(desc->sad_entry_path) ||
	    strnlen(desc->sad_manifest_path, sizeof(desc->sad_manifest_path)) == 0 ||
	    strnlen(desc->sad_manifest_path, sizeof(desc->sad_manifest_path)) ==
	    sizeof(desc->sad_manifest_path) ||
	    strnlen(desc->sad_publisher_path, sizeof(desc->sad_publisher_path)) == 0 ||
	    strnlen(desc->sad_publisher_path, sizeof(desc->sad_publisher_path)) ==
	    sizeof(desc->sad_publisher_path))
		return (EINVAL);
	for (index = 0; index < nitems(desc->sad_reserved); index++) {
		if (desc->sad_reserved[index] != 0)
			return (EINVAL);
	}
	return (0);
}

int
six_sxi_admit_file_check(struct thread *td, struct vnode *vp,
    int required_flag, const uint8_t expected[SIX_SXI_DIGEST_SIZE],
    off_t size_limit, bool text_active, struct vattr *attr,
    uint8_t actual[SIX_SXI_DIGEST_SIZE])
{
	const int forbidden = VERIEXEC_SIX_LAUNCH_ROOT |
	    VERIEXEC_SIX_COMPAT_IMAGE | VERIEXEC_SIX_DEVELOPER_IMAGE;
	const int classes = VERIEXEC_SIX_LAUNCH_SXI |
	    VERIEXEC_SIX_SXI_MANIFEST | VERIEXEC_SIX_SXI_PUBLISHER |
	    VERIEXEC_SIX_SXI_ADMISSION;
	const int required_state = VERIEXEC_STATE_ACTIVE |
	    VERIEXEC_STATE_LOCKED | VERIEXEC_STATE_ENFORCE;
	struct mac_veriexec_file_info *file_info;
	int error, flags;

	if (vp->v_type != VREG ||
	    (text_active ? vp->v_writecount >= 0 : vp->v_writecount != 0) ||
	    (mac_veriexec_in_state(required_state) & required_state) !=
	    required_state)
		return (EAUTH);
	error = VOP_GETATTR(vp, attr, td->td_ucred);
	if (error != 0) {
#ifdef SIX_DEVELOPMENT_NATIVE
		printf("SIX_SXI_FILE_CHECK_ERROR stage=getattr class=%d error=%d\n",
		    required_flag, error);
#endif
		return (error);
	}
	if ((attr->va_mode & (S_ISUID | S_ISGID)) != 0 || attr->va_size <= 0 ||
	    (size_limit != 0 && attr->va_size > size_limit))
		return (EAUTH);
	error = mac_veriexec_metadata_fetch_fingerprint_status(vp, attr, td, 0,
	    IO_NOMACCHECK);
	if (error != 0) {
#ifdef SIX_DEVELOPMENT_NATIVE
		printf("SIX_SXI_FILE_CHECK_ERROR stage=fingerprint class=%d "
		    "error=%d\n", required_flag, error);
#endif
		return (error);
	}
	if (mac_veriexec_get_fingerprint_status(vp) != FINGERPRINT_VALID)
		return (EAUTH);
	error = mac_veriexec_metadata_get_file_info(attr->va_fsid,
	    attr->va_fileid, attr->va_gen, NULL, &file_info, 0);
	if (error != 0) {
#ifdef SIX_DEVELOPMENT_NATIVE
		printf("SIX_SXI_FILE_CHECK_ERROR stage=metadata class=%d error=%d\n",
		    required_flag, error);
#endif
		return (error);
	}
	flags = file_info->flags;
	if ((flags & classes) != required_flag || (flags & forbidden) != 0 ||
	    strcasecmp(file_info->ops->type, "SHA256") != 0 ||
	    file_info->ops->digest_len != SIX_SXI_DIGEST_SIZE ||
	    (expected != NULL && timingsafe_bcmp(file_info->fingerprint, expected,
	    SIX_SXI_DIGEST_SIZE) != 0))
		return (EAUTH);
	if (actual != NULL)
		memcpy(actual, file_info->fingerprint, SIX_SXI_DIGEST_SIZE);
	return (0);
}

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
	/* Each launch class is exclusive in the signed veriexec manifest. */
	if ((flags & VERIEXEC_SIX_LAUNCH_SXI) == 0 ||
	    (flags & (VERIEXEC_SIX_LAUNCH_ROOT | VERIEXEC_SIX_COMPAT_IMAGE |
	    VERIEXEC_SIX_SXI_MANIFEST | VERIEXEC_SIX_SXI_PUBLISHER |
	    VERIEXEC_SIX_SXI_ADMISSION | VERIEXEC_SIX_DEVELOPER_IMAGE)) != 0)
		return (EAUTH);
	return (0);
}
