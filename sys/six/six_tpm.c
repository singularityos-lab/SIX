/* SPDX-License-Identifier: MPL-2.0 */

/*-
 * Copyright (c) 2026 Sinty.
 */

/*
 * SIX measured-boot policy.
 *
 * The loader has already extended PCR 8-10 (anchor set, veriexec manifest,
 * VE_MUST chain).  The kernel extends PCR 11 with the launch-policy
 * OUTCOME -- proof that veriexec actually reached ACTIVE|LOCKED|ENFORCE
 * and that this exact file was authorised as the launch root, not merely
 * that the loader promised it would.  It then unseals a secret under a
 * policy bound to PCR 7, 8, 9, 11: if any of those PCRs is wrong the TPM
 * refuses to release the secret and the gate cannot pass.  On success it
 * caps PCR 8-12 with a terminator so nothing later can re-drive them, and
 * a second unseal attempt (replay) fails.  Order: extend, unseal, cap.
 */

#include "opt_six.h"

#ifdef SIX_TPM

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/malloc.h>
#include <sys/sysctl.h>
#include <sys/imgact.h>
#include <sys/vnode.h>

#include <crypto/sha2/sha256.h>

#include <security/mac_veriexec/mac_veriexec.h>
#include <security/mac_veriexec/mac_veriexec_internal.h>

#include <dev/tpm/tpm_pcr.h>

#include <six/six_tpm.h>

/*
 * Tunables.  The sealed object is made persistent at provisioning time
 * (tpm2_evictcontrol) so the kernel references it by a persistent handle
 * and never has to TPM2_Load it.  Overridable from the loader environment.
 */
static u_long six_tpm_sealed_handle = 0x81010001UL;
static u_long six_tpm_nv_index = 0x01800001UL;

/* PCR set the SIX secret is sealed against. */
static const uint32_t six_tpm_policy_pcrs[] = {
	SIX_PCR_SECUREBOOT, SIX_PCR_ANCHOR, SIX_PCR_MANIFEST, SIX_PCR_LAUNCH
};

static struct mtx six_tpm_mtx;
static int six_tpm_gate_ok;		/* an unseal has succeeded */
static int six_tpm_capped;		/* PCR 8-12 have been capped */

/* The unsealed secret (e.g. the token the launch root requires). */
#define	SIX_TPM_SECRET_MAX	128
static uint8_t six_tpm_secret[SIX_TPM_SECRET_MAX];
static size_t six_tpm_secret_len;

static SYSCTL_NODE(_security, OID_AUTO, six_tpm,
    CTLFLAG_RD | CTLFLAG_MPSAFE, 0, "SIX TPM measured boot");
SYSCTL_INT(_security_six_tpm, OID_AUTO, gate_passed, CTLFLAG_RD,
    &six_tpm_gate_ok, 0, "SIX launch gate has unsealed the secret");
SYSCTL_INT(_security_six_tpm, OID_AUTO, capped, CTLFLAG_RD,
    &six_tpm_capped, 0, "SIX has capped PCR 8-12");

static void
six_tpm_sysinit(void *arg __unused)
{
	char *cp;

	mtx_init(&six_tpm_mtx, "six tpm", NULL, MTX_DEF);

	if ((cp = kern_getenv("six.tpm.sealed_handle")) != NULL) {
		six_tpm_sealed_handle = strtoul(cp, NULL, 0);
		freeenv(cp);
	}
	if ((cp = kern_getenv("six.tpm.nv_index")) != NULL) {
		six_tpm_nv_index = strtoul(cp, NULL, 0);
		freeenv(cp);
	}
}
SYSINIT(six_tpm, SI_SUB_DRIVERS, SI_ORDER_ANY, six_tpm_sysinit, NULL);

int
six_tpm_gate_passed(void)
{

	return (six_tpm_gate_ok);
}

/*
 * Extend PCR 11 with H(veriexec-state-word || launch-root identity).  The
 * identity is the file's (fsid, fileid, gen): a lookalike image is a
 * different file and yields a different PCR 11 (Phase 2.2 control).
 */
static int
six_tpm_extend_launch(struct image_params *imgp, uint32_t stateword)
{
	SHA256_CTX ctx;
	uint8_t digest[SHA256_DIGEST_LENGTH];
	uint8_t hdr[4];
	uint64_t fileid, fsid, gen;
	uint32_t rc;
	int error;

	fsid = (uint64_t)imgp->attr->va_fsid;
	fileid = (uint64_t)imgp->attr->va_fileid;
	gen = (uint64_t)imgp->attr->va_gen;

	hdr[0] = (uint8_t)(stateword >> 24);
	hdr[1] = (uint8_t)(stateword >> 16);
	hdr[2] = (uint8_t)(stateword >> 8);
	hdr[3] = (uint8_t)(stateword);

	SHA256_Init(&ctx);
	SHA256_Update(&ctx, hdr, sizeof(hdr));
	SHA256_Update(&ctx, (const uint8_t *)&fsid, sizeof(fsid));
	SHA256_Update(&ctx, (const uint8_t *)&fileid, sizeof(fileid));
	SHA256_Update(&ctx, (const uint8_t *)&gen, sizeof(gen));
	SHA256_Final(digest, &ctx);

	error = tpm2_pcr_extend(SIX_PCR_LAUNCH, digest, &rc);
	if (error != 0)
		return (error);
	if (rc != TPM2_RC_SUCCESS) {
		printf("six_tpm: PCR %d extend failed, rc=0x%x\n",
		    SIX_PCR_LAUNCH, rc);
		return (EIO);
	}
	return (0);
}

/*
 * Cap PCR 8-12 with a fixed terminator so nothing after the gate can drive
 * them toward a "good" value.  Idempotent within a boot.
 */
static void
six_tpm_cap(void)
{
	static const char capstr[] = "SIX-MEASURED-BOOT-CAP";
	SHA256_CTX ctx;
	uint8_t digest[SHA256_DIGEST_LENGTH];
	uint32_t rc;
	int p;

	if (six_tpm_capped)
		return;

	SHA256_Init(&ctx);
	SHA256_Update(&ctx, capstr, sizeof(capstr));
	SHA256_Final(digest, &ctx);

	for (p = SIX_PCR_ANCHOR; p <= SIX_PCR_CAP; p++)
		(void)tpm2_pcr_extend((uint32_t)p, digest, &rc);
	six_tpm_capped = 1;
}

/*
 * The verifier.  Start a policy session bound to the current values of
 * PCR 7, 8, 9, 11 and unseal the SIX secret.  A mismatch on any bound PCR
 * makes TPM2_Unseal fail; that failure is the whole point.
 */
static int
six_tpm_unseal(void)
{
	uint32_t session, rc;
	size_t outlen;
	int error;

	session = 0;
	error = tpm2_policy_pcr_session(six_tpm_policy_pcrs,
	    nitems(six_tpm_policy_pcrs), &session, &rc);
	if (error != 0)
		return (error);
	if (rc != TPM2_RC_SUCCESS) {
		printf("six_tpm: PolicyPCR failed, rc=0x%x\n", rc);
		return (EAUTH);
	}

	outlen = sizeof(six_tpm_secret);
	error = tpm2_unseal((uint32_t)six_tpm_sealed_handle, session,
	    six_tpm_secret, &outlen, &rc);
	(void)tpm2_flush_context(session, NULL);
	if (error != 0)
		return (error);
	if (rc != TPM2_RC_SUCCESS) {
		/* Wrong PCRs -> the TPM refused. This is a real failure. */
		printf("six_tpm: unseal refused, rc=0x%x\n", rc);
		return (EAUTH);
	}
	six_tpm_secret_len = outlen;
	return (0);
}

int
six_tpm_launch_gate(struct image_params *imgp)
{
	uint32_t stateword;
	int error;

	stateword = (uint32_t)mac_veriexec_in_state(VERIEXEC_STATE_ACTIVE |
	    VERIEXEC_STATE_LOCKED | VERIEXEC_STATE_ENFORCE);

	mtx_lock(&six_tpm_mtx);

	/*
	 * After the cap, a replayed unseal must fail: the bound PCRs have
	 * moved, so refuse without even talking to the TPM.
	 */
	if (six_tpm_capped) {
		mtx_unlock(&six_tpm_mtx);
		return (EAUTH);
	}

	/* extend (PCR 11) */
	error = six_tpm_extend_launch(imgp, stateword);
	if (error != 0) {
		mtx_unlock(&six_tpm_mtx);
		return (error);
	}

	/* unseal (the verifier) */
	error = six_tpm_unseal();
	if (error != 0) {
		mtx_unlock(&six_tpm_mtx);
		return (error);
	}
	six_tpm_gate_ok = 1;

	/* cap (anti-replay), only after a successful unseal */
	six_tpm_cap();

	mtx_unlock(&six_tpm_mtx);
	return (0);
}

#endif /* SIX_TPM */
