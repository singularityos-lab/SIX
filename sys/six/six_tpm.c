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
 * policy bound to PCR 7-11: if any of those PCRs is wrong the TPM
 * refuses to release the secret and the gate cannot pass.  On success it
 * caps PCR 8-12 with a terminator so nothing later can re-drive them, and
 * a second unseal attempt (replay) fails.  Order: extend, unseal, cap.
 */

#include "opt_six.h"

#ifdef SIX_TPM

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/linker.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/malloc.h>
#include <sys/sysctl.h>
#include <sys/six_evlog.h>
#include <sys/imgact.h>
#include <sys/vnode.h>
#include <sys/six_pstore.h>

#include <crypto/sha2/sha256.h>

#include <security/mac_veriexec/mac_veriexec.h>
#include <security/mac_veriexec/mac_veriexec_internal.h>

#include <dev/tpm/tpm_pcr.h>

#include <six/six_tpm.h>

/*
 * The sealed object is made persistent at provisioning time
 * (tpm2_evictcontrol) so the kernel references it by a persistent handle
 * and never has to TPM2_Load it.  Production must not take this identity from
 * the loader environment because the ESP is outside the signed kernel.
 */
#ifndef SIX_TPM_SEALED_HANDLE
#define	SIX_TPM_SEALED_HANDLE	0x81005358UL
#endif
#define	TPM2_RC_HANDLE_FIRST	0x18b

static u_long six_tpm_sealed_handle = SIX_TPM_SEALED_HANDLE;
/*
 * A machine that came from an existing install has no sealed object yet.  Set
 * from the signed loader configuration, this admits that one state; a sealed
 * object that refuses the current PCRs is still fatal.
 */
static int six_tpm_unprovisioned;
TUNABLE_INT("vfs.six.launch_unprovisioned", &six_tpm_unprovisioned);
static bool six_tpm_no_sealed_object;

/* PCR set the SIX secret is sealed against. */
static const uint32_t six_tpm_policy_pcrs[] = {
	SIX_PCR_SECUREBOOT, SIX_PCR_ANCHOR, SIX_PCR_MANIFEST,
	SIX_PCR_VEMUST, SIX_PCR_LAUNCH
};

static struct mtx six_tpm_mtx;
static int six_tpm_gate_ok;		/* an unseal has succeeded */
static int six_tpm_capped;		/* PCR 8-12 have been capped */
static int six_tpm_event_log_ok;	/* loader events match live PCR 8-10 */

static int
six_tpm_evlog_error(const char *stage, int error, uint32_t arg0,
    uint32_t arg1)
{

	printf("six_tpm: event log refused, stage=%s error=%d arg0=%u arg1=%u\n",
	    stage, error, arg0, arg1);
	return (error);
}

static const uint8_t six_tpm_expected_secret[] = "SIX-MEASURED-BOOT-v1";

static void
six_tpm_debug_pcrs(const char *phase)
{
	uint8_t digest[SHA256_DIGEST_LENGTH];
	uint32_t rc;
	uint32_t pcr;
	int error;

	for (pcr = SIX_PCR_SECUREBOOT; pcr <= SIX_PCR_LAUNCH; pcr++) {
		error = tpm2_pcr_read(pcr, digest, &rc);
		if (error != 0 || rc != TPM2_RC_SUCCESS) {
			printf("SIX_TPM_PCR_DBG phase=%s pcr=%u error=%d rc=0x%x\n",
			    phase, pcr, error, rc);
			continue;
		}
		printf("SIX_TPM_PCR_DBG phase=%s pcr=%u val=", phase, pcr);
		for (size_t i = 0; i < sizeof(digest); i++)
			printf("%02x", digest[i]);
		printf("\n");
	}
}

static SYSCTL_NODE(_security, OID_AUTO, six_tpm,
    CTLFLAG_RD | CTLFLAG_MPSAFE, 0, "SIX TPM measured boot");
SYSCTL_INT(_security_six_tpm, OID_AUTO, gate_passed, CTLFLAG_RD,
    &six_tpm_gate_ok, 0, "SIX launch gate has unsealed the secret");
SYSCTL_INT(_security_six_tpm, OID_AUTO, capped, CTLFLAG_RD,
    &six_tpm_capped, 0, "SIX has capped PCR 8-12");
SYSCTL_INT(_security_six_tpm, OID_AUTO, event_log_verified, CTLFLAG_RD,
    &six_tpm_event_log_ok, 0, "SIX loader event log matches PCR 8-10");

static void
six_tpm_sysinit(void *arg __unused)
{
#ifdef SIX_DEVELOPMENT_NATIVE
	char *cp;
#endif

	mtx_init(&six_tpm_mtx, "six tpm", NULL, MTX_DEF);
#ifdef SIX_DEVELOPMENT_NATIVE
	if ((cp = kern_getenv("six.tpm.sealed_handle")) != NULL) {
		six_tpm_sealed_handle = strtoul(cp, NULL, 0);
		freeenv(cp);
	}
#endif
}
SYSINIT(six_tpm, SI_SUB_DRIVERS, SI_ORDER_ANY, six_tpm_sysinit, NULL);

int
six_tpm_gate_passed(void)
{

	return (six_tpm_gate_ok);
}

/*
 * Replay the loader-owned event log from the PCR values captured before the
 * first loader extend and compare it with the live SHA-256 bank.  This proves
 * that the signed loader log describes the TPM state used by PolicyPCR.
 */
static int
six_tpm_verify_event_log(void)
{
	const struct six_evlog_entry *entry;
	const struct six_evlog_hdr *hdr;
	SHA256_CTX ctx;
	uint8_t bank[3][SHA256_DIGEST_LENGTH];
	uint8_t live[SHA256_DIGEST_LENGTH];
	bool seen[3];
	caddr_t metadata;
	uint32_t expected_size, index, metadata_size, rc;
	int error, slot;

	if (six_tpm_event_log_ok)
		return (0);
	if (preload_kmdp == NULL)
		return (six_tpm_evlog_error("preload-kmdp", EAUTH, 0, 0));
	metadata = preload_search_info(preload_kmdp,
	    MODINFO_METADATA | MODINFOMD_SIX_EVLOG);
	if (metadata == NULL)
		return (six_tpm_evlog_error("metadata-missing", EAUTH, 0, 0));
	metadata_size = ((const uint32_t *)metadata)[-1];
	if (metadata_size < sizeof(struct six_evlog_hdr))
		return (six_tpm_evlog_error("metadata-size", EAUTH,
		    metadata_size, sizeof(struct six_evlog_hdr)));
	hdr = (const struct six_evlog_hdr *)metadata;
	if (hdr->sh_magic != SIX_EVLOG_MAGIC ||
	    hdr->sh_version != SIX_EVLOG_VERSION ||
	    hdr->sh_header_size != sizeof(*hdr) ||
	    hdr->sh_entry_size != sizeof(struct six_evlog_entry) ||
	    hdr->sh_flags != SIX_EVLOG_F_INITIAL || hdr->sh_reserved != 0 ||
	    hdr->sh_count == 0 || hdr->sh_count > SIX_EVLOG_MAX)
		return (six_tpm_evlog_error("header", EAUTH, hdr->sh_count,
		    hdr->sh_flags));
	expected_size = sizeof(*hdr) +
	    hdr->sh_count * sizeof(struct six_evlog_entry);
	if (hdr->sh_total_size != expected_size || metadata_size != expected_size)
		return (six_tpm_evlog_error("total-size", EAUTH,
		    metadata_size, expected_size));

	memcpy(bank, hdr->sh_initial, sizeof(bank));
	bzero(seen, sizeof(seen));
	entry = (const struct six_evlog_entry *)(hdr + 1);
	for (index = 0; index < hdr->sh_count; index++, entry++) {
		if (entry->se_pcr < SIX_PCR_ANCHOR ||
		    entry->se_pcr > SIX_PCR_VEMUST)
			return (six_tpm_evlog_error("entry-pcr", EAUTH, index,
			    entry->se_pcr));
		slot = (int)(entry->se_pcr - SIX_PCR_ANCHOR);
		SHA256_Init(&ctx);
		SHA256_Update(&ctx, bank[slot], sizeof(bank[slot]));
		SHA256_Update(&ctx, entry->se_digest,
		    sizeof(entry->se_digest));
		SHA256_Final(bank[slot], &ctx);
		seen[slot] = true;
	}

	for (slot = 0; slot < 3; slot++) {
		/*
		 * The loader extends the anchor PCR only when Secure Boot hands
		 * it an anchor set.  Without one the PCR keeps the value it had
		 * when the loader started, which is compared below and bound by
		 * the unseal policy like any other.  The manifest and the
		 * VE_MUST chain are always measured.
		 */
		if (!seen[slot] && slot != 0)
			return (six_tpm_evlog_error("missing-pcr", EAUTH,
			    SIX_PCR_ANCHOR + slot, 0));
		error = tpm2_pcr_read((uint32_t)(SIX_PCR_ANCHOR + slot), live,
		    &rc);
		if (error != 0)
			return (six_tpm_evlog_error("pcr-read", error,
			    SIX_PCR_ANCHOR + slot, rc));
		if (rc != TPM2_RC_SUCCESS ||
		    timingsafe_bcmp(bank[slot], live, sizeof(live)) != 0)
			return (six_tpm_evlog_error("pcr-mismatch", EAUTH,
			    SIX_PCR_ANCHOR + slot, rc));
	}
	six_tpm_event_log_ok = 1;
	return (0);
}

/*
 * Extend PCR 11 with the achieved veriexec state and the launch root's
 * SHA-256 fingerprint.  Both inputs are stable outside the running kernel,
 * so the provisioning tool can compute the same policy without trusting
 * runtime vnode identifiers.
 */
static int
six_tpm_extend_launch(struct image_params *imgp, uint32_t stateword)
{
	static const char domain[] = "SIX-PCR11-LAUNCH-v1";
	struct mac_veriexec_file_info *file_info;
	SHA256_CTX ctx;
	uint8_t digest[SHA256_DIGEST_LENGTH];
	uint8_t hdr[4];
	uint32_t rc;
	int error;

	error = mac_veriexec_metadata_get_file_info(imgp->attr->va_fsid,
	    imgp->attr->va_fileid, imgp->attr->va_gen, NULL, &file_info, 0);
	if (error != 0 || file_info == NULL) {
#ifdef SIX_DEVELOPMENT_NATIVE
		printf("SIX_TPM_EXTEND_DBG stage=metadata error=%d present=%d\n",
		    error, file_info != NULL);
#endif
		return (EAUTH);
	}
	if (file_info->ops == NULL || file_info->ops->type == NULL) {
#ifdef SIX_DEVELOPMENT_NATIVE
		printf("SIX_TPM_EXTEND_DBG stage=ops present=%d type=%d\n",
		    file_info->ops != NULL,
		    file_info->ops != NULL && file_info->ops->type != NULL);
#endif
		return (EAUTH);
	}
	if (strcasecmp(file_info->ops->type, "SHA256") != 0 ||
	    file_info->ops->digest_len != SHA256_DIGEST_LENGTH) {
#ifdef SIX_DEVELOPMENT_NATIVE
		printf("SIX_TPM_EXTEND_DBG stage=digest type=%s length=%zu\n",
		    file_info->ops->type, file_info->ops->digest_len);
#endif
		return (EAUTH);
	}

	hdr[0] = (uint8_t)(stateword >> 24);
	hdr[1] = (uint8_t)(stateword >> 16);
	hdr[2] = (uint8_t)(stateword >> 8);
	hdr[3] = (uint8_t)(stateword);

	SHA256_Init(&ctx);
	SHA256_Update(&ctx, domain, sizeof(domain));
	SHA256_Update(&ctx, hdr, sizeof(hdr));
	SHA256_Update(&ctx, file_info->fingerprint, SHA256_DIGEST_LENGTH);
	SHA256_Final(digest, &ctx);

	error = tpm2_pcr_extend(SIX_PCR_LAUNCH, digest, &rc);
	if (error != 0) {
#ifdef SIX_DEVELOPMENT_NATIVE
		printf("SIX_TPM_EXTEND_DBG stage=transport error=%d rc=0x%x\n",
		    error, rc);
#endif
		return (error);
	}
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
static int
six_tpm_cap(void)
{
	static const char capstr[] = "SIX-MEASURED-BOOT-CAP";
	SHA256_CTX ctx;
	uint8_t digest[SHA256_DIGEST_LENGTH];
	uint32_t rc;
	int error, p;

	if (six_tpm_capped)
		return (0);

	SHA256_Init(&ctx);
	SHA256_Update(&ctx, capstr, sizeof(capstr));
	SHA256_Final(digest, &ctx);

	for (p = SIX_PCR_ANCHOR; p <= SIX_PCR_CAP; p++) {
		error = tpm2_pcr_extend((uint32_t)p, digest, &rc);
		if (error != 0)
			return (error);
		if (rc != TPM2_RC_SUCCESS) {
			printf("six_tpm: PCR %d cap failed, rc=0x%x\n", p, rc);
			return (EIO);
		}
	}
	six_tpm_capped = 1;
	return (0);
}

/*
 * The verifier.  Start a policy session bound to the current values of
 * PCR 7-11 and unseal the SIX secret.  A mismatch on any bound PCR
 * makes TPM2_Unseal fail; that failure is the whole point.
 */
static int
six_tpm_unseal(void)
{
	uint8_t secret[sizeof(six_tpm_expected_secret)];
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

	outlen = sizeof(secret);
	error = tpm2_unseal((uint32_t)six_tpm_sealed_handle, session,
	    secret, &outlen, &rc);
	(void)tpm2_flush_context(session, NULL);
	if (error != 0) {
		explicit_bzero(secret, sizeof(secret));
		return (error);
	}
	if (rc != TPM2_RC_SUCCESS) {
		printf("six_tpm: unseal refused, rc=0x%x\n", rc);
		six_slog_event(SIX_SLOG_TPM_LAUNCH, 2, SIX_SLOG_TPM_REFUSED,
		    rc, 0);
		if (rc == TPM2_RC_HANDLE_FIRST)
			six_tpm_no_sealed_object = true;
		explicit_bzero(secret, sizeof(secret));
		return (EAUTH);
	}
	if (outlen != sizeof(six_tpm_expected_secret) - 1 ||
	    timingsafe_bcmp(secret, six_tpm_expected_secret,
	    sizeof(six_tpm_expected_secret) - 1) != 0) {
		explicit_bzero(secret, sizeof(secret));
		return (EAUTH);
	}
	explicit_bzero(secret, sizeof(secret));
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
		printf("six_tpm: launch gate refused, the PCRs are already capped\n");
		return (EAUTH);
	}
	error = six_tpm_verify_event_log();
	if (error != 0 && six_tpm_unprovisioned == 0) {
		mtx_unlock(&six_tpm_mtx);
		printf("six_tpm: launch gate refused at the event log, error=%d\n",
		    error);
		return (error);
	}

	/* extend (PCR 11) */
	error = six_tpm_extend_launch(imgp, stateword);
	if (error != 0) {
		mtx_unlock(&six_tpm_mtx);
		printf("six_tpm: launch gate refused at the PCR 11 extend, error=%d\n",
		    error);
		return (error);
	}
#ifdef SIX_DEVELOPMENT_NATIVE
	six_tpm_debug_pcrs("post-extend");
#endif

	/* unseal (the verifier) */
	error = six_tpm_unseal();
	if (error != 0) {
		printf("six_tpm: launch gate unseal error=%d\n", error);
		six_tpm_debug_pcrs("refused");
	}
	if (error != 0 && six_tpm_unprovisioned != 0 &&
	    six_tpm_no_sealed_object) {
		printf("SIX_TPM_LAUNCH_UNPROVISIONED\n");
		six_slog_event(SIX_SLOG_TPM_LAUNCH, 1,
		    SIX_SLOG_TPM_UNPROVISIONED, 0, 0);
		error = 0;
	}
	if (error != 0) {
		mtx_unlock(&six_tpm_mtx);
		return (error);
	}
	/* cap (anti-replay), only after a successful unseal */
	error = six_tpm_cap();
	if (error != 0) {
		mtx_unlock(&six_tpm_mtx);
		return (error);
	}
	six_tpm_gate_ok = 1;
	printf("SIX_TPM_LAUNCH_GATE_OK policy=7,8,9,10,11 cap=8-12\n");
	six_slog_event(SIX_SLOG_TPM_LAUNCH, 1, SIX_SLOG_TPM_OK, 0, 0);

	mtx_unlock(&six_tpm_mtx);
	return (0);
}

#endif /* SIX_TPM */
