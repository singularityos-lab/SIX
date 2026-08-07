/* SPDX-License-Identifier: MPL-2.0 */

/*-
 * Copyright (c) 2026 Sinty.
 */

/*
 * SIX measured-boot policy: what the kernel extends (PCR 11), when it
 * unseals (the verifier), and when it caps (PCR 8-12 terminator).
 */
#ifndef _SIX_SIX_TPM_H_
#define _SIX_SIX_TPM_H_

/*
 * PCR allocation (see security-design section 2.4).  0-7 are the
 * firmware's; SIX consumes 7 (Secure Boot policy) and owns 8-12.
 */
#define	SIX_PCR_SECUREBOOT	7	/* firmware: PK/KEK/db/dbx */
#define	SIX_PCR_ANCHOR		8	/* loader: anchor-set identity */
#define	SIX_PCR_MANIFEST	9	/* loader: veriexec manifest hash */
#define	SIX_PCR_VEMUST		10	/* loader: VE_MUST digest chain */
#define	SIX_PCR_LAUNCH		11	/* kernel: launch-policy outcome */
#define	SIX_PCR_CAP		12	/* kernel: cap/terminator */

#ifdef SIX_TPM

struct image_params;

/*
 * Extend PCR 11 with the achieved launch state, then unseal the SIX
 * secret under a policy bound to PCR 7, 8, 9, 11.  Returns 0 if the
 * unseal succeeded (the gate may pass), or an errno otherwise.  On
 * success the kernel caps PCR 8-12 so nothing later can re-drive them.
 */
int	six_tpm_launch_gate(struct image_params *imgp);

/* Whether a launch gate has already unsealed successfully this boot. */
int	six_tpm_gate_passed(void);

#endif /* SIX_TPM */

#endif /* _SIX_SIX_TPM_H_ */
