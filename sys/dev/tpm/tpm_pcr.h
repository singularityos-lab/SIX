/*-
 * Copyright (c) 2026 Sinty.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED
 * WARRANTIES ARE DISCLAIMED.
 */

/*
 * In-kernel TPM 2.0 command marshalling for SIX measured boot.
 *
 * All constants are transcribed from the Trusted Platform Module Library
 * Specification, Family "2.0", Level 00 (the "TPM 2.0" spec):
 *   - Command codes: Part 2 "Structures", Table 12 (TPM_CC).
 *   - Algorithm IDs: Part 2 "Structures", Table 9 (TPM_ALG_ID).
 *   - Permanent handles: Part 2 "Structures", Table 28 (TPM_RH) and
 *     Table 38 (TPM_RS_PW).
 *   - Structure tags: Part 2 "Structures", Table 19 (TPM_ST).
 *   - Session types: Part 2 "Structures", Table 17 (TPM_SE).
 *   - Command wire formats: Part 3 "Commands".
 * The reference is quoted per group so the transcription can be audited.
 *
 * The buffer-building functions below have no kernel dependencies and are
 * exercised by a host unit test (tools/six/tpm/tpm2_marshal_test.c) that
 * asserts the exact byte layout against these same spec constants.
 */
#ifndef _TPM_PCR_H_
#define _TPM_PCR_H_

#ifdef _KERNEL
#include <sys/types.h>
#else
#include <stddef.h>
#include <stdint.h>
#endif

/* TPM_ST structure tags. Part 2, Table 19. */
#define	TPM2_ST_NO_SESSIONS	0x8001
#define	TPM2_ST_SESSIONS	0x8002

/* TPM_CC command codes. Part 2, Table 12. */
#define	TPM2_CC_NV_Read		0x0000014E
#define	TPM2_CC_Unseal		0x0000015E
#define	TPM2_CC_FlushContext	0x00000165
#define	TPM2_CC_StartAuthSession 0x00000176
#define	TPM2_CC_PCR_Read	0x0000017E
#define	TPM2_CC_PolicyPCR	0x0000017F
#define	TPM2_CC_PCR_Extend	0x00000182

/* TPM_ALG_ID algorithm identifiers. Part 2, Table 9. */
#define	TPM2_ALG_SHA1		0x0004
#define	TPM2_ALG_SHA256		0x000B
#define	TPM2_ALG_NULL		0x0010

/* Permanent handles. Part 2, Table 28 (TPM_RH) and Table 38 (TPM_RS_PW). */
#define	TPM2_RH_OWNER		0x40000001
#define	TPM2_RH_NULL		0x40000007
#define	TPM2_RS_PW		0x40000009	/* password authorization */
#define	TPM2_RH_PLATFORM	0x4000000C

/* TPM_SE session types. Part 2, Table 17. */
#define	TPM2_SE_HMAC		0x00
#define	TPM2_SE_POLICY		0x01
#define	TPM2_SE_TRIAL		0x03

/* TPM_RC_SUCCESS. Part 2, Table 16. */
#define	TPM2_RC_SUCCESS		0x00000000

/* SHA-256 digest length, and the PCR select bitmap width for PCR 0-23. */
#define	TPM2_SHA256_LEN		32
#define	TPM2_PCR_SELECT_LEN	3

/* Header of every TPM 2.0 command/response: tag(2) size(4) code(4). */
#define	TPM2_HDR_LEN		10

/*
 * Command builders.  Each returns the number of bytes written to buf, or
 * 0 if cap is too small.  These are pure and host-testable.
 */
size_t	tpm2_build_pcr_extend(uint8_t *buf, size_t cap, uint32_t pcr,
	    uint16_t alg, const uint8_t *digest, size_t diglen);
size_t	tpm2_build_pcr_read(uint8_t *buf, size_t cap, uint32_t pcr,
	    uint16_t alg);
size_t	tpm2_build_start_policy_session(uint8_t *buf, size_t cap,
	    const uint8_t *nonce, size_t noncelen, uint16_t authhash);
size_t	tpm2_build_policy_pcr(uint8_t *buf, size_t cap, uint32_t session,
	    uint16_t alg, const uint32_t *pcrs, size_t npcrs);
size_t	tpm2_build_unseal(uint8_t *buf, size_t cap, uint32_t itemhandle,
	    uint32_t session);
size_t	tpm2_build_nv_read(uint8_t *buf, size_t cap, uint32_t authhandle,
	    uint32_t nvindex, uint16_t size, uint16_t offset);
size_t	tpm2_build_flush_context(uint8_t *buf, size_t cap, uint32_t handle);

/* Response accessor: read the responseCode from a response buffer. */
uint32_t tpm2_response_code(const uint8_t *rsp, size_t rsplen);

#ifdef _KERNEL
/*
 * Transacting wrappers.  Return 0 on success, an errno otherwise, and set
 * *rc to the TPM response code when the round-trip itself succeeded.
 */
int	tpm2_pcr_extend(uint32_t pcr, const uint8_t *digest, uint32_t *rc);
int	tpm2_pcr_read(uint32_t pcr, uint8_t out[TPM2_SHA256_LEN], uint32_t *rc);
int	tpm2_policy_pcr_session(const uint32_t *pcrs, size_t npcrs,
	    uint32_t *session, uint32_t *rc);
int	tpm2_unseal(uint32_t itemhandle, uint32_t session, uint8_t *out,
	    size_t *outlen, uint32_t *rc);
int	tpm2_nv_read(uint32_t nvindex, uint16_t offset, uint16_t size,
	    uint8_t *out, size_t *outlen, uint32_t *rc);
int	tpm2_flush_context(uint32_t handle, uint32_t *rc);
#endif /* _KERNEL */

#endif /* _TPM_PCR_H_ */
