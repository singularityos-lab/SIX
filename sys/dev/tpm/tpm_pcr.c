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
 * The command-building half has no kernel dependencies (so a host unit
 * test can assert the byte layout against the spec constants), while the
 * transacting half uses tpm20_transmit_cmd() from the driver.  Wire
 * formats follow the TPM 2.0 Library Specification, Part 3 "Commands";
 * the constants live in tpm_pcr.h with their Part 2 references.
 */

#ifdef _KERNEL
#include <sys/param.h>
#include <sys/systm.h>
#include "tpm20.h"
#else
#include <string.h>
#endif

#include "tpm_pcr.h"

/*
 * A minimal big-endian cursor writer.  TPM 2.0 is big-endian on the wire.
 * On overflow the cursor sticks and produces a zero-length result.
 */
struct tpm2_wr {
	uint8_t	*buf;
	size_t	 cap;
	size_t	 off;
	int	 ovf;
};

static void
wr_init(struct tpm2_wr *w, uint8_t *buf, size_t cap)
{
	w->buf = buf;
	w->cap = cap;
	w->off = 0;
	w->ovf = 0;
}

static void
wr_bytes(struct tpm2_wr *w, const uint8_t *p, size_t n)
{
	if (w->ovf || w->off + n > w->cap) {
		w->ovf = 1;
		return;
	}
	if (n > 0 && p != NULL)
		memcpy(w->buf + w->off, p, n);
	w->off += n;
}

static void
wr_u8(struct tpm2_wr *w, uint8_t v)
{
	wr_bytes(w, &v, 1);
}

static void
wr_u16(struct tpm2_wr *w, uint16_t v)
{
	uint8_t b[2];

	b[0] = (uint8_t)(v >> 8);
	b[1] = (uint8_t)(v);
	wr_bytes(w, b, 2);
}

static void
wr_u32(struct tpm2_wr *w, uint32_t v)
{
	uint8_t b[4];

	b[0] = (uint8_t)(v >> 24);
	b[1] = (uint8_t)(v >> 16);
	b[2] = (uint8_t)(v >> 8);
	b[3] = (uint8_t)(v);
	wr_bytes(w, b, 4);
}

/* Patch the 4-byte commandSize field (offset 2) once the length is known. */
static size_t
wr_finish(struct tpm2_wr *w)
{
	uint32_t sz;

	if (w->ovf)
		return (0);
	sz = (uint32_t)w->off;
	w->buf[2] = (uint8_t)(sz >> 24);
	w->buf[3] = (uint8_t)(sz >> 16);
	w->buf[4] = (uint8_t)(sz >> 8);
	w->buf[5] = (uint8_t)(sz);
	return (w->off);
}

/* Emit a big-endian u16/u32 read from a response buffer. */
static uint16_t
rd_u16(const uint8_t *p)
{
	return ((uint16_t)((p[0] << 8) | p[1]));
}

static uint32_t
rd_u32(const uint8_t *p)
{
	return (((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	    ((uint32_t)p[2] << 8) | (uint32_t)p[3]);
}

/* Build a TPML_PCR_SELECTION covering exactly the given PCRs, one bank. */
static void
wr_pcr_selection(struct tpm2_wr *w, uint16_t alg, const uint32_t *pcrs,
    size_t npcrs)
{
	uint8_t sel[TPM2_PCR_SELECT_LEN];
	size_t i;

	memset(sel, 0, sizeof(sel));
	for (i = 0; i < npcrs; i++) {
		uint32_t pcr = pcrs[i];

		if (pcr < TPM2_PCR_SELECT_LEN * 8)
			sel[pcr >> 3] |= (uint8_t)(1u << (pcr & 7));
	}
	wr_u32(w, 1);			/* count: one TPMS_PCR_SELECTION */
	wr_u16(w, alg);			/* hash */
	wr_u8(w, TPM2_PCR_SELECT_LEN);	/* sizeofSelect */
	wr_bytes(w, sel, sizeof(sel));	/* pcrSelect bitmap */
}

/* Empty command authorization using the given session handle. */
static void
wr_auth_session(struct tpm2_wr *w, uint32_t session)
{
	/* authorizationSize = 4 (handle) + 2 (nonce) + 1 (attrs) + 2 (hmac) */
	wr_u32(w, 9);
	wr_u32(w, session);	/* sessionHandle */
	wr_u16(w, 0);		/* nonce size */
	wr_u8(w, 0);		/* sessionAttributes */
	wr_u16(w, 0);		/* hmac size */
}

/*
 * TPM2_PCR_Extend. Part 3, section 22.2.
 * TPM_ST_SESSIONS | size | CC | pcrHandle | auth(PW) | TPML_DIGEST_VALUES.
 */
size_t
tpm2_build_pcr_extend(uint8_t *buf, size_t cap, uint32_t pcr, uint16_t alg,
    const uint8_t *digest, size_t diglen)
{
	struct tpm2_wr w;

	wr_init(&w, buf, cap);
	wr_u16(&w, TPM2_ST_SESSIONS);
	wr_u32(&w, 0);				/* commandSize (patched) */
	wr_u32(&w, TPM2_CC_PCR_Extend);
	wr_u32(&w, pcr);			/* pcrHandle == PCR index */
	wr_auth_session(&w, TPM2_RS_PW);
	wr_u32(&w, 1);				/* digest count */
	wr_u16(&w, alg);			/* hashAlg */
	wr_bytes(&w, digest, diglen);		/* digest */
	return (wr_finish(&w));
}

/*
 * TPM2_PCR_Read. Part 3, section 22.4.
 * TPM_ST_NO_SESSIONS | size | CC | TPML_PCR_SELECTION.
 */
size_t
tpm2_build_pcr_read(uint8_t *buf, size_t cap, uint32_t pcr, uint16_t alg)
{
	struct tpm2_wr w;

	wr_init(&w, buf, cap);
	wr_u16(&w, TPM2_ST_NO_SESSIONS);
	wr_u32(&w, 0);
	wr_u32(&w, TPM2_CC_PCR_Read);
	wr_pcr_selection(&w, alg, &pcr, 1);
	return (wr_finish(&w));
}

/*
 * TPM2_StartAuthSession for a policy session. Part 3, section 11.1.
 * tpmKey and bind are TPM_RH_NULL; salt empty; symmetric TPM_ALG_NULL.
 */
size_t
tpm2_build_start_policy_session(uint8_t *buf, size_t cap,
    const uint8_t *nonce, size_t noncelen, uint16_t authhash)
{
	struct tpm2_wr w;

	wr_init(&w, buf, cap);
	wr_u16(&w, TPM2_ST_NO_SESSIONS);
	wr_u32(&w, 0);
	wr_u32(&w, TPM2_CC_StartAuthSession);
	wr_u32(&w, TPM2_RH_NULL);		/* tpmKey */
	wr_u32(&w, TPM2_RH_NULL);		/* bind */
	wr_u16(&w, (uint16_t)noncelen);		/* nonceCaller size */
	wr_bytes(&w, nonce, noncelen);		/* nonceCaller */
	wr_u16(&w, 0);				/* encryptedSalt size */
	wr_u8(&w, TPM2_SE_POLICY);		/* sessionType */
	wr_u16(&w, TPM2_ALG_NULL);		/* symmetric.algorithm */
	wr_u16(&w, authhash);			/* authHash */
	return (wr_finish(&w));
}

/*
 * TPM2_PolicyPCR. Part 3, section 23.7.
 * An empty pcrDigest asks the TPM to bind to the current values of the
 * selected PCRs -- exactly what a boot-time unseal wants.
 */
size_t
tpm2_build_policy_pcr(uint8_t *buf, size_t cap, uint32_t session,
    uint16_t alg, const uint32_t *pcrs, size_t npcrs)
{
	struct tpm2_wr w;

	wr_init(&w, buf, cap);
	wr_u16(&w, TPM2_ST_NO_SESSIONS);
	wr_u32(&w, 0);
	wr_u32(&w, TPM2_CC_PolicyPCR);
	wr_u32(&w, session);			/* policySession */
	wr_u16(&w, 0);				/* pcrDigest size = 0 (empty) */
	wr_pcr_selection(&w, alg, pcrs, npcrs);
	return (wr_finish(&w));
}

/*
 * TPM2_Unseal. Part 3, section 12.7.
 * Authorized with the policy session built above.
 */
size_t
tpm2_build_unseal(uint8_t *buf, size_t cap, uint32_t itemhandle,
    uint32_t session)
{
	struct tpm2_wr w;

	wr_init(&w, buf, cap);
	wr_u16(&w, TPM2_ST_SESSIONS);
	wr_u32(&w, 0);
	wr_u32(&w, TPM2_CC_Unseal);
	wr_u32(&w, itemhandle);
	wr_auth_session(&w, session);
	return (wr_finish(&w));
}

/*
 * TPM2_NV_Read. Part 3, section 31.13.
 * authHandle authorizes with a password (empty) session.
 */
size_t
tpm2_build_nv_read(uint8_t *buf, size_t cap, uint32_t authhandle,
    uint32_t nvindex, uint16_t size, uint16_t offset)
{
	struct tpm2_wr w;

	wr_init(&w, buf, cap);
	wr_u16(&w, TPM2_ST_SESSIONS);
	wr_u32(&w, 0);
	wr_u32(&w, TPM2_CC_NV_Read);
	wr_u32(&w, authhandle);
	wr_u32(&w, nvindex);
	wr_auth_session(&w, TPM2_RS_PW);
	wr_u16(&w, size);
	wr_u16(&w, offset);
	return (wr_finish(&w));
}

/*
 * TPM2_FlushContext. Part 3, section 28.4.
 */
size_t
tpm2_build_flush_context(uint8_t *buf, size_t cap, uint32_t handle)
{
	struct tpm2_wr w;

	wr_init(&w, buf, cap);
	wr_u16(&w, TPM2_ST_NO_SESSIONS);
	wr_u32(&w, 0);
	wr_u32(&w, TPM2_CC_FlushContext);
	wr_u32(&w, handle);
	return (wr_finish(&w));
}

/*
 * Read responseCode (bytes 6..9) from a response.  Returns a non-success
 * synthetic code if the buffer is too short to contain a header.
 */
uint32_t
tpm2_response_code(const uint8_t *rsp, size_t rsplen)
{

	if (rsp == NULL || rsplen < TPM2_HDR_LEN)
		return (0xFFFFFFFFu);
	return (rd_u32(rsp + 6));
}

#ifdef _KERNEL

/*
 * A scratch nonce for policy sessions.  Correctness of the nonce value is
 * not security-relevant for a local policy session (it protects against
 * replay on the transport, which is a local memory copy here); a fixed
 * caller nonce is acceptable and keeps this path allocation-free.
 */
static const uint8_t tpm2_nonce16[16] = {
	0x53, 0x49, 0x58, 0x2d, 0x6e, 0x6f, 0x6e, 0x63,
	0x65, 0x2d, 0x76, 0x31, 0x00, 0x00, 0x00, 0x00
};

static int
tpm2_do(const uint8_t *cmd, size_t cmdlen, uint8_t *rsp, size_t rspcap,
    size_t *rsplen)
{
	struct tpm_sc *sc;

	if (cmdlen == 0)
		return (EINVAL);
	sc = tpm20_kernel_softc();
	if (sc == NULL)
		return (ENXIO);
	return (tpm20_transmit_cmd(sc, cmd, cmdlen, rsp, rspcap, rsplen));
}

int
tpm2_pcr_extend(uint32_t pcr, const uint8_t *digest, uint32_t *rc)
{
	uint8_t cmd[128];
	uint8_t rsp[64];
	size_t cmdlen, rsplen;
	int error;

	cmdlen = tpm2_build_pcr_extend(cmd, sizeof(cmd), pcr, TPM2_ALG_SHA256,
	    digest, TPM2_SHA256_LEN);
	error = tpm2_do(cmd, cmdlen, rsp, sizeof(rsp), &rsplen);
	if (error != 0)
		return (error);
	if (rc != NULL)
		*rc = tpm2_response_code(rsp, rsplen);
	return (0);
}

int
tpm2_pcr_read(uint32_t pcr, uint8_t out[TPM2_SHA256_LEN], uint32_t *rc)
{
	uint8_t cmd[64];
	uint8_t rsp[256];
	size_t cmdlen, rsplen;
	uint32_t code, selcount, digcount;
	size_t p, i;
	int error;

	cmdlen = tpm2_build_pcr_read(cmd, sizeof(cmd), pcr, TPM2_ALG_SHA256);
	error = tpm2_do(cmd, cmdlen, rsp, sizeof(rsp), &rsplen);
	if (error != 0)
		return (error);
	code = tpm2_response_code(rsp, rsplen);
	if (rc != NULL)
		*rc = code;
	if (code != TPM2_RC_SUCCESS)
		return (0);

	/*
	 * Response body (Part 3, 22.4): pcrUpdateCounter(4),
	 * TPML_PCR_SELECTION, TPML_DIGEST.  Walk to the first digest.
	 */
	p = TPM2_HDR_LEN + 4;			/* skip updateCounter */
	if (p + 4 > rsplen)
		return (EIO);
	selcount = rd_u32(rsp + p);
	p += 4;
	for (i = 0; i < selcount; i++) {
		uint8_t sos;

		if (p + 3 > rsplen)
			return (EIO);
		sos = rsp[p + 2];		/* sizeofSelect */
		p += 3 + sos;
	}
	if (p + 4 > rsplen)
		return (EIO);
	digcount = rd_u32(rsp + p);
	p += 4;
	if (digcount < 1)
		return (EIO);
	if (p + 2 > rsplen)
		return (EIO);
	if (rd_u16(rsp + p) != TPM2_SHA256_LEN)
		return (EIO);
	p += 2;
	if (p + TPM2_SHA256_LEN > rsplen)
		return (EIO);
	memcpy(out, rsp + p, TPM2_SHA256_LEN);
	return (0);
}

int
tpm2_policy_pcr_session(const uint32_t *pcrs, size_t npcrs, uint32_t *session,
    uint32_t *rc)
{
	uint8_t cmd[128];
	uint8_t rsp[128];
	size_t cmdlen, rsplen;
	uint32_t code, sess;
	int error;

	/* StartAuthSession(policy). */
	cmdlen = tpm2_build_start_policy_session(cmd, sizeof(cmd),
	    tpm2_nonce16, sizeof(tpm2_nonce16), TPM2_ALG_SHA256);
	error = tpm2_do(cmd, cmdlen, rsp, sizeof(rsp), &rsplen);
	if (error != 0)
		return (error);
	code = tpm2_response_code(rsp, rsplen);
	if (rc != NULL)
		*rc = code;
	if (code != TPM2_RC_SUCCESS)
		return (0);
	/* Response (Part 3, 11.1): sessionHandle(4), nonceTPM(TPM2B). */
	if (rsplen < TPM2_HDR_LEN + 4)
		return (EIO);
	sess = rd_u32(rsp + TPM2_HDR_LEN);

	/* PolicyPCR binding the session to the current selected PCRs. */
	cmdlen = tpm2_build_policy_pcr(cmd, sizeof(cmd), sess, TPM2_ALG_SHA256,
	    pcrs, npcrs);
	error = tpm2_do(cmd, cmdlen, rsp, sizeof(rsp), &rsplen);
	if (error != 0) {
		(void)tpm2_flush_context(sess, NULL);
		return (error);
	}
	code = tpm2_response_code(rsp, rsplen);
	if (rc != NULL)
		*rc = code;
	if (code != TPM2_RC_SUCCESS) {
		(void)tpm2_flush_context(sess, NULL);
		return (0);
	}
	*session = sess;
	return (0);
}

int
tpm2_unseal(uint32_t itemhandle, uint32_t session, uint8_t *out,
    size_t *outlen, uint32_t *rc)
{
	uint8_t cmd[64];
	uint8_t rsp[512];
	size_t cmdlen, rsplen, p, avail;
	uint32_t code;
	uint16_t dlen;
	int error;

	cmdlen = tpm2_build_unseal(cmd, sizeof(cmd), itemhandle, session);
	error = tpm2_do(cmd, cmdlen, rsp, sizeof(rsp), &rsplen);
	if (error != 0)
		return (error);
	code = tpm2_response_code(rsp, rsplen);
	if (rc != NULL)
		*rc = code;
	if (code != TPM2_RC_SUCCESS)
		return (0);
	/*
	 * Sessions response (Part 1, "Response format"): parameterSize(4)
	 * then TPM2B_SENSITIVE_DATA outData.
	 */
	p = TPM2_HDR_LEN + 4;
	if (p + 2 > rsplen)
		return (EIO);
	dlen = rd_u16(rsp + p);
	p += 2;
	if (p + dlen > rsplen)
		return (EIO);
	avail = (outlen != NULL) ? *outlen : 0;
	if (out != NULL && avail > 0) {
		if (dlen > avail) {
			if (outlen != NULL)
				*outlen = dlen;
			return (EMSGSIZE);
		}
		memcpy(out, rsp + p, dlen);
		if (outlen != NULL)
			*outlen = dlen;
	} else if (outlen != NULL) {
		*outlen = dlen;
	}
	return (0);
}

int
tpm2_nv_read(uint32_t nvindex, uint16_t offset, uint16_t size, uint8_t *out,
    size_t *outlen, uint32_t *rc)
{
	uint8_t cmd[64];
	uint8_t rsp[512];
	size_t cmdlen, rsplen, p, avail;
	uint32_t code;
	uint16_t dlen;
	int error;

	cmdlen = tpm2_build_nv_read(cmd, sizeof(cmd), TPM2_RH_OWNER, nvindex,
	    size, offset);
	error = tpm2_do(cmd, cmdlen, rsp, sizeof(rsp), &rsplen);
	if (error != 0)
		return (error);
	code = tpm2_response_code(rsp, rsplen);
	if (rc != NULL)
		*rc = code;
	if (code != TPM2_RC_SUCCESS)
		return (0);
	p = TPM2_HDR_LEN + 4;			/* parameterSize */
	if (p + 2 > rsplen)
		return (EIO);
	dlen = rd_u16(rsp + p);			/* TPM2B_MAX_NV_BUFFER size */
	p += 2;
	if (p + dlen > rsplen)
		return (EIO);
	avail = (outlen != NULL) ? *outlen : 0;
	if (out != NULL && avail > 0) {
		size_t n = (dlen < avail) ? dlen : avail;

		memcpy(out, rsp + p, n);
		if (outlen != NULL)
			*outlen = n;
	} else if (outlen != NULL) {
		*outlen = dlen;
	}
	return (0);
}

int
tpm2_flush_context(uint32_t handle, uint32_t *rc)
{
	uint8_t cmd[32];
	uint8_t rsp[32];
	size_t cmdlen, rsplen;
	int error;

	cmdlen = tpm2_build_flush_context(cmd, sizeof(cmd), handle);
	error = tpm2_do(cmd, cmdlen, rsp, sizeof(rsp), &rsplen);
	if (error != 0)
		return (error);
	if (rc != NULL)
		*rc = tpm2_response_code(rsp, rsplen);
	return (0);
}

#endif /* _KERNEL */
