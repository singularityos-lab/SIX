/* SPDX-License-Identifier: MPL-2.0 */

/*
 * Host unit test for the in-kernel TPM 2.0 command marshalling.
 *
 * It compiles the real builders from sys/dev/tpm/tpm_pcr.c (with _KERNEL
 * undefined so only the pure builder half is pulled in) and checks every
 * command against a golden byte array constructed here directly from the
 * TPM 2.0 specification numbers -- never from the builder itself.  If the
 * marshalling drifts from the wire format, a byte differs and the test
 * fails.  This is the strongest check available without TPM hardware.
 *
 * Build & run:
 *   clang -I../../../sys/dev/tpm -o tpm2_marshal_test tpm2_marshal_test.c \
 *       && ./tpm2_marshal_test
 */
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>

/* Pull in the real builders (host half only). */
#include "../../../sys/dev/tpm/tpm_pcr.c"

static int failures;

static void
dump(const char *label, const uint8_t *b, size_t n)
{
	size_t i;

	fprintf(stderr, "  %s (%zu):", label, n);
	for (i = 0; i < n; i++)
		fprintf(stderr, " %02x", b[i]);
	fprintf(stderr, "\n");
}

static void
check(const char *name, const uint8_t *got, size_t gotlen,
    const uint8_t *want, size_t wantlen)
{
	if (gotlen == wantlen && memcmp(got, want, wantlen) == 0) {
		printf("PASS %s (%zu bytes)\n", name, gotlen);
		return;
	}
	printf("FAIL %s: got %zu want %zu\n", name, gotlen, wantlen);
	dump("got ", got, gotlen);
	dump("want", want, wantlen);
	failures++;
}

int
main(void)
{
	uint8_t buf[256];
	size_t n;

	/* A recognizable 32-byte digest. */
	uint8_t dg[32];
	for (int i = 0; i < 32; i++)
		dg[i] = (uint8_t)i;

	/* --- PCR_Extend, PCR 11, SHA-256 (Part 3, 22.2). Expect 65 bytes. */
	{
		uint8_t want[] = {
			0x80, 0x02,			/* TPM_ST_SESSIONS */
			0x00, 0x00, 0x00, 0x41,		/* commandSize = 65 */
			0x00, 0x00, 0x01, 0x82,		/* TPM_CC_PCR_Extend */
			0x00, 0x00, 0x00, 0x0b,		/* pcrHandle = 11 */
			0x00, 0x00, 0x00, 0x09,		/* authorizationSize */
			0x40, 0x00, 0x00, 0x09,		/* TPM_RS_PW */
			0x00, 0x00,			/* nonce size */
			0x00,				/* attributes */
			0x00, 0x00,			/* hmac size */
			0x00, 0x00, 0x00, 0x01,		/* digest count */
			0x00, 0x0b,			/* TPM_ALG_SHA256 */
			/* digest (32 bytes) appended below */
		};
		uint8_t exp[65];
		memcpy(exp, want, sizeof(want));
		memcpy(exp + sizeof(want), dg, 32);
		n = tpm2_build_pcr_extend(buf, sizeof(buf), 11,
		    TPM2_ALG_SHA256, dg, 32);
		check("PCR_Extend", buf, n, exp, sizeof(exp));
	}

	/* --- PCR_Read, PCR 11, SHA-256 (Part 3, 22.4). Expect 20 bytes. */
	{
		uint8_t want[] = {
			0x80, 0x01,			/* TPM_ST_NO_SESSIONS */
			0x00, 0x00, 0x00, 0x14,		/* commandSize = 20 */
			0x00, 0x00, 0x01, 0x7e,		/* TPM_CC_PCR_Read */
			0x00, 0x00, 0x00, 0x01,		/* selection count */
			0x00, 0x0b,			/* TPM_ALG_SHA256 */
			0x03,				/* sizeofSelect */
			0x00, 0x08, 0x00		/* bit 11 -> sel[1]=0x08 */
		};
		n = tpm2_build_pcr_read(buf, sizeof(buf), 11, TPM2_ALG_SHA256);
		check("PCR_Read", buf, n, want, sizeof(want));
	}

	/* --- StartAuthSession(policy) (Part 3, 11.1). Expect 43 bytes. */
	{
		uint8_t nonce[16];
		for (int i = 0; i < 16; i++)
			nonce[i] = (uint8_t)(0xa0 + i);
		uint8_t want[] = {
			0x80, 0x01,			/* TPM_ST_NO_SESSIONS */
			0x00, 0x00, 0x00, 0x2b,		/* commandSize = 43 */
			0x00, 0x00, 0x01, 0x76,		/* StartAuthSession */
			0x40, 0x00, 0x00, 0x07,		/* tpmKey = TPM_RH_NULL */
			0x40, 0x00, 0x00, 0x07,		/* bind = TPM_RH_NULL */
			0x00, 0x10,			/* nonceCaller size = 16 */
			0xa0, 0xa1, 0xa2, 0xa3, 0xa4, 0xa5, 0xa6, 0xa7,
			0xa8, 0xa9, 0xaa, 0xab, 0xac, 0xad, 0xae, 0xaf,
			0x00, 0x00,			/* encryptedSalt size */
			0x01,				/* TPM_SE_POLICY */
			0x00, 0x10,			/* symmetric = TPM_ALG_NULL */
			0x00, 0x0b			/* authHash = SHA256 */
		};
		n = tpm2_build_start_policy_session(buf, sizeof(buf), nonce,
		    16, TPM2_ALG_SHA256);
		check("StartAuthSession", buf, n, want, sizeof(want));
	}

	/* --- PolicyPCR, PCRs {7,8,9,11} (Part 3, 23.7). Expect 26 bytes. */
	{
		uint32_t pcrs[] = { 7, 8, 9, 11 };
		uint8_t want[] = {
			0x80, 0x01,			/* TPM_ST_NO_SESSIONS */
			0x00, 0x00, 0x00, 0x1a,		/* commandSize = 26 */
			0x00, 0x00, 0x01, 0x7f,		/* TPM_CC_PolicyPCR */
			0x03, 0x00, 0x00, 0x01,		/* policySession handle */
			0x00, 0x00,			/* pcrDigest size = 0 */
			0x00, 0x00, 0x00, 0x01,		/* selection count */
			0x00, 0x0b,			/* SHA256 */
			0x03,				/* sizeofSelect */
			0x80, 0x0b, 0x00		/* bits 7;8,9,11 */
		};
		n = tpm2_build_policy_pcr(buf, sizeof(buf), 0x03000001,
		    TPM2_ALG_SHA256, pcrs, 4);
		check("PolicyPCR", buf, n, want, sizeof(want));
	}

	/* --- Unseal (Part 3, 12.7). Expect 27 bytes. */
	{
		uint8_t want[] = {
			0x80, 0x02,			/* TPM_ST_SESSIONS */
			0x00, 0x00, 0x00, 0x1b,		/* commandSize = 27 */
			0x00, 0x00, 0x01, 0x5e,		/* TPM_CC_Unseal */
			0x81, 0x01, 0x00, 0x01,		/* itemHandle */
			0x00, 0x00, 0x00, 0x09,		/* authorizationSize */
			0x03, 0x00, 0x00, 0x01,		/* policySession */
			0x00, 0x00,			/* nonce size */
			0x00,				/* attributes */
			0x00, 0x00			/* hmac size */
		};
		n = tpm2_build_unseal(buf, sizeof(buf), 0x81010001, 0x03000001);
		check("Unseal", buf, n, want, sizeof(want));
	}

	/* --- NV_Read (Part 3, 31.13). Expect 35 bytes. */
	{
		uint8_t want[] = {
			0x80, 0x02,			/* TPM_ST_SESSIONS */
			0x00, 0x00, 0x00, 0x23,		/* commandSize = 35 */
			0x00, 0x00, 0x01, 0x4e,		/* TPM_CC_NV_Read */
			0x40, 0x00, 0x00, 0x01,		/* authHandle = TPM_RH_OWNER */
			0x01, 0x80, 0x00, 0x01,		/* nvIndex */
			0x00, 0x00, 0x00, 0x09,		/* authorizationSize */
			0x40, 0x00, 0x00, 0x09,		/* TPM_RS_PW */
			0x00, 0x00, 0x00, 0x00, 0x00,	/* nonce/attr/hmac */
			0x00, 0x20,			/* size = 32 */
			0x00, 0x00			/* offset = 0 */
		};
		n = tpm2_build_nv_read(buf, sizeof(buf), TPM2_RH_OWNER,
		    0x01800001, 32, 0);
		check("NV_Read", buf, n, want, sizeof(want));
	}

	/* --- FlushContext (Part 3, 28.4). Expect 14 bytes. */
	{
		uint8_t want[] = {
			0x80, 0x01,			/* TPM_ST_NO_SESSIONS */
			0x00, 0x00, 0x00, 0x0e,		/* commandSize = 14 */
			0x00, 0x00, 0x01, 0x65,		/* TPM_CC_FlushContext */
			0x03, 0x00, 0x00, 0x01		/* flushHandle */
		};
		n = tpm2_build_flush_context(buf, sizeof(buf), 0x03000001);
		check("FlushContext", buf, n, want, sizeof(want));
	}

	/* --- response code accessor. */
	{
		uint8_t rsp[] = { 0x80, 0x01, 0x00, 0x00, 0x00, 0x0a,
		    0x00, 0x00, 0x00, 0x00 };
		if (tpm2_response_code(rsp, sizeof(rsp)) == TPM2_RC_SUCCESS)
			printf("PASS response_code\n");
		else {
			printf("FAIL response_code\n");
			failures++;
		}
	}

	if (failures == 0)
		printf("\nALL TPM2 MARSHALLING TESTS PASSED\n");
	else
		printf("\n%d TEST(S) FAILED\n", failures);
	return (failures == 0 ? 0 : 1);
}
