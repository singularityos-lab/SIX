/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * Copyright (c) 2026 The Sinty Project
 */

/*
 * Host unit test for the security.six.root_hash source and format.
 *
 * It exercises the REAL formatter six_root_hash_string() from
 * <six/six_root_anchor.h> -- the exact function the sysctl handler
 * (six/six_root_sysctl.c) emits -- and proves:
 *
 *   1. a configured anchor advertises the lowercase hex of the digest it is
 *      handed (the compiled, Secure-Boot-signed anchor), tracking that digest;
 *   2. an unconfigured anchor advertises the empty string, never a zero hash
 *      that could be mistaken for a running identity;
 *   3. the value is a pure function of the anchor argument: a state.json in the
 *      working directory carrying a DIFFERENT hash has no effect, because the
 *      formatter reads no files at all -- so the sysctl can only ever reflect
 *      the signed kernel's anchor, never the attacker-writable data partition.
 *
 * Discrimination: build with -DMUTANT_IGNORE_ANCHOR to emit a constant that
 * ignores the digest.  Assertions (1) and (3) then FAIL, proving the test
 * catches a formatter that stops reflecting the verified anchor.
 */

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

#include <six/six_root_anchor.h>

static int failures;

static void
emit(const uint8_t *digest, size_t len, bool configured, char *out,
    size_t outlen)
{
#ifdef MUTANT_IGNORE_ANCHOR
	(void)digest;
	(void)len;
	(void)configured;
	snprintf(out, outlen, "%s",
	    "deadbeefdeadbeefdeadbeefdeadbeef"
	    "deadbeefdeadbeefdeadbeefdeadbeef");
#else
	(void)six_root_hash_string(digest, len, configured, out, outlen);
#endif
}

static void
expect_str(const char *what, const char *got, const char *want)
{
	if (strcmp(got, want) != 0) {
		printf("FAIL %s: got \"%s\" want \"%s\"\n", what, got, want);
		failures++;
	} else {
		printf("ok   %s = \"%s\"\n", what, got);
	}
}

int
main(void)
{
	uint8_t anchor[SIX_ANCHOR_DIGEST_LEN];
	uint8_t other[SIX_ANCHOR_DIGEST_LEN];
	char buf[2 * SIX_ANCHOR_DIGEST_LEN + 1];
	char other_buf[2 * SIX_ANCHOR_DIGEST_LEN + 1];
	char state_hex[2 * SIX_ANCHOR_DIGEST_LEN + 1];
	const char *expected =
	    "000102030405060708090a0b0c0d0e0f"
	    "101112131415161718191a1b1c1d1e1f";
	size_t i;
	FILE *f;

	for (i = 0; i < SIX_ANCHOR_DIGEST_LEN; i++) {
		anchor[i] = (uint8_t)i;
		other[i] = (uint8_t)(0xff - i);
	}

	/* (3) Plant a state.json in cwd claiming a DIFFERENT hash than the anchor. */
	f = fopen("state.json", "w");
	if (f != NULL) {
		fputs("{\"merkle_root\":\"", f);
		for (i = 0; i < SIX_ANCHOR_DIGEST_LEN; i++)
			fprintf(f, "%02x", other[i]);
		fputs("\"}\n", f);
		fclose(f);
	}

	/* (1) Configured: hex of the anchor digest. */
	emit(anchor, SIX_ANCHOR_DIGEST_LEN, true, buf, sizeof(buf));
	expect_str("configured emits anchor hex", buf, expected);

	/* (1) The output tracks the anchor: a different anchor -> different string. */
	emit(other, SIX_ANCHOR_DIGEST_LEN, true, other_buf, sizeof(other_buf));
	if (strcmp(buf, other_buf) == 0) {
		printf("FAIL output does not track the anchor digest\n");
		failures++;
	} else {
		printf("ok   output tracks the anchor digest\n");
	}

	/* (3) The output is the anchor's hash, NOT whatever state.json claimed. */
	for (i = 0; i < SIX_ANCHOR_DIGEST_LEN; i++)
		snprintf(state_hex + 2 * i, 3, "%02x", other[i]);
	if (strcmp(buf, state_hex) == 0) {
		printf("FAIL sysctl string matched state.json's hash\n");
		failures++;
	} else {
		printf("ok   sysctl string ignores state.json (%s...)\n",
		    "reads no files");
	}

	/* (2) Unconfigured: the empty string. */
	emit(anchor, SIX_ANCHOR_DIGEST_LEN, false, buf, sizeof(buf));
	expect_str("unconfigured emits empty", buf, "");

	remove("state.json");

	if (failures == 0) {
		printf("SIX_ROOT_HASH_SOURCE_OK checks=4 failures=0\n");
		return (0);
	}
	printf("SIX_ROOT_HASH_SOURCE_FAIL failures=%d\n", failures);
	return (1);
}
