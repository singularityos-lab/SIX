/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * Copyright (c) 2026 The Sinty Project
 */

/*
 * Host unit test for the SIX anti-rollback floor's monotonic setter decision.
 *
 * It exercises the REAL predicate six_antirollback_should_raise() from
 * <six/six_antirollback.h> -- the single point of truth the kernel setter
 * six_antirollback_raise() routes every write through -- and proves it NEVER
 * authorises a write that would lower the floor.  Built as ordinary host C (no
 * _KERNEL, no EFI runtime), so the guarantee is provable without a boot.
 *
 * Discrimination: build with -DMUTANT_ALLOW_LOWER to replace the decision with
 * one that always writes.  The same assertions then FAIL, proving the test
 * actually catches a floor-lowering regression rather than passing vacuously.
 */

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>

#include <six/six_antirollback.h>

#ifdef MUTANT_ALLOW_LOWER
#define	DECIDE(st, floor, seq)	(true)
#else
#define	DECIDE(st, floor, seq)	six_antirollback_should_raise((st), (floor), (seq))
#endif

static int failures;

static void
expect(const char *what, bool got, bool want)
{
	if (got != want) {
		printf("FAIL %s: got %d want %d\n", what, (int)got, (int)want);
		failures++;
	} else {
		printf("ok   %s = %d\n", what, (int)got);
	}
}

int
main(void)
{
	/* A known floor is in place (SIX_AR_READ_OK). */
	expect("lower is refused (seq<floor)",
	    DECIDE(SIX_AR_READ_OK, 10, 5), false);
	expect("equal is a no-op (seq==floor)",
	    DECIDE(SIX_AR_READ_OK, 10, 10), false);
	expect("advance is allowed (seq>floor)",
	    DECIDE(SIX_AR_READ_OK, 10, 11), true);
	expect("max floor blocks the value just below it",
	    DECIDE(SIX_AR_READ_OK, UINT64_MAX, UINT64_MAX - 1), false);

	/* Fresh system: no floor yet -> establish it. */
	expect("unset floor is establishable",
	    DECIDE(SIX_AR_READ_UNSET, 0, 5), true);

	/* Floor unreadable: fail closed, never write. */
	expect("unreadable floor refuses (fail closed)",
	    DECIDE(SIX_AR_READ_ERROR, 0, 1000000), false);

	if (failures == 0) {
		printf("SIX_ANTIROLLBACK_MONOTONE_OK checks=6 failures=0\n");
		return (0);
	}
	printf("SIX_ANTIROLLBACK_MONOTONE_FAIL failures=%d\n", failures);
	return (1);
}
