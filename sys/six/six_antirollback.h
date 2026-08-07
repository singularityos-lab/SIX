/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * Copyright (c) 2026 The Sinty Project
 */

#ifndef _SIX_ANTIROLLBACK_H_
#define	_SIX_ANTIROLLBACK_H_

/*
 * Anti-rollback that survives a disk rewrite (R9).
 *
 * The floor cannot live on disk: an attacker with disk access rewinds it along
 * with everything else.  It lives in an EFI variable, which only a firmware-
 * signature-authorised writer can change, read here through the kernel's EFI
 * runtime bindings (efi_var_get/efi_var_set, sys/dev/efidev/efidev.c:122,187).
 *
 * The value compared against the floor is the running release's sequence, taken
 * from the compiled-in, Secure-Boot-signed anchor (six_root_anchor.sra_sequence)
 * -- never from userspace or the on-disk footer, both attacker-writable.  That
 * is what makes the property hold: restoring an old but validly-signed release
 * restores its old signed kernel, whose old sra_sequence is below the floor a
 * newer release raised, so the old release is refused however good its
 * signatures are.
 */

#ifndef _KERNEL
/* Host unit test: the types the pure predicate below uses. */
#include <stdint.h>
#include <stdbool.h>
#endif

/*
 * The result of reading the persisted floor, classified for the pure decision
 * below so it needs no errno.  six_antirollback_raise() maps efi_var_get's errno
 * onto these (0 -> OK, ENOENT -> UNSET, anything else -> ERROR).
 */
enum six_antirollback_read_state {
	SIX_AR_READ_OK = 0,	/* floor is known */
	SIX_AR_READ_UNSET = 1,	/* never written: a fresh system */
	SIX_AR_READ_ERROR = 2,	/* unreadable: must fail closed */
};

/*
 * The monotonic raise decision, factored out as a pure predicate so the "never
 * lower the floor" guarantee is a single point of truth a host unit test can
 * prove without an EFI runtime (tools/six/atom-loops/six_antirollback_test.c).
 * It authorises a write ONLY to strictly advance a known floor, or to establish
 * the first floor on a fresh system; it refuses when the floor is already at or
 * above seq (a no-op) and when the floor is unreadable (fail closed).  It can
 * therefore never authorise writing a value below an existing floor.
 */
static __inline bool
six_antirollback_should_raise(enum six_antirollback_read_state state,
    uint64_t floor, uint64_t seq)
{
	switch (state) {
	case SIX_AR_READ_OK:
		return (seq > floor);
	case SIX_AR_READ_UNSET:
		return (true);
	default:
		return (false);
	}
}

#ifdef _KERNEL

#include <sys/types.h>

/*
 * Read the persisted anti-rollback floor.  Returns 0 and stores the floor in
 * *minseq on success; ENOENT when the variable has never been written (a fresh
 * system, floor 0); ENXIO when no EFI runtime is available; or another errno.
 */
int	six_antirollback_read(uint64_t *minseq);

/*
 * Enforce the floor against the running release sequence.  If the sequence is
 * below the persisted floor, the running image is a signed-but-old release and
 * this panics (fail closed, mirroring the root-mount admission control).  A
 * missing variable or absent EFI runtime is logged and allowed, so first boot
 * and non-UEFI development kernels are not bricked.  Wired from vfs_mountroot
 * once the root anchor has been verified.
 */
void	six_antirollback_enforce(uint64_t seq);

/*
 * Raise the floor to seq (no-op if the floor is already >= seq).  This is the
 * primitive Atom invokes ONLY after a release is confirmed good (commit), never
 * during a trial, or a bad release that boots once would block rollback to the
 * previous good release.  Returns 0 on success or an errno.
 *
 * NOTE: a tamper-resistant floor requires the firmware to accept the write,
 * which means an EFI_VARIABLE_TIME_BASED_AUTHENTICATED_WRITE_ACCESS payload
 * signed by a key in the platform's authorised set.  Constructing that signed
 * descriptor is the integration boundary; see six_antirollback.c.
 */
int	six_antirollback_raise(uint64_t seq);

#endif	/* _KERNEL */

#endif	/* _SIX_ANTIROLLBACK_H_ */
