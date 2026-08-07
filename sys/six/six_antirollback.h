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
