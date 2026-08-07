/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * Copyright (c) 2026 The Sinty Project
 */

/*
 * SIX anti-rollback: an EFI-variable release-sequence floor (R9).
 *
 * The running release's sequence is six_root_anchor.sra_sequence, compiled into
 * the Secure-Boot-signed kernel.  The floor is an EFI variable that only a
 * firmware-signature-authorised writer can raise.  A signed-but-old release
 * ships its own old signed kernel, whose sra_sequence is below the floor a newer
 * release raised, so this refuses it -- the one thing pure signature
 * verification cannot do.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/endian.h>

#include <sys/efi.h>
#include <machine/efi.h>

#include <six/six_root_anchor.h>
#include <six/six_antirollback.h>

/*
 * UEFI variable attribute bits (UEFI spec 8.2).  Defined locally so this file
 * does not depend on the EDK2 firmware headers under sys/contrib/edk2, which are
 * not part of the kernel include path.
 */
#define	SIX_EFI_VAR_NON_VOLATILE			0x00000001
#define	SIX_EFI_VAR_BOOTSERVICE_ACCESS			0x00000002
#define	SIX_EFI_VAR_RUNTIME_ACCESS			0x00000004
#define	SIX_EFI_VAR_TIME_BASED_AUTHENTICATED_WRITE_ACCESS 0x00000020

/*
 * The vendor GUID and name of the floor variable.  The name is UCS-2, as the
 * EFI runtime expects (efi_char == uint16_t).  A stable, SIX-private GUID keeps
 * the variable out of the way of platform-defined ones.
 */
static efi_guid_t six_antirollback_guid = {
	0x9d7e2b14, 0x3a6c, 0x4f01,
	{ 0xb2, 0x55, 0x1e, 0x8a, 0x6c, 0x2d, 0x7f, 0x90 }
};

/* u"SixRollbackMin" as an explicit UCS-2 array, NUL-terminated. */
static efi_char six_antirollback_name[] = {
	'S', 'i', 'x', 'R', 'o', 'l', 'l', 'b', 'a', 'c', 'k', 'M', 'i', 'n', 0
};

/*
 * The authorised-write attribute set for the persisted floor.  A raise must be
 * authenticated so an attacker with runtime access cannot simply lower it.
 */
#define	SIX_ANTIROLLBACK_ATTR						\
	(SIX_EFI_VAR_NON_VOLATILE | SIX_EFI_VAR_BOOTSERVICE_ACCESS |	\
	 SIX_EFI_VAR_RUNTIME_ACCESS |					\
	 SIX_EFI_VAR_TIME_BASED_AUTHENTICATED_WRITE_ACCESS)

int
six_antirollback_read(uint64_t *minseq)
{
	uint8_t buf[sizeof(uint64_t)];
	efi_guid_t vendor;
	uint32_t attrib;
	size_t datasize;
	int error;

	if (minseq == NULL)
		return (EINVAL);

	/*
	 * No EFI runtime -> nothing to read.  efi_var_get's inline dereferences
	 * active_efi_ops, so gate on efi_rt_ok() first (it returns ENXIO when the
	 * runtime is absent), matching efidev's MOD_LOAD guard.
	 */
	if (efi_rt_ok() != 0)
		return (ENXIO);

	vendor = six_antirollback_guid;
	datasize = sizeof(buf);
	error = efi_var_get(six_antirollback_name, &vendor, &attrib, &datasize,
	    buf);
	if (error != 0)
		return (error);		/* ENOENT when never written */
	if (datasize != sizeof(buf))
		return (EINVAL);	/* malformed floor: wrong width */

	*minseq = le64dec(buf);
	return (0);
}

void
six_antirollback_enforce(uint64_t seq)
{
	uint64_t floor;
	int error;

	error = six_antirollback_read(&floor);
	switch (error) {
	case 0:
		if (seq < floor)
			panic("six: release sequence %ju is below the "
			    "anti-rollback floor %ju; refusing to boot a "
			    "signed-but-old release",
			    (uintmax_t)seq, (uintmax_t)floor);
		printf("six: anti-rollback ok, release sequence %ju >= "
		    "floor %ju\n", (uintmax_t)seq, (uintmax_t)floor);
		return;
	case ENOENT:
		/*
		 * The floor has never been written: this is a fresh system.
		 * Allow, and leave initialisation to the first successful
		 * commit (userspace raises the floor then).
		 */
		printf("six: anti-rollback floor unset; allowing release "
		    "sequence %ju (first boot)\n", (uintmax_t)seq);
		return;
	case ENXIO:
		/*
		 * No EFI runtime (a non-UEFI development kernel).  The floor
		 * cannot be enforced here; this is the declared limitation of
		 * option (a), not a silent pass.
		 */
		printf("six: no EFI runtime; anti-rollback NOT enforced for "
		    "release sequence %ju\n", (uintmax_t)seq);
		return;
	default:
		printf("six: WARNING anti-rollback floor unreadable (error "
		    "%d); allowing release sequence %ju\n", error,
		    (uintmax_t)seq);
		return;
	}
}

int
six_antirollback_raise(uint64_t seq)
{
	uint8_t buf[sizeof(uint64_t)];
	uint64_t floor;
	efi_guid_t vendor;
	enum six_antirollback_read_state state;
	int error;

	/*
	 * Only ever advance.  Read the current floor first, then let the pure,
	 * host-tested predicate six_antirollback_should_raise() decide: routing
	 * every raise through it makes the monotonic "never lower the floor"
	 * guarantee a single point of truth, and means a spurious call can never
	 * write a value below the persisted floor.
	 */
	error = six_antirollback_read(&floor);
	if (error == 0)
		state = SIX_AR_READ_OK;
	else if (error == ENOENT)
		state = SIX_AR_READ_UNSET;
	else
		state = SIX_AR_READ_ERROR;

	if (!six_antirollback_should_raise(state, floor, seq)) {
		/*
		 * Refused without writing: either the floor is already at or
		 * above seq (a monotonic no-op, report success) or it is
		 * unreadable (fail closed, propagate the error).  Neither path
		 * ever lowers the floor.
		 */
		return (state == SIX_AR_READ_ERROR ? error : 0);
	}

	if (efi_rt_ok() != 0)
		return (ENXIO);

	le64enc(buf, seq);
	vendor = six_antirollback_guid;

	/*
	 * INTEGRATION BOUNDARY: for the firmware to accept this the data must be
	 * prefixed with an EFI_VARIABLE_AUTHENTICATION_2 descriptor (a signed,
	 * monotonic-timestamped PKCS#7 payload over name+guid+attrs+value) keyed
	 * to a certificate in the platform's authorised set.  Passing the bare
	 * 8-byte value with the authenticated attribute is correct for the API
	 * but will be rejected (EFI_SECURITY_VIOLATION) until that descriptor is
	 * constructed.  The signing of that descriptor is the remaining work;
	 * the read/enforce path above needs none of it and stands on its own.
	 */
	error = efi_var_set(six_antirollback_name, &vendor,
	    SIX_ANTIROLLBACK_ATTR, sizeof(buf), buf);
	return (error);
}
