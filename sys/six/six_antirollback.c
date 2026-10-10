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
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/six_abi.h>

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
#define	SIX_EFI_TIME_SIZE		16
#define	SIX_EFI_CERT_HEADER_SIZE	24
#define	SIX_EFI_CERT_REVISION_2_0	0x0200
#define	SIX_EFI_CERT_TYPE_GUID		0x0ef1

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

static struct mtx six_antirollback_lock;
MTX_SYSINIT(six_antirollback_lock, &six_antirollback_lock,
    "six antirollback", MTX_DEF);

static const uint8_t six_efi_pkcs7_guid[16] = {
	0x9d, 0xd2, 0xaf, 0x4a, 0xdf, 0x68, 0xee, 0x49,
	0x8a, 0xa9, 0x34, 0x7d, 0x37, 0x56, 0x65, 0xa7
};

static int
six_antirollback_auth_valid(const uint8_t *data, size_t size, uint64_t seq)
{
	uint32_t cert_size;
	uint16_t year;

	if (data == NULL || size < SIX_EFI_TIME_SIZE +
	    SIX_EFI_CERT_HEADER_SIZE + sizeof(uint64_t) ||
	    size > SIX_ANTIROLLBACK_AUTH_SIZE_MAX)
		return (EINVAL);
	year = le16dec(data);
	if (year < 1900 || year > 9999 || data[2] < 1 || data[2] > 12 ||
	    data[3] < 1 || data[3] > 31 || data[4] > 23 || data[5] > 59 ||
	    data[6] > 59 || data[7] != 0 || le32dec(data + 8) != 0 ||
	    le16dec(data + 12) != 0 || data[14] != 0 || data[15] != 0)
		return (EINVAL);
	cert_size = le32dec(data + SIX_EFI_TIME_SIZE);
	if (cert_size <= SIX_EFI_CERT_HEADER_SIZE ||
	    cert_size > size - SIX_EFI_TIME_SIZE - sizeof(uint64_t) ||
	    size != SIX_EFI_TIME_SIZE + cert_size + sizeof(uint64_t) ||
	    le16dec(data + SIX_EFI_TIME_SIZE + 4) !=
	    SIX_EFI_CERT_REVISION_2_0 ||
	    le16dec(data + SIX_EFI_TIME_SIZE + 6) !=
	    SIX_EFI_CERT_TYPE_GUID ||
	    memcmp(data + SIX_EFI_TIME_SIZE + 8, six_efi_pkcs7_guid,
	    sizeof(six_efi_pkcs7_guid)) != 0 ||
	    le64dec(data + size - sizeof(uint64_t)) != seq)
		return (EINVAL);
	return (0);
}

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
	if (attrib != SIX_ANTIROLLBACK_ATTR)
		return (EAUTH);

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
	default:
		panic("six: anti-rollback floor unavailable (error %d) for "
		    "release sequence %ju", error, (uintmax_t)seq);
	}
}

int
six_antirollback_raise(uint64_t seq, const void *authentication,
    size_t authentication_size)
{
	uint64_t floor;
	efi_guid_t vendor;
	enum six_antirollback_read_state state;
	int error;

	if (!six_root_anchor_configured() || seq == 0 ||
	    seq != six_root_anchor.sra_sequence)
		return (ENOTCAPABLE);

	/*
	 * Only ever advance.  Read the current floor first, then let the pure,
	 * host-tested predicate six_antirollback_should_raise() decide: routing
	 * every raise through it makes the monotonic "never lower the floor"
	 * guarantee a single point of truth, and means a spurious call can never
	 * write a value below the persisted floor.
	 */
	mtx_lock(&six_antirollback_lock);
	floor = 0;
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
		error = state == SIX_AR_READ_ERROR ? error : 0;
		goto out;
	}

	error = six_antirollback_auth_valid(authentication, authentication_size,
	    seq);
	if (error != 0)
		goto out;
	vendor = six_antirollback_guid;
	error = efi_var_set(six_antirollback_name, &vendor,
	    SIX_ANTIROLLBACK_ATTR, authentication_size,
	    __DECONST(void *, authentication));
	if (error == 0) {
		error = six_antirollback_read(&floor);
		if (error == 0 && floor < seq)
			error = EIO;
	}
out:
	mtx_unlock(&six_antirollback_lock);
	return (error);
}
