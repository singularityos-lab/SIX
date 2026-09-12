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
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR BE
 * LIABLE FOR ANY DAMAGES WHATSOEVER ARISING OUT OF THE USE OF THIS
 * SOFTWARE.
 */

/*
 * EFI_TCG2_PROTOCOL client for the SIX loader.
 *
 * Runs pre-ExitBootServices, where EFI_TCG2_PROTOCOL is available, and is
 * the only place PCRs 8-10 can be extended from the values the loader
 * holds.  When no TPM is present the protocol is either absent or reports
 * TPMPresentFlag == FALSE; every entry point degrades gracefully in that
 * case so an unequipped machine still boots (it just is not measured).
 *
 * Extends are driven through libsecureboot's ve_pcr_extend(): this file
 * registers efi_tcg2_pcr_hook() as the hardware hook, so the software PCR
 * bank kept by vepcr.c and the real TPM stay in lock-step, and registers
 * six_evlog_export() as the finalizer so the event log is published just
 * before the kernel is executed.
 */

#include <stand.h>
#include <stddef.h>
#include <bootstrap.h>
#include <sys/six_evlog.h>

#include <efi.h>
#include <efilib.h>
#include <efiprot.h>
#include <Protocol/Tcg2Protocol.h>

/*
 * Declared by lib/libsecureboot/vepcr.c and stand/common/six_evlog.c.
 * Declared locally to avoid coupling the EFI library to the libsecureboot
 * and loader private headers.
 */
extern void	ve_pcr_hwextend_set(int (*)(int, const unsigned char *,
		    size_t, const unsigned char *, size_t, const char *));
extern void	ve_pcr_finalize_set(void (*)(void));
extern void	six_evlog_record(uint32_t, uint32_t, const unsigned char *,
		    size_t, const char *);
extern void	six_evlog_set_initial(const unsigned char
		    [SIX_EVLOG_INITIAL_COUNT][SIX_EVLOG_DIGEST_LEN]);
extern void	six_evlog_export(void);

int	efi_tcg2_init(void);
int	efi_tcg2_present(void);
int	efi_tcg2_hash_log_extend(uint32_t pcr, const void *data,
	    uint64_t datalen, uint32_t evtype, const char *desc);
int	efi_tcg2_pcr_hook(int pcr, const unsigned char *data, size_t dlen,
    const unsigned char *digest, size_t digestlen, const char *desc);

static EFI_GUID			tcg2_guid = EFI_TCG2_PROTOCOL_GUID;
static EFI_TCG2_PROTOCOL	*tcg2 = NULL;
static int			tcg2_present = 0;
static int			tcg2_probed = 0;

#define	TPM2_ST_NO_SESSIONS	0x8001u
#define	TPM2_ALG_SHA256		0x000bu
#define	TPM2_CC_PCR_READ	0x0000017eu
#define	TPM2_RC_SUCCESS		0u

static uint16_t
tcg2_be16(const uint8_t *p)
{

	return ((uint16_t)(((uint16_t)p[0] << 8) | p[1]));
}

static uint32_t
tcg2_be32(const uint8_t *p)
{

	return (((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) |
	    ((uint32_t)p[2] << 8) | p[3]);
}

static void
tcg2_put_be16(uint8_t *p, uint16_t value)
{

	p[0] = (uint8_t)(value >> 8);
	p[1] = (uint8_t)value;
}

static void
tcg2_put_be32(uint8_t *p, uint32_t value)
{

	p[0] = (uint8_t)(value >> 24);
	p[1] = (uint8_t)(value >> 16);
	p[2] = (uint8_t)(value >> 8);
	p[3] = (uint8_t)value;
}

/* Read one SHA-256 PCR through EFI_TCG2_PROTOCOL SubmitCommand. */
static int
efi_tcg2_pcr_read(uint32_t pcr, unsigned char digest[SIX_EVLOG_DIGEST_LEN])
{
	uint8_t command[20], response[128];
	uint32_t response_size;
	EFI_STATUS status;
	size_t offset;

	if (pcr >= 24 || tcg2 == NULL)
		return (-1);
	memset(command, 0, sizeof(command));
	memset(response, 0, sizeof(response));
	tcg2_put_be16(command, TPM2_ST_NO_SESSIONS);
	tcg2_put_be32(command + 2, sizeof(command));
	tcg2_put_be32(command + 6, TPM2_CC_PCR_READ);
	tcg2_put_be32(command + 10, 1);
	tcg2_put_be16(command + 14, TPM2_ALG_SHA256);
	command[16] = 3;
	command[17 + (pcr >> 3)] = (uint8_t)(1u << (pcr & 7));

	status = tcg2->SubmitCommand(tcg2, sizeof(command), command,
	    sizeof(response), response);
	if (EFI_ERROR(status) || tcg2_be16(response) != TPM2_ST_NO_SESSIONS ||
	    tcg2_be32(response + 6) != TPM2_RC_SUCCESS)
		return (-1);
	response_size = tcg2_be32(response + 2);
	if (response_size > sizeof(response) || response_size < 30)
		return (-1);
	offset = 10;
	if (offset + 8 > response_size)
		return (-1);
	offset += 4;	/* pcrUpdateCounter */
	if (tcg2_be32(response + offset) != 1)
		return (-1);
	offset += 4;
	if (offset + 3 > response_size ||
	    tcg2_be16(response + offset) != TPM2_ALG_SHA256)
		return (-1);
	offset += 2;
	if (response[offset] != 3 || offset + 4 > response_size)
		return (-1);
	offset++;
	if (response[offset + (pcr >> 3)] !=
	    (uint8_t)(1u << (pcr & 7)))
		return (-1);
	offset += 3;
	if (offset + 6 > response_size || tcg2_be32(response + offset) != 1)
		return (-1);
	offset += 4;
	if (tcg2_be16(response + offset) != SIX_EVLOG_DIGEST_LEN)
		return (-1);
	offset += 2;
	if (offset + SIX_EVLOG_DIGEST_LEN != response_size)
		return (-1);
	memcpy(digest, response + offset, SIX_EVLOG_DIGEST_LEN);
	return (0);
}

/*
 * Query the protocol capability and decide whether a TPM is actually
 * present.  A located protocol with TPMPresentFlag == FALSE means the
 * firmware exposes the interface but no device answers; that is the
 * "graceful absent" path.
 */
static int
efi_tcg2_capability(void)
{
	EFI_TCG2_BOOT_SERVICE_CAPABILITY cap;
	EFI_STATUS status;

	memset(&cap, 0, sizeof(cap));
	cap.Size = sizeof(cap);
	status = tcg2->GetCapability(tcg2, &cap);
	if (EFI_ERROR(status))
		return (0);
	if (!cap.TPMPresentFlag)
		return (0);
	/*
	 * We only extend the SHA-256 bank; require it to be active.
	 * On a 1.0 capability structure ActivePcrBanks is not present, in
	 * which case fall back to the advertised HashAlgorithmBitmap.
	 */
	if (cap.StructureVersion.Major >= 1 && cap.StructureVersion.Minor >= 1) {
		if ((cap.ActivePcrBanks & EFI_TCG2_BOOT_HASH_ALG_SHA256) == 0)
			return (0);
	} else if ((cap.HashAlgorithmBitmap &
	    EFI_TCG2_BOOT_HASH_ALG_SHA256) == 0)
		return (0);
	return (1);
}

/*
 * Locate the protocol, confirm a TPM is present, and register the
 * libsecureboot hooks.  Idempotent.  Returns 1 if measured boot is armed,
 * 0 otherwise.
 */
int
efi_tcg2_init(void)
{
	unsigned char initial[SIX_EVLOG_INITIAL_COUNT][SIX_EVLOG_DIGEST_LEN];
	EFI_STATUS status;
	uint32_t pcr;

	if (tcg2_probed)
		return (tcg2_present);
	tcg2_probed = 1;

	status = BS->LocateProtocol(&tcg2_guid, NULL, (void **)&tcg2);
	if (EFI_ERROR(status) || tcg2 == NULL) {
		tcg2 = NULL;
		tcg2_present = 0;
		printf("TCG2: no EFI_TCG2_PROTOCOL; measured boot disabled\n");
		return (0);
	}
	if (!efi_tcg2_capability()) {
		tcg2_present = 0;
		printf("TCG2: protocol present but no usable TPM; "
		    "measured boot disabled\n");
		return (0);
	}
	tcg2_present = 1;
	for (pcr = 8; pcr <= 10; pcr++) {
		if (efi_tcg2_pcr_read(pcr, initial[pcr - 8]) != 0) {
			tcg2_present = 0;
			printf("TCG2: cannot read initial PCR %u; "
			    "measured boot disabled\n", pcr);
			return (0);
		}
	}
	six_evlog_set_initial(initial);

	/*
	 * Arm the libsecureboot measured-boot path: every ve_pcr_extend()
	 * now also extends the real TPM through efi_tcg2_pcr_hook(), and the
	 * event log is published when the loader finalizes.
	 */
	ve_pcr_hwextend_set(efi_tcg2_pcr_hook);
	ve_pcr_finalize_set(six_evlog_export);
	printf("TCG2: TPM present; PCR 8-10 measured boot armed\n");
	return (1);
}

int
efi_tcg2_present(void)
{

	return (tcg2_present);
}

/*
 * Extend a PCR and log the event.  HashLogExtendEvent hashes DataToHash
 * itself (per active bank) and extends the PCR with the resulting digest,
 * i.e. PCR := H(PCR || H(data)); this is exactly the construction the
 * loader-side prediction in vepcr.c mirrors.
 */
int
efi_tcg2_hash_log_extend(uint32_t pcr, const void *data, uint64_t datalen,
    uint32_t evtype, const char *desc)
{
	/*
	 * Backing store for a variable-length EFI_TCG2_EVENT.  The Event[]
	 * payload is the human-readable description; cap it so the whole
	 * thing fits without a heap allocation.
	 */
	union {
		EFI_TCG2_EVENT	ev;
		uint8_t		raw[sizeof(EFI_TCG2_EVENT) + 64];
	} evbuf;
	EFI_TCG2_EVENT *ev;
	EFI_STATUS status;
	size_t desclen;

	if (!tcg2_present || tcg2 == NULL)
		return (0);		/* no TPM: silently skip */

	desclen = 0;
	if (desc != NULL) {
		desclen = strlen(desc) + 1;
		if (desclen > 64)
			desclen = 64;
	}

	ev = &evbuf.ev;
	memset(&evbuf, 0, sizeof(evbuf));
	ev->Header.HeaderSize = sizeof(EFI_TCG2_EVENT_HEADER);
	ev->Header.HeaderVersion = EFI_TCG2_EVENT_HEADER_VERSION;
	ev->Header.PCRIndex = pcr;
	ev->Header.EventType = evtype;
	if (desclen > 0)
		memcpy(ev->Event, desc, desclen);
	/*
	 * EFI_TCG2_EVENT.Size is the whole structure including the Event[]
	 * payload: the 4-byte Size field, the header, and the description.
	 */
	ev->Size = (UINT32)(offsetof(EFI_TCG2_EVENT, Event) + desclen);

	status = tcg2->HashLogExtendEvent(tcg2, 0,
	    (EFI_PHYSICAL_ADDRESS)(uintptr_t)data, datalen, ev);
	if (EFI_ERROR(status)) {
		printf("TCG2: HashLogExtendEvent(PCR %u) failed: %lu\n",
		    pcr, (unsigned long)status);
		return (-1);
	}
	return (0);
}

/*
 * libsecureboot hardware hook.  Called from ve_pcr_extend() after the
 * software bank has been updated with H(PCR || H(data)); record the event
 * for the log and extend the real TPM with the same data.
 */
int
efi_tcg2_pcr_hook(int pcr, const unsigned char *data, size_t dlen,
    const unsigned char *digest, size_t digestlen, const char *desc)
{
	int error;

	if (pcr < 0)
		return (-1);
	/*
	 * Keep the same digest the software bank and firmware extend.  The
	 * kernel replays these entries and compares PCR 8-10 with the TPM.
	 */
	error = efi_tcg2_hash_log_extend((uint32_t)pcr, data,
	    (uint64_t)dlen, EV_IPL, desc);
	if (error == 0)
		six_evlog_record((uint32_t)pcr, EV_IPL, digest, digestlen,
		    desc);
	return (error);
}
