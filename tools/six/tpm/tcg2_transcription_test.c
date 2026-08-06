/* SPDX-License-Identifier: MPL-2.0 */

/*
 * Transcription audit for stand/efi/include/Protocol/Tcg2Protocol.h.
 *
 * Provides the minimal EFI base types the header relies on, includes the
 * real header, and static-asserts the GUID bytes, the packed on-wire
 * structure offsets, and the constant values against the TCG EFI Protocol
 * Specification.  A transcription slip (wrong GUID nibble, a field of the
 * wrong width, a missing #pragma pack) fails to compile.
 *
 * Build & run:
 *   clang -I../../../stand/efi/include -o tcg2_transcription_test \
 *       tcg2_transcription_test.c && ./tcg2_transcription_test
 */
#include <stdint.h>
#include <stddef.h>
#include <assert.h>
#include <stdio.h>
#include <string.h>

typedef uint8_t  UINT8;
typedef uint16_t UINT16;
typedef uint32_t UINT32;
typedef uint64_t UINT64;
typedef uint8_t  BOOLEAN;
typedef void     VOID;
typedef uint64_t EFI_PHYSICAL_ADDRESS;
typedef uint64_t UINTN;
typedef UINTN    EFI_STATUS;
#define EFIAPI

typedef struct {
	UINT32 Data1;
	UINT16 Data2;
	UINT16 Data3;
	UINT8  Data4[8];
} EFI_GUID;

#include <Protocol/Tcg2Protocol.h>

/* Compile-time checks. */
_Static_assert(EFI_TCG2_EVENT_LOG_FORMAT_TCG_1_2 == 0x00000001, "log 1.2");
_Static_assert(EFI_TCG2_EVENT_LOG_FORMAT_TCG_2 == 0x00000002, "log 2");
_Static_assert(EFI_TCG2_BOOT_HASH_ALG_SHA1 == 0x00000001, "sha1");
_Static_assert(EFI_TCG2_BOOT_HASH_ALG_SHA256 == 0x00000002, "sha256");
_Static_assert(EFI_TCG2_BOOT_HASH_ALG_SHA384 == 0x00000004, "sha384");
_Static_assert(EFI_TCG2_BOOT_HASH_ALG_SHA512 == 0x00000008, "sha512");
_Static_assert(EFI_TCG2_BOOT_HASH_ALG_SM3_256 == 0x00000010, "sm3");
_Static_assert(EFI_TCG2_EXTEND_ONLY == 0x0000000000000001ULL, "extend only");
_Static_assert(PE_COFF_IMAGE == 0x0000000000000010ULL, "pe coff");

/* EFI_TCG2_EVENT_HEADER is packed: 4 + 2 + 4 + 4 = 14 bytes, no padding. */
_Static_assert(offsetof(EFI_TCG2_EVENT_HEADER, HeaderSize) == 0, "hdr.size");
_Static_assert(offsetof(EFI_TCG2_EVENT_HEADER, HeaderVersion) == 4, "hdr.ver");
_Static_assert(offsetof(EFI_TCG2_EVENT_HEADER, PCRIndex) == 6, "hdr.pcr");
_Static_assert(offsetof(EFI_TCG2_EVENT_HEADER, EventType) == 10, "hdr.type");
_Static_assert(sizeof(EFI_TCG2_EVENT_HEADER) == 14, "hdr size");

/* EFI_TCG2_EVENT is packed: Size(4) + Header(14) + Event[1]. */
_Static_assert(offsetof(EFI_TCG2_EVENT, Size) == 0, "ev.size");
_Static_assert(offsetof(EFI_TCG2_EVENT, Header) == 4, "ev.header");
_Static_assert(offsetof(EFI_TCG2_EVENT, Event) == 18, "ev.event");

/* EFI_TCG2_VERSION is two bytes. */
_Static_assert(sizeof(EFI_TCG2_VERSION) == 2, "version size");

int
main(void)
{
	EFI_GUID g = EFI_TCG2_PROTOCOL_GUID;
	/* 607f766c-7455-42be-930b-e4d76db2720f */
	const uint8_t want4[8] = { 0x93, 0x0b, 0xe4, 0xd7,
	    0x6d, 0xb2, 0x72, 0x0f };
	int ok = 1;

	if (g.Data1 != 0x607f766cu) { printf("FAIL Data1\n"); ok = 0; }
	if (g.Data2 != 0x7455u)     { printf("FAIL Data2\n"); ok = 0; }
	if (g.Data3 != 0x42beu)     { printf("FAIL Data3\n"); ok = 0; }
	if (memcmp(g.Data4, want4, 8) != 0) { printf("FAIL Data4\n"); ok = 0; }

	if (ok)
		printf("PASS EFI_TCG2_PROTOCOL_GUID = "
		    "607f766c-7455-42be-930b-e4d76db2720f\n");
	printf(ok ? "\nTCG2 TRANSCRIPTION AUDIT PASSED\n"
	    : "\nTCG2 TRANSCRIPTION AUDIT FAILED\n");
	return (ok ? 0 : 1);
}
