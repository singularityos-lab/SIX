/** @file
  EFI TCG2 Protocol definitions.

  Transcribed from the TCG EFI Protocol Specification, Family "2.0",
  Level 00, Revision 00.13 (30 March 2016), sections 6 and 7, and the
  companion TCG PC Client Platform Firmware Profile Specification for the
  event-type constants.  Only the definitions required by the SIX
  measured-boot loader client are transcribed; the intent is a faithful
  subset, not the whole EDK2 header.

  Each GUID, structure and constant below carries the specification
  reference it was copied from so the transcription can be audited.
**/
#ifndef _EFI_TCG2_PROTOCOL_H_
#define _EFI_TCG2_PROTOCOL_H_

/*
 * TCG EFI Protocol Specification, section 6.1, Table 1.
 * EFI_TCG2_PROTOCOL_GUID = 607f766c-7455-42be-930b-e4d76db2720f
 */
#define EFI_TCG2_PROTOCOL_GUID \
  { \
    0x607f766c, 0x7455, 0x42be, {0x93, 0x0b, 0xe4, 0xd7, 0x6d, 0xb2, 0x72, 0x0f } \
  }

typedef struct _EFI_TCG2_PROTOCOL EFI_TCG2_PROTOCOL;

/*
 * TCG EFI Protocol Specification, section 5.1.
 * Simple scalar aliases used throughout the protocol.
 */
typedef UINT32 TCG_PCRINDEX;
typedef UINT32 TCG_EVENTTYPE;
typedef UINT32 EFI_TCG2_EVENT_ALGORITHM_BITMAP;
typedef UINT32 EFI_TCG2_EVENT_LOG_BITMAP;
typedef UINT32 EFI_TCG2_EVENT_LOG_FORMAT;

/*
 * TCG EFI Protocol Specification, section 6.2 (GetEventLog).
 * Supported event-log formats.
 */
#define EFI_TCG2_EVENT_LOG_FORMAT_TCG_1_2 0x00000001
#define EFI_TCG2_EVENT_LOG_FORMAT_TCG_2   0x00000002

/*
 * TCG EFI Protocol Specification, section 5.1, Table (HashAlgorithmBitmap).
 * These mirror the TPM_ALG_ID hash algorithms as single-bit flags.
 */
#define EFI_TCG2_BOOT_HASH_ALG_SHA1    0x00000001
#define EFI_TCG2_BOOT_HASH_ALG_SHA256  0x00000002
#define EFI_TCG2_BOOT_HASH_ALG_SHA384  0x00000004
#define EFI_TCG2_BOOT_HASH_ALG_SHA512  0x00000008
#define EFI_TCG2_BOOT_HASH_ALG_SM3_256 0x00000010

/*
 * TCG EFI Protocol Specification, section 6.4 (HashLogExtendEvent),
 * Table for the Flags parameter.
 */
#define EFI_TCG2_EXTEND_ONLY 0x0000000000000001ULL
#define PE_COFF_IMAGE        0x0000000000000010ULL

/*
 * TCG PC Client Platform Firmware Profile Specification, section 9.4.1,
 * Table (Event Types).  Only the handful the SIX loader records.
 */
#define EV_POST_CODE  0x00000001
#define EV_NO_ACTION  0x00000003
#define EV_SEPARATOR  0x00000004
#define EV_EVENT_TAG  0x00000006
#define EV_IPL        0x0000000D

/*
 * TCG EFI Protocol Specification, section 6.1.
 * EFI_TCG2_VERSION carries both the structure and protocol versions.
 */
typedef struct _EFI_TCG2_VERSION {
  UINT8 Major;
  UINT8 Minor;
} EFI_TCG2_VERSION;

/*
 * TCG EFI Protocol Specification, section 6.1, Table 2
 * (EFI_TCG2_BOOT_SERVICE_CAPABILITY).
 *
 * NumberOfPcrBanks and ActivePcrBanks were introduced with
 * StructureVersion 1.1; on a 1.0 implementation Size ends after
 * ManufacturerID and those trailing fields must not be read.
 */
typedef struct _EFI_TCG2_BOOT_SERVICE_CAPABILITY {
  UINT8                           Size;
  EFI_TCG2_VERSION                StructureVersion;
  EFI_TCG2_VERSION                ProtocolVersion;
  EFI_TCG2_EVENT_ALGORITHM_BITMAP HashAlgorithmBitmap;
  EFI_TCG2_EVENT_LOG_BITMAP       SupportedEventLogs;
  BOOLEAN                         TPMPresentFlag;
  UINT16                          MaxCommandSize;
  UINT16                          MaxResponseSize;
  UINT32                          ManufacturerID;
  UINT32                          NumberOfPcrBanks;
  EFI_TCG2_EVENT_ALGORITHM_BITMAP ActivePcrBanks;
} EFI_TCG2_BOOT_SERVICE_CAPABILITY;

/*
 * Current structure version reported by this transcription (1.1).
 * TCG EFI Protocol Specification, section 6.1.
 */
#define EFI_TCG2_BOOT_SERVICE_CAPABILITY_STRUCTURE_VERSION_MAJOR 1
#define EFI_TCG2_BOOT_SERVICE_CAPABILITY_STRUCTURE_VERSION_MINOR 1

/*
 * TCG EFI Protocol Specification, section 6.4, Table
 * (EFI_TCG2_EVENT_HEADER and EFI_TCG2_EVENT).  Both are byte-packed on
 * the wire.
 */
#pragma pack(1)
typedef struct _EFI_TCG2_EVENT_HEADER {
  UINT32        HeaderSize;
  UINT16        HeaderVersion;
  TCG_PCRINDEX  PCRIndex;
  TCG_EVENTTYPE EventType;
} EFI_TCG2_EVENT_HEADER;

typedef struct _EFI_TCG2_EVENT {
  UINT32                Size;
  EFI_TCG2_EVENT_HEADER Header;
  UINT8                 Event[1];
} EFI_TCG2_EVENT;
#pragma pack()

/*
 * TCG EFI Protocol Specification, section 6.4.
 * The event header version expected by HashLogExtendEvent.
 */
#define EFI_TCG2_EVENT_HEADER_VERSION 1

/*
 * TCG EFI Protocol Specification, section 6.
 * Protocol member-function prototypes.  IN/OUT annotations from the
 * specification are dropped to match the local stand/efi header style
 * (see Protocol/Ip4Config2.h).
 */
typedef
EFI_STATUS
(EFIAPI *EFI_TCG2_GET_CAPABILITY) (
  EFI_TCG2_PROTOCOL                 *This,
  EFI_TCG2_BOOT_SERVICE_CAPABILITY  *ProtocolCapability
  );

typedef
EFI_STATUS
(EFIAPI *EFI_TCG2_GET_EVENT_LOG) (
  EFI_TCG2_PROTOCOL          *This,
  EFI_TCG2_EVENT_LOG_FORMAT  EventLogFormat,
  EFI_PHYSICAL_ADDRESS       *EventLogLocation,
  EFI_PHYSICAL_ADDRESS       *EventLogLastEntry,
  BOOLEAN                    *EventLogTruncated
  );

typedef
EFI_STATUS
(EFIAPI *EFI_TCG2_HASH_LOG_EXTEND_EVENT) (
  EFI_TCG2_PROTOCOL     *This,
  UINT64                Flags,
  EFI_PHYSICAL_ADDRESS  DataToHash,
  UINT64                DataToHashLen,
  EFI_TCG2_EVENT        *EfiTcgEvent
  );

typedef
EFI_STATUS
(EFIAPI *EFI_TCG2_SUBMIT_COMMAND) (
  EFI_TCG2_PROTOCOL  *This,
  UINT32             InputParameterBlockSize,
  UINT8              *InputParameterBlock,
  UINT32             OutputParameterBlockSize,
  UINT8              *OutputParameterBlock
  );

typedef
EFI_STATUS
(EFIAPI *EFI_TCG2_GET_ACTIVE_PCR_BANKS) (
  EFI_TCG2_PROTOCOL  *This,
  UINT32             *ActivePcrBanks
  );

typedef
EFI_STATUS
(EFIAPI *EFI_TCG2_SET_ACTIVE_PCR_BANKS) (
  EFI_TCG2_PROTOCOL  *This,
  UINT32             ActivePcrBanks
  );

typedef
EFI_STATUS
(EFIAPI *EFI_TCG2_GET_RESULT_OF_SET_ACTIVE_PCR_BANKS) (
  EFI_TCG2_PROTOCOL  *This,
  UINT32             *OperationPresent,
  UINT32             *Response
  );

/*
 * TCG EFI Protocol Specification, section 6, Table 1
 * (EFI_TCG2_PROTOCOL structure).  Member order is normative.
 */
struct _EFI_TCG2_PROTOCOL {
  EFI_TCG2_GET_CAPABILITY                     GetCapability;
  EFI_TCG2_GET_EVENT_LOG                      GetEventLog;
  EFI_TCG2_HASH_LOG_EXTEND_EVENT              HashLogExtendEvent;
  EFI_TCG2_SUBMIT_COMMAND                     SubmitCommand;
  EFI_TCG2_GET_ACTIVE_PCR_BANKS               GetActivePcrBanks;
  EFI_TCG2_SET_ACTIVE_PCR_BANKS               SetActivePcrBanks;
  EFI_TCG2_GET_RESULT_OF_SET_ACTIVE_PCR_BANKS GetResultOfSetActivePcrBanks;
};

#endif /* _EFI_TCG2_PROTOCOL_H_ */
