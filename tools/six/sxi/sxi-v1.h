/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _SIX_SXI_V1_H_
#define _SIX_SXI_V1_H_

#include <stddef.h>
#include <stdint.h>

#define	SXI_V1_APPLICATION_ID_MAX	255
#define	SXI_V1_DIGEST_SIZE		32
#define	SXI_V1_INVENTORY_MAX		4096
#define	SXI_V1_MANIFEST_MAX		262144
#define	SXI_V1_PATH_MAX			1024

struct sxi_v1_untrusted_inventory_entry {
	char		 path[SXI_V1_PATH_MAX + 1];
	uint16_t	 path_length;
	uint8_t		 kind;
	uint16_t	 mode;
	uint64_t	 size;
	uint8_t		 digest[SXI_V1_DIGEST_SIZE];
};

struct sxi_v1_untrusted_manifest {
	char		 application_id[SXI_V1_APPLICATION_ID_MAX + 1];
	uint64_t	 release_sequence;
	uint32_t	 entry_point_count;
	uint32_t	 inventory_count;
	uint8_t		 publisher_identity[SXI_V1_DIGEST_SIZE];
	uint8_t		 application_identity[SXI_V1_DIGEST_SIZE];
	uint8_t		 payload_digest[SXI_V1_DIGEST_SIZE];
	uint8_t		 release_id[SXI_V1_DIGEST_SIZE];
	struct sxi_v1_untrusted_inventory_entry *inventory;
};

enum sxi_v1_failure {
	SXI_V1_OK = 0,
	SXI_V1_FAIL_RESOURCE_LIMIT,
	SXI_V1_FAIL_CBOR_TYPE,
	SXI_V1_FAIL_CBOR_TAG,
	SXI_V1_FAIL_CBOR_INDEFINITE,
	SXI_V1_FAIL_CBOR_SHORTEST,
	SXI_V1_FAIL_CBOR_DUPLICATE_KEY,
	SXI_V1_FAIL_CBOR_ORDER,
	SXI_V1_FAIL_CBOR_TRAILING,
	SXI_V1_FAIL_UTF8,
	SXI_V1_FAIL_TEXT_NFC,
	SXI_V1_FAIL_REQUIRED_FIELD,
	SXI_V1_FAIL_UNKNOWN_FIELD,
	SXI_V1_FAIL_STRING_SIZE,
	SXI_V1_FAIL_APPLICATION_ID,
	SXI_V1_FAIL_INTEGER_RANGE,
	SXI_V1_FAIL_DIGEST_SIZE,
	SXI_V1_FAIL_PATH,
	SXI_V1_FAIL_NAME,
	SXI_V1_FAIL_ENTRY_ARCHITECTURE,
	SXI_V1_FAIL_ENTRY_ORDER,
	SXI_V1_FAIL_ENTRY_ABI,
	SXI_V1_FAIL_ENTRY_KIND,
	SXI_V1_FAIL_INVENTORY_ORDER,
	SXI_V1_FAIL_DUPLICATE_PATH,
	SXI_V1_FAIL_INVENTORY_KIND,
	SXI_V1_FAIL_INVENTORY_MODE,
	SXI_V1_FAIL_INVENTORY_SIZE,
	SXI_V1_FAIL_INVENTORY_DIGEST,
	SXI_V1_FAIL_INVENTORY_PARENT,
	SXI_V1_FAIL_CONTROL_SUBTREE,
	SXI_V1_FAIL_CASE_COLLISION,
	SXI_V1_FAIL_PAYLOAD_DIGEST,
	SXI_V1_FAIL_STATE_POLICY,
	SXI_V1_FAIL_HEALTH_POLICY,
	SXI_V1_FAIL_EXTENSION_ID,
	SXI_V1_FAIL_EXTENSION_RECORD,
	SXI_V1_FAIL_CRITICAL_EXTENSION,
	SXI_V1_FAIL_INTERNAL,
};

int	sxi_v1_decode(const uint8_t *, size_t,
	    struct sxi_v1_untrusted_manifest *, enum sxi_v1_failure *);
void	sxi_v1_manifest_free(struct sxi_v1_untrusted_manifest *);
const char *sxi_v1_failure_name(enum sxi_v1_failure);

#endif
