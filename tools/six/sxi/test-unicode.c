/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <stdio.h>
#include <stdlib.h>

static unsigned allocation, fail_allocation;

static void *
sxi_test_malloc(size_t size)
{

	if (++allocation == fail_allocation)
		return (NULL);
	return (malloc(size));
}

#define malloc sxi_test_malloc
#include "sxi-v1.c"
#undef malloc

static int
sxi_test_result(bool accepted, enum sxi_v1_failure failure)
{

	if (accepted)
		return (1);
	switch (failure) {
	case SXI_V1_FAIL_TEXT_NFC:
		return (0);
	case SXI_V1_FAIL_RESOURCE_LIMIT:
		return (-1);
	case SXI_V1_FAIL_UTF8:
		return (-2);
	default:
		return (-3);
	}
}

int
main(void)
{
	struct sxi_parser parser;
	struct sxi_span span;
	uint8_t header[8], *wire;
	uint32_t length;
	unsigned index;
	int text, scan;
	bool accepted;
	size_t got;

	for (;;) {
		got = fread(header, 1, sizeof(header), stdin);
		if (got == 0)
			return (ferror(stdin) ? 1 : 0);
		if (got != sizeof(header))
			return (2);
		length = fail_allocation = 0;
		for (index = 0; index < 4; index++) {
			length |= (uint32_t)header[index] << (index * 8);
			fail_allocation |= (unsigned)header[index + 4] << (index * 8);
		}
		if (length > SXI_V1_DECODED_STRINGS_MAX + 1)
			return (3);
		wire = malloc((size_t)length + 5);
		if (wire == NULL)
			return (4);
		wire[0] = 0x7a;
		for (index = 0; index < 4; index++)
			wire[index + 1] = (uint8_t)(length >> ((3 - index) * 8));
		/* Both readers require shortest CBOR argument encodings. */
		if (length < 24) {
			wire[4] = (uint8_t)(0x60 | length);
			index = 4;
		} else if (length <= UINT8_MAX) {
			wire[3] = 0x78;
			wire[4] = (uint8_t)length;
			index = 3;
		} else if (length <= UINT16_MAX) {
			wire[2] = 0x79;
			wire[3] = (uint8_t)(length >> 8);
			wire[4] = (uint8_t)length;
			index = 2;
		} else
			index = 0;
		if (fread(wire + 5, 1, length, stdin) != length) {
			free(wire);
			return (5);
		}
		memset(&parser, 0, sizeof(parser));
		parser.data = wire + index;
		parser.length = length + 5 - index;
		allocation = 0;
		accepted = sxi_text(&parser, &span);
		text = sxi_test_result(accepted, parser.failure);
		memset(&parser, 0, sizeof(parser));
		parser.data = wire + index;
		parser.length = length + 5 - index;
		allocation = 0;
		accepted = sxi_scan_item(&parser, 1, UINT8_MAX, 0) == SXI_SCAN_OK;
		scan = sxi_test_result(accepted, parser.failure);
		free(wire);
		if (printf("%d %d\n", text, scan) < 0)
			return (6);
	}
}
