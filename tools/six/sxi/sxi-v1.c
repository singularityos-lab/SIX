/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <sys/types.h>

#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>

#include <openssl/evp.h>

#include "sxi-v1.h"

#define	SXI_V1_DEPTH_MAX		8
#define	SXI_V1_ENTRY_POINTS_MAX		16
#define	SXI_V1_RESOURCES_MAX		256
#define	SXI_V1_ICONS_MAX		64
#define	SXI_V1_GRANTS_MAX		128
#define	SXI_V1_PORTALS_MAX		64
#define	SXI_V1_EXTENSIONS_MAX		32
#define	SXI_V1_EXTENSION_BYTES_MAX	4096
#define	SXI_V1_DECODED_STRINGS_MAX	1048576
#define	SXI_V1_PATH_MAX			1024
#define	SXI_V1_PATH_COMPONENT_MAX	255

static const uint8_t empty_sha256[SXI_V1_DIGEST_SIZE] = {
	0xe3, 0xb0, 0xc4, 0x42, 0x98, 0xfc, 0x1c, 0x14,
	0x9a, 0xfb, 0xf4, 0xc8, 0x99, 0x6f, 0xb9, 0x24,
	0x27, 0xae, 0x41, 0xe4, 0x64, 0x9b, 0x93, 0x4c,
	0xa4, 0x95, 0x99, 0x1b, 0x78, 0x52, 0xb8, 0x55,
};

static const uint8_t payload_domain[] = "SIX-SXI-PAYLOAD-v1\0";
static const uint8_t publisher_domain[] = "SIX-SXI-PUBLISHER-v1\0";
static const uint8_t application_domain[] = "SIX-SXI-APP-v1\0";
static const uint8_t release_domain[] = "SIX-SXI-RELEASE-v1\0";

struct sxi_span {
	const uint8_t	*data;
	size_t		 length;
};

struct sxi_unicode_decomposition {
	uint32_t point;
	uint32_t offset;
	uint32_t count;
};

struct sxi_unicode_class {
	uint32_t point;
	uint8_t combining;
};

struct sxi_unicode_composition {
	uint64_t pair;
	uint32_t point;
};

#include "sxi-unicode16.h"

struct sxi_entry_point {
	uint64_t	 architecture;
	struct sxi_span image_path;
	uint64_t	 personality;
};

struct sxi_inventory_entry {
	struct sxi_span path;
	uint64_t	 kind;
	uint64_t	 mode;
	uint64_t	 size;
	uint8_t		 digest[SXI_V1_DIGEST_SIZE];
};

struct sxi_string_array {
	struct sxi_span *items;
	size_t count;
};

struct sxi_parser {
	const uint8_t		*data;
	size_t			 length;
	size_t			 offset;
	size_t			 decoded_strings;
	enum sxi_v1_failure	 failure;
};

struct sxi_map {
	uint8_t	 previous[9];
	size_t	 previous_length;
	bool	 have_previous;
};

struct sxi_manifest {
	struct sxi_span application_id;
	uint64_t release_sequence;
	uint8_t payload_digest[SXI_V1_DIGEST_SIZE];
	uint8_t root_key_id[SXI_V1_DIGEST_SIZE];
	struct sxi_entry_point entry_points[SXI_V1_ENTRY_POINTS_MAX];
	size_t entry_point_count;
	struct sxi_inventory_entry *inventory;
	size_t inventory_count;
	struct sxi_string_array resources;
	struct sxi_string_array icons;
	struct sxi_string_array grants;
	struct sxi_string_array portals;
	struct sxi_span health_path;
	bool health_enabled;
};

struct sxi_folded_path {
	struct sxi_span path;
};

static bool
sxi_fail(struct sxi_parser *parser, enum sxi_v1_failure failure)
{

	if (parser->failure == SXI_V1_OK)
		parser->failure = failure;
	return (false);
}

static bool
sxi_read_argument(struct sxi_parser *parser, uint8_t *major, uint64_t *value)
{
	uint64_t decoded;
	uint8_t additional, initial;
	size_t bytes, index;

	if (parser->offset >= parser->length)
		return (sxi_fail(parser, SXI_V1_FAIL_CBOR_TYPE));
	initial = parser->data[parser->offset++];
	*major = initial >> 5;
	additional = initial & 0x1f;
	if (additional < 24) {
		*value = additional;
		return (true);
	}
	if (additional == 31)
		return (sxi_fail(parser, SXI_V1_FAIL_CBOR_INDEFINITE));
	if (additional < 24 || additional > 27)
		return (sxi_fail(parser, SXI_V1_FAIL_CBOR_TYPE));
	bytes = (size_t)1 << (additional - 24);
	if (bytes > parser->length - parser->offset)
		return (sxi_fail(parser, SXI_V1_FAIL_CBOR_TYPE));
	decoded = 0;
	for (index = 0; index < bytes; index++)
		decoded = (decoded << 8) | parser->data[parser->offset++];
	if (!(*major == 7 && additional >= 25) &&
	    ((bytes == 1 && decoded < 24) ||
	    (bytes == 2 && decoded <= UINT8_MAX) ||
	    (bytes == 4 && decoded <= UINT16_MAX) ||
	    (bytes == 8 && decoded <= UINT32_MAX)))
		return (sxi_fail(parser, SXI_V1_FAIL_CBOR_SHORTEST));
	*value = decoded;
	return (true);
}

static bool
sxi_container(struct sxi_parser *parser, uint8_t wanted, unsigned depth,
    uint64_t *count)
{
	uint8_t major;

	if (!sxi_read_argument(parser, &major, count))
		return (false);
	if (major == 6)
		return (sxi_fail(parser, SXI_V1_FAIL_CBOR_TAG));
	if (major != wanted)
		return (sxi_fail(parser, SXI_V1_FAIL_CBOR_TYPE));
	if (depth > SXI_V1_DEPTH_MAX)
		return (sxi_fail(parser, SXI_V1_FAIL_RESOURCE_LIMIT));
	return (true);
}

static bool
sxi_uint(struct sxi_parser *parser, uint64_t *value)
{
	uint8_t major;

	if (!sxi_read_argument(parser, &major, value))
		return (false);
	if (major == 6)
		return (sxi_fail(parser, SXI_V1_FAIL_CBOR_TAG));
	if (major != 0)
		return (sxi_fail(parser, SXI_V1_FAIL_CBOR_TYPE));
	return (true);
}

static bool
sxi_boolean(struct sxi_parser *parser, bool *value)
{
	uint64_t simple;
	uint8_t major;

	if (!sxi_read_argument(parser, &major, &simple))
		return (false);
	if (major != 7 || (simple != 20 && simple != 21))
		return (sxi_fail(parser, SXI_V1_FAIL_CBOR_TYPE));
	*value = simple == 21;
	return (true);
}

static bool
sxi_string_bytes(struct sxi_parser *parser, uint8_t wanted,
    struct sxi_span *span)
{
	uint64_t length;
	uint8_t major;

	if (!sxi_read_argument(parser, &major, &length))
		return (false);
	if (major == 6)
		return (sxi_fail(parser, SXI_V1_FAIL_CBOR_TAG));
	if (major != wanted)
		return (sxi_fail(parser, SXI_V1_FAIL_CBOR_TYPE));
	if (length > SIZE_MAX || length > parser->length - parser->offset)
		return (sxi_fail(parser, SXI_V1_FAIL_CBOR_TYPE));
	if (length > SXI_V1_DECODED_STRINGS_MAX - parser->decoded_strings)
		return (sxi_fail(parser, SXI_V1_FAIL_RESOURCE_LIMIT));
	parser->decoded_strings += (size_t)length;
	span->data = parser->data + parser->offset;
	span->length = (size_t)length;
	parser->offset += span->length;
	return (true);
}

static bool
sxi_utf8(const struct sxi_span *span, bool *ascii)
{
	const uint8_t *input;
	uint8_t first;
	size_t index, remaining;

	*ascii = true;
	input = span->data;
	for (index = 0; index < span->length;) {
		first = input[index++];
		if (first < 0x80)
			continue;
		*ascii = false;
		if (first >= 0xc2 && first <= 0xdf)
			remaining = 1;
		else if (first >= 0xe0 && first <= 0xef)
			remaining = 2;
		else if (first >= 0xf0 && first <= 0xf4)
			remaining = 3;
		else
			return (false);
		if (remaining > span->length - index)
			return (false);
		if ((input[index] & 0xc0) != 0x80)
			return (false);
		if ((first == 0xe0 && input[index] < 0xa0) ||
		    (first == 0xed && input[index] >= 0xa0) ||
		    (first == 0xf0 && input[index] < 0x90) ||
		    (first == 0xf4 && input[index] >= 0x90))
			return (false);
		while (--remaining != 0) {
			index++;
			if ((input[index] & 0xc0) != 0x80)
				return (false);
		}
		index++;
	}
	return (true);
}

static uint8_t
sxi_unicode_class(uint32_t point)
{
	size_t low, high, middle;

	low = 0;
	high = sizeof(sxi_unicode_classes) / sizeof(sxi_unicode_classes[0]);
	while (low < high) {
		middle = low + (high - low) / 2;
		if (sxi_unicode_classes[middle].point < point)
			low = middle + 1;
		else
			high = middle;
	}
	if (low < sizeof(sxi_unicode_classes) / sizeof(sxi_unicode_classes[0]) &&
	    sxi_unicode_classes[low].point == point)
		return (sxi_unicode_classes[low].combining);
	return (0);
}

static const struct sxi_unicode_decomposition *
sxi_unicode_decomposition(uint32_t point)
{
	size_t low, high, middle;

	low = 0;
	high = sizeof(sxi_unicode_decompositions) /
	    sizeof(sxi_unicode_decompositions[0]);
	while (low < high) {
		middle = low + (high - low) / 2;
		if (sxi_unicode_decompositions[middle].point < point)
			low = middle + 1;
		else
			high = middle;
	}
	if (low < sizeof(sxi_unicode_decompositions) /
	    sizeof(sxi_unicode_decompositions[0]) &&
	    sxi_unicode_decompositions[low].point == point)
		return (&sxi_unicode_decompositions[low]);
	return (NULL);
}

static uint32_t
sxi_unicode_compose(uint32_t first, uint32_t second)
{
	uint64_t pair;
	size_t low, high, middle;

	if (first >= 0x1100 && first < 0x1113 &&
	    second >= 0x1161 && second < 0x1176)
		return (0xac00 + (first - 0x1100) * 588 +
		    (second - 0x1161) * 28);
	if (first >= 0xac00 && first <= 0xd7a3 &&
	    (first - 0xac00) % 28 == 0 && second > 0x11a7 && second < 0x11c3)
		return (first + second - 0x11a7);
	pair = ((uint64_t)first << 21) | second;
	low = 0;
	high = sizeof(sxi_unicode_compositions) / sizeof(sxi_unicode_compositions[0]);
	while (low < high) {
		middle = low + (high - low) / 2;
		if (sxi_unicode_compositions[middle].pair < pair)
			low = middle + 1;
		else
			high = middle;
	}
	if (low < sizeof(sxi_unicode_compositions) /
	    sizeof(sxi_unicode_compositions[0]) &&
	    sxi_unicode_compositions[low].pair == pair)
		return (sxi_unicode_compositions[low].point);
	return (0);
}

/* The caller has already checked the complete UTF-8 span. */
static uint32_t
sxi_unicode_point(const struct sxi_span *span, size_t *offset)
{
	uint32_t point;
	unsigned remaining;

	point = span->data[(*offset)++];
	if (point < 0x80)
		return (point);
	if (point < 0xe0) {
		point &= 0x1f;
		remaining = 1;
	} else if (point < 0xf0) {
		point &= 0x0f;
		remaining = 2;
	} else {
		point &= 0x07;
		remaining = 3;
	}
	while (remaining-- != 0)
		point = (point << 6) | (span->data[(*offset)++] & 0x3f);
	return (point);
}

static void
sxi_unicode_order(uint32_t *points, uint32_t *scratch, size_t count)
{
	size_t offsets[256] = { 0 };
	size_t index, position, total, size;
	uint32_t point;
	uint8_t combining;
	unsigned value;

	if (count <= 8) {
		for (index = 1; index < count; index++) {
			point = points[index];
			combining = sxi_unicode_class(point);
			for (position = index; position > 0 &&
			    sxi_unicode_class(points[position - 1]) > combining;
			    position--)
				points[position] = points[position - 1];
			points[position] = point;
		}
		return;
	}
	for (index = 0; index < count; index++)
		offsets[sxi_unicode_class(points[index])]++;
	total = 0;
	for (value = 1; value < 256; value++) {
		size = offsets[value];
		offsets[value] = total;
		total += size;
	}
	for (index = 0; index < count; index++)
		scratch[offsets[sxi_unicode_class(points[index])]++] = points[index];
	memcpy(points, scratch, count * sizeof(*points));
}

static int
sxi_unicode_nfc(const struct sxi_span *span)
{
	const struct sxi_unicode_decomposition *decomposition;
	uint32_t *points, *scratch;
	uint32_t point, composite, syllable;
	size_t offset, count, index, start, end, output, starter;
	uint8_t combining, previous;
	int result;

	if (span->length == 0)
		return (1);
	if (span->length > SXI_V1_DECODED_STRINGS_MAX)
		return (-1);
	points = malloc(span->length * 4 * sizeof(*points));
	if (points == NULL)
		return (-1);
	count = 0;
	for (offset = 0; offset < span->length;) {
		point = sxi_unicode_point(span, &offset);
		if (point >= 0xac00 && point <= 0xd7a3) {
			syllable = point - 0xac00;
			points[count++] = 0x1100 + syllable / 588;
			points[count++] = 0x1161 + (syllable % 588) / 28;
			if (syllable % 28 != 0)
				points[count++] = 0x11a7 + syllable % 28;
		} else if ((decomposition = sxi_unicode_decomposition(point)) != NULL) {
			memcpy(points + count, sxi_unicode_points + decomposition->offset,
			    decomposition->count * sizeof(*points));
			count += decomposition->count;
		} else
			points[count++] = point;
	}
	scratch = malloc(count * sizeof(*scratch));
	if (scratch == NULL) {
		free(points);
		return (-1);
	}
	for (start = 0; start < count;) {
		if (sxi_unicode_class(points[start]) == 0)
			start++;
		for (end = start; end < count && sxi_unicode_class(points[end]) != 0; end++)
			;
		if (end - start > 1)
			sxi_unicode_order(points + start, scratch + start, end - start);
		start = end;
	}
	free(scratch);
	output = 0;
	starter = SIZE_MAX;
	previous = 0;
	for (index = 0; index < count; index++) {
		point = points[index];
		combining = sxi_unicode_class(point);
		composite = starter != SIZE_MAX && (previous == 0 || previous < combining) ?
		    sxi_unicode_compose(points[starter], point) : 0;
		if (composite != 0)
			points[starter] = composite;
		else {
			if (combining == 0)
				starter = output;
			points[output++] = point;
			previous = combining;
		}
	}
	result = 1;
	offset = 0;
	for (index = 0; index < output; index++) {
		if (offset == span->length ||
		    sxi_unicode_point(span, &offset) != points[index]) {
			result = 0;
			break;
		}
	}
	if (offset != span->length)
		result = 0;
	free(points);
	return (result);
}

static bool
sxi_text(struct sxi_parser *parser, struct sxi_span *span)
{
	bool ascii;
	int nfc;

	if (!sxi_string_bytes(parser, 3, span))
		return (false);
	if (!sxi_utf8(span, &ascii))
		return (sxi_fail(parser, SXI_V1_FAIL_UTF8));
	if (!ascii) {
		nfc = sxi_unicode_nfc(span);
		if (nfc < 0)
			return (sxi_fail(parser, SXI_V1_FAIL_RESOURCE_LIMIT));
		if (nfc == 0)
			return (sxi_fail(parser, SXI_V1_FAIL_TEXT_NFC));
	}
	return (true);
}

static bool
sxi_bytes(struct sxi_parser *parser, struct sxi_span *span)
{

	return (sxi_string_bytes(parser, 2, span));
}

static int
sxi_encoded_compare(const uint8_t *left, size_t left_length,
    const uint8_t *right, size_t right_length)
{
	size_t common;
	int comparison;

	common = left_length < right_length ? left_length : right_length;
	comparison = memcmp(left, right, common);
	if (comparison != 0)
		return (comparison);
	if (left_length < right_length)
		return (-1);
	if (left_length > right_length)
		return (1);
	return (0);
}

static bool
sxi_map_key(struct sxi_parser *parser, struct sxi_map *map, uint64_t *key)
{
	const uint8_t *encoded;
	size_t encoded_length, start;
	uint8_t major;
	int comparison;

	start = parser->offset;
	if (!sxi_read_argument(parser, &major, key))
		return (false);
	if (major == 6)
		return (sxi_fail(parser, SXI_V1_FAIL_CBOR_TAG));
	if (major != 0)
		return (sxi_fail(parser, SXI_V1_FAIL_CBOR_TYPE));
	encoded = parser->data + start;
	encoded_length = parser->offset - start;
	if (map->have_previous) {
		comparison = sxi_encoded_compare(map->previous,
		    map->previous_length, encoded, encoded_length);
		if (comparison == 0)
			return (sxi_fail(parser,
			    SXI_V1_FAIL_CBOR_DUPLICATE_KEY));
		if (comparison > 0)
			return (sxi_fail(parser, SXI_V1_FAIL_CBOR_ORDER));
	}
	memcpy(map->previous, encoded, encoded_length);
	map->previous_length = encoded_length;
	map->have_previous = true;
	return (true);
}

enum sxi_scan_result {
	SXI_SCAN_OK,
	SXI_SCAN_TRUNCATED,
	SXI_SCAN_INVALID,
};

static enum sxi_scan_result
sxi_scan_fail(struct sxi_parser *parser, enum sxi_v1_failure failure)
{

	(void)sxi_fail(parser, failure);
	return (SXI_SCAN_INVALID);
}

static enum sxi_scan_result
sxi_scan_argument(struct sxi_parser *parser, uint8_t *major, uint64_t *value)
{
	uint64_t decoded;
	uint8_t additional, initial;
	size_t bytes, index;

	if (parser->offset >= parser->length)
		return (SXI_SCAN_TRUNCATED);
	initial = parser->data[parser->offset++];
	*major = initial >> 5;
	additional = initial & 0x1f;
	if (additional < 24) {
		*value = additional;
		return (SXI_SCAN_OK);
	}
	if (additional == 31)
		return (sxi_scan_fail(parser, SXI_V1_FAIL_CBOR_INDEFINITE));
	if (additional < 24 || additional > 27)
		return (sxi_scan_fail(parser, SXI_V1_FAIL_CBOR_TYPE));
	bytes = (size_t)1 << (additional - 24);
	if (bytes > parser->length - parser->offset)
		return (SXI_SCAN_TRUNCATED);
	decoded = 0;
	for (index = 0; index < bytes; index++)
		decoded = (decoded << 8) | parser->data[parser->offset++];
	if (!(*major == 7 && additional >= 25) &&
	    ((bytes == 1 && decoded < 24) ||
	    (bytes == 2 && decoded <= UINT8_MAX) ||
	    (bytes == 4 && decoded <= UINT16_MAX) ||
	    (bytes == 8 && decoded <= UINT32_MAX)))
		return (sxi_scan_fail(parser, SXI_V1_FAIL_CBOR_SHORTEST));
	*value = decoded;
	return (SXI_SCAN_OK);
}

static enum sxi_scan_result
sxi_scan_item(struct sxi_parser *parser, unsigned depth, uint8_t limited_major,
    uint64_t limit)
{
	struct sxi_map map;
	struct sxi_span span;
	enum sxi_scan_result scanned;
	uint64_t count, index, key;
	uint8_t major;
	bool ascii;
	size_t encoded_length, start;
	int comparison, nfc;

	memset(&map, 0, sizeof(map));
	scanned = sxi_scan_argument(parser, &major, &count);
	if (scanned != SXI_SCAN_OK)
		return (scanned);
	if (major == limited_major && count > limit)
		return (sxi_scan_fail(parser, SXI_V1_FAIL_RESOURCE_LIMIT));
	switch (major) {
	case 0:
		return (SXI_SCAN_OK);
	case 1:
		return (sxi_scan_fail(parser, SXI_V1_FAIL_CBOR_TYPE));
	case 2:
	case 3:
		if (count > SXI_V1_DECODED_STRINGS_MAX -
		    parser->decoded_strings)
			return (sxi_scan_fail(parser,
			    SXI_V1_FAIL_RESOURCE_LIMIT));
		parser->decoded_strings += (size_t)count;
		if (count > parser->length - parser->offset)
			return (SXI_SCAN_TRUNCATED);
		span.data = parser->data + parser->offset;
		span.length = (size_t)count;
		parser->offset += span.length;
		if (major == 2)
			return (SXI_SCAN_OK);
		if (!sxi_utf8(&span, &ascii))
			return (sxi_scan_fail(parser, SXI_V1_FAIL_UTF8));
		if (!ascii) {
			nfc = sxi_unicode_nfc(&span);
			if (nfc < 0)
				return (sxi_scan_fail(parser, SXI_V1_FAIL_RESOURCE_LIMIT));
			if (nfc == 0)
				return (sxi_scan_fail(parser, SXI_V1_FAIL_TEXT_NFC));
		}
		return (SXI_SCAN_OK);
	case 4:
		if (depth > SXI_V1_DEPTH_MAX)
			return (sxi_scan_fail(parser,
			    SXI_V1_FAIL_RESOURCE_LIMIT));
		for (index = 0; index < count; index++) {
			scanned = sxi_scan_item(parser, depth + 1, UINT8_MAX, 0);
			if (scanned != SXI_SCAN_OK)
				return (scanned);
		}
		return (SXI_SCAN_OK);
	case 5:
		if (depth > SXI_V1_DEPTH_MAX)
			return (sxi_scan_fail(parser,
			    SXI_V1_FAIL_RESOURCE_LIMIT));
		for (index = 0; index < count; index++) {
			limited_major = UINT8_MAX;
			limit = 0;
			start = parser->offset;
			scanned = sxi_scan_argument(parser, &major, &key);
			if (scanned != SXI_SCAN_OK)
				return (scanned);
			if (major == 6)
				return (sxi_scan_fail(parser,
				    SXI_V1_FAIL_CBOR_TAG));
			if (major != 0)
				return (sxi_scan_fail(parser,
				    SXI_V1_FAIL_CBOR_TYPE));
			encoded_length = parser->offset - start;
			if (map.have_previous) {
				comparison = sxi_encoded_compare(map.previous,
				    map.previous_length, parser->data + start,
				    encoded_length);
				if (comparison == 0)
					return (sxi_scan_fail(parser,
					    SXI_V1_FAIL_CBOR_DUPLICATE_KEY));
				if (comparison > 0)
					return (sxi_scan_fail(parser,
					    SXI_V1_FAIL_CBOR_ORDER));
			}
			memcpy(map.previous, parser->data + start, encoded_length);
			map.previous_length = encoded_length;
			map.have_previous = true;
			if (depth == 1) {
				switch (key) {
				case 8:
					limited_major = 4;
					limit = SXI_V1_ENTRY_POINTS_MAX;
					break;
				case 9:
					limited_major = 4;
					limit = SXI_V1_INVENTORY_MAX;
					break;
				case 10:
					limited_major = 4;
					limit = SXI_V1_RESOURCES_MAX;
					break;
				case 11:
					limited_major = 4;
					limit = SXI_V1_ICONS_MAX;
					break;
				case 12:
					limited_major = 4;
					limit = SXI_V1_GRANTS_MAX;
					break;
				case 13:
					limited_major = 4;
					limit = SXI_V1_PORTALS_MAX;
					break;
				case 16:
					limited_major = 5;
					limit = SXI_V1_EXTENSIONS_MAX;
					break;
				}
			}
			scanned = sxi_scan_item(parser, depth + 1,
			    limited_major, limit);
			if (scanned != SXI_SCAN_OK)
				return (scanned);
		}
		return (SXI_SCAN_OK);
	case 6:
		return (sxi_scan_fail(parser, SXI_V1_FAIL_CBOR_TAG));
	case 7:
		if (count == 20 || count == 21)
			return (SXI_SCAN_OK);
		return (sxi_scan_fail(parser, SXI_V1_FAIL_CBOR_TYPE));
	default:
		return (sxi_scan_fail(parser, SXI_V1_FAIL_CBOR_TYPE));
	}
}

static bool
sxi_preflight(const uint8_t *data, size_t length,
    enum sxi_v1_failure *failure)
{
	struct sxi_parser parser;
	enum sxi_scan_result scanned;

	memset(&parser, 0, sizeof(parser));
	parser.data = data;
	parser.length = length;
	scanned = sxi_scan_item(&parser, 1, UINT8_MAX, 0);
	if (scanned == SXI_SCAN_TRUNCATED) {
		*failure = SXI_V1_FAIL_CBOR_TYPE;
		return (false);
	}
	if (scanned == SXI_SCAN_INVALID) {
		*failure = parser.failure;
		return (false);
	}
	if (parser.offset != parser.length) {
		*failure = SXI_V1_FAIL_CBOR_TRAILING;
		return (false);
	}
	return (true);
}

static bool
sxi_application_id(const struct sxi_span *value)
{
	size_t index;
	uint8_t byte;

	if (value->length == 0 || value->length > SXI_V1_APPLICATION_ID_MAX)
		return (false);
	for (index = 0; index < value->length; index++) {
		byte = value->data[index];
		if ((byte >= 'a' && byte <= 'z') ||
		    (byte >= '0' && byte <= '9'))
			continue;
		if ((byte == '.' || byte == '-') && index != 0 &&
		    index + 1 != value->length)
			continue;
		return (false);
	}
	return (true);
}

static bool
sxi_name(const struct sxi_span *value)
{
	size_t index;
	uint8_t byte;

	if (value->length == 0 || value->length > 128 ||
	    value->data[0] < 'a' || value->data[0] > 'z')
		return (false);
	for (index = 1; index < value->length; index++) {
		byte = value->data[index];
		if ((byte >= 'a' && byte <= 'z') ||
		    (byte >= '0' && byte <= '9') || byte == '.' || byte == '-')
			continue;
		return (false);
	}
	return (true);
}

static bool
sxi_path(const struct sxi_span *path)
{
	size_t component_length, index;
	uint8_t byte;

	if (path->length == 0 || path->length > SXI_V1_PATH_MAX ||
	    path->data[0] == '/' || path->data[path->length - 1] == '/')
		return (false);
	component_length = 0;
	for (index = 0; index <= path->length; index++) {
		if (index == path->length || path->data[index] == '/') {
			if (component_length == 0 ||
			    component_length > SXI_V1_PATH_COMPONENT_MAX)
				return (false);
			if ((component_length == 1 &&
			    path->data[index - 1] == '.') ||
			    (component_length == 2 &&
			    path->data[index - 2] == '.' &&
			    path->data[index - 1] == '.'))
				return (false);
			if (component_length >= 5 &&
			    memcmp(path->data + index - component_length,
			    ".six-", 5) == 0)
				return (false);
			component_length = 0;
			continue;
		}
		byte = path->data[index];
		if (!((byte >= 'A' && byte <= 'Z') ||
		    (byte >= 'a' && byte <= 'z') ||
		    (byte >= '0' && byte <= '9') || byte == '.' ||
		    byte == '_' || byte == '+' || byte == '-'))
			return (false);
		component_length++;
	}
	return (true);
}

static bool
sxi_required_map(struct sxi_parser *parser, unsigned depth, uint64_t *count)
{

	return (sxi_container(parser, 5, depth, count));
}

static bool
sxi_publisher(struct sxi_parser *parser, unsigned depth,
    struct sxi_manifest *manifest)
{
	struct sxi_map map;
	struct sxi_span digest;
	uint64_t count, index, key, value;
	uint32_t seen;

	memset(&map, 0, sizeof(map));
	seen = 0;
	if (!sxi_required_map(parser, depth, &count))
		return (false);
	for (index = 0; index < count; index++) {
		if (!sxi_map_key(parser, &map, &key))
			return (false);
		if (key < 1 || key > 4)
			return (sxi_fail(parser, SXI_V1_FAIL_UNKNOWN_FIELD));
		seen |= 1U << (key - 1);
		if (key == 1 || key == 2) {
			if (!sxi_bytes(parser, &digest))
				return (false);
			if (digest.length != SXI_V1_DIGEST_SIZE)
				return (sxi_fail(parser,
				    SXI_V1_FAIL_DIGEST_SIZE));
			if (key == 1)
				memcpy(manifest->root_key_id, digest.data,
				    sizeof(manifest->root_key_id));
		} else if (!sxi_uint(parser, &value)) {
			return (false);
		}
	}
	if (seen != 0x0f)
		return (sxi_fail(parser, SXI_V1_FAIL_REQUIRED_FIELD));
	return (true);
}

static bool
sxi_abi(struct sxi_parser *parser, unsigned depth, uint64_t personality)
{
	struct sxi_map map;
	uint64_t count, index, key, value;
	uint32_t seen;

	memset(&map, 0, sizeof(map));
	seen = 0;
	if (!sxi_required_map(parser, depth, &count))
		return (false);
	if (personality != 1) {
		if (count != 0)
			return (sxi_fail(parser, SXI_V1_FAIL_ENTRY_ABI));
		return (true);
	}
	if (count != 3)
		return (sxi_fail(parser, SXI_V1_FAIL_ENTRY_ABI));
	for (index = 0; index < count; index++) {
		if (!sxi_map_key(parser, &map, &key))
			return (false);
		if (key < 1 || key > 3)
			return (sxi_fail(parser, SXI_V1_FAIL_UNKNOWN_FIELD));
		seen |= 1U << (key - 1);
		if (!sxi_uint(parser, &value))
			return (false);
		if (key == 1 && (value == 0 || value > UINT32_MAX))
			return (sxi_fail(parser, SXI_V1_FAIL_INTEGER_RANGE));
	}
	if (seen != 0x07)
		return (sxi_fail(parser, SXI_V1_FAIL_ENTRY_ABI));
	return (true);
}

static bool
sxi_entry_point(struct sxi_parser *parser, unsigned depth,
    struct sxi_entry_point *entry)
{
	struct sxi_map map;
	uint64_t count, index, key;
	uint32_t seen;

	memset(&map, 0, sizeof(map));
	seen = 0;
	if (!sxi_required_map(parser, depth, &count))
		return (false);
	for (index = 0; index < count; index++) {
		if (!sxi_map_key(parser, &map, &key))
			return (false);
		if (key < 1 || key > 4)
			return (sxi_fail(parser, SXI_V1_FAIL_UNKNOWN_FIELD));
		seen |= 1U << (key - 1);
		switch (key) {
		case 1:
			if (!sxi_uint(parser, &entry->architecture))
				return (false);
			if (entry->architecture < 1 || entry->architecture > 2)
				return (sxi_fail(parser,
				    SXI_V1_FAIL_ENTRY_ARCHITECTURE));
			break;
		case 2:
			if (!sxi_text(parser, &entry->image_path))
				return (false);
			if (!sxi_path(&entry->image_path))
				return (sxi_fail(parser, SXI_V1_FAIL_PATH));
			break;
		case 3:
			if (!sxi_uint(parser, &entry->personality))
				return (false);
			if (entry->personality < 1 || entry->personality > 3)
				return (sxi_fail(parser, SXI_V1_FAIL_ENTRY_ABI));
			break;
		case 4:
			if ((seen & (1U << 2)) == 0)
				return (sxi_fail(parser, SXI_V1_FAIL_CBOR_ORDER));
			if (!sxi_abi(parser, depth + 1, entry->personality))
				return (false);
			break;
		}
	}
	if (seen != 0x0f)
		return (sxi_fail(parser, SXI_V1_FAIL_REQUIRED_FIELD));
	return (true);
}

static bool
sxi_entry_points(struct sxi_parser *parser, unsigned depth,
    struct sxi_manifest *manifest)
{
	uint64_t count, index;

	if (!sxi_container(parser, 4, depth, &count))
		return (false);
	if (count == 0 || count > SXI_V1_ENTRY_POINTS_MAX)
		return (sxi_fail(parser, SXI_V1_FAIL_RESOURCE_LIMIT));
	manifest->entry_point_count = (size_t)count;
	for (index = 0; index < count; index++) {
		if (!sxi_entry_point(parser, depth + 1,
		    &manifest->entry_points[index]))
			return (false);
	}
	return (true);
}

static bool
sxi_inventory_item(struct sxi_parser *parser, unsigned depth,
    struct sxi_inventory_entry *entry)
{
	struct sxi_map map;
	struct sxi_span digest;
	uint64_t count, index, key;
	uint32_t seen;

	memset(&map, 0, sizeof(map));
	seen = 0;
	if (!sxi_required_map(parser, depth, &count))
		return (false);
	for (index = 0; index < count; index++) {
		if (!sxi_map_key(parser, &map, &key))
			return (false);
		if (key < 1 || key > 5)
			return (sxi_fail(parser, SXI_V1_FAIL_UNKNOWN_FIELD));
		seen |= 1U << (key - 1);
		switch (key) {
		case 1:
			if (!sxi_text(parser, &entry->path))
				return (false);
			if (!sxi_path(&entry->path))
				return (sxi_fail(parser, SXI_V1_FAIL_PATH));
			if ((entry->path.length == 3 &&
			    memcmp(entry->path.data, "SXI", 3) == 0) ||
			    (entry->path.length > 3 &&
			    memcmp(entry->path.data, "SXI/", 4) == 0))
				return (sxi_fail(parser,
				    SXI_V1_FAIL_CONTROL_SUBTREE));
			break;
		case 2:
			if (!sxi_uint(parser, &entry->kind))
				return (false);
			if (entry->kind < 1 || entry->kind > 3)
				return (sxi_fail(parser,
				    SXI_V1_FAIL_INVENTORY_KIND));
			break;
		case 3:
			if (!sxi_uint(parser, &entry->mode))
				return (false);
			break;
		case 4:
			if (!sxi_uint(parser, &entry->size))
				return (false);
			break;
		case 5:
			if (!sxi_bytes(parser, &digest))
				return (false);
			if (digest.length != SXI_V1_DIGEST_SIZE)
				return (sxi_fail(parser,
				    SXI_V1_FAIL_INVENTORY_DIGEST));
			memcpy(entry->digest, digest.data, sizeof(entry->digest));
			break;
		}
	}
	if (seen != 0x1f)
		return (sxi_fail(parser, SXI_V1_FAIL_REQUIRED_FIELD));
	if ((entry->kind == 1 && entry->mode != 0555) ||
	    (entry->kind == 2 && entry->mode != 0444) ||
	    (entry->kind == 3 && entry->mode != 0555))
		return (sxi_fail(parser, SXI_V1_FAIL_INVENTORY_MODE));
	if (entry->kind == 1 && entry->size != 0)
		return (sxi_fail(parser, SXI_V1_FAIL_INVENTORY_SIZE));
	if (entry->kind == 1 &&
	    memcmp(entry->digest, empty_sha256, sizeof(empty_sha256)) != 0)
		return (sxi_fail(parser, SXI_V1_FAIL_INVENTORY_DIGEST));
	return (true);
}

static int
sxi_span_compare(const struct sxi_span *left, const struct sxi_span *right)
{

	return (sxi_encoded_compare(left->data, left->length, right->data,
	    right->length));
}

static uint8_t
sxi_ascii_fold(uint8_t byte)
{

	if (byte >= 'A' && byte <= 'Z')
		return ((uint8_t)(byte + ('a' - 'A')));
	return (byte);
}

static int
sxi_folded_compare(const void *left_pointer, const void *right_pointer)
{
	const struct sxi_folded_path *left, *right;
	size_t common, index;
	uint8_t left_byte, right_byte;

	left = left_pointer;
	right = right_pointer;
	common = left->path.length < right->path.length ? left->path.length :
	    right->path.length;
	for (index = 0; index < common; index++) {
		left_byte = sxi_ascii_fold(left->path.data[index]);
		right_byte = sxi_ascii_fold(right->path.data[index]);
		if (left_byte < right_byte)
			return (-1);
		if (left_byte > right_byte)
			return (1);
	}
	if (left->path.length < right->path.length)
		return (-1);
	if (left->path.length > right->path.length)
		return (1);
	return (0);
}

static const struct sxi_inventory_entry *
sxi_inventory_find(const struct sxi_manifest *manifest,
    const struct sxi_span *path)
{
	size_t first, last, middle;
	int comparison;

	first = 0;
	last = manifest->inventory_count;
	while (first < last) {
		middle = first + (last - first) / 2;
		comparison = sxi_span_compare(path,
		    &manifest->inventory[middle].path);
		if (comparison == 0)
			return (&manifest->inventory[middle]);
		if (comparison < 0)
			last = middle;
		else
			first = middle + 1;
	}
	return (NULL);
}

static bool
sxi_inventory_order(struct sxi_parser *parser,
    const struct sxi_manifest *manifest)
{
	size_t index;
	int comparison;

	for (index = 1; index < manifest->inventory_count; index++) {
		comparison = sxi_span_compare(&manifest->inventory[index - 1].path,
		    &manifest->inventory[index].path);
		if (comparison == 0)
			return (sxi_fail(parser, SXI_V1_FAIL_DUPLICATE_PATH));
		if (comparison > 0)
			return (sxi_fail(parser, SXI_V1_FAIL_INVENTORY_ORDER));
	}
	return (true);
}

static bool
sxi_inventory_relations(struct sxi_parser *parser,
    const struct sxi_manifest *manifest)
{
	const struct sxi_inventory_entry *parent;
	struct sxi_folded_path *folded;
	struct sxi_span parent_path;
	size_t index, offset;

	folded = calloc(manifest->inventory_count, sizeof(*folded));
	if (folded == NULL)
		return (sxi_fail(parser, SXI_V1_FAIL_INTERNAL));
	for (index = 0; index < manifest->inventory_count; index++)
		folded[index].path = manifest->inventory[index].path;
	qsort(folded, manifest->inventory_count, sizeof(*folded),
	    sxi_folded_compare);
	for (index = 1; index < manifest->inventory_count; index++) {
		if (sxi_folded_compare(&folded[index - 1], &folded[index]) == 0 &&
		    sxi_span_compare(&folded[index - 1].path,
		    &folded[index].path) != 0) {
			free(folded);
			return (sxi_fail(parser, SXI_V1_FAIL_CASE_COLLISION));
		}
	}
	free(folded);
	for (index = 0; index < manifest->inventory_count; index++) {
		for (offset = manifest->inventory[index].path.length;
		    offset > 0; offset--) {
			if (manifest->inventory[index].path.data[offset - 1] != '/')
				continue;
			parent_path.data = manifest->inventory[index].path.data;
			parent_path.length = offset - 1;
			parent = sxi_inventory_find(manifest, &parent_path);
			if (parent == NULL || parent->kind != 1) {
				return (sxi_fail(parser,
				    SXI_V1_FAIL_INVENTORY_PARENT));
			}
			break;
		}
	}
	return (true);
}

static bool
sxi_inventory(struct sxi_parser *parser, unsigned depth,
    struct sxi_manifest *manifest)
{
	uint64_t count, index;

	if (!sxi_container(parser, 4, depth, &count))
		return (false);
	if (count == 0 || count > SXI_V1_INVENTORY_MAX)
		return (sxi_fail(parser, SXI_V1_FAIL_RESOURCE_LIMIT));
	manifest->inventory = calloc((size_t)count, sizeof(*manifest->inventory));
	if (manifest->inventory == NULL)
		return (sxi_fail(parser, SXI_V1_FAIL_INTERNAL));
	manifest->inventory_count = (size_t)count;
	for (index = 0; index < count; index++) {
		if (!sxi_inventory_item(parser, depth + 1,
		    &manifest->inventory[index]))
			return (false);
	}
	return (true);
}

static bool
sxi_strings(struct sxi_parser *parser, unsigned depth, uint64_t limit,
    bool paths, struct sxi_string_array *array)
{
	struct sxi_span value;
	uint64_t count, index;

	if (!sxi_container(parser, 4, depth, &count))
		return (false);
	if (count > limit)
		return (sxi_fail(parser, SXI_V1_FAIL_RESOURCE_LIMIT));
	if (count != 0) {
		array->items = calloc((size_t)count, sizeof(*array->items));
		if (array->items == NULL)
			return (sxi_fail(parser, SXI_V1_FAIL_INTERNAL));
	}
	array->count = (size_t)count;
	for (index = 0; index < count; index++) {
		if (!sxi_text(parser, &value))
			return (false);
		if (paths) {
			if (!sxi_path(&value))
				return (sxi_fail(parser, SXI_V1_FAIL_PATH));
		} else if (!sxi_name(&value)) {
			return (sxi_fail(parser, SXI_V1_FAIL_NAME));
		}
		array->items[index] = value;
	}
	return (true);
}

static bool
sxi_string_order(struct sxi_parser *parser,
    const struct sxi_string_array *array)
{
	size_t index;
	int comparison;

	for (index = 0; index < array->count; index++) {
		if (index != 0) {
			comparison = sxi_span_compare(&array->items[index - 1],
			    &array->items[index]);
			if (comparison >= 0)
				return (sxi_fail(parser,
				    comparison == 0 ? SXI_V1_FAIL_DUPLICATE_PATH :
				    SXI_V1_FAIL_INVENTORY_ORDER));
		}
	}
	return (true);
}

static bool
sxi_string_references(struct sxi_parser *parser,
    const struct sxi_string_array *array,
    const struct sxi_manifest *manifest)
{
	size_t index;

	for (index = 0; index < array->count; index++) {
		if (sxi_inventory_find(manifest, &array->items[index]) == NULL)
			return (sxi_fail(parser,
			    SXI_V1_FAIL_INVENTORY_PARENT));
	}
	return (true);
}

static bool
sxi_state_policy(struct sxi_parser *parser, unsigned depth)
{
	struct sxi_map map;
	uint64_t count, current, index, key, maximum, minimum, value;
	uint32_t seen;

	memset(&map, 0, sizeof(map));
	current = maximum = minimum = 0;
	seen = 0;
	if (!sxi_required_map(parser, depth, &count))
		return (false);
	for (index = 0; index < count; index++) {
		if (!sxi_map_key(parser, &map, &key))
			return (false);
		if (key < 1 || key > 3)
			return (sxi_fail(parser, SXI_V1_FAIL_UNKNOWN_FIELD));
		if (!sxi_uint(parser, &value))
			return (false);
		if (value > UINT32_MAX)
			return (sxi_fail(parser, SXI_V1_FAIL_INTEGER_RANGE));
		seen |= 1U << (key - 1);
		if (key == 1)
			current = value;
		else if (key == 2)
			minimum = value;
		else
			maximum = value;
	}
	if (seen != 0x07)
		return (sxi_fail(parser, SXI_V1_FAIL_REQUIRED_FIELD));
	if (minimum > current || current > maximum)
		return (sxi_fail(parser, SXI_V1_FAIL_STATE_POLICY));
	return (true);
}

static bool
sxi_health_policy(struct sxi_parser *parser, unsigned depth,
    struct sxi_manifest *manifest)
{
	struct sxi_map map;
	uint64_t count, index, key, mode, timeout;
	uint32_t seen;

	memset(&map, 0, sizeof(map));
	mode = timeout = 0;
	seen = 0;
	if (!sxi_required_map(parser, depth, &count))
		return (false);
	for (index = 0; index < count; index++) {
		if (!sxi_map_key(parser, &map, &key))
			return (false);
		if (key < 1 || key > 3)
			return (sxi_fail(parser, SXI_V1_FAIL_UNKNOWN_FIELD));
		seen |= 1U << (key - 1);
		if (key == 1) {
			if (!sxi_uint(parser, &mode))
				return (false);
		} else if (key == 2) {
			if (!sxi_text(parser, &manifest->health_path))
				return (false);
			if (!sxi_path(&manifest->health_path))
				return (sxi_fail(parser, SXI_V1_FAIL_PATH));
		} else if (!sxi_uint(parser, &timeout)) {
			return (false);
		}
	}
	if ((seen & 0x01) == 0 || mode > 1)
		return (sxi_fail(parser, SXI_V1_FAIL_HEALTH_POLICY));
	if (mode == 0) {
		if (seen != 0x01)
			return (sxi_fail(parser, SXI_V1_FAIL_HEALTH_POLICY));
		manifest->health_enabled = false;
		return (true);
	}
	if (seen != 0x07 || timeout == 0 || timeout > 300000)
		return (sxi_fail(parser, SXI_V1_FAIL_HEALTH_POLICY));
	manifest->health_enabled = true;
	return (true);
}

static bool
sxi_extensions(struct sxi_parser *parser, unsigned depth)
{
	struct sxi_map map;
	struct sxi_span value;
	uint64_t count, extension_count, id, index;
	bool critical;

	memset(&map, 0, sizeof(map));
	if (!sxi_required_map(parser, depth, &extension_count))
		return (false);
	if (extension_count > SXI_V1_EXTENSIONS_MAX)
		return (sxi_fail(parser, SXI_V1_FAIL_RESOURCE_LIMIT));
	for (index = 0; index < extension_count; index++) {
		if (!sxi_map_key(parser, &map, &id))
			return (false);
		if (id == 0 || id > UINT32_MAX)
			return (sxi_fail(parser, SXI_V1_FAIL_EXTENSION_ID));
		if (!sxi_container(parser, 4, depth + 1, &count)) {
			if (parser->failure == SXI_V1_FAIL_CBOR_TYPE)
				parser->failure = SXI_V1_FAIL_EXTENSION_RECORD;
			return (false);
		}
		if (count != 2)
			return (sxi_fail(parser, SXI_V1_FAIL_EXTENSION_RECORD));
		if (!sxi_boolean(parser, &critical)) {
			if (parser->failure == SXI_V1_FAIL_CBOR_TYPE)
				parser->failure = SXI_V1_FAIL_EXTENSION_RECORD;
			return (false);
		}
		if (!sxi_bytes(parser, &value)) {
			if (parser->failure == SXI_V1_FAIL_CBOR_TYPE)
				parser->failure = SXI_V1_FAIL_EXTENSION_RECORD;
			return (false);
		}
		if (value.length > SXI_V1_EXTENSION_BYTES_MAX)
			return (sxi_fail(parser, SXI_V1_FAIL_RESOURCE_LIMIT));
		if (critical)
			return (sxi_fail(parser,
			    SXI_V1_FAIL_CRITICAL_EXTENSION));
	}
	return (true);
}

static bool
sxi_digest_begin(struct sxi_parser *parser, EVP_MD_CTX **context)
{

	*context = EVP_MD_CTX_new();
	if (*context == NULL ||
	    EVP_DigestInit_ex(*context, EVP_sha256(), NULL) != 1) {
		EVP_MD_CTX_free(*context);
		*context = NULL;
		return (sxi_fail(parser, SXI_V1_FAIL_INTERNAL));
	}
	return (true);
}

static bool
sxi_digest_update(struct sxi_parser *parser, EVP_MD_CTX *context,
    const void *data, size_t length)
{

	if (EVP_DigestUpdate(context, data, length) != 1)
		return (sxi_fail(parser, SXI_V1_FAIL_INTERNAL));
	return (true);
}

static bool
sxi_digest_end(struct sxi_parser *parser, EVP_MD_CTX *context,
    uint8_t output[SXI_V1_DIGEST_SIZE])
{
	unsigned int length;

	length = 0;
	if (EVP_DigestFinal_ex(context, output, &length) != 1 ||
	    length != SXI_V1_DIGEST_SIZE) {
		EVP_MD_CTX_free(context);
		return (sxi_fail(parser, SXI_V1_FAIL_INTERNAL));
	}
	EVP_MD_CTX_free(context);
	return (true);
}

static void
sxi_be16(uint8_t output[2], uint16_t value)
{

	output[0] = (uint8_t)(value >> 8);
	output[1] = (uint8_t)value;
}

static void
sxi_be32(uint8_t output[4], uint32_t value)
{

	output[0] = (uint8_t)(value >> 24);
	output[1] = (uint8_t)(value >> 16);
	output[2] = (uint8_t)(value >> 8);
	output[3] = (uint8_t)value;
}

static void
sxi_be64(uint8_t output[8], uint64_t value)
{
	size_t index;

	for (index = 0; index < 8; index++)
		output[index] = (uint8_t)(value >> (56 - index * 8));
}

static bool
sxi_payload_digest(struct sxi_parser *parser,
    const struct sxi_manifest *manifest,
    uint8_t output[SXI_V1_DIGEST_SIZE])
{
	EVP_MD_CTX *context;
	const struct sxi_inventory_entry *entry;
	uint8_t encoded[8];
	size_t index;

	if (!sxi_digest_begin(parser, &context))
		return (false);
#define	SXI_DIGEST(value, length) do { \
	if (!sxi_digest_update(parser, context, (value), (length))) { \
		EVP_MD_CTX_free(context); \
		return (false); \
	} \
} while (0)
	SXI_DIGEST(payload_domain, sizeof(payload_domain) - 1);
	sxi_be32(encoded, (uint32_t)manifest->inventory_count);
	SXI_DIGEST(encoded, 4);
	for (index = 0; index < manifest->inventory_count; index++) {
		entry = &manifest->inventory[index];
		sxi_be16(encoded, (uint16_t)entry->path.length);
		SXI_DIGEST(encoded, 2);
		SXI_DIGEST(entry->path.data, entry->path.length);
		encoded[0] = (uint8_t)entry->kind;
		SXI_DIGEST(encoded, 1);
		sxi_be16(encoded, (uint16_t)entry->mode);
		SXI_DIGEST(encoded, 2);
		sxi_be64(encoded, entry->size);
		SXI_DIGEST(encoded, 8);
		SXI_DIGEST(entry->digest, sizeof(entry->digest));
	}
#undef SXI_DIGEST
	return (sxi_digest_end(parser, context, output));
}

static bool
sxi_identity_digest(struct sxi_parser *parser, const uint8_t *domain,
    size_t domain_length, const void *first, size_t first_length,
    const void *second, size_t second_length,
    uint8_t output[SXI_V1_DIGEST_SIZE])
{
	EVP_MD_CTX *context;

	if (!sxi_digest_begin(parser, &context))
		return (false);
	if (!sxi_digest_update(parser, context, domain, domain_length) ||
	    !sxi_digest_update(parser, context, first, first_length) ||
	    (second_length != 0 && !sxi_digest_update(parser, context, second,
	    second_length))) {
		EVP_MD_CTX_free(context);
		return (false);
	}
	return (sxi_digest_end(parser, context, output));
}

static bool
sxi_cross_relations(struct sxi_parser *parser,
    const struct sxi_manifest *manifest)
{
	const struct sxi_inventory_entry *inventory;
	size_t index;
	uint64_t previous;

	previous = 0;
	for (index = 0; index < manifest->entry_point_count; index++) {
		if (index != 0 && manifest->entry_points[index].architecture ==
		    previous)
			return (sxi_fail(parser,
			    SXI_V1_FAIL_ENTRY_ARCHITECTURE));
		if (index != 0 && manifest->entry_points[index].architecture <
		    previous)
			return (sxi_fail(parser, SXI_V1_FAIL_ENTRY_ORDER));
		previous = manifest->entry_points[index].architecture;
	}
	if (!sxi_inventory_order(parser, manifest) ||
	    !sxi_string_order(parser, &manifest->resources) ||
	    !sxi_string_order(parser, &manifest->icons) ||
	    !sxi_string_order(parser, &manifest->grants) ||
	    !sxi_string_order(parser, &manifest->portals) ||
	    !sxi_inventory_relations(parser, manifest) ||
	    !sxi_string_references(parser, &manifest->resources, manifest) ||
	    !sxi_string_references(parser, &manifest->icons, manifest))
		return (false);
	for (index = 0; index < manifest->entry_point_count; index++) {
		inventory = sxi_inventory_find(manifest,
		    &manifest->entry_points[index].image_path);
		if (inventory == NULL || inventory->kind != 3)
			return (sxi_fail(parser, SXI_V1_FAIL_ENTRY_KIND));
	}
	if (manifest->health_enabled) {
		inventory = sxi_inventory_find(manifest, &manifest->health_path);
		if (inventory == NULL || inventory->kind != 3)
			return (sxi_fail(parser, SXI_V1_FAIL_HEALTH_POLICY));
	}
	return (true);
}

static bool
sxi_finish_result(struct sxi_parser *parser,
    const struct sxi_manifest *manifest,
    struct sxi_v1_untrusted_manifest *result)
{
	uint8_t application_record[2 + SXI_V1_APPLICATION_ID_MAX];
	uint8_t length_record[4];
	uint8_t calculated_payload[SXI_V1_DIGEST_SIZE];
	size_t index;

	if (!sxi_payload_digest(parser, manifest, calculated_payload))
		return (false);
	if (memcmp(calculated_payload, manifest->payload_digest,
	    sizeof(calculated_payload)) != 0)
		return (sxi_fail(parser, SXI_V1_FAIL_PAYLOAD_DIGEST));
	memset(result, 0, sizeof(*result));
	memcpy(result->application_id, manifest->application_id.data,
	    manifest->application_id.length);
	result->release_sequence = manifest->release_sequence;
	result->entry_point_count = (uint32_t)manifest->entry_point_count;
	result->inventory_count = (uint32_t)manifest->inventory_count;
	result->inventory = calloc(manifest->inventory_count,
	    sizeof(*result->inventory));
	if (result->inventory == NULL)
		return (sxi_fail(parser, SXI_V1_FAIL_INTERNAL));
	for (index = 0; index < manifest->inventory_count; index++) {
		memcpy(result->inventory[index].path,
		    manifest->inventory[index].path.data,
		    manifest->inventory[index].path.length);
		result->inventory[index].path_length =
		    (uint16_t)manifest->inventory[index].path.length;
		result->inventory[index].kind =
		    (uint8_t)manifest->inventory[index].kind;
		result->inventory[index].mode =
		    (uint16_t)manifest->inventory[index].mode;
		result->inventory[index].size = manifest->inventory[index].size;
		memcpy(result->inventory[index].digest,
		    manifest->inventory[index].digest,
		    sizeof(result->inventory[index].digest));
	}
	memcpy(result->payload_digest, manifest->payload_digest,
	    sizeof(result->payload_digest));
	if (!sxi_identity_digest(parser, publisher_domain,
	    sizeof(publisher_domain) - 1, manifest->root_key_id,
	    sizeof(manifest->root_key_id), NULL, 0,
	    result->publisher_identity))
		return (false);
	sxi_be16(application_record, (uint16_t)manifest->application_id.length);
	memcpy(application_record + 2, manifest->application_id.data,
	    manifest->application_id.length);
	if (!sxi_identity_digest(parser, application_domain,
	    sizeof(application_domain) - 1, result->publisher_identity,
	    sizeof(result->publisher_identity), application_record,
	    2 + manifest->application_id.length, result->application_identity))
		return (false);
	sxi_be32(length_record, (uint32_t)parser->length);
	if (!sxi_identity_digest(parser, release_domain, sizeof(release_domain) - 1,
	    length_record, sizeof(length_record), parser->data, parser->length,
	    result->release_id))
		return (false);
	return (true);
}

int
sxi_v1_decode(const uint8_t *data, size_t length,
    struct sxi_v1_untrusted_manifest *result,
    enum sxi_v1_failure *failure)
{
	struct sxi_manifest manifest;
	struct sxi_map map;
	struct sxi_parser parser;
	struct sxi_span value;
	uint64_t count, index, key, number;
	uint32_t seen;
	bool accepted;

	if (failure == NULL || result == NULL || data == NULL) {
		if (failure != NULL)
			*failure = SXI_V1_FAIL_INTERNAL;
		return (-1);
	}
	*failure = SXI_V1_OK;
	memset(result, 0, sizeof(*result));
	if (length > SXI_V1_MANIFEST_MAX) {
		*failure = SXI_V1_FAIL_RESOURCE_LIMIT;
		return (-1);
	}
	if (!sxi_preflight(data, length, failure)) {
		return (-1);
	}
	memset(&manifest, 0, sizeof(manifest));
	memset(&map, 0, sizeof(map));
	memset(&parser, 0, sizeof(parser));
	parser.data = data;
	parser.length = length;
	accepted = false;
	seen = 0;
	if (!sxi_required_map(&parser, 1, &count))
		goto done;
	if (count < 16) {
		(void)sxi_fail(&parser, SXI_V1_FAIL_REQUIRED_FIELD);
		goto done;
	}
	for (index = 0; index < count; index++) {
		if (!sxi_map_key(&parser, &map, &key))
			goto done;
		if (key < 1 || key > 16) {
			(void)sxi_fail(&parser, SXI_V1_FAIL_UNKNOWN_FIELD);
			goto done;
		}
		seen |= 1U << (key - 1);
		switch (key) {
		case 1:
			if (!sxi_uint(&parser, &number))
				goto done;
			if (number != 1) {
				(void)sxi_fail(&parser,
				    SXI_V1_FAIL_INTEGER_RANGE);
				goto done;
			}
			break;
		case 2:
			if (!sxi_text(&parser, &manifest.application_id))
				goto done;
			if (manifest.application_id.length == 0 ||
			    manifest.application_id.length >
			    SXI_V1_APPLICATION_ID_MAX) {
				(void)sxi_fail(&parser, SXI_V1_FAIL_STRING_SIZE);
				goto done;
			}
			if (!sxi_application_id(&manifest.application_id)) {
				(void)sxi_fail(&parser,
				    SXI_V1_FAIL_APPLICATION_ID);
				goto done;
			}
			break;
		case 3:
			if (!sxi_text(&parser, &value))
				goto done;
			if (value.length == 0 || value.length > 255) {
				(void)sxi_fail(&parser, SXI_V1_FAIL_STRING_SIZE);
				goto done;
			}
			break;
		case 4:
			if (!sxi_text(&parser, &value))
				goto done;
			if (value.length == 0 || value.length > 128) {
				(void)sxi_fail(&parser, SXI_V1_FAIL_STRING_SIZE);
				goto done;
			}
			break;
		case 5:
			if (!sxi_uint(&parser, &manifest.release_sequence))
				goto done;
			if (manifest.release_sequence == 0) {
				(void)sxi_fail(&parser,
				    SXI_V1_FAIL_INTEGER_RANGE);
				goto done;
			}
			break;
		case 6:
			if (!sxi_bytes(&parser, &value))
				goto done;
			if (value.length != SXI_V1_DIGEST_SIZE) {
				(void)sxi_fail(&parser, SXI_V1_FAIL_DIGEST_SIZE);
				goto done;
			}
			memcpy(manifest.payload_digest, value.data,
			    sizeof(manifest.payload_digest));
			break;
		case 7:
			if (!sxi_publisher(&parser, 2, &manifest))
				goto done;
			break;
		case 8:
			if (!sxi_entry_points(&parser, 2, &manifest))
				goto done;
			break;
		case 9:
			if (!sxi_inventory(&parser, 2, &manifest))
				goto done;
			break;
		case 10:
			if (!sxi_strings(&parser, 2, SXI_V1_RESOURCES_MAX, true,
			    &manifest.resources))
				goto done;
			break;
		case 11:
			if (!sxi_strings(&parser, 2, SXI_V1_ICONS_MAX, true,
			    &manifest.icons))
				goto done;
			break;
		case 12:
			if (!sxi_strings(&parser, 2, SXI_V1_GRANTS_MAX, false,
			    &manifest.grants))
				goto done;
			break;
		case 13:
			if (!sxi_strings(&parser, 2, SXI_V1_PORTALS_MAX, false,
			    &manifest.portals))
				goto done;
			break;
		case 14:
			if (!sxi_state_policy(&parser, 2))
				goto done;
			break;
		case 15:
			if (!sxi_health_policy(&parser, 2, &manifest))
				goto done;
			break;
		case 16:
			if (!sxi_extensions(&parser, 2))
				goto done;
			break;
		}
	}
	if (seen != 0xffff) {
		(void)sxi_fail(&parser, SXI_V1_FAIL_REQUIRED_FIELD);
		goto done;
	}
	if (parser.offset != parser.length) {
		(void)sxi_fail(&parser, SXI_V1_FAIL_CBOR_TRAILING);
		goto done;
	}
	if (!sxi_cross_relations(&parser, &manifest) ||
	    !sxi_finish_result(&parser, &manifest, result))
		goto done;
	accepted = true;
done:
	free(manifest.inventory);
	free(manifest.resources.items);
	free(manifest.icons.items);
	free(manifest.grants.items);
	free(manifest.portals.items);
	if (!accepted)
		sxi_v1_manifest_free(result);
	*failure = parser.failure;
	return (accepted ? 0 : -1);
}

void
sxi_v1_manifest_free(struct sxi_v1_untrusted_manifest *manifest)
{

	if (manifest == NULL)
		return;
	free(manifest->inventory);
	memset(manifest, 0, sizeof(*manifest));
}

const char *
sxi_v1_failure_name(enum sxi_v1_failure failure)
{

	switch (failure) {
	case SXI_V1_OK:
		return ("OK");
	case SXI_V1_FAIL_RESOURCE_LIMIT:
		return ("SXI_V1_RESOURCE_LIMIT");
	case SXI_V1_FAIL_CBOR_TYPE:
		return ("SXI_V1_CBOR_TYPE");
	case SXI_V1_FAIL_CBOR_TAG:
		return ("SXI_V1_CBOR_TAG");
	case SXI_V1_FAIL_CBOR_INDEFINITE:
		return ("SXI_V1_CBOR_INDEFINITE");
	case SXI_V1_FAIL_CBOR_SHORTEST:
		return ("SXI_V1_CBOR_SHORTEST");
	case SXI_V1_FAIL_CBOR_DUPLICATE_KEY:
		return ("SXI_V1_CBOR_DUPLICATE_KEY");
	case SXI_V1_FAIL_CBOR_ORDER:
		return ("SXI_V1_CBOR_ORDER");
	case SXI_V1_FAIL_CBOR_TRAILING:
		return ("SXI_V1_CBOR_TRAILING");
	case SXI_V1_FAIL_UTF8:
		return ("SXI_V1_UTF8");
	case SXI_V1_FAIL_TEXT_NFC:
		return ("SXI_V1_TEXT_NFC");
	case SXI_V1_FAIL_REQUIRED_FIELD:
		return ("SXI_V1_REQUIRED_FIELD");
	case SXI_V1_FAIL_UNKNOWN_FIELD:
		return ("SXI_V1_UNKNOWN_FIELD");
	case SXI_V1_FAIL_STRING_SIZE:
		return ("SXI_V1_STRING_SIZE");
	case SXI_V1_FAIL_APPLICATION_ID:
		return ("SXI_V1_APPLICATION_ID");
	case SXI_V1_FAIL_INTEGER_RANGE:
		return ("SXI_V1_INTEGER_RANGE");
	case SXI_V1_FAIL_DIGEST_SIZE:
		return ("SXI_V1_DIGEST_SIZE");
	case SXI_V1_FAIL_PATH:
		return ("SXI_V1_PATH");
	case SXI_V1_FAIL_NAME:
		return ("SXI_V1_NAME");
	case SXI_V1_FAIL_ENTRY_ARCHITECTURE:
		return ("SXI_V1_ENTRY_ARCHITECTURE");
	case SXI_V1_FAIL_ENTRY_ORDER:
		return ("SXI_V1_ENTRY_ORDER");
	case SXI_V1_FAIL_ENTRY_ABI:
		return ("SXI_V1_ENTRY_ABI");
	case SXI_V1_FAIL_ENTRY_KIND:
		return ("SXI_V1_ENTRY_KIND");
	case SXI_V1_FAIL_INVENTORY_ORDER:
		return ("SXI_V1_INVENTORY_ORDER");
	case SXI_V1_FAIL_DUPLICATE_PATH:
		return ("SXI_V1_DUPLICATE_PATH");
	case SXI_V1_FAIL_INVENTORY_KIND:
		return ("SXI_V1_INVENTORY_KIND");
	case SXI_V1_FAIL_INVENTORY_MODE:
		return ("SXI_V1_INVENTORY_MODE");
	case SXI_V1_FAIL_INVENTORY_SIZE:
		return ("SXI_V1_INVENTORY_SIZE");
	case SXI_V1_FAIL_INVENTORY_DIGEST:
		return ("SXI_V1_INVENTORY_DIGEST");
	case SXI_V1_FAIL_INVENTORY_PARENT:
		return ("SXI_V1_INVENTORY_PARENT");
	case SXI_V1_FAIL_CONTROL_SUBTREE:
		return ("SXI_V1_CONTROL_SUBTREE");
	case SXI_V1_FAIL_CASE_COLLISION:
		return ("SXI_V1_CASE_COLLISION");
	case SXI_V1_FAIL_PAYLOAD_DIGEST:
		return ("SXI_V1_PAYLOAD_DIGEST");
	case SXI_V1_FAIL_STATE_POLICY:
		return ("SXI_V1_STATE_POLICY");
	case SXI_V1_FAIL_HEALTH_POLICY:
		return ("SXI_V1_HEALTH_POLICY");
	case SXI_V1_FAIL_EXTENSION_ID:
		return ("SXI_V1_EXTENSION_ID");
	case SXI_V1_FAIL_EXTENSION_RECORD:
		return ("SXI_V1_EXTENSION_RECORD");
	case SXI_V1_FAIL_CRITICAL_EXTENSION:
		return ("SXI_V1_CRITICAL_EXTENSION");
	case SXI_V1_FAIL_INTERNAL:
	default:
		return ("SXI_V1_INTERNAL");
	}
}
