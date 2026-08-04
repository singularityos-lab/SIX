/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#define _GNU_SOURCE

#include <sys/stat.h>

#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

#include "sxi-v1.h"

static void
print_digest(const uint8_t digest[SXI_V1_DIGEST_SIZE])
{
	size_t index;

	for (index = 0; index < SXI_V1_DIGEST_SIZE; index++)
		printf("%02x", digest[index]);
}

static int
bundle_reject(const char *code)
{

	fprintf(stderr, "SXI_BUNDLE_REJECT code=%s\n", code);
	return (2);
}

static int
wire_reject(enum sxi_v1_failure failure)
{

	fprintf(stderr, "SXI_V1_REJECT code=%s\n",
	    sxi_v1_failure_name(failure));
	return (2);
}

static int
read_manifest(const char *path, uint8_t **data, size_t *length)
{
	struct stat after, before;
	ssize_t received;
	size_t offset;
	int bundle, control, manifest, result;

	control = manifest = -1;
	bundle = open(path, O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
	if (bundle == -1) {
		result = bundle_reject("SXI_BUNDLE_OPEN");
		goto done;
	}
	control = openat(bundle, "SXI",
	    O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
	if (control == -1) {
		result = bundle_reject("SXI_CONTROL_OPEN");
		goto done;
	}
	manifest = openat(control, "Manifest.cbor",
	    O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
	if (manifest == -1) {
		result = bundle_reject("SXI_MANIFEST_OPEN");
		goto done;
	}
	if (fstat(manifest, &before) == -1 || !S_ISREG(before.st_mode) ||
	    before.st_nlink != 1 || before.st_size < 0) {
		result = bundle_reject("SXI_MANIFEST_TYPE");
		goto done;
	}
	if ((uintmax_t)before.st_size > SXI_V1_MANIFEST_MAX) {
		result = wire_reject(SXI_V1_FAIL_RESOURCE_LIMIT);
		goto done;
	}
	*length = (size_t)before.st_size;
	*data = malloc(*length == 0 ? 1 : *length);
	if (*data == NULL) {
		result = bundle_reject("SXI_MEMORY");
		goto done;
	}
	offset = 0;
	while (offset < *length) {
		received = read(manifest, *data + offset, *length - offset);
		if (received == -1 && errno == EINTR)
			continue;
		if (received <= 0) {
			result = bundle_reject("SXI_MANIFEST_READ");
			goto done;
		}
		offset += (size_t)received;
	}
	if (fstat(manifest, &after) == -1 || after.st_dev != before.st_dev ||
	    after.st_ino != before.st_ino || after.st_size != before.st_size ||
	    after.st_nlink != before.st_nlink) {
		result = bundle_reject("SXI_MANIFEST_CHANGED");
		goto done;
	}
	result = 0;
done:
	if (result != 0) {
		free(*data);
		*data = NULL;
		*length = 0;
	}
	if (manifest != -1)
		(void)close(manifest);
	if (control != -1)
		(void)close(control);
	if (bundle != -1)
		(void)close(bundle);
	return (result);
}

int
main(int argc, char **argv)
{
	struct sxi_v1_untrusted_manifest manifest;
	enum sxi_v1_failure failure;
	uint8_t *data;
	size_t length;
	int result;

	if (argc != 2) {
		fprintf(stderr, "usage: %s bundle-directory\n", argv[0]);
		return (2);
	}
	data = NULL;
	length = 0;
	result = read_manifest(argv[1], &data, &length);
	if (result != 0)
		return (result);
	if (sxi_v1_decode(data, length, &manifest, &failure) != 0) {
		free(data);
		return (wire_reject(failure));
	}
	printf("SXI_V1_UNTRUSTED_OK application_id=%s release_sequence=%" PRIu64
	    " entry_points=%" PRIu32 " inventory=%" PRIu32,
	    manifest.application_id, manifest.release_sequence,
	    manifest.entry_point_count, manifest.inventory_count);
	printf(" publisher_identity=");
	print_digest(manifest.publisher_identity);
	printf(" application_identity=");
	print_digest(manifest.application_identity);
	printf(" payload_digest=");
	print_digest(manifest.payload_digest);
	printf(" release_id=");
	print_digest(manifest.release_id);
	printf("\n");
	sxi_v1_manifest_free(&manifest);
	free(data);
	return (0);
}
