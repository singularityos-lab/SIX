/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#define _GNU_SOURCE

#ifndef __linux__
#error "SXI test-root importer requires Linux"
#endif

#include <sys/file.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/xattr.h>

#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <inttypes.h>
#include <linux/fs.h>
#include <linux/stat.h>
#include <limits.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <unistd.h>

#include <openssl/evp.h>

#include "sxi-v1.h"

#ifndef RENAME_NOREPLACE
#define RENAME_NOREPLACE 1
#endif

#define	SXI_IMPORT_CRASH_STATUS	86
#define	SXI_IMPORT_CONTROL_MAX	SXI_V1_MANIFEST_MAX
#define	SXI_IMPORT_DEPTH_MAX	256
#define	SXI_IMPORT_MARKER_MAGIC	"SIX-SXI-IMPORT-v1\n"
#define	SXI_IMPORT_RECOVERY_BATCH	64

enum sxi_import_result {
	SXI_IMPORT_REJECT = -1,
	SXI_IMPORT_PLACED = 0,
	SXI_IMPORT_RECOVERED = 1,
	SXI_IMPORT_SYNC_UNCERTAIN = 2,
};

struct sxi_import {
	int	 source;
	int	 control;
	int	 signatures;
	int	 target;
	int	 applications;
	int	 transaction;
	int	 lock;
	dev_t	 source_device;
	dev_t	 target_device;
	uint64_t source_mount;
	uint64_t target_mount;
	struct stat source_before;
	struct stat control_before;
	struct stat signatures_before;
	struct sxi_v1_untrusted_manifest manifest;
	bool	*seen;
	bool	 marker_owned;
	bool	 transaction_created;
	bool	 transaction_owned;
	bool	 committed;
	bool	 recovered;
	uint8_t manifest_digest[SXI_V1_DIGEST_SIZE];
	uint8_t signature_digest[SXI_V1_DIGEST_SIZE];
	uint8_t certificate_digest[SXI_V1_DIGEST_SIZE];
	const char *error;
	char	 transaction_name[64];
	char	 marker_name[80];
	char	 destination[SXI_V1_APPLICATION_ID_MAX + 5];
};

struct sxi_import_marker {
	char	 transaction[64];
	char	 destination[SXI_V1_APPLICATION_ID_MAX + 5];
	char	 application_id[SXI_V1_APPLICATION_ID_MAX + 1];
	uint64_t release_sequence;
	uint32_t inventory_count;
	uint8_t release_id[SXI_V1_DIGEST_SIZE];
	uint8_t manifest_digest[SXI_V1_DIGEST_SIZE];
	uint8_t payload_digest[SXI_V1_DIGEST_SIZE];
	uint8_t signature_digest[SXI_V1_DIGEST_SIZE];
	uint8_t certificate_digest[SXI_V1_DIGEST_SIZE];
};

struct sxi_import_marker_name {
	char	 name[80];
};

static int
import_fail(struct sxi_import *import, const char *error)
{

	if (import->error == NULL)
		import->error = error;
	return (-1);
}

static int
mount_id(struct sxi_import *import, int descriptor, uint64_t *identifier,
    const char *error)
{
	struct statx status;

	memset(&status, 0, sizeof(status));
	if (statx(descriptor, "", AT_EMPTY_PATH | AT_NO_AUTOMOUNT,
	    STATX_MNT_ID, &status) == -1 ||
	    (status.stx_mask & STATX_MNT_ID) == 0)
		return (import_fail(import, error));
	*identifier = status.stx_mnt_id;
	return (0);
}

static int
mount_matches(struct sxi_import *import, int descriptor, uint64_t expected,
    const char *error)
{
	uint64_t identifier;

	identifier = 0;
	if (mount_id(import, descriptor, &identifier,
	    "SXI_IMPORT_MOUNT_ID_UNAVAILABLE") != 0)
		return (-1);
	if (identifier != expected)
		return (import_fail(import, error));
	return (0);
}

static bool
mount_is(int descriptor, uint64_t expected)
{
	struct statx status;

	memset(&status, 0, sizeof(status));
	return (statx(descriptor, "", AT_EMPTY_PATH | AT_NO_AUTOMOUNT,
	    STATX_MNT_ID, &status) == 0 &&
	    (status.stx_mask & STATX_MNT_ID) != 0 &&
	    status.stx_mnt_id == expected);
}

static bool
metadata_is_exact(int descriptor)
{
	unsigned long flags, allowed;
	ssize_t length;

	errno = 0;
	length = flistxattr(descriptor, NULL, 0);
	if (length > 0)
		return (false);
	if (length == -1 && errno != ENOTSUP && errno != EOPNOTSUPP)
		return (false);
	flags = 0;
	if (ioctl(descriptor, FS_IOC_GETFLAGS, &flags) == 0) {
		allowed = FS_EXTENT_FL | FS_INDEX_FL | FS_INLINE_DATA_FL |
		    FS_ENCRYPT_FL;
		if ((flags & ~allowed) != 0)
			return (false);
	} else if (errno != ENOTTY && errno != EOPNOTSUPP && errno != EINVAL) {
		return (false);
	}
	return (true);
}

static int
metadata_exact(struct sxi_import *import, int descriptor)
{

	if (!metadata_is_exact(descriptor))
		return (import_fail(import, "SXI_IMPORT_FORBIDDEN_METADATA"));
	return (0);
}

static bool
stat_stable(const struct stat *before, const struct stat *after)
{

	return (before->st_dev == after->st_dev &&
	    before->st_ino == after->st_ino &&
	    before->st_mode == after->st_mode &&
	    before->st_nlink == after->st_nlink &&
	    before->st_size == after->st_size &&
	    before->st_mtim.tv_sec == after->st_mtim.tv_sec &&
	    before->st_mtim.tv_nsec == after->st_mtim.tv_nsec &&
	    before->st_ctim.tv_sec == after->st_ctim.tv_sec &&
	    before->st_ctim.tv_nsec == after->st_ctim.tv_nsec);
}

static int
directory_stream(struct sxi_import *import, int descriptor, DIR **stream)
{
	int duplicate;

	*stream = NULL;
	duplicate = fcntl(descriptor, F_DUPFD_CLOEXEC, 0);
	if (duplicate == -1)
		return (import_fail(import, "SXI_IMPORT_DESCRIPTOR"));
	*stream = fdopendir(duplicate);
	if (*stream == NULL) {
		(void)close(duplicate);
		return (import_fail(import, "SXI_IMPORT_DIRECTORY"));
	}
	return (0);
}

static int
directory_exact(struct sxi_import *import, int descriptor,
    const char *const *expected, size_t expected_count)
{
	struct dirent *entry;
	DIR *stream;
	size_t index;
	bool *seen;
	int result;

	seen = calloc(expected_count, sizeof(*seen));
	if (seen == NULL)
		return (import_fail(import, "SXI_IMPORT_MEMORY"));
	stream = NULL;
	result = -1;
	if (directory_stream(import, descriptor, &stream) != 0 ||
	    stream == NULL)
		goto done;
	errno = 0;
	while ((entry = readdir(stream)) != NULL) {
		if (strcmp(entry->d_name, ".") == 0 ||
		    strcmp(entry->d_name, "..") == 0)
			continue;
		for (index = 0; index < expected_count; index++) {
			if (strcmp(entry->d_name, expected[index]) == 0)
				break;
		}
		if (index == expected_count || seen[index]) {
			(void)import_fail(import, "SXI_IMPORT_CONTROL_LAYOUT");
			goto done;
		}
		seen[index] = true;
	}
	if (errno != 0) {
		(void)import_fail(import, "SXI_IMPORT_DIRECTORY");
		goto done;
	}
	for (index = 0; index < expected_count; index++) {
		if (!seen[index]) {
			(void)import_fail(import, "SXI_IMPORT_CONTROL_LAYOUT");
			goto done;
		}
	}
	result = 0;
done:
	if (stream != NULL)
		(void)closedir(stream);
	free(seen);
	return (result);
}

static int
open_control_directory(struct sxi_import *import, int parent,
    const char *name, int *descriptor, struct stat *status)
{

	*descriptor = openat(parent, name,
	    O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
	if (*descriptor == -1 || fstat(*descriptor, status) == -1 ||
	    !S_ISDIR(status->st_mode) ||
	    status->st_dev != import->source_device ||
	    (status->st_mode & 07777) != 0555)
		return (import_fail(import, "SXI_IMPORT_CONTROL_MUTABLE"));
	if (mount_matches(import, *descriptor, import->source_mount,
	    "SXI_IMPORT_MOUNT_CROSSING") != 0 ||
	    metadata_exact(import, *descriptor) != 0)
		return (-1);
	return (0);
}

static int
open_control_file(struct sxi_import *import, int parent, const char *name,
    int *descriptor, struct stat *status)
{

	*descriptor = openat(parent, name,
	    O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
	if (*descriptor == -1 || fstat(*descriptor, status) == -1 ||
	    !S_ISREG(status->st_mode) ||
	    status->st_dev != import->source_device ||
	    status->st_nlink != 1 || (status->st_mode & 07777) != 0444)
		return (import_fail(import, "SXI_IMPORT_CONTROL_MUTABLE"));
	if (mount_matches(import, *descriptor, import->source_mount,
	    "SXI_IMPORT_MOUNT_CROSSING") != 0 ||
	    metadata_exact(import, *descriptor) != 0)
		return (-1);
	return (0);
}

static int
read_manifest(struct sxi_import *import, uint8_t **data, size_t *length)
{
	struct stat after, before;
	ssize_t received;
	size_t offset;
	int descriptor;

	descriptor = -1;
	if (open_control_file(import, import->control, "Manifest.cbor",
	    &descriptor, &before) != 0)
		goto failed;
	if (before.st_size < 0 || (uintmax_t)before.st_size >
	    SXI_V1_MANIFEST_MAX) {
		(void)import_fail(import, "SXI_V1_RESOURCE_LIMIT");
		goto failed;
	}
	*length = (size_t)before.st_size;
	*data = malloc(*length == 0 ? 1 : *length);
	if (*data == NULL) {
		(void)import_fail(import, "SXI_IMPORT_MEMORY");
		goto failed;
	}
	offset = 0;
	while (offset < *length) {
		received = read(descriptor, *data + offset, *length - offset);
		if (received == -1 && errno == EINTR)
			continue;
		if (received <= 0) {
			(void)import_fail(import, "SXI_IMPORT_READ");
			goto failed;
		}
		offset += (size_t)received;
	}
	if (fstat(descriptor, &after) == -1 || !stat_stable(&before, &after) ||
	    metadata_exact(import, descriptor) != 0) {
		(void)import_fail(import, "SXI_IMPORT_SOURCE_CHANGED");
		goto failed;
	}
	(void)close(descriptor);
	return (0);
failed:
	if (descriptor != -1)
		(void)close(descriptor);
	free(*data);
	*data = NULL;
	*length = 0;
	return (-1);
}

static bool
component_valid(const char *name)
{
	const unsigned char *input;
	size_t length;

	length = strlen(name);
	if (length == 0 || length > 255 || strcmp(name, ".") == 0 ||
	    strcmp(name, "..") == 0 || strncmp(name, ".six-", 5) == 0)
		return (false);
	for (input = (const unsigned char *)name; *input != '\0'; input++) {
		if ((*input >= 'A' && *input <= 'Z') ||
		    (*input >= 'a' && *input <= 'z') ||
		    (*input >= '0' && *input <= '9') || *input == '.' ||
		    *input == '_' || *input == '+' || *input == '-')
			continue;
		return (false);
	}
	return (true);
}

static bool
path_join(char output[SXI_V1_PATH_MAX + 1], const char *prefix,
    const char *name)
{
	size_t name_length, prefix_length;

	name_length = strlen(name);
	prefix_length = strlen(prefix);
	if (prefix_length > SXI_V1_PATH_MAX ||
	    name_length > SXI_V1_PATH_MAX - prefix_length ||
	    (prefix_length != 0 &&
	    name_length == SXI_V1_PATH_MAX - prefix_length))
		return (false);
	memcpy(output, prefix, prefix_length);
	if (prefix_length != 0)
		output[prefix_length++] = '/';
	memcpy(output + prefix_length, name, name_length + 1);
	return (true);
}

static unsigned char
ascii_fold(unsigned char byte)
{

	if (byte >= 'A' && byte <= 'Z')
		return ((unsigned char)(byte + ('a' - 'A')));
	return (byte);
}

static bool
folded_equal(const char *path,
    const struct sxi_v1_untrusted_inventory_entry *entry)
{
	size_t index, length;

	length = strlen(path);
	if (length != entry->path_length)
		return (false);
	for (index = 0; index < length; index++) {
		if (ascii_fold((unsigned char)path[index]) !=
		    ascii_fold((unsigned char)entry->path[index]))
			return (false);
	}
	return (true);
}

static int
path_compare(const char *path,
    const struct sxi_v1_untrusted_inventory_entry *entry)
{
	size_t common, length;
	int comparison;

	length = strlen(path);
	common = length < entry->path_length ? length : entry->path_length;
	comparison = memcmp(path, entry->path, common);
	if (comparison != 0)
		return (comparison);
	if (length < entry->path_length)
		return (-1);
	if (length > entry->path_length)
		return (1);
	return (0);
}

static const struct sxi_v1_untrusted_inventory_entry *
inventory_find(struct sxi_import *import, const char *path, size_t *position)
{
	size_t first, last, middle;
	int comparison;

	first = 0;
	last = import->manifest.inventory_count;
	while (first < last) {
		middle = first + (last - first) / 2;
		comparison = path_compare(path,
		    &import->manifest.inventory[middle]);
		if (comparison == 0) {
			*position = middle;
			return (&import->manifest.inventory[middle]);
		}
		if (comparison < 0)
			last = middle;
		else
			first = middle + 1;
	}
	return (NULL);
}

static bool
inventory_case_collision(struct sxi_import *import, const char *path)
{
	size_t index;

	for (index = 0; index < import->manifest.inventory_count; index++) {
		if (folded_equal(path, &import->manifest.inventory[index]))
			return (true);
	}
	return (false);
}

static int
write_all(struct sxi_import *import, int descriptor, const uint8_t *data,
    size_t length)
{
	ssize_t written;
	size_t offset;

	offset = 0;
	while (offset < length) {
		written = write(descriptor, data + offset, length - offset);
		if (written == -1 && errno == EINTR)
			continue;
		if (written <= 0)
			return (import_fail(import, "SXI_IMPORT_WRITE"));
		offset += (size_t)written;
	}
	return (0);
}

static int
digest_memory(struct sxi_import *import, const uint8_t *data, size_t length,
    uint8_t digest[SXI_V1_DIGEST_SIZE])
{
	unsigned int digest_length;

	digest_length = 0;
	if (EVP_Digest(data, length, digest, &digest_length,
	    EVP_sha256(), NULL) != 1 || digest_length != SXI_V1_DIGEST_SIZE)
		return (import_fail(import, "SXI_IMPORT_DIGEST"));
	return (0);
}

static int
digest_descriptor(struct sxi_import *import, int descriptor,
    const struct stat *before, uint8_t digest[SXI_V1_DIGEST_SIZE])
{
	EVP_MD_CTX *context;
	struct stat after;
	uint8_t buffer[65536];
	unsigned int digest_length;
	ssize_t received;
	int result;

	context = EVP_MD_CTX_new();
	result = -1;
	if (context == NULL ||
	    EVP_DigestInit_ex(context, EVP_sha256(), NULL) != 1) {
		(void)import_fail(import, "SXI_IMPORT_DIGEST");
		goto done;
	}
	for (;;) {
		received = read(descriptor, buffer, sizeof(buffer));
		if (received == -1 && errno == EINTR)
			continue;
		if (received == 0)
			break;
		if (received < 0) {
			(void)import_fail(import, "SXI_IMPORT_READ");
			goto done;
		}
		if (EVP_DigestUpdate(context, buffer, (size_t)received) != 1) {
			(void)import_fail(import, "SXI_IMPORT_DIGEST");
			goto done;
		}
	}
	digest_length = 0;
	if (EVP_DigestFinal_ex(context, digest, &digest_length) != 1 ||
	    digest_length != SXI_V1_DIGEST_SIZE) {
		(void)import_fail(import, "SXI_IMPORT_DIGEST");
		goto done;
	}
	if (fstat(descriptor, &after) == -1 ||
	    !stat_stable(before, &after) ||
	    metadata_exact(import, descriptor) != 0) {
		(void)import_fail(import, "SXI_IMPORT_SOURCE_CHANGED");
		goto done;
	}
	result = 0;
done:
	EVP_MD_CTX_free(context);
	return (result);
}

static int
digest_source_control(struct sxi_import *import, int parent,
    const char *name, uint8_t digest[SXI_V1_DIGEST_SIZE])
{
	struct stat before;
	int descriptor, result;

	descriptor = -1;
	if (open_control_file(import, parent, name, &descriptor, &before) != 0)
		return (-1);
	if (before.st_size <= 0 ||
	    (uintmax_t)before.st_size > SXI_IMPORT_CONTROL_MAX) {
		(void)close(descriptor);
		return (import_fail(import, "SXI_IMPORT_CONTROL_SIZE"));
	}
	result = digest_descriptor(import, descriptor, &before, digest);
	if (close(descriptor) == -1 && result == 0)
		result = import_fail(import, "SXI_IMPORT_CLOSE");
	return (result);
}

static int
write_control_file(struct sxi_import *import, int parent, const char *name,
    const uint8_t *data, size_t length)
{
	int descriptor, result;

	descriptor = openat(parent, name, O_WRONLY | O_CLOEXEC | O_CREAT |
	    O_EXCL | O_NOFOLLOW, 0600);
	if (descriptor == -1)
		return (import_fail(import, "SXI_IMPORT_WRITE"));
	result = mount_matches(import, descriptor, import->target_mount,
	    "SXI_IMPORT_MOUNT_CROSSING");
	if (result == 0)
		result = metadata_exact(import, descriptor);
	if (result == 0)
		result = write_all(import, descriptor, data, length);
	if (result == 0 && fsync(descriptor) == -1)
		result = import_fail(import, "SXI_IMPORT_SYNC");
	if (result == 0 && fchmod(descriptor, 0444) == -1)
		result = import_fail(import, "SXI_IMPORT_MODE");
	if (result == 0 && fsync(descriptor) == -1)
		result = import_fail(import, "SXI_IMPORT_SYNC");
	if (close(descriptor) == -1 && result == 0)
		result = import_fail(import, "SXI_IMPORT_CLOSE");
	return (result);
}

static int
copy_control_file(struct sxi_import *import, int source_parent,
    int target_parent, const char *name,
    const uint8_t expected[SXI_V1_DIGEST_SIZE])
{
	EVP_MD_CTX *digest;
	struct stat after, before;
	uint8_t buffer[65536], calculated[SXI_V1_DIGEST_SIZE];
	unsigned int digest_length;
	ssize_t received;
	int source, target, result;

	digest = NULL;
	source = -1;
	target = -1;
	result = -1;
	if (open_control_file(import, source_parent, name, &source,
	    &before) != 0 || source == -1)
		goto done;
	if (before.st_size <= 0 ||
	    (uintmax_t)before.st_size > SXI_IMPORT_CONTROL_MAX) {
		(void)import_fail(import, "SXI_IMPORT_CONTROL_SIZE");
		goto done;
	}
	target = openat(target_parent, name, O_WRONLY | O_CLOEXEC | O_CREAT |
	    O_EXCL | O_NOFOLLOW, 0600);
	if (target == -1) {
		(void)import_fail(import, "SXI_IMPORT_WRITE");
		goto done;
	}
	if (mount_matches(import, target, import->target_mount,
	    "SXI_IMPORT_MOUNT_CROSSING") != 0 ||
	    metadata_exact(import, target) != 0)
		goto done;
	digest = EVP_MD_CTX_new();
	if (digest == NULL ||
	    EVP_DigestInit_ex(digest, EVP_sha256(), NULL) != 1) {
		(void)import_fail(import, "SXI_IMPORT_DIGEST");
		goto done;
	}
	for (;;) {
		received = read(source, buffer, sizeof(buffer));
		if (received == -1 && errno == EINTR)
			continue;
		if (received == 0)
			break;
		if (received < 0 ||
		    EVP_DigestUpdate(digest, buffer, (size_t)received) != 1 ||
		    write_all(import, target, buffer, (size_t)received) != 0) {
			if (received < 0)
				(void)import_fail(import, "SXI_IMPORT_READ");
			else if (import->error == NULL)
				(void)import_fail(import, "SXI_IMPORT_DIGEST");
			goto done;
		}
	}
	if (fstat(source, &after) == -1 || !stat_stable(&before, &after) ||
	    metadata_exact(import, source) != 0) {
		(void)import_fail(import, "SXI_IMPORT_SOURCE_CHANGED");
		goto done;
	}
	digest_length = 0;
	if (EVP_DigestFinal_ex(digest, calculated, &digest_length) != 1 ||
	    digest_length != sizeof(calculated)) {
		(void)import_fail(import, "SXI_IMPORT_DIGEST");
		goto done;
	}
	if (memcmp(calculated, expected, sizeof(calculated)) != 0) {
		(void)import_fail(import, "SXI_IMPORT_SOURCE_CHANGED");
		goto done;
	}
	if (fsync(target) == -1) {
		(void)import_fail(import, "SXI_IMPORT_SYNC");
		goto done;
	}
	if (fchmod(target, 0444) == -1) {
		(void)import_fail(import, "SXI_IMPORT_MODE");
		goto done;
	}
	if (fsync(target) == -1) {
		(void)import_fail(import, "SXI_IMPORT_SYNC");
		goto done;
	}
	result = 0;
done:
	EVP_MD_CTX_free(digest);
	if (target != -1 && close(target) == -1 && result == 0)
		result = import_fail(import, "SXI_IMPORT_CLOSE");
	if (source != -1)
		(void)close(source);
	return (result);
}

static int
copy_payload_file(struct sxi_import *import, int source_parent,
    int target_parent, const char *name, const struct stat *entry_status,
    const struct sxi_v1_untrusted_inventory_entry *expected)
{
	EVP_MD_CTX *digest;
	struct stat after, before;
	uint8_t buffer[65536], calculated[SXI_V1_DIGEST_SIZE];
	unsigned int digest_length;
	ssize_t received;
	int source, target, result;

	digest = NULL;
	target = -1;
	result = -1;
	source = openat(source_parent, name,
	    O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
	if (source == -1 || fstat(source, &before) == -1 ||
	    !stat_stable(entry_status, &before)) {
		(void)import_fail(import, "SXI_IMPORT_SOURCE_CHANGED");
		goto done;
	}
	if (mount_matches(import, source, import->source_mount,
	    "SXI_IMPORT_MOUNT_CROSSING") != 0 ||
	    metadata_exact(import, source) != 0)
		goto done;
	target = openat(target_parent, name, O_WRONLY | O_CLOEXEC | O_CREAT |
	    O_EXCL | O_NOFOLLOW, 0600);
	if (target == -1) {
		(void)import_fail(import, "SXI_IMPORT_WRITE");
		goto done;
	}
	if (mount_matches(import, target, import->target_mount,
	    "SXI_IMPORT_MOUNT_CROSSING") != 0 ||
	    metadata_exact(import, target) != 0)
		goto done;
	digest = EVP_MD_CTX_new();
	if (digest == NULL ||
	    EVP_DigestInit_ex(digest, EVP_sha256(), NULL) != 1) {
		(void)import_fail(import, "SXI_IMPORT_DIGEST");
		goto done;
	}
	for (;;) {
		received = read(source, buffer, sizeof(buffer));
		if (received == -1 && errno == EINTR)
			continue;
		if (received == 0)
			break;
		if (received < 0) {
			(void)import_fail(import, "SXI_IMPORT_READ");
			goto done;
		}
		if (EVP_DigestUpdate(digest, buffer, (size_t)received) != 1) {
			(void)import_fail(import, "SXI_IMPORT_DIGEST");
			goto done;
		}
		if (write_all(import, target, buffer, (size_t)received) != 0)
			goto done;
	}
	if (fstat(source, &after) == -1 || !stat_stable(&before, &after) ||
	    metadata_exact(import, source) != 0) {
		(void)import_fail(import, "SXI_IMPORT_SOURCE_CHANGED");
		goto done;
	}
	digest_length = 0;
	if (EVP_DigestFinal_ex(digest, calculated, &digest_length) != 1 ||
	    digest_length != sizeof(calculated)) {
		(void)import_fail(import, "SXI_IMPORT_DIGEST");
		goto done;
	}
	if (memcmp(calculated, expected->digest, sizeof(calculated)) != 0) {
		(void)import_fail(import, "SXI_IMPORT_DIGEST_MISMATCH");
		goto done;
	}
	if (fsync(target) == -1) {
		(void)import_fail(import, "SXI_IMPORT_SYNC");
		goto done;
	}
	if (fchmod(target, expected->mode) == -1) {
		(void)import_fail(import, "SXI_IMPORT_MODE");
		goto done;
	}
	if (fsync(target) == -1) {
		(void)import_fail(import, "SXI_IMPORT_SYNC");
		goto done;
	}
	result = 0;
done:
	EVP_MD_CTX_free(digest);
	if (target != -1 && close(target) == -1 && result == 0)
		result = import_fail(import, "SXI_IMPORT_CLOSE");
	if (source != -1)
		(void)close(source);
	return (result);
}

static int
payload_walk(struct sxi_import *import, int source, int target,
    const char *prefix, unsigned depth)
{
	const struct sxi_v1_untrusted_inventory_entry *expected;
	struct stat after, before, child_before, entry_after, entry_before;
	struct dirent *entry;
	DIR *stream;
	char path[SXI_V1_PATH_MAX + 1];
	size_t position;
	int child_source, child_target, result;

	stream = NULL;
	result = -1;
	if (depth > SXI_IMPORT_DEPTH_MAX)
		return (import_fail(import, "SXI_IMPORT_DEPTH"));
	if (fstat(source, &before) == -1 || !S_ISDIR(before.st_mode) ||
	    before.st_dev != import->source_device)
		return (import_fail(import, "SXI_IMPORT_SOURCE_CHANGED"));
	if (mount_matches(import, source, import->source_mount,
	    "SXI_IMPORT_MOUNT_CROSSING") != 0 ||
	    mount_matches(import, target, import->target_mount,
	    "SXI_IMPORT_MOUNT_CROSSING") != 0 ||
	    metadata_exact(import, source) != 0 ||
	    metadata_exact(import, target) != 0)
		return (-1);
	if (directory_stream(import, source, &stream) != 0 || stream == NULL)
		return (-1);
	for (;;) {
		errno = 0;
		entry = readdir(stream);
		if (entry == NULL)
			break;
		if (strcmp(entry->d_name, ".") == 0 ||
		    strcmp(entry->d_name, "..") == 0)
			continue;
		if (depth == 0 && strcmp(entry->d_name, "SXI") == 0)
			continue;
		if (depth >= SXI_IMPORT_DEPTH_MAX) {
			(void)import_fail(import, "SXI_IMPORT_DEPTH");
			goto done;
		}
		if (!component_valid(entry->d_name)) {
			(void)import_fail(import, "SXI_IMPORT_PATH");
			goto done;
		}
		if (!path_join(path, prefix, entry->d_name)) {
			(void)import_fail(import, "SXI_IMPORT_PATH");
			goto done;
		}
		if (fstatat(source, entry->d_name, &entry_before,
		    AT_SYMLINK_NOFOLLOW) == -1) {
			(void)import_fail(import, "SXI_IMPORT_SOURCE_CHANGED");
			goto done;
		}
		if (S_ISLNK(entry_before.st_mode)) {
			(void)import_fail(import, "SXI_IMPORT_LINK");
			goto done;
		}
		if (entry_before.st_dev != import->source_device) {
			(void)import_fail(import, "SXI_IMPORT_MOUNT_CROSSING");
			goto done;
		}
		if (!S_ISDIR(entry_before.st_mode) &&
		    !S_ISREG(entry_before.st_mode)) {
			(void)import_fail(import, "SXI_IMPORT_OBJECT_TYPE");
			goto done;
		}
		expected = inventory_find(import, path, &position);
		if (expected == NULL) {
			(void)import_fail(import,
			    inventory_case_collision(import, path) ?
			    "SXI_IMPORT_CASE_COLLISION" :
			    "SXI_IMPORT_EXTRA_ENTRY");
			goto done;
		}
		if (import->seen[position]) {
			(void)import_fail(import, "SXI_IMPORT_DUPLICATE_ENTRY");
			goto done;
		}
		import->seen[position] = true;
		if ((S_ISDIR(entry_before.st_mode) && expected->kind != 1) ||
		    (S_ISREG(entry_before.st_mode) && expected->kind == 1)) {
			(void)import_fail(import, "SXI_IMPORT_KIND_MISMATCH");
			goto done;
		}
		if ((entry_before.st_mode & 07777) != expected->mode) {
			(void)import_fail(import, "SXI_IMPORT_MODE_MISMATCH");
			goto done;
		}
		if (S_ISREG(entry_before.st_mode) &&
		    entry_before.st_nlink != 1) {
			(void)import_fail(import, "SXI_IMPORT_LINK");
			goto done;
		}
		if (S_ISREG(entry_before.st_mode) &&
		    (entry_before.st_size < 0 ||
		    (uint64_t)entry_before.st_size != expected->size)) {
			(void)import_fail(import, "SXI_IMPORT_SIZE_MISMATCH");
			goto done;
		}
		if (S_ISDIR(entry_before.st_mode)) {
			child_source = openat(source, entry->d_name,
			    O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
			if (child_source == -1 ||
			    fstat(child_source, &child_before) == -1 ||
			    !stat_stable(&entry_before, &child_before) ||
			    mount_matches(import, child_source,
			    import->source_mount,
			    "SXI_IMPORT_MOUNT_CROSSING") != 0 ||
			    metadata_exact(import, child_source) != 0) {
				if (child_source != -1)
					(void)close(child_source);
				if (import->error == NULL)
					(void)import_fail(import,
					    "SXI_IMPORT_SOURCE_CHANGED");
				goto done;
			}
			if (mkdirat(target, entry->d_name, 0700) == -1) {
				(void)close(child_source);
				(void)import_fail(import, "SXI_IMPORT_WRITE");
				goto done;
			}
			child_target = openat(target, entry->d_name,
			    O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
			if (child_target == -1 ||
			    mount_matches(import, child_target,
			    import->target_mount,
			    "SXI_IMPORT_MOUNT_CROSSING") != 0 ||
			    metadata_exact(import, child_target) != 0) {
				(void)close(child_source);
				if (child_target != -1)
					(void)close(child_target);
				(void)import_fail(import,
				    "SXI_IMPORT_DIRECTORY");
				goto done;
			}
			if (payload_walk(import, child_source, child_target,
			    path, depth + 1) != 0) {
				(void)close(child_source);
				(void)close(child_target);
				goto done;
			}
			if (fchmod(child_target, expected->mode) == -1) {
				(void)import_fail(import, "SXI_IMPORT_MODE");
				(void)close(child_source);
				(void)close(child_target);
				goto done;
			}
			if (fsync(child_target) == -1) {
				(void)import_fail(import, "SXI_IMPORT_SYNC");
				(void)close(child_source);
				(void)close(child_target);
				goto done;
			}
			if (metadata_exact(import, child_source) != 0) {
				(void)close(child_source);
				(void)close(child_target);
				goto done;
			}
			(void)close(child_source);
			(void)close(child_target);
			if (fstatat(source, entry->d_name, &entry_after,
			    AT_SYMLINK_NOFOLLOW) == -1 ||
			    !stat_stable(&entry_before, &entry_after)) {
				(void)import_fail(import,
				    "SXI_IMPORT_SOURCE_CHANGED");
				goto done;
			}
		} else if (copy_payload_file(import, source, target,
		    entry->d_name, &entry_before, expected) != 0) {
			goto done;
		}
	}
	if (errno != 0) {
		(void)import_fail(import, "SXI_IMPORT_DIRECTORY");
		goto done;
	}
	if (fstat(source, &after) == -1 || !stat_stable(&before, &after) ||
	    metadata_exact(import, source) != 0) {
		(void)import_fail(import, "SXI_IMPORT_SOURCE_CHANGED");
		goto done;
	}
	result = 0;
done:
	(void)closedir(stream);
	return (result);
}

static int
remove_tree_at(struct sxi_import *import, int parent, const char *name,
    unsigned depth)
{
	struct stat status;
	struct dirent *entry;
	DIR *stream;
	int child, result;

	if (depth > SXI_IMPORT_DEPTH_MAX)
		return (import_fail(import, "SXI_IMPORT_RECOVERY"));
	if (fstatat(parent, name, &status, AT_SYMLINK_NOFOLLOW) == -1)
		return (errno == ENOENT ? 0 :
		    import_fail(import, "SXI_IMPORT_RECOVERY"));
	if (!S_ISDIR(status.st_mode))
		return (unlinkat(parent, name, 0) == 0 ? 0 :
		    import_fail(import, "SXI_IMPORT_RECOVERY"));
	if (status.st_dev != import->target_device)
		return (import_fail(import, "SXI_IMPORT_RECOVERY"));
	child = openat(parent, name,
	    O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
	if (child == -1 || !mount_is(child, import->target_mount)) {
		if (child != -1)
			(void)close(child);
		return (import_fail(import, "SXI_IMPORT_RECOVERY"));
	}
	if (fchmod(child, 0700) == -1) {
		(void)close(child);
		return (import_fail(import, "SXI_IMPORT_RECOVERY"));
	}
	stream = NULL;
	result = -1;
	if (directory_stream(import, child, &stream) != 0 || stream == NULL)
		goto done;
	for (;;) {
		errno = 0;
		entry = readdir(stream);
		if (entry == NULL)
			break;
		if (strcmp(entry->d_name, ".") == 0 ||
		    strcmp(entry->d_name, "..") == 0)
			continue;
		if (remove_tree_at(import, child, entry->d_name,
		    depth + 1) != 0)
			goto done;
	}
	if (errno != 0) {
		(void)import_fail(import, "SXI_IMPORT_RECOVERY");
		goto done;
	}
	result = 0;
done:
	if (stream != NULL)
		(void)closedir(stream);
	(void)close(child);
	if (result == 0 && unlinkat(parent, name, AT_REMOVEDIR) == -1)
		result = import_fail(import, "SXI_IMPORT_RECOVERY");
	return (result);
}

static bool
transaction_name_valid(const char *name)
{
	size_t index;

	if (strlen(name) != 44 || strncmp(name, ".six-import-", 12) != 0)
		return (false);
	for (index = 12; index < 44; index++) {
		if (!((name[index] >= '0' && name[index] <= '9') ||
		    (name[index] >= 'a' && name[index] <= 'f')))
			return (false);
	}
	return (true);
}

static bool
application_id_valid(const char *identifier)
{
	size_t index, length;

	length = strlen(identifier);
	if (length == 0 || length > SXI_V1_APPLICATION_ID_MAX)
		return (false);
	for (index = 0; index < length; index++) {
		if ((identifier[index] >= 'a' && identifier[index] <= 'z') ||
		    (identifier[index] >= '0' && identifier[index] <= '9'))
			continue;
		if (index != 0 && index + 1 != length &&
		    (identifier[index] == '.' || identifier[index] == '-'))
			continue;
		return (false);
	}
	return (true);
}

static bool
hex_decode(const char *text, uint8_t output[SXI_V1_DIGEST_SIZE])
{
	size_t index;
	unsigned high, low;

	if (strlen(text) != SXI_V1_DIGEST_SIZE * 2)
		return (false);
	for (index = 0; index < SXI_V1_DIGEST_SIZE; index++) {
		high = (unsigned)(text[index * 2] >= '0' &&
		    text[index * 2] <= '9' ? text[index * 2] - '0' :
		    text[index * 2] >= 'a' && text[index * 2] <= 'f' ?
		    text[index * 2] - 'a' + 10 : 16);
		low = (unsigned)(text[index * 2 + 1] >= '0' &&
		    text[index * 2 + 1] <= '9' ? text[index * 2 + 1] - '0' :
		    text[index * 2 + 1] >= 'a' &&
		    text[index * 2 + 1] <= 'f' ?
		    text[index * 2 + 1] - 'a' + 10 : 16);
		if (high > 15 || low > 15)
			return (false);
		output[index] = (uint8_t)((high << 4) | low);
	}
	return (true);
}

static void
hex_encode(const uint8_t input[SXI_V1_DIGEST_SIZE],
    char output[SXI_V1_DIGEST_SIZE * 2 + 1])
{
	static const char hexadecimal[] = "0123456789abcdef";
	size_t index;

	for (index = 0; index < SXI_V1_DIGEST_SIZE; index++) {
		output[index * 2] = hexadecimal[input[index] >> 4];
		output[index * 2 + 1] = hexadecimal[input[index] & 0x0f];
	}
	output[SXI_V1_DIGEST_SIZE * 2] = '\0';
}

static bool
decimal_u64(const char *text, uint64_t *value)
{
	char canonical[32], *end;
	uintmax_t parsed;

	if (text[0] == '\0')
		return (false);
	errno = 0;
	parsed = strtoumax(text, &end, 10);
	if (errno != 0 || *end != '\0' || parsed > UINT64_MAX)
		return (false);
	(void)snprintf(canonical, sizeof(canonical), "%" PRIuMAX, parsed);
	if (strcmp(canonical, text) != 0)
		return (false);
	*value = (uint64_t)parsed;
	return (true);
}

static bool
marker_read(struct sxi_import *import, const char *name,
    struct sxi_import_marker *marker)
{
	struct stat after, before;
	char buffer[2048], expected_destination[SXI_V1_APPLICATION_ID_MAX + 5];
	char expected_name[80], *cursor, *end, *fields[10];
	ssize_t received;
	size_t index, length, offset;
	uint64_t inventory_count;
	int descriptor;

	memset(marker, 0, sizeof(*marker));
	length = strlen(name);
	if (length <= 7 || strcmp(name + length - 7, ".marker") != 0 ||
	    length - 7 >= sizeof(marker->transaction))
		return (false);
	memcpy(marker->transaction, name, length - 7);
	marker->transaction[length - 7] = '\0';
	if (!transaction_name_valid(marker->transaction))
		return (false);
	(void)snprintf(expected_name, sizeof(expected_name), "%s.marker",
	    marker->transaction);
	if (strcmp(expected_name, name) != 0)
		return (false);
	descriptor = openat(import->applications, name,
	    O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
	if (descriptor == -1 || fstat(descriptor, &before) == -1 ||
	    !S_ISREG(before.st_mode) || before.st_nlink != 1 ||
	    (before.st_mode & 07777) != 0444 || before.st_size <= 0 ||
	    (uintmax_t)before.st_size >= sizeof(buffer) ||
	    before.st_uid != geteuid() ||
	    before.st_dev != import->target_device ||
	    !mount_is(descriptor, import->target_mount) ||
	    !metadata_is_exact(descriptor)) {
		if (descriptor != -1)
			(void)close(descriptor);
		return (false);
	}
	offset = 0;
	while (offset < (size_t)before.st_size) {
		received = read(descriptor, buffer + offset,
		    (size_t)before.st_size - offset);
		if (received == -1 && errno == EINTR)
			continue;
		if (received <= 0) {
			(void)close(descriptor);
			return (false);
		}
		offset += (size_t)received;
	}
	if (fstat(descriptor, &after) == -1 ||
	    !stat_stable(&before, &after)) {
		(void)close(descriptor);
		return (false);
	}
	(void)close(descriptor);
	buffer[offset] = '\0';
	if (strncmp(buffer, SXI_IMPORT_MARKER_MAGIC,
	    strlen(SXI_IMPORT_MARKER_MAGIC)) != 0)
		return (false);
	cursor = buffer + strlen(SXI_IMPORT_MARKER_MAGIC);
	for (index = 0; index < sizeof(fields) / sizeof(fields[0]); index++) {
		fields[index] = cursor;
		end = strchr(cursor, '\n');
		if (end == NULL)
			return (false);
		*end = '\0';
		cursor = end + 1;
	}
	if (*cursor != '\0' || strcmp(fields[0], marker->transaction) != 0 ||
	    !application_id_valid(fields[2]))
		return (false);
	(void)snprintf(expected_destination, sizeof(expected_destination),
	    "%s.sxi", fields[2]);
	if (strcmp(fields[1], expected_destination) != 0 ||
	    !component_valid(fields[1]) ||
	    !decimal_u64(fields[3], &marker->release_sequence) ||
	    !hex_decode(fields[4], marker->release_id) ||
	    !hex_decode(fields[5], marker->manifest_digest) ||
	    !hex_decode(fields[6], marker->payload_digest) ||
	    !hex_decode(fields[7], marker->signature_digest) ||
	    !hex_decode(fields[8], marker->certificate_digest) ||
	    !decimal_u64(fields[9], &inventory_count) || inventory_count == 0 ||
	    inventory_count > SXI_V1_INVENTORY_MAX)
		return (false);
	marker->inventory_count = (uint32_t)inventory_count;
	(void)snprintf(marker->destination, sizeof(marker->destination), "%s",
	    fields[1]);
	(void)snprintf(marker->application_id,
	    sizeof(marker->application_id), "%s", fields[2]);
	return (true);
}

static bool
marker_matches_candidate(const struct sxi_import *import,
    const struct sxi_import_marker *marker)
{

	return (strcmp(marker->destination, import->destination) == 0 &&
	    strcmp(marker->application_id,
	    import->manifest.application_id) == 0 &&
	    marker->release_sequence == import->manifest.release_sequence &&
	    marker->inventory_count == import->manifest.inventory_count &&
	    memcmp(marker->release_id, import->manifest.release_id,
	    SXI_V1_DIGEST_SIZE) == 0 &&
	    memcmp(marker->manifest_digest, import->manifest_digest,
	    SXI_V1_DIGEST_SIZE) == 0 &&
	    memcmp(marker->payload_digest, import->manifest.payload_digest,
	    SXI_V1_DIGEST_SIZE) == 0 &&
	    memcmp(marker->signature_digest, import->signature_digest,
	    SXI_V1_DIGEST_SIZE) == 0 &&
	    memcmp(marker->certificate_digest, import->certificate_digest,
	    SXI_V1_DIGEST_SIZE) == 0);
}

static int
marker_remove(struct sxi_import *import, const char *name, bool required)
{

	if (unlinkat(import->applications, name, 0) == -1 && errno != ENOENT) {
		if (!required)
			return (0);
		return (import_fail(import, "SXI_IMPORT_RECOVERY"));
	}
	if (fsync(import->applications) == -1) {
		if (!required)
			return (0);
		return (import_fail(import, "SXI_IMPORT_SYNC"));
	}
	return (0);
}

static int
open_placed_directory(struct sxi_import *import, int parent, const char *name,
    int *descriptor, struct stat *status)
{

	*descriptor = openat(parent, name,
	    O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
	if (*descriptor == -1 || fstat(*descriptor, status) == -1 ||
	    !S_ISDIR(status->st_mode) || (status->st_mode & 07777) != 0555 ||
	    status->st_uid != geteuid() ||
	    status->st_dev != import->target_device ||
	    mount_matches(import, *descriptor, import->target_mount,
	    "SXI_IMPORT_MOUNT_CROSSING") != 0 ||
	    metadata_exact(import, *descriptor) != 0)
		return (import_fail(import, "SXI_IMPORT_RECOVERY"));
	return (0);
}

static int
placed_file_digest(struct sxi_import *import, int parent, const char *name,
    uint16_t mode, uint64_t size, uint8_t digest[SXI_V1_DIGEST_SIZE])
{
	struct stat before;
	int descriptor, result;

	descriptor = openat(parent, name,
	    O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
	if (descriptor == -1 || fstat(descriptor, &before) == -1 ||
	    !S_ISREG(before.st_mode) || before.st_nlink != 1 ||
	    (before.st_mode & 07777) != mode || before.st_size < 0 ||
	    (uint64_t)before.st_size != size ||
	    before.st_dev != import->target_device ||
	    mount_matches(import, descriptor, import->target_mount,
	    "SXI_IMPORT_MOUNT_CROSSING") != 0 ||
	    metadata_exact(import, descriptor) != 0) {
		if (descriptor != -1)
			(void)close(descriptor);
		return (import_fail(import, "SXI_IMPORT_RECOVERY"));
	}
	result = digest_descriptor(import, descriptor, &before, digest);
	if (close(descriptor) == -1 && result == 0)
		result = import_fail(import, "SXI_IMPORT_CLOSE");
	return (result);
}

static int
placement_walk(struct sxi_import *import, int directory, const char *prefix,
    unsigned depth)
{
	const struct sxi_v1_untrusted_inventory_entry *expected;
	struct stat after, before, child_before, entry_after, entry_before;
	struct dirent *entry;
	DIR *stream;
	char path[SXI_V1_PATH_MAX + 1];
	uint8_t digest[SXI_V1_DIGEST_SIZE];
	size_t position;
	int child, result;

	stream = NULL;
	result = -1;
	if (depth > SXI_IMPORT_DEPTH_MAX ||
	    fstat(directory, &before) == -1 ||
	    !S_ISDIR(before.st_mode) ||
	    before.st_dev != import->target_device ||
	    mount_matches(import, directory, import->target_mount,
	    "SXI_IMPORT_MOUNT_CROSSING") != 0 ||
	    metadata_exact(import, directory) != 0)
		return (import_fail(import, "SXI_IMPORT_RECOVERY"));
	if (directory_stream(import, directory, &stream) != 0 ||
	    stream == NULL)
		return (-1);
	for (;;) {
		errno = 0;
		entry = readdir(stream);
		if (entry == NULL)
			break;
		if (strcmp(entry->d_name, ".") == 0 ||
		    strcmp(entry->d_name, "..") == 0)
			continue;
		if (depth == 0 && strcmp(entry->d_name, "SXI") == 0)
			continue;
		if (depth >= SXI_IMPORT_DEPTH_MAX ||
		    !component_valid(entry->d_name)) {
			(void)import_fail(import, "SXI_IMPORT_RECOVERY");
			goto done;
		}
		if (!path_join(path, prefix, entry->d_name)) {
			(void)import_fail(import, "SXI_IMPORT_RECOVERY");
			goto done;
		}
		if (fstatat(directory, entry->d_name, &entry_before,
		    AT_SYMLINK_NOFOLLOW) == -1 ||
		    entry_before.st_dev != import->target_device ||
		    (!S_ISDIR(entry_before.st_mode) &&
		    !S_ISREG(entry_before.st_mode))) {
			(void)import_fail(import, "SXI_IMPORT_RECOVERY");
			goto done;
		}
		expected = inventory_find(import, path, &position);
		if (expected == NULL || import->seen[position] ||
		    (S_ISDIR(entry_before.st_mode) && expected->kind != 1) ||
		    (S_ISREG(entry_before.st_mode) && expected->kind == 1) ||
		    (entry_before.st_mode & 07777) != expected->mode) {
			(void)import_fail(import, "SXI_IMPORT_RECOVERY");
			goto done;
		}
		import->seen[position] = true;
		if (S_ISDIR(entry_before.st_mode)) {
			child = -1;
			if (open_placed_directory(import, directory,
			    entry->d_name, &child, &child_before) != 0 ||
			    !stat_stable(&entry_before, &child_before) ||
			    placement_walk(import, child, path,
			    depth + 1) != 0) {
				if (child != -1)
					(void)close(child);
				goto done;
			}
			(void)close(child);
			if (fstatat(directory, entry->d_name, &entry_after,
			    AT_SYMLINK_NOFOLLOW) == -1 ||
			    !stat_stable(&entry_before, &entry_after)) {
				(void)import_fail(import,
				    "SXI_IMPORT_RECOVERY");
				goto done;
			}
		} else {
			if (placed_file_digest(import, directory, entry->d_name,
			    expected->mode, expected->size, digest) != 0 ||
			    memcmp(digest, expected->digest,
			    SXI_V1_DIGEST_SIZE) != 0) {
				(void)import_fail(import,
				    "SXI_IMPORT_RECOVERY");
				goto done;
			}
		}
	}
	if (errno != 0 || fstat(directory, &after) == -1 ||
	    !stat_stable(&before, &after) ||
	    metadata_exact(import, directory) != 0) {
		(void)import_fail(import, "SXI_IMPORT_RECOVERY");
		goto done;
	}
	result = 0;
done:
	(void)closedir(stream);
	return (result);
}

static int
validate_recovered_placement(struct sxi_import *import, int destination)
{
	static const char *const control_entries[] = {
		"Manifest.cbor", "Signatures",
	};
	static const char *const signature_entries[] = {
		"Manifest.cose", "Publisher.certs",
	};
	struct stat after, control_before, destination_status, file_status;
	struct stat signatures_before;
	uint8_t digest[SXI_V1_DIGEST_SIZE];
	size_t index;
	int control, file, result, signatures;

	control = -1;
	file = -1;
	signatures = -1;
	result = -1;
	if (fstat(destination, &destination_status) == -1 ||
	    !S_ISDIR(destination_status.st_mode) ||
	    (destination_status.st_mode & 07777) != 0555 ||
	    destination_status.st_uid != geteuid() ||
	    destination_status.st_dev != import->target_device ||
	    !mount_is(destination, import->target_mount) ||
	    !metadata_is_exact(destination) ||
	    open_placed_directory(import, destination, "SXI", &control,
	    &control_before) != 0 ||
	    directory_exact(import, control, control_entries,
	    sizeof(control_entries) / sizeof(control_entries[0])) != 0 ||
	    open_placed_directory(import, control, "Signatures", &signatures,
	    &signatures_before) != 0 ||
	    directory_exact(import, signatures, signature_entries,
	    sizeof(signature_entries) / sizeof(signature_entries[0])) != 0)
		goto done;
	file = openat(control, "Manifest.cbor",
	    O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
	if (file == -1 || fstat(file, &file_status) == -1 ||
	    !S_ISREG(file_status.st_mode) || file_status.st_nlink != 1 ||
	    (file_status.st_mode & 07777) != 0444 ||
	    file_status.st_dev != import->target_device ||
	    !mount_is(file, import->target_mount) ||
	    !metadata_is_exact(file) ||
	    digest_descriptor(import, file, &file_status, digest) != 0 ||
	    memcmp(digest, import->manifest_digest,
	    SXI_V1_DIGEST_SIZE) != 0)
		goto done;
	(void)close(file);
	file = openat(signatures, "Manifest.cose",
	    O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
	if (file == -1 || fstat(file, &file_status) == -1 ||
	    !S_ISREG(file_status.st_mode) || file_status.st_nlink != 1 ||
	    (file_status.st_mode & 07777) != 0444 ||
	    file_status.st_dev != import->target_device ||
	    !mount_is(file, import->target_mount) ||
	    !metadata_is_exact(file) ||
	    digest_descriptor(import, file, &file_status, digest) != 0 ||
	    memcmp(digest, import->signature_digest,
	    SXI_V1_DIGEST_SIZE) != 0)
		goto done;
	(void)close(file);
	file = openat(signatures, "Publisher.certs",
	    O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
	if (file == -1 || fstat(file, &file_status) == -1 ||
	    !S_ISREG(file_status.st_mode) || file_status.st_nlink != 1 ||
	    (file_status.st_mode & 07777) != 0444 ||
	    file_status.st_dev != import->target_device ||
	    !mount_is(file, import->target_mount) ||
	    !metadata_is_exact(file) ||
	    digest_descriptor(import, file, &file_status, digest) != 0 ||
	    memcmp(digest, import->certificate_digest,
	    SXI_V1_DIGEST_SIZE) != 0)
		goto done;
	(void)close(file);
	file = -1;
	memset(import->seen, 0,
	    import->manifest.inventory_count * sizeof(*import->seen));
	if (placement_walk(import, destination, "", 0) != 0)
		goto done;
	for (index = 0; index < import->manifest.inventory_count; index++) {
		if (!import->seen[index]) {
			(void)import_fail(import, "SXI_IMPORT_RECOVERY");
			goto done;
		}
	}
	if (fstat(control, &after) == -1 ||
	    !stat_stable(&control_before, &after) ||
	    metadata_exact(import, control) != 0 ||
	    fstat(signatures, &after) == -1 ||
	    !stat_stable(&signatures_before, &after) ||
	    metadata_exact(import, signatures) != 0) {
		(void)import_fail(import, "SXI_IMPORT_RECOVERY");
		goto done;
	}
	result = 0;
done:
	if (file != -1)
		(void)close(file);
	if (signatures != -1)
		(void)close(signatures);
	if (control != -1)
		(void)close(control);
	if (result != 0 && import->error == NULL)
		(void)import_fail(import, "SXI_IMPORT_RECOVERY");
	return (result);
}

static int
read_recovery_manifest(struct sxi_import *import, int destination,
    const struct sxi_import_marker *marker, uint8_t **data, size_t *length)
{
	struct stat after, before, control_status;
	uint8_t digest[SXI_V1_DIGEST_SIZE];
	ssize_t received;
	size_t offset;
	int control, descriptor, result;

	control = -1;
	descriptor = -1;
	result = -1;
	*data = NULL;
	*length = 0;
	if (open_placed_directory(import, destination, "SXI", &control,
	    &control_status) != 0)
		goto done;
	descriptor = openat(control, "Manifest.cbor",
	    O_RDONLY | O_CLOEXEC | O_NOFOLLOW | O_NONBLOCK);
	if (descriptor == -1 || fstat(descriptor, &before) == -1 ||
	    !S_ISREG(before.st_mode) || before.st_nlink != 1 ||
	    (before.st_mode & 07777) != 0444 ||
	    before.st_uid != geteuid() ||
	    before.st_dev != import->target_device || before.st_size < 0 ||
	    (uintmax_t)before.st_size > SXI_V1_MANIFEST_MAX ||
	    !mount_is(descriptor, import->target_mount) ||
	    !metadata_is_exact(descriptor)) {
		(void)import_fail(import, "SXI_IMPORT_RECOVERY");
		goto done;
	}
	*length = (size_t)before.st_size;
	*data = malloc(*length == 0 ? 1 : *length);
	if (*data == NULL) {
		(void)import_fail(import, "SXI_IMPORT_MEMORY");
		goto done;
	}
	offset = 0;
	while (offset < *length) {
		received = read(descriptor, *data + offset, *length - offset);
		if (received == -1 && errno == EINTR)
			continue;
		if (received <= 0) {
			(void)import_fail(import, "SXI_IMPORT_RECOVERY");
			goto done;
		}
		offset += (size_t)received;
	}
	if (fstat(descriptor, &after) == -1 ||
	    !stat_stable(&before, &after) ||
	    !metadata_is_exact(descriptor) ||
	    digest_memory(import, *data, *length, digest) != 0 ||
	    memcmp(digest, marker->manifest_digest,
	    SXI_V1_DIGEST_SIZE) != 0) {
		(void)import_fail(import, "SXI_IMPORT_RECOVERY");
		goto done;
	}
	result = 0;
done:
	if (descriptor != -1)
		(void)close(descriptor);
	if (control != -1)
		(void)close(control);
	if (result != 0) {
		free(*data);
		*data = NULL;
		*length = 0;
	}
	return (result);
}

static bool
recovery_manifest_matches(const struct sxi_v1_untrusted_manifest *manifest,
    const struct sxi_import_marker *marker)
{

	return (strcmp(manifest->application_id, marker->application_id) == 0 &&
	    manifest->release_sequence == marker->release_sequence &&
	    manifest->inventory_count == marker->inventory_count &&
	    memcmp(manifest->release_id, marker->release_id,
	    SXI_V1_DIGEST_SIZE) == 0 &&
	    memcmp(manifest->payload_digest, marker->payload_digest,
	    SXI_V1_DIGEST_SIZE) == 0);
}

static int
validate_marker_placement(struct sxi_import *import,
    const struct sxi_import_marker *marker, int destination,
    bool *candidate)
{
	struct sxi_v1_untrusted_manifest recovered, saved_manifest;
	enum sxi_v1_failure failure;
	uint8_t saved_certificate[SXI_V1_DIGEST_SIZE];
	uint8_t saved_manifest_digest[SXI_V1_DIGEST_SIZE];
	uint8_t saved_signature[SXI_V1_DIGEST_SIZE];
	uint8_t *manifest_data;
	bool *recovered_seen, *saved_seen;
	size_t manifest_length;
	int result;

	memset(&recovered, 0, sizeof(recovered));
	manifest_data = NULL;
	recovered_seen = NULL;
	result = -1;
	*candidate = marker_matches_candidate(import, marker);
	if (read_recovery_manifest(import, destination, marker,
	    &manifest_data, &manifest_length) != 0)
		goto done;
	if (sxi_v1_decode(manifest_data, manifest_length, &recovered,
	    &failure) != 0 || !recovery_manifest_matches(&recovered, marker)) {
		(void)import_fail(import, "SXI_IMPORT_RECOVERY");
		goto done;
	}
	recovered_seen = calloc(recovered.inventory_count,
	    sizeof(*recovered_seen));
	if (recovered_seen == NULL) {
		(void)import_fail(import, "SXI_IMPORT_MEMORY");
		goto done;
	}
	saved_manifest = import->manifest;
	saved_seen = import->seen;
	memcpy(saved_manifest_digest, import->manifest_digest,
	    sizeof(saved_manifest_digest));
	memcpy(saved_signature, import->signature_digest,
	    sizeof(saved_signature));
	memcpy(saved_certificate, import->certificate_digest,
	    sizeof(saved_certificate));
	import->manifest = recovered;
	import->seen = recovered_seen;
	memcpy(import->manifest_digest, marker->manifest_digest,
	    sizeof(import->manifest_digest));
	memcpy(import->signature_digest, marker->signature_digest,
	    sizeof(import->signature_digest));
	memcpy(import->certificate_digest, marker->certificate_digest,
	    sizeof(import->certificate_digest));
	result = validate_recovered_placement(import, destination);
	recovered = import->manifest;
	recovered_seen = import->seen;
	import->manifest = saved_manifest;
	import->seen = saved_seen;
	memcpy(import->manifest_digest, saved_manifest_digest,
	    sizeof(import->manifest_digest));
	memcpy(import->signature_digest, saved_signature,
	    sizeof(import->signature_digest));
	memcpy(import->certificate_digest, saved_certificate,
	    sizeof(import->certificate_digest));
done:
	free(manifest_data);
	free(recovered_seen);
	sxi_v1_manifest_free(&recovered);
	return (result);
}

static int
recovery_scan_batch(struct sxi_import *import,
    struct sxi_import_marker_name *markers, size_t capacity, size_t *count)
{
	struct sxi_import_marker marker;
	struct dirent *entry;
	DIR *stream;
	char marker_name[80];
	int result;

	stream = NULL;
	result = -1;
	*count = 0;
	if (lseek(import->applications, 0, SEEK_SET) == -1 ||
	    directory_stream(import, import->applications, &stream) != 0 ||
	    stream == NULL)
		return (import_fail(import, "SXI_IMPORT_RECOVERY"));
	for (;;) {
		errno = 0;
		entry = readdir(stream);
		if (entry == NULL)
			break;
		if (strncmp(entry->d_name, ".six-import-", 12) != 0)
			continue;
		if (transaction_name_valid(entry->d_name)) {
			memcpy(marker_name, entry->d_name, 44);
			memcpy(marker_name + 44, ".marker", 8);
			if (!marker_read(import, marker_name, &marker)) {
				(void)import_fail(import,
				    "SXI_IMPORT_RECOVERY");
				goto done;
			}
			continue;
		}
		if (!marker_read(import, entry->d_name, &marker)) {
			(void)import_fail(import, "SXI_IMPORT_RECOVERY");
			goto done;
		}
		memcpy(markers[*count].name, entry->d_name,
		    strlen(entry->d_name) + 1);
		(*count)++;
		if (*count == capacity) {
			errno = 0;
			break;
		}
	}
	if (errno != 0) {
		(void)import_fail(import, "SXI_IMPORT_RECOVERY");
		goto done;
	}
	result = 0;
done:
	(void)closedir(stream);
	return (result);
}

static int
recover_marker(struct sxi_import *import, const char *marker_name,
    const struct sxi_import_marker *marker, bool apply)
{
	struct stat destination_after, destination_opened;
	struct stat destination_status, transaction_opened;
	struct stat transaction_status;
	bool candidate, destination_exists, transaction_exists;
	int destination, transaction;

	destination = -1;
	transaction_exists = fstatat(import->applications,
	    marker->transaction, &transaction_status,
	    AT_SYMLINK_NOFOLLOW) == 0;
	if (!transaction_exists && errno != ENOENT)
		return (import_fail(import, "SXI_IMPORT_RECOVERY"));
	destination_exists = fstatat(import->applications,
	    marker->destination, &destination_status,
	    AT_SYMLINK_NOFOLLOW) == 0;
	if (!destination_exists && errno != ENOENT)
		return (import_fail(import, "SXI_IMPORT_RECOVERY"));
	if (transaction_exists && destination_exists)
		return (import_fail(import, "SXI_IMPORT_RECOVERY"));
	if (transaction_exists) {
		transaction = openat(import->applications, marker->transaction,
		    O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
		if (!S_ISDIR(transaction_status.st_mode) ||
		    transaction_status.st_uid != geteuid() ||
		    transaction_status.st_dev != import->target_device ||
		    ((transaction_status.st_mode & 07777) != 0700 &&
		    (transaction_status.st_mode & 07777) != 0555) ||
		    transaction == -1 || fstat(transaction,
		    &transaction_opened) == -1 ||
		    !stat_stable(&transaction_status, &transaction_opened) ||
		    !mount_is(transaction, import->target_mount) ||
		    !metadata_is_exact(transaction)) {
			if (transaction != -1)
				(void)close(transaction);
			return (import_fail(import, "SXI_IMPORT_RECOVERY"));
		}
		(void)close(transaction);
		if (apply && remove_tree_at(import, import->applications,
		    marker->transaction, 0) != 0)
			return (-1);
	}
	candidate = false;
	if (destination_exists) {
		destination = openat(import->applications, marker->destination,
		    O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
		if (!S_ISDIR(destination_status.st_mode) ||
		    (destination_status.st_mode & 07777) != 0555 ||
		    destination_status.st_uid != geteuid() ||
		    destination_status.st_dev != import->target_device ||
		    destination == -1 || fstat(destination,
		    &destination_opened) == -1 ||
		    !stat_stable(&destination_status, &destination_opened) ||
		    !mount_is(destination, import->target_mount) ||
		    !metadata_is_exact(destination) ||
		    validate_marker_placement(import, marker, destination,
		    &candidate) != 0 ||
		    fstat(destination, &destination_after) == -1 ||
		    !stat_stable(&destination_opened, &destination_after) ||
		    fstatat(import->applications, marker->destination,
		    &destination_after, AT_SYMLINK_NOFOLLOW) == -1 ||
		    !stat_stable(&destination_opened, &destination_after)) {
			if (destination != -1)
				(void)close(destination);
			return (import_fail(import, "SXI_IMPORT_RECOVERY"));
		}
	}
	if (!apply) {
		if (destination != -1)
			(void)close(destination);
		return (0);
	}
	if (marker_remove(import, marker_name, true) != 0) {
		if (destination != -1)
			(void)close(destination);
		return (-1);
	}
	if (destination != -1)
		(void)close(destination);
	if (destination_exists && candidate)
		import->recovered = true;
	return (0);
}

static int
recovery_preflight(struct sxi_import *import, struct stat *namespace_status)
{
	struct sxi_import_marker marker;
	struct dirent *entry;
	struct stat before, after;
	DIR *stream;
	char marker_name[80];
	int result;

	stream = NULL;
	result = -1;
	if (fstat(import->applications, &before) == -1 ||
	    lseek(import->applications, 0, SEEK_SET) == -1 ||
	    directory_stream(import, import->applications, &stream) != 0 ||
	    stream == NULL)
		return (import_fail(import, "SXI_IMPORT_RECOVERY"));
	for (;;) {
		errno = 0;
		entry = readdir(stream);
		if (entry == NULL)
			break;
		if (strncmp(entry->d_name, ".six-import-", 12) != 0)
			continue;
		if (transaction_name_valid(entry->d_name)) {
			memcpy(marker_name, entry->d_name, 44);
			memcpy(marker_name + 44, ".marker", 8);
			if (!marker_read(import, marker_name, &marker)) {
				(void)import_fail(import,
				    "SXI_IMPORT_RECOVERY");
				goto done;
			}
			continue;
		}
		if (!marker_read(import, entry->d_name, &marker) ||
		    recover_marker(import, entry->d_name, &marker,
		    false) != 0) {
			(void)import_fail(import, "SXI_IMPORT_RECOVERY");
			goto done;
		}
	}
	if (errno != 0 || fstat(import->applications, &after) == -1 ||
	    !stat_stable(&before, &after)) {
		(void)import_fail(import, "SXI_IMPORT_RECOVERY");
		goto done;
	}
	*namespace_status = after;
	result = 0;
done:
	(void)closedir(stream);
	return (result);
}

static int
recover_transactions(struct sxi_import *import)
{
	struct sxi_import_marker_name markers[SXI_IMPORT_RECOVERY_BATCH];
	struct sxi_import_marker marker;
	struct stat namespace_before, namespace_status;
	size_t count, index;

	memset(&namespace_status, 0, sizeof(namespace_status));
restart:
	if (recovery_preflight(import, &namespace_status) != 0)
		return (-1);
	for (;;) {
		if (fstat(import->applications, &namespace_before) == -1)
			return (import_fail(import, "SXI_IMPORT_RECOVERY"));
		if (!stat_stable(&namespace_status, &namespace_before))
			goto restart;
		if (recovery_scan_batch(import, markers,
		    SXI_IMPORT_RECOVERY_BATCH, &count) != 0)
			return (-1);
		if (fstat(import->applications, &namespace_status) == -1)
			return (import_fail(import, "SXI_IMPORT_RECOVERY"));
		if (!stat_stable(&namespace_before, &namespace_status))
			goto restart;
		if (count == 0)
			return (0);
		for (index = 0; index < count; index++) {
			if (!marker_read(import, markers[index].name, &marker))
				return (import_fail(import,
				    "SXI_IMPORT_RECOVERY"));
			if (recover_marker(import, markers[index].name,
			    &marker, true) != 0)
				return (-1);
		}
		if (fstat(import->applications, &namespace_status) == -1)
			return (import_fail(import, "SXI_IMPORT_RECOVERY"));
	}
}

static void
crash_at(const char *point)
{
#ifdef SIX_SXI_TESTING
	const char *wanted;

	wanted = getenv("SIX_SXI_CRASH_POINT");
	if (wanted != NULL && strcmp(wanted, point) == 0)
		_exit(SXI_IMPORT_CRASH_STATUS);
#else
	(void)point;
#endif
}

static int
lock_checkpoint(struct sxi_import *import, const char *name)
{
#ifdef SIX_SXI_TESTING
	const char *value;
	char *end;
	long descriptor;

	value = getenv("SIX_SXI_TEST_LOCK_FD");
	if (value == NULL)
		return (0);
	errno = 0;
	descriptor = strtol(value, &end, 10);
	if (errno != 0 || *value == '\0' || *end != '\0' ||
	    descriptor < 0 || descriptor > INT_MAX ||
	    dprintf((int)descriptor, "SXI_IMPORT_LOCK_CHECKPOINT %s\n",
	    name) < 0)
		return (import_fail(import, "SXI_IMPORT_TEST_CHECKPOINT"));
	return (0);
#else
	(void)import;
	(void)name;
	return (0);
#endif
}

static int
random_transaction_name(struct sxi_import *import, unsigned attempt)
{
	uint8_t random[16];
	static const char hexadecimal[] = "0123456789abcdef";
	const char *forced;
	ssize_t received;
	size_t index, offset;

	forced = NULL;
#ifdef SIX_SXI_TESTING
	forced = getenv("SIX_SXI_TEST_TRANSACTION_ID");
#endif
	if (attempt == 0 && forced != NULL) {
		if (strlen(forced) != sizeof(random) * 2)
			return (import_fail(import, "SXI_IMPORT_TEST_ID"));
		for (index = 0; index < sizeof(random) * 2; index++) {
			if (!((forced[index] >= '0' && forced[index] <= '9') ||
			    (forced[index] >= 'a' && forced[index] <= 'f')))
				return (import_fail(import,
				    "SXI_IMPORT_TEST_ID"));
		}
	} else {
		offset = 0;
		while (offset < sizeof(random)) {
			received = getrandom(random + offset,
			    sizeof(random) - offset, 0);
			if (received == -1 && errno == EINTR)
				continue;
			if (received <= 0)
				return (import_fail(import,
				    "SXI_IMPORT_RANDOM"));
			offset += (size_t)received;
		}
	}
	memcpy(import->transaction_name, ".six-import-", 12);
	if (attempt == 0 && forced != NULL) {
		memcpy(import->transaction_name + 12, forced,
		    sizeof(random) * 2);
	} else {
		for (index = 0; index < sizeof(random); index++) {
			import->transaction_name[12 + index * 2] =
			    hexadecimal[random[index] >> 4];
			import->transaction_name[13 + index * 2] =
			    hexadecimal[random[index] & 0x0f];
		}
	}
	import->transaction_name[44] = '\0';
	(void)snprintf(import->marker_name, sizeof(import->marker_name),
	    "%s.marker", import->transaction_name);
	return (0);
}

static int
create_marker(struct sxi_import *import)
{
	char certificate[65], data[2048], manifest[65], payload[65];
	char release[65], signature[65];
	int descriptor, length, result;

	hex_encode(import->manifest.release_id, release);
	hex_encode(import->manifest_digest, manifest);
	hex_encode(import->manifest.payload_digest, payload);
	hex_encode(import->signature_digest, signature);
	hex_encode(import->certificate_digest, certificate);
	length = snprintf(data, sizeof(data),
	    "%s%s\n%s\n%s\n%" PRIu64 "\n%s\n%s\n%s\n%s\n%s\n%" PRIu32
	    "\n",
	    SXI_IMPORT_MARKER_MAGIC, import->transaction_name,
	    import->destination, import->manifest.application_id,
	    import->manifest.release_sequence, release, manifest, payload,
	    signature, certificate, import->manifest.inventory_count);
	if (length < 0 || (size_t)length >= sizeof(data))
		return (import_fail(import, "SXI_IMPORT_TRANSACTION"));
	descriptor = openat(import->applications, import->marker_name,
	    O_WRONLY | O_CLOEXEC | O_CREAT | O_EXCL | O_NOFOLLOW, 0600);
	if (descriptor == -1 && errno == EEXIST)
		return (1);
	if (descriptor == -1)
		return (import_fail(import, "SXI_IMPORT_TRANSACTION"));
	import->marker_owned = true;
	result = mount_matches(import, descriptor, import->target_mount,
	    "SXI_IMPORT_MOUNT_CROSSING");
	if (result == 0)
		result = metadata_exact(import, descriptor);
	if (result == 0)
		result = write_all(import, descriptor, (const uint8_t *)data,
		    (size_t)length);
	if (result == 0 && fsync(descriptor) == -1)
		result = import_fail(import, "SXI_IMPORT_SYNC");
	if (result == 0 && fchmod(descriptor, 0444) == -1)
		result = import_fail(import, "SXI_IMPORT_MODE");
	if (result == 0 && fsync(descriptor) == -1)
		result = import_fail(import, "SXI_IMPORT_SYNC");
	if (close(descriptor) == -1 && result == 0)
		result = import_fail(import, "SXI_IMPORT_CLOSE");
	if (result == 0 && fsync(import->applications) == -1)
		result = import_fail(import, "SXI_IMPORT_SYNC");
	return (result);
}

static int
prepare_target(struct sxi_import *import, const char *path)
{
	struct stat applications_status, lock_after, lock_before, lock_path;
	struct stat root_status, system_root;
	unsigned attempt;
	long name_max;
	int marker_result;

	import->target = open(path, O_RDONLY | O_CLOEXEC | O_DIRECTORY |
	    O_NOFOLLOW);
	if (import->target == -1 || fstat(import->target, &root_status) == -1 ||
	    root_status.st_uid != geteuid() ||
	    (root_status.st_mode & 0022) != 0)
		return (import_fail(import, "SXI_IMPORT_TEST_ROOT"));
	if (stat("/", &system_root) == -1 ||
	    (root_status.st_dev == system_root.st_dev &&
	    root_status.st_ino == system_root.st_ino))
		return (import_fail(import, "SXI_IMPORT_TEST_ROOT"));
	import->target_device = root_status.st_dev;
	if (mount_id(import, import->target, &import->target_mount,
	    "SXI_IMPORT_MOUNT_ID_UNAVAILABLE") != 0)
		return (-1);
	import->lock = openat(import->target, ".six-sxi-import.lock",
	    O_RDWR | O_CLOEXEC | O_CREAT | O_NOFOLLOW, 0600);
	if (import->lock == -1 ||
	    fstat(import->lock, &lock_before) == -1 ||
	    !S_ISREG(lock_before.st_mode) || lock_before.st_nlink != 1 ||
	    (lock_before.st_mode & 07777) != 0600 ||
	    lock_before.st_uid != geteuid() ||
	    lock_before.st_dev != import->target_device ||
	    mount_matches(import, import->lock, import->target_mount,
	    "SXI_IMPORT_MOUNT_CROSSING") != 0 ||
	    metadata_exact(import, import->lock) != 0)
		return (import_fail(import, "SXI_IMPORT_LOCK"));
	if (lock_checkpoint(import, "before-flock") != 0 ||
	    flock(import->lock, LOCK_EX) == -1)
		return (import_fail(import, "SXI_IMPORT_LOCK"));
	if (fstat(import->lock, &lock_after) == -1 ||
	    fstatat(import->target, ".six-sxi-import.lock", &lock_path,
	    AT_SYMLINK_NOFOLLOW) == -1 ||
	    !stat_stable(&lock_before, &lock_after) ||
	    !stat_stable(&lock_after, &lock_path))
		return (import_fail(import, "SXI_IMPORT_LOCK"));
	if (lock_checkpoint(import, "after-flock") != 0)
		return (-1);
	if (mkdirat(import->target, "Applications", 0755) == -1) {
		if (errno != EEXIST)
			return (import_fail(import, "SXI_IMPORT_TEST_ROOT"));
	} else if (fsync(import->target) == -1) {
		return (import_fail(import, "SXI_IMPORT_SYNC"));
	}
	import->applications = openat(import->target, "Applications",
	    O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
	if (import->applications == -1 ||
	    fstat(import->applications, &applications_status) == -1 ||
	    applications_status.st_uid != geteuid() ||
	    (applications_status.st_mode & 0022) != 0 ||
	    applications_status.st_dev != import->target_device ||
	    mount_matches(import, import->applications, import->target_mount,
	    "SXI_IMPORT_MOUNT_CROSSING") != 0)
		return (import_fail(import, "SXI_IMPORT_TEST_ROOT"));
	errno = 0;
	name_max = fpathconf(import->applications, _PC_NAME_MAX);
	if (name_max < 0 || strlen(import->manifest.application_id) + 4 >
	    (size_t)name_max)
		return (import_fail(import, "SXI_IMPORT_PLACEMENT_NAME"));
	(void)snprintf(import->destination, sizeof(import->destination),
	    "%s.sxi", import->manifest.application_id);
	if (recover_transactions(import) != 0)
		return (-1);
	if (import->recovered)
		return (SXI_IMPORT_RECOVERED);
	if (fstatat(import->applications, import->destination,
	    &applications_status, AT_SYMLINK_NOFOLLOW) == 0 || errno != ENOENT)
		return (import_fail(import, "SXI_IMPORT_DESTINATION_EXISTS"));
	for (attempt = 0; attempt < 100; attempt++) {
		import->transaction_name[0] = '\0';
		import->marker_name[0] = '\0';
		import->marker_owned = false;
		import->transaction_created = false;
		import->transaction_owned = false;
		if (random_transaction_name(import, attempt) != 0)
			return (-1);
		marker_result = create_marker(import);
		if (marker_result == 1)
			continue;
		if (marker_result != 0)
			return (-1);
		crash_at("after-marker");
		if (mkdirat(import->applications, import->transaction_name,
		    0700) == -1) {
			if (errno != EEXIST)
				return (import_fail(import,
				    "SXI_IMPORT_TRANSACTION"));
			if (marker_remove(import, import->marker_name,
			    true) != 0)
				return (-1);
			import->marker_owned = false;
			continue;
		}
		import->transaction_created = true;
		import->transaction = openat(import->applications,
		    import->transaction_name,
		    O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
		if (import->transaction == -1 ||
		    fstat(import->transaction, &applications_status) == -1 ||
		    applications_status.st_dev != import->target_device ||
		    mount_matches(import, import->transaction,
		    import->target_mount, "SXI_IMPORT_MOUNT_CROSSING") != 0 ||
		    metadata_exact(import, import->transaction) != 0)
			return (import_fail(import, "SXI_IMPORT_TRANSACTION"));
		import->transaction_owned = true;
		break;
	}
	if (!import->transaction_owned)
		return (import_fail(import,
		    "SXI_IMPORT_TRANSACTION_COLLISION"));
	if (fsync(import->applications) == -1)
		return (import_fail(import, "SXI_IMPORT_SYNC"));
	crash_at("after-temp");
	return (0);
}

static int
copy_control_tree(struct sxi_import *import, const uint8_t *manifest,
    size_t manifest_length)
{
	int control, signatures, result;

	signatures = -1;
	result = -1;
	if (mkdirat(import->transaction, "SXI", 0700) == -1)
		return (import_fail(import, "SXI_IMPORT_WRITE"));
	control = openat(import->transaction, "SXI",
	    O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
	if (control == -1 || mkdirat(control, "Signatures", 0700) == -1) {
		(void)import_fail(import, "SXI_IMPORT_WRITE");
		goto done;
	}
	signatures = openat(control, "Signatures",
	    O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
	if (signatures == -1 ||
	    mount_matches(import, control, import->target_mount,
	    "SXI_IMPORT_MOUNT_CROSSING") != 0 ||
	    mount_matches(import, signatures, import->target_mount,
	    "SXI_IMPORT_MOUNT_CROSSING") != 0 ||
	    metadata_exact(import, control) != 0 ||
	    metadata_exact(import, signatures) != 0 ||
	    write_control_file(import, control,
	    "Manifest.cbor", manifest, manifest_length) != 0 ||
	    copy_control_file(import, import->signatures, signatures,
	    "Manifest.cose", import->signature_digest) != 0 ||
	    copy_control_file(import, import->signatures, signatures,
	    "Publisher.certs", import->certificate_digest) != 0)
		goto done;
	if (fchmod(signatures, 0555) == -1 || fchmod(control, 0555) == -1) {
		(void)import_fail(import, "SXI_IMPORT_MODE");
		goto done;
	}
	if (fsync(signatures) == -1 || fsync(control) == -1) {
		(void)import_fail(import, "SXI_IMPORT_SYNC");
		goto done;
	}
	result = 0;
done:
	if (signatures != -1)
		(void)close(signatures);
	if (control != -1)
		(void)close(control);
	return (result);
}

static int
validate_source_stability(struct sxi_import *import)
{
	struct stat after;

	if (fstat(import->source, &after) == -1 ||
	    !stat_stable(&import->source_before, &after) ||
	    fstat(import->control, &after) == -1 ||
	    !stat_stable(&import->control_before, &after) ||
	    fstat(import->signatures, &after) == -1 ||
	    !stat_stable(&import->signatures_before, &after) ||
	    mount_matches(import, import->source, import->source_mount,
	    "SXI_IMPORT_MOUNT_CROSSING") != 0 ||
	    mount_matches(import, import->control, import->source_mount,
	    "SXI_IMPORT_MOUNT_CROSSING") != 0 ||
	    mount_matches(import, import->signatures, import->source_mount,
	    "SXI_IMPORT_MOUNT_CROSSING") != 0 ||
	    metadata_exact(import, import->source) != 0 ||
	    metadata_exact(import, import->control) != 0 ||
	    metadata_exact(import, import->signatures) != 0)
		return (import_fail(import, "SXI_IMPORT_SOURCE_CHANGED"));
	return (0);
}

static int
atomic_publish(struct sxi_import *import)
{

	if (!import->transaction_owned)
		return (import_fail(import, "SXI_IMPORT_TRANSACTION"));
	if (renameat2(import->applications, import->transaction_name,
	    import->applications, import->destination,
	    RENAME_NOREPLACE) == -1) {
		if (errno == EEXIST)
			return (import_fail(import,
			    "SXI_IMPORT_DESTINATION_EXISTS"));
		if (errno == ENOSYS || errno == EINVAL)
			return (import_fail(import,
			    "SXI_IMPORT_ATOMIC_UNAVAILABLE"));
		return (import_fail(import, "SXI_IMPORT_RENAME"));
	}
	import->transaction_owned = false;
	import->transaction_created = false;
	import->committed = true;
	crash_at("after-rename");
#ifdef SIX_SXI_TESTING
	if (getenv("SIX_SXI_TEST_PARENT_SYNC_FAIL") != NULL)
		return (SXI_IMPORT_SYNC_UNCERTAIN);
#endif
	if (fsync(import->applications) == -1)
		return (SXI_IMPORT_SYNC_UNCERTAIN);
	if (unlinkat(import->applications, import->marker_name, 0) == -1)
		return (SXI_IMPORT_PLACED);
	import->marker_owned = false;
	(void)fsync(import->applications);
	return (SXI_IMPORT_PLACED);
}

static int
run_import(struct sxi_import *import, const char *bundle, const char *test_root,
    uint8_t **manifest_data)
{
	static const char *const control_entries[] = {
		"Manifest.cbor", "Signatures",
	};
	static const char *const signature_entries[] = {
		"Manifest.cose", "Publisher.certs",
	};
	struct stat source_status;
	enum sxi_v1_failure failure;
	size_t index, manifest_length;
	int prepared;

	manifest_length = 0;
	import->source = open(bundle,
	    O_RDONLY | O_CLOEXEC | O_DIRECTORY | O_NOFOLLOW);
	if (import->source == -1 ||
	    fstat(import->source, &import->source_before) == -1 ||
	    !S_ISDIR(import->source_before.st_mode))
		return (import_fail(import, "SXI_IMPORT_BUNDLE"));
	import->source_device = import->source_before.st_dev;
	if (mount_id(import, import->source, &import->source_mount,
	    "SXI_IMPORT_MOUNT_ID_UNAVAILABLE") != 0 ||
	    metadata_exact(import, import->source) != 0)
		return (-1);
#ifdef SIX_SXI_TESTING
	if (getenv("SIX_SXI_TEST_MOUNT_MISMATCH") != NULL)
		import->source_mount++;
#endif
	if (open_control_directory(import, import->source, "SXI",
	    &import->control, &import->control_before) != 0 ||
	    directory_exact(import, import->control, control_entries,
	    sizeof(control_entries) / sizeof(control_entries[0])) != 0 ||
	    open_control_directory(import, import->control, "Signatures",
	    &import->signatures, &import->signatures_before) != 0 ||
	    directory_exact(import, import->signatures, signature_entries,
	    sizeof(signature_entries) / sizeof(signature_entries[0])) != 0 ||
	    read_manifest(import, manifest_data, &manifest_length) != 0)
		return (-1);
	if (sxi_v1_decode(*manifest_data, manifest_length, &import->manifest,
	    &failure) != 0)
		return (import_fail(import, sxi_v1_failure_name(failure)));
	if (digest_memory(import, *manifest_data, manifest_length,
	    import->manifest_digest) != 0 ||
	    digest_source_control(import, import->signatures, "Manifest.cose",
	    import->signature_digest) != 0 ||
	    digest_source_control(import, import->signatures, "Publisher.certs",
	    import->certificate_digest) != 0)
		return (-1);
	import->seen = calloc(import->manifest.inventory_count,
	    sizeof(*import->seen));
	if (import->seen == NULL)
		return (import_fail(import, "SXI_IMPORT_MEMORY"));
	prepared = prepare_target(import, test_root);
	if (prepared == SXI_IMPORT_RECOVERED)
		return (prepared);
	if (prepared != SXI_IMPORT_PLACED ||
	    copy_control_tree(import, *manifest_data, manifest_length) != 0)
		return (-1);
	crash_at("after-control");
	if (payload_walk(import, import->source, import->transaction,
	    "", 0) != 0)
		return (-1);
	for (index = 0; index < import->manifest.inventory_count; index++) {
		if (!import->seen[index])
			return (import_fail(import,
			    "SXI_IMPORT_MISSING_ENTRY"));
	}
	crash_at("after-payload");
	if (validate_source_stability(import) != 0)
		return (-1);
	if (fchmod(import->transaction, 0555) == -1)
		return (import_fail(import, "SXI_IMPORT_MODE"));
	if (fsync(import->transaction) == -1)
		return (import_fail(import, "SXI_IMPORT_SYNC"));
	if (fstat(import->transaction, &source_status) == -1 ||
	    source_status.st_dev != import->target_device ||
	    mount_matches(import, import->transaction, import->target_mount,
	    "SXI_IMPORT_MOUNT_CROSSING") != 0)
		return (import_fail(import, "SXI_IMPORT_TRANSACTION"));
	if (close(import->transaction) == -1)
		return (import_fail(import, "SXI_IMPORT_CLOSE"));
	import->transaction = -1;
	crash_at("before-rename");
	return (atomic_publish(import));
}

static int
import_cleanup(struct sxi_import *import)
{
	bool failed;

	failed = false;
	if (import->transaction != -1 && close(import->transaction) == -1)
		failed = true;
	import->transaction = -1;
	if (!import->committed && import->transaction_owned &&
	    import->transaction_name[0] != '\0' &&
	    import->applications != -1) {
#ifdef SIX_SXI_TESTING
		if (getenv("SIX_SXI_TEST_CLEANUP_FAIL") != NULL)
			failed = true;
		else
#endif
		if (remove_tree_at(import, import->applications,
		    import->transaction_name, 0) != 0)
			failed = true;
		else {
			import->transaction_owned = false;
			import->transaction_created = false;
		}
	}
	if (!import->committed && import->transaction_created &&
	    !import->transaction_owned)
		failed = true;
	if (!failed && !import->committed && import->marker_owned &&
	    !import->transaction_created &&
	    import->applications != -1) {
		if (unlinkat(import->applications,
		    import->marker_name, 0) == -1 &&
		    errno != ENOENT)
			failed = true;
		else if (fsync(import->applications) == -1)
			failed = true;
		else
			import->marker_owned = false;
	}
	if (import->applications != -1 && close(import->applications) == -1)
		failed = true;
	if (import->target != -1 && close(import->target) == -1)
		failed = true;
	if (import->signatures != -1 && close(import->signatures) == -1)
		failed = true;
	if (import->control != -1 && close(import->control) == -1)
		failed = true;
	if (import->source != -1 && close(import->source) == -1)
		failed = true;
	if (import->lock != -1 && close(import->lock) == -1)
		failed = true;
	free(import->seen);
	sxi_v1_manifest_free(&import->manifest);
	if (failed) {
		import->error = "SXI_IMPORT_CLEANUP";
		return (-1);
	}
	return (0);
}

int
main(int argc, char **argv)
{
	struct sxi_import import;
	uint8_t *manifest_data;
	char application_id[SXI_V1_APPLICATION_ID_MAX + 1];
	char destination[SXI_V1_APPLICATION_ID_MAX + 5];
	int cleanup_result, result;

	if (argc != 4 || strcmp(argv[1], "--test-root") != 0) {
		fprintf(stderr,
		    "usage: %s --test-root directory bundle\n", argv[0]);
		return (2);
	}
	memset(&import, 0, sizeof(import));
	import.source = import.control = import.signatures = -1;
	import.target = import.applications = import.transaction = -1;
	import.lock = -1;
	manifest_data = NULL;
	result = run_import(&import, argv[3], argv[2], &manifest_data);
	(void)snprintf(application_id, sizeof(application_id), "%s",
	    import.manifest.application_id);
	(void)snprintf(destination, sizeof(destination), "%s",
	    import.destination);
	free(manifest_data);
	cleanup_result = import_cleanup(&import);
	if (cleanup_result != 0) {
		if (result == SXI_IMPORT_PLACED ||
		    result == SXI_IMPORT_RECOVERED ||
		    result == SXI_IMPORT_SYNC_UNCERTAIN)
			result = SXI_IMPORT_SYNC_UNCERTAIN;
		else
			result = SXI_IMPORT_REJECT;
	}
	if (result == SXI_IMPORT_PLACED) {
		printf("SXI_IMPORT_PLACED application_id=%s "
		    "destination=Applications/%s\n",
		    application_id, destination);
	} else if (result == SXI_IMPORT_RECOVERED) {
		printf("SXI_IMPORT_RECOVERED application_id=%s "
		    "destination=Applications/%s\n",
		    application_id, destination);
	} else if (result == SXI_IMPORT_SYNC_UNCERTAIN) {
		fprintf(stderr, "SXI_IMPORT_COMMITTED_SYNC_UNCERTAIN "
		    "application_id=%s destination=Applications/%s\n",
		    application_id, destination);
	} else {
		fprintf(stderr, "SXI_IMPORT_REJECT code=%s\n",
		    import.error == NULL ? "SXI_IMPORT_INTERNAL" :
		    import.error);
	}
	if (result == SXI_IMPORT_PLACED || result == SXI_IMPORT_RECOVERED)
		return (0);
	if (result == SXI_IMPORT_SYNC_UNCERTAIN)
		return (3);
	return (2);
}
