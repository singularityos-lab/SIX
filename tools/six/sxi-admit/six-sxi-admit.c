/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * Mount an extracted application read-only and admit its code on a
 * development image. The tree may be mounted onto another directory, so a
 * new release can cover the one a running copy still uses.
 */

#include <sys/param.h>
#include <sys/ioctl.h>
#include <sys/mount.h>
#include <sys/stat.h>
#include <sys/uio.h>

#include <dev/veriexec/veriexec_ioctl.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <fts.h>
#include <sha256.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

static void
ro_mount(char *source, char *target)
{
	struct iovec iov[8];
	char fstype[] = "fstype", nullfs[] = "nullfs", fspath[] = "fspath";
	char ftarget[] = "target", ro[] = "ro";
	char *pairs[] = { fstype, nullfs, fspath, target, ftarget, source,
	    ro, NULL };
	int i;

	for (i = 0; i < 8; i++) {
		iov[i].iov_base = pairs[i];
		iov[i].iov_len = pairs[i] == NULL ? 0 : strlen(pairs[i]) + 1;
	}
	if (nmount(iov, 8, MNT_RDONLY) != 0)
		err(1, "nmount %s", target);
}

static bool
is_code(const char *path)
{
	char head[4];
	ssize_t n;
	int fd;

	fd = open(path, O_RDONLY | O_CLOEXEC);
	if (fd < 0)
		return (false);
	n = read(fd, head, sizeof(head));
	close(fd);
	if (n >= 4 && memcmp(head, "\177ELF", 4) == 0)
		return (true);
	return (n >= 2 && head[0] == '#' && head[1] == '!');
}

static void
admit(int dev, const char *path)
{
	struct verified_exec_params params;
	char hex[SHA256_DIGEST_STRING_LENGTH];
	unsigned int byte;
	int i;

	memset(&params, 0, sizeof(params));
	strlcpy(params.fp_type, "SHA256", sizeof(params.fp_type));
	strlcpy(params.file, path, sizeof(params.file));
	if (SHA256_File(path, hex) == NULL)
		err(1, "hash %s", path);
	for (i = 0; i < SHA256_DIGEST_LENGTH; i++) {
		sscanf(hex + i * 2, "%2x", &byte);
		params.fingerprint[i] = byte;
	}
	if (ioctl(dev, VERIEXEC_LOAD, &params) != 0)
		err(1, "admit %s", path);
}

int
main(int argc, char **argv)
{
	char path[MAXPATHLEN], onto[MAXPATHLEN];
	char *roots[2];
	FTS *walk;
	FTSENT *ent;
	int count, dev;

	if (argc != 3 && !(argc == 4 && strcmp(argv[1], "mount") == 0))
		errx(2, "usage: six-sxi-admit mount directory [onto] | unmount directory");
	if (snprintf(path, sizeof(path), "/compat/linux%s", argv[2]) >=
	    (int)sizeof(path))
		errx(1, "path too long");
	if (snprintf(onto, sizeof(onto), "/compat/linux%s",
	    argc == 4 ? argv[3] : argv[2]) >= (int)sizeof(onto))
		errx(1, "path too long");
	argv[2] = path;
	if (strcmp(argv[1], "unmount") == 0) {
		if (unmount(argv[2], 0) != 0 && errno != EINVAL && errno != ENOENT)
			err(1, "unmount %s", argv[2]);
		return (0);
	}
	if (strcmp(argv[1], "mount") != 0)
		errx(2, "unknown operation %s", argv[1]);
	dev = open("/dev/veriexec", O_RDWR | O_CLOEXEC);
	if (dev < 0)
		err(1, "/dev/veriexec");
	ro_mount(path, onto);
	roots[0] = onto;
	roots[1] = NULL;
	walk = fts_open(roots, FTS_PHYSICAL | FTS_NOCHDIR, NULL);
	if (walk == NULL)
		err(1, "fts_open");
	count = 0;
	while ((ent = fts_read(walk)) != NULL) {
		if (ent->fts_info != FTS_F || !is_code(ent->fts_path))
			continue;
		admit(dev, ent->fts_path);
		count++;
	}
	fts_close(walk);
	printf("admitted %d files from %s\n", count, onto);
	return (0);
}
