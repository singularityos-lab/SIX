/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <sys/types.h>
#include <sys/mount.h>
#include <sys/stat.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <fts.h>
#include <sha256.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

int
main(int argc, char **argv)
{
	static const char safe[] =
	    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789_./+-";
	struct stat before, after;
	struct statfs fs;
	FTS *tree;
	FTSENT *entry;
	const char *path;
	char digest[SHA256_DIGEST_STRING_LENGTH], *root, *directory;
	unsigned char magic[4];
	size_t prefix;
	ssize_t count;
	unsigned int files, scripts, elf;
	int fd, i, is_elf, is_script;

	if (argc < 3)
		errx(1, "usage: runtime-code-inventory root directory ...");
	root = realpath(argv[1], NULL);
	if (root == NULL)
		err(1, "resolve root");
	prefix = strlen(root);
	if (prefix == 1)
		errx(1, "inventory requires a mounted guest tree");
	for (i = 2; i < argc; i++) {
		directory = realpath(argv[i], NULL);
		if (directory == NULL)
			err(1, "resolve %s", argv[i]);
		if (strcmp(directory, argv[i]) != 0 ||
		    strncmp(directory, root, prefix) != 0 ||
		    directory[prefix] != '/')
			errx(1, "inventory directory escaped root or contains links");
		free(directory);
	}
	tree = fts_open(argv + 2, FTS_PHYSICAL | FTS_NOCHDIR, NULL);
	if (tree == NULL)
		err(1, "fts_open");
	files = scripts = elf = 0;
	for (;;) {
		errno = 0;
		entry = fts_read(tree);
		if (entry == NULL)
			break;
		if (entry->fts_info == FTS_ERR || entry->fts_info == FTS_DNR ||
		    entry->fts_info == FTS_NS)
			errx(1, "inventory traversal failed: %s", entry->fts_path);
		path = entry->fts_path + prefix;
		if (entry->fts_info == FTS_D &&
		    strcmp(path, "/usr/lib/debug") == 0) {
			if (fts_set(tree, entry, FTS_SKIP) != 0)
				err(1, "skip debug inventory");
			continue;
		}
		if (entry->fts_info != FTS_F)
			continue;
		fd = open(entry->fts_path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK);
		if (fd < 0)
			err(1, "open %s", entry->fts_path);
		if (fstat(fd, &before) != 0 || fstatfs(fd, &fs) != 0)
			err(1, "stat %s", entry->fts_path);
		if (!S_ISREG(before.st_mode) ||
		    before.st_dev != entry->fts_statp->st_dev ||
		    before.st_ino != entry->fts_statp->st_ino ||
		    (fs.f_flags & MNT_RDONLY) == 0)
			errx(1, "inventory requires stable read-only regular files");
		do {
			count = read(fd, magic, sizeof(magic));
		} while (count < 0 && errno == EINTR);
		if (count < 0)
			err(1, "read %s", entry->fts_path);
		is_elf = count == sizeof(magic) &&
		    memcmp(magic, "\177ELF", sizeof(magic)) == 0;
		is_script = count >= 2 && magic[0] == '#' && magic[1] == '!' &&
		    (before.st_mode & (S_IXUSR | S_IXGRP | S_IXOTH)) != 0;
		if (is_elf || is_script) {
			if (strlen(path) > 1023 ||
			    (strspn(path, safe) != strlen(path) &&
			    strcmp(path, "/compat/linux/usr/bin/[") != 0 &&
			    strcmp(path, "/bin/[") != 0 &&
			    strcmp(path, "/usr/bin/[") != 0))
				errx(1, "unsupported inventory path: %s", path);
			if (lseek(fd, 0, SEEK_SET) != 0 ||
			    SHA256_Fd(fd, digest) == NULL || fstat(fd, &after) != 0)
				err(1, "hash %s", entry->fts_path);
			if (before.st_size != after.st_size ||
			    before.st_mode != after.st_mode ||
			    before.st_mtim.tv_sec != after.st_mtim.tv_sec ||
			    before.st_mtim.tv_nsec != after.st_mtim.tv_nsec ||
			    before.st_ctim.tv_sec != after.st_ctim.tv_sec ||
			    before.st_ctim.tv_nsec != after.st_ctim.tv_nsec)
				errx(1, "inventory file changed: %s", path);
			if (++files > 8192)
				errx(1, "runtime code inventory exceeds 8192 records");
			elf += is_elf;
			scripts += is_script;
			printf("SIX_RUNTIME_CODE %s sha256=%s\n", path, digest);
		}
		if (close(fd) != 0)
			err(1, "close %s", entry->fts_path);
	}
	if (errno != 0)
		err(1, "fts_read");
	if (fts_close(tree) != 0 || fflush(stdout) != 0)
		err(1, "inventory output");
	if (files == 0)
		errx(1, "empty runtime code inventory");
	fprintf(stderr, "SIX_RUNTIME_CODE_DONE files=%u elf=%u scripts=%u\n",
	    files, elf, scripts);
	free(root);
	return (0);
}
