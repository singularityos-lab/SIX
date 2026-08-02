/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <sys/mman.h>
#include <sys/stat.h>

#include <elf.h>
#include <err.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <unistd.h>

static void
mutate(Elf64_Phdr *phdr, const char *operation)
{
	if (strcmp(operation, "unalign") == 0)
		phdr->p_offset++;
	else if (strcmp(operation, "truncate") == 0)
		phdr->p_filesz = sizeof(Elf64_Nhdr) - 1;
	else if (strcmp(operation, "oversize") == 0)
		phdr->p_filesz = 4097;
	else
		errx(2, "unknown operation: %s", operation);
}

int
main(int argc, char **argv)
{
	Elf64_Ehdr *ehdr;
	Elf64_Phdr *phdr;
	struct stat st;
	uint8_t *image;
	size_t phdr_size;
	int fd, i;

	if (argc != 3)
		errx(2, "usage: %s unalign|truncate|oversize ELF", argv[0]);
	fd = open(argv[2], O_RDWR);
	if (fd == -1)
		err(1, "open %s", argv[2]);
	if (fstat(fd, &st) == -1 || st.st_size < (off_t)sizeof(*ehdr))
		errx(1, "invalid ELF size");
	image = mmap(NULL, st.st_size, PROT_READ | PROT_WRITE, MAP_SHARED,
	    fd, 0);
	if (image == MAP_FAILED)
		err(1, "mmap");
	ehdr = (Elf64_Ehdr *)image;
	if (memcmp(ehdr->e_ident, ELFMAG, SELFMAG) != 0 ||
	    ehdr->e_ident[EI_CLASS] != ELFCLASS64 ||
	    ehdr->e_ident[EI_DATA] != ELFDATA2LSB ||
	    ehdr->e_phentsize != sizeof(*phdr))
		errx(1, "unsupported ELF format");
	phdr_size = (size_t)ehdr->e_phnum * sizeof(*phdr);
	if (ehdr->e_phoff > (uint64_t)st.st_size ||
	    phdr_size > (size_t)st.st_size - ehdr->e_phoff)
		errx(1, "invalid program header table");
	phdr = (Elf64_Phdr *)(image + ehdr->e_phoff);
	for (i = 0; i < ehdr->e_phnum; i++) {
		if (phdr[i].p_type == PT_NOTE) {
			mutate(&phdr[i], argv[1]);
			if (msync(image, st.st_size, MS_SYNC) == -1)
				err(1, "msync");
			return (0);
		}
	}
	errx(1, "PT_NOTE not found");
}
