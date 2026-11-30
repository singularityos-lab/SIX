/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/malloc.h>
#include <sys/module.h>
#include <sys/endian.h>

#include <geom/geom.h>
#include <geom/label/g_label.h>

#define	F2FS_SB_OFFSET		1024
#define	F2FS_SB_SIZE		4096
#define	F2FS_SB_MAGIC		0xf2f52010
#define	F2FS_SB_VOLUME_OFFSET	124
#define	F2FS_SB_VOLUME_CHARS	512

static void
g_label_f2fs_taste(struct g_consumer *cp, char *label, size_t size)
{
	struct g_provider *pp;
	uint8_t *sb;
	const uint8_t *name;
	size_t i;
	off_t off;

	g_topology_assert_not();
	pp = cp->provider;
	label[0] = '\0';

	if (pp->sectorsize == 0 || (F2FS_SB_SIZE % pp->sectorsize) != 0 ||
	    pp->mediasize < F2FS_SB_SIZE)
		return;

	off = rounddown(F2FS_SB_OFFSET, pp->sectorsize);
	sb = g_read_data(cp, off, F2FS_SB_SIZE, NULL);
	if (sb == NULL)
		return;

	name = sb + (F2FS_SB_OFFSET - off);
	if (le32dec(name) != F2FS_SB_MAGIC)
		goto out;
	name += F2FS_SB_VOLUME_OFFSET;
	for (i = 0; i < F2FS_SB_VOLUME_CHARS && i + 1 < size; i++) {
		if (name[i * 2 + 1] != 0 || name[i * 2] >= 0x80)
			break;
		if (name[i * 2] == '\0')
			break;
		label[i] = name[i * 2];
	}
	label[i] = '\0';
out:
	g_free(sb);
}

struct g_label_desc g_label_f2fs = {
	.ld_taste = g_label_f2fs_taste,
	.ld_dirprefix = "f2fs/",
	.ld_enabled = 1
};

G_LABEL_INIT(f2fs, g_label_f2fs, "Create device nodes for F2FS volumes");
