/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2006 IronPort Systems
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/ctype.h>
#include <sys/kernel.h>
#include <sys/malloc.h>
#include <sys/lock.h>
#include <sys/sx.h>
#include <sys/module.h>
#include <sys/mount.h>
#include <sys/sbuf.h>
#include <sys/vnode.h>
#include <geom/geom_disk_sched.h>
#include <sys/smp.h>
#include <sys/bus.h>
#include <sys/eventhandler.h>
#include <sys/pciio.h>

#include <machine/atomic.h>

#include <sys/conf.h>
#include <fs/devfs/devfs_int.h>

#include <dev/hid/hid.h>
#include <dev/hid/hidbus.h>
#include <dev/pci/pcivar.h>
#include <dev/pci/pcireg.h>

#include <compat/linux/linux_compute.h>
#include <compat/linux/linux_util.h>
#include <fs/pseudofs/pseudofs.h>

#include <compat/linsysfs/linsysfs.h>

MALLOC_DEFINE(M_LINSYSFS, "linsysfs", "Linsysfs structures");

struct scsi_host_queue {
	TAILQ_ENTRY(scsi_host_queue) scsi_host_next;
	char *path;
	char *name;
};

TAILQ_HEAD(,scsi_host_queue) scsi_host_q;

static int host_number = 0;

static int
atoi(const char *str)
{
	return (int)strtol(str, (char **)NULL, 10);
}

/*
 * Filler function for proc_name
 */
static int
linsysfs_scsiname(PFS_FILL_ARGS)
{
	struct scsi_host_queue *scsi_host;
	int index;

	if (strncmp(pn->pn_parent->pn_name, "host", 4) == 0) {
		index = atoi(&pn->pn_parent->pn_name[4]);
	} else {
		sbuf_printf(sb, "unknown\n");
		return (0);
	}
	TAILQ_FOREACH(scsi_host, &scsi_host_q, scsi_host_next) {
		if (index-- == 0) {
			sbuf_printf(sb, "%s\n", scsi_host->name);
			return (0);
		}
	}
	sbuf_printf(sb, "unknown\n");
	return (0);
}

/*
 * Filler function for device sym-link
 */
static int
linsysfs_link_scsi_host(PFS_FILL_ARGS)
{
	struct scsi_host_queue *scsi_host;
	int index;

	if (strncmp(pn->pn_parent->pn_name, "host", 4) == 0) {
		index = atoi(&pn->pn_parent->pn_name[4]);
	} else {
		sbuf_printf(sb, "unknown\n");
		return (0);
	}
	TAILQ_FOREACH(scsi_host, &scsi_host_q, scsi_host_next) {
		if (index-- == 0) {
			sbuf_printf(sb, "../../../devices%s", scsi_host->path);
			return(0);
		}
	}
	sbuf_printf(sb, "unknown\n");
	return (0);
}

#define DRMN_DEV "drmn"

static int
linsysfs_fill_data(PFS_FILL_ARGS)
{
	sbuf_printf(sb, "%s", (char *)pn->pn_data);
	return (0);
}

static int
linsysfs_fill_vendor(PFS_FILL_ARGS)
{
	sbuf_printf(sb, "0x%04x\n", pci_get_vendor((device_t)pn->pn_data));
	return (0);
}

static int
linsysfs_fill_device(PFS_FILL_ARGS)
{
	sbuf_printf(sb, "0x%04x\n", pci_get_device((device_t)pn->pn_data));
	return (0);
}

static int
linsysfs_fill_subvendor(PFS_FILL_ARGS)
{
	sbuf_printf(sb, "0x%04x\n", pci_get_subvendor((device_t)pn->pn_data));
	return (0);
}

static int
linsysfs_fill_subdevice(PFS_FILL_ARGS)
{
	sbuf_printf(sb, "0x%04x\n", pci_get_subdevice((device_t)pn->pn_data));
	return (0);
}

static int
linsysfs_fill_revid(PFS_FILL_ARGS)
{
	sbuf_printf(sb, "0x%x\n", pci_get_revid((device_t)pn->pn_data));
	return (0);
}

static int
linsysfs_fill_config(PFS_FILL_ARGS)
{
	uint8_t config[48];
	device_t dev;
	uint32_t reg;

	dev = (device_t)pn->pn_data;
	bzero(config, sizeof(config));
	reg = pci_get_vendor(dev);
	config[0] = reg;
	config[1] = reg >> 8;
	reg = pci_get_device(dev);
	config[2] = reg;
	config[3] = reg >> 8;
	reg = pci_get_revid(dev);
	config[8] = reg;
	reg = pci_get_subvendor(dev);
	config[44] = reg;
	config[45] = reg >> 8;
	reg = pci_get_subdevice(dev);
	config[46] = reg;
	config[47] = reg >> 8;
	sbuf_bcat(sb, config, sizeof(config));
	return (0);
}

/*
 * Filler function for PCI uevent file
 */
/* The Linux name of the driver behind an attached display device. */
static const char *
linsysfs_display_driver(device_t dev)
{
	device_t drmn;
	module_t radeon;

	if (pci_get_class(dev) != PCIC_DISPLAY)
		return (NULL);
	drmn = device_find_child(dev, DRMN_DEV, DEVICE_UNIT_ANY);
	if (drmn == NULL || !device_is_attached(drmn))
		return (NULL);
	switch (pci_get_vendor(dev)) {
	case 0x8086:
		return ("i915");
	case 0x1002:
		MOD_SLOCK;
		radeon = module_lookupbyname("radeonkms");
		MOD_SUNLOCK;
		return (radeon != NULL ? "radeon" : "amdgpu");
	case 0x10de:
		return ("nouveau");
	}
	return (NULL);
}

static u_int
linsysfs_pci_class(device_t dev)
{

	return ((pci_get_class(dev) << 16) | (pci_get_subclass(dev) << 8) |
	    pci_get_progif(dev));
}

static int
linsysfs_fill_class_pci(PFS_FILL_ARGS)
{

	sbuf_printf(sb, "0x%06x\n", linsysfs_pci_class(pn->pn_data));
	return (0);
}

static int
linsysfs_fill_subsystem_pci(PFS_FILL_ARGS)
{
	struct pfs_node *dir;

	for (dir = pn->pn_parent; dir->pn_parent != NULL;
	    dir = dir->pn_parent)
		sbuf_cat(sb, "../");
	sbuf_cat(sb, "bus/pci");
	return (0);
}

static int
linsysfs_fill_uevent_pci(PFS_FILL_ARGS)
{
	device_t dev;
	const char *drv;

	dev = (device_t)pn->pn_data;
	drv = linsysfs_display_driver(dev);
	sbuf_printf(sb, "DRIVER=%s\nPCI_CLASS=%X\nPCI_ID=%04X:%04X\n"
	    "PCI_SUBSYS_ID=%04X:%04X\nPCI_SLOT_NAME=%04x:%02x:%02x.%x\n",
	    drv != NULL ? drv : linux_driver_get_name_dev(dev),
	    linsysfs_pci_class(dev),
	    pci_get_vendor(dev), pci_get_device(dev), pci_get_subvendor(dev),
	    pci_get_subdevice(dev), pci_get_domain(dev), pci_get_bus(dev),
	    pci_get_slot(dev), pci_get_function(dev));
	return (0);
}

static int
linsysfs_fill_sixdrm(PFS_FILL_ARGS)
{

	sbuf_printf(sb, "%s", (const char *)pn->pn_data);
	return (0);
}

static struct pfs_node *linsysfs_sixdrm_node;
static struct pfs_node *linsysfs_chardev;
static struct pfs_node *linsysfs_drm;
static struct {
	device_t dev;
	struct pfs_node *dir;
} linsysfs_display[8];
static eventhandler_tag linsysfs_attach_tag;
static eventhandler_tag linsysfs_drm_tag;
static struct sx linsysfs_drm_lock;
SX_SYSINIT(linsysfs_drm, &linsysfs_drm_lock, "linsysfs drm");
struct linsysfs_drm_minor {
	LIST_ENTRY(linsysfs_drm_minor) link;
	device_t parent;
	u_int number;
	char name[32];
	char *path;
	struct pfs_node *node;
	struct pfs_node *by_dev;
	struct pfs_node *by_class;
};
static LIST_HEAD(, linsysfs_drm_minor) linsysfs_drm_minors =
    LIST_HEAD_INITIALIZER(linsysfs_drm_minors);

static void
linsysfs_sixdrm_nodes(struct pfs_node *chardev)
{
	static const struct {
		const char *name;
		const char *value;
	} files[] = {
		{ "uevent", "DRIVER=sixdrm\nPCI_SLOT_NAME=0000:00:1f.7\n" },
		{ "vendor", "0x1b36\n" },
		{ "device", "0x0100\n" },
		{ "subsystem_vendor", "0x0000\n" },
		{ "subsystem_device", "0x0000\n" },
		{ "revision", "0x00\n" },
	};
	struct pfs_node *cur, *node, *device, *minors;
	u_int i;

	pfs_create_dir(chardev, &node, "226:128", NULL, NULL, NULL, 0);
	linsysfs_sixdrm_node = node;
	pfs_create_file(node, &cur, "uevent", &linsysfs_fill_sixdrm, NULL, NULL,
	    NULL, PFS_RD);
	cur->pn_data = __DECONST(void *,
	    "MAJOR=226\nMINOR=128\nDEVNAME=dri/renderD128\nDEVTYPE=drm_minor\n");
	pfs_create_dir(node, &device, "device", NULL, NULL, NULL, 0);
	pfs_create_dir(device, &minors, "drm", NULL, NULL, NULL, 0);
	pfs_create_dir(minors, NULL, "renderD128", NULL, NULL, NULL, 0);
	pfs_create_link(device, &cur, "subsystem", &linsysfs_fill_sixdrm, NULL,
	    NULL, NULL, 0);
	cur->pn_data = __DECONST(void *, "../../../bus/pci");
	for (i = 0; i < nitems(files); i++) {
		pfs_create_file(device, &cur, files[i].name,
		    &linsysfs_fill_sixdrm, NULL, NULL, NULL, PFS_RD);
		cur->pn_data = __DECONST(void *, files[i].value);
	}
}

/*
 * Filler function for drm uevent file
 */
static int
linsysfs_fill_uevent_drm(PFS_FILL_ARGS)
{
	device_t dev;
	int unit;

	dev = (device_t)pn->pn_data;
	unit = device_get_unit(dev);
	sbuf_printf(sb,
	    "MAJOR=226\nMINOR=%d\nDEVNAME=drm/%d\nDEVTYPE=drm_minor\n",
	    unit, unit);
	return (0);
}

static int
linsysfs_fill_uevent_render(PFS_FILL_ARGS)
{
	device_t dev;
	int unit;

	dev = (device_t)pn->pn_data;
	unit = device_get_unit(dev);
	sbuf_printf(sb,
	    "MAJOR=226\nMINOR=%d\nDEVNAME=drm/%d\nDEVTYPE=drm_minor\n",
	    128 + unit, 128 + unit);
	return (0);
}

static int
linsysfs_fill_dev_card(PFS_FILL_ARGS)
{

	sbuf_printf(sb, "226:%d\n", device_get_unit((device_t)pn->pn_data));
	return (0);
}

static int
linsysfs_fill_dev_render(PFS_FILL_ARGS)
{

	sbuf_printf(sb, "226:%d\n",
	    128 + device_get_unit((device_t)pn->pn_data));
	return (0);
}

static char *
get_full_pfs_path(struct pfs_node *cur)
{
	char *temp, *path;

	temp = malloc(MAXPATHLEN, M_TEMP, M_WAITOK);
	path = malloc(MAXPATHLEN, M_TEMP, M_WAITOK);
	path[0] = '\0';

	do {
		snprintf(temp, MAXPATHLEN, "%s/%s", cur->pn_name, path);
		strlcpy(path, temp, MAXPATHLEN);
		cur = cur->pn_parent;
	} while (cur->pn_parent != NULL);

	path[strlen(path) - 1] = '\0'; /* remove extra slash */
	free(temp, M_TEMP);
	return (path);
}

/*
 * Link from a three-level sysfs directory to a device under /sys/devices.
 */
static int
linsysfs_fill_device_link(PFS_FILL_ARGS)
{
	char *path;

	path = get_full_pfs_path((struct pfs_node*)pn->pn_data);
	sbuf_printf(sb, "../../../%s", path);
	free(path, M_TEMP);
	return (0);
}

static int
linsysfs_drm_uevent(PFS_FILL_ARGS)
{
	struct linsysfs_drm_minor *minor;

	minor = (void *)atomic_load_acq_ptr((uintptr_t *)&pn->pn_data);
	if (minor == NULL)
		return (ENOENT);
	sbuf_printf(sb, "MAJOR=226\nMINOR=%u\nDEVNAME=dri/%s\n"
	    "DEVTYPE=drm_minor\n", minor->number, minor->name);
	return (0);
}

static int
linsysfs_drm_dev(PFS_FILL_ARGS)
{
	struct linsysfs_drm_minor *minor;

	minor = (void *)atomic_load_acq_ptr((uintptr_t *)&pn->pn_data);
	if (minor == NULL)
		return (ENOENT);
	sbuf_printf(sb, "226:%u\n", minor->number);
	return (0);
}

static int
linsysfs_drm_link(PFS_FILL_ARGS)
{
	struct linsysfs_drm_minor *minor;

	minor = (void *)atomic_load_acq_ptr((uintptr_t *)&pn->pn_data);
	if (minor == NULL)
		return (ENOENT);
	sbuf_printf(sb, "../../%s", minor->path);
	return (0);
}

static int
linsysfs_drm_subsystem(PFS_FILL_ARGS)
{
	struct linsysfs_drm_minor *minor;
	const char *cp;

	minor = (void *)atomic_load_acq_ptr((uintptr_t *)&pn->pn_data);
	if (minor == NULL)
		return (ENOENT);
	for (cp = minor->path; *cp != '\0'; cp++) {
		if (*cp == '/')
			sbuf_cat(sb, "../");
	}
	sbuf_cat(sb, "../class/drm");
	return (0);
}

static void
linsysfs_drm_remove(struct linsysfs_drm_minor *minor)
{

	if (minor->by_class != NULL)
		pfs_destroy(minor->by_class);
	if (minor->by_dev != NULL)
		pfs_destroy(minor->by_dev);
	if (minor->node != NULL)
		pfs_destroy(minor->node);
	free(minor->path, M_TEMP);
	free(minor, M_LINSYSFS);
}

static void
linsysfs_publish_drm(device_t parent, const char *name, u_int number, bool add)
{
	struct linsysfs_drm_minor *minor;
	struct pfs_node *dir, *drm, *node;
	device_t dev;
	char devname[16];
	u_int i;

	LIST_FOREACH(minor, &linsysfs_drm_minors, link) {
		if (minor->number != number)
			continue;
		if (!add && minor->parent == parent) {
			LIST_REMOVE(minor, link);
			linsysfs_drm_remove(minor);
		}
		return;
	}
	if (!add)
		return;

	dir = NULL;
	for (dev = parent; dev != NULL; dev = device_get_parent(dev)) {
		for (i = 0; i < nitems(linsysfs_display); i++) {
			if (linsysfs_display[i].dev == dev) {
				dir = linsysfs_display[i].dir;
				break;
			}
		}
		if (dir != NULL)
			break;
	}
	if (dir == NULL || pfs_find_node(linsysfs_drm, name) != NULL)
		return;
	snprintf(devname, sizeof(devname), "226:%u", number);
	if (number == 128 && linsysfs_sixdrm_node != NULL) {
		pfs_destroy(linsysfs_sixdrm_node);
		linsysfs_sixdrm_node = NULL;
	}
	if (pfs_find_node(linsysfs_chardev, devname) != NULL)
		return;
	drm = pfs_find_node(dir, "drm");
	if (drm == NULL &&
	    pfs_create_dir(dir, &drm, "drm", NULL, NULL, NULL, 0) != 0)
		return;

	minor = malloc(sizeof(*minor), M_LINSYSFS, M_WAITOK | M_ZERO);
	minor->parent = parent;
	minor->number = number;
	strlcpy(minor->name, name, sizeof(minor->name));
	if (pfs_create_dir(drm, &minor->node, name, NULL, NULL, NULL, 0) != 0)
		goto fail;
	minor->path = get_full_pfs_path(minor->node);
	if (pfs_create_file(minor->node, &node, "uevent", linsysfs_drm_uevent,
	    NULL, NULL, NULL, PFS_RD) != 0)
		goto fail;
	atomic_store_rel_ptr((uintptr_t *)&node->pn_data, (uintptr_t)minor);
	if (pfs_create_file(minor->node, &node, "dev", linsysfs_drm_dev,
	    NULL, NULL, NULL, PFS_RD) != 0)
		goto fail;
	atomic_store_rel_ptr((uintptr_t *)&node->pn_data, (uintptr_t)minor);
	if (pfs_create_link(minor->node, &node, "device", linsysfs_fill_data,
	    NULL, NULL, NULL, 0) != 0)
		goto fail;
	node->pn_data = "../..";
	if (pfs_create_link(minor->node, &node, "subsystem",
	    linsysfs_drm_subsystem, NULL, NULL, NULL, 0) != 0)
		goto fail;
	atomic_store_rel_ptr((uintptr_t *)&node->pn_data, (uintptr_t)minor);

	if (pfs_create_link(linsysfs_chardev, &minor->by_dev, devname,
	    linsysfs_drm_link, NULL, NULL, NULL, 0) != 0)
		goto fail;
	atomic_store_rel_ptr((uintptr_t *)&minor->by_dev->pn_data,
	    (uintptr_t)minor);
	if (pfs_create_link(linsysfs_drm, &minor->by_class, name,
	    linsysfs_drm_link, NULL, NULL, NULL, 0) != 0)
		goto fail;
	atomic_store_rel_ptr((uintptr_t *)&minor->by_class->pn_data,
	    (uintptr_t)minor);
	LIST_INSERT_HEAD(&linsysfs_drm_minors, minor, link);
	return;

fail:
	linsysfs_drm_remove(minor);
}

static void
linsysfs_drm_minor_event(void *arg __unused, device_t parent, const char *name,
    u_int number, bool add)
{

	sx_xlock(&linsysfs_drm_lock);
	linsysfs_publish_drm(parent, name, number, add);
	sx_xunlock(&linsysfs_drm_lock);
}

#undef PCI_DEV
#define PCI_DEV "pci"
/*
 * Publish one DRM device: the primary and render minors, under the PCI
 * device, /sys/dev/char and /sys/class/drm.
 */
static void
linsysfs_add_drm_minor(device_t dev, struct pfs_node *dir,
    struct pfs_node *minors, struct pfs_node *chardev, struct pfs_node *drm,
    int render)
{
	struct pfs_node *sub_dir, *cur_file;
	char devname[16];
	pfs_fill_t uevent, devno;
	int unit;

	unit = device_get_unit(dev);
	uevent = render ? &linsysfs_fill_uevent_render :
	    &linsysfs_fill_uevent_drm;
	devno = render ? &linsysfs_fill_dev_render : &linsysfs_fill_dev_card;
	snprintf(devname, sizeof(devname), "226:%d", render ? 128 + unit : unit);
	pfs_create_dir(chardev, &sub_dir, devname, NULL, NULL, NULL, 0);
	pfs_create_link(sub_dir, &cur_file, "device", &linsysfs_fill_device_link,
	    NULL, NULL, NULL, PFS_RD);
	cur_file->pn_data = (void *)dir;
	pfs_create_file(sub_dir, &cur_file, "uevent", uevent, NULL, NULL, NULL,
	    PFS_RD);
	cur_file->pn_data = (void *)dev;
	pfs_create_file(sub_dir, &cur_file, "dev", devno, NULL, NULL, NULL,
	    PFS_RD);
	cur_file->pn_data = (void *)dev;
	pfs_create_link(sub_dir, &cur_file, "subsystem", &linsysfs_fill_data,
	    NULL, NULL, NULL, 0);
	cur_file->pn_data = "/sys/class/drm";
	if (render)
		snprintf(devname, sizeof(devname), "renderD%d", 128 + unit);
	else
		snprintf(devname, sizeof(devname), "card%d", unit);
	pfs_create_dir(minors, NULL, devname, NULL, NULL, NULL, 0);
	pfs_create_dir(drm, &sub_dir, devname, NULL, NULL, NULL, 0);
	pfs_create_link(sub_dir, &cur_file, "device", &linsysfs_fill_device_link,
	    NULL, NULL, NULL, PFS_RD);
	cur_file->pn_data = (void *)dir;
	pfs_create_file(sub_dir, &cur_file, "uevent", uevent, NULL, NULL, NULL,
	    PFS_RD);
	cur_file->pn_data = (void *)dev;
	pfs_create_file(sub_dir, &cur_file, "dev", devno, NULL, NULL, NULL,
	    PFS_RD);
	cur_file->pn_data = (void *)dev;
	pfs_create_link(sub_dir, &cur_file, "subsystem", &linsysfs_fill_data,
	    NULL, NULL, NULL, 0);
	cur_file->pn_data = "/sys/class/drm";
}

static void
linsysfs_add_drm(device_t dev, struct pfs_node *dir, struct pfs_node *chardev,
    struct pfs_node *drm)
{
	struct pfs_node *minors = NULL;

	pfs_create_dir(dir, &minors, "drm", NULL, NULL, NULL, 0);
	if (minors == NULL)
		return;
	linsysfs_add_drm_minor(dev, dir, minors, chardev, drm, 0);
	linsysfs_add_drm_minor(dev, dir, minors, chardev, drm, 1);
}

/*
 * GPU drivers load from the root filesystem, after this tree was built.  The
 * first real device replaces the node of the software render device.
 */
static void
linsysfs_device_attach(void *arg __unused, device_t dev)
{
	device_t parent;
	u_int i;

	if (device_get_name(dev) == NULL ||
	    strcmp(device_get_name(dev), DRMN_DEV) != 0)
		return;
	parent = device_get_parent(dev);
	sx_xlock(&linsysfs_drm_lock);
	for (i = 0; i < nitems(linsysfs_display); i++) {
		if (linsysfs_display[i].dev != parent)
			continue;
		if (linsysfs_sixdrm_node != NULL) {
			pfs_destroy(linsysfs_sixdrm_node);
			linsysfs_sixdrm_node = NULL;
		}
		if (pfs_find_node(linsysfs_display[i].dir, "drm") == NULL)
			linsysfs_add_drm(dev, linsysfs_display[i].dir,
			    linsysfs_chardev, linsysfs_drm);
		break;
	}
	sx_xunlock(&linsysfs_drm_lock);
}

static int
linsysfs_run_bus(device_t dev, struct pfs_node *dir, struct pfs_node *scsi,
    struct pfs_node *chardev, struct pfs_node *drm,
    struct pfs_node *pci_devices, char *path)
{
	struct scsi_host_queue *scsi_host;
	struct pfs_node *sub_dir, *cur_file;
	int i, nchildren, error;
	device_t *children, parent;
	devclass_t devclass;
	const char *name = NULL;
	struct pci_devinfo *dinfo;
	char *device, *host, *new_path, *devname;

	children = NULL;
	device = host = NULL;
	new_path = path;
	devname = malloc(16, M_TEMP, M_WAITOK);

	parent = device_get_parent(dev);
	if (parent) {
		devclass = device_get_devclass(parent);
		if (devclass != NULL)
			name = devclass_get_name(devclass);
		if (name && strcmp(name, PCI_DEV) == 0) {
			dinfo = device_get_ivars(dev);
			if (dinfo) {
				device = malloc(MAXPATHLEN, M_TEMP, M_WAITOK);
				new_path = malloc(MAXPATHLEN, M_TEMP,
				    M_WAITOK);
				new_path[0] = '\000';
				strcpy(new_path, path);
				host = malloc(MAXPATHLEN, M_TEMP, M_WAITOK);
				device[0] = '\000';
				sprintf(device, "%04x:%02x:%02x.%x",
				    pci_get_domain(dev),
				    dinfo->cfg.bus,
				    dinfo->cfg.slot,
				    dinfo->cfg.func);
				strcat(new_path, "/");
				strcat(new_path, device);
				error = pfs_create_dir(dir, &dir, device,
				    NULL, NULL, NULL, 0);
				if (error != 0)
					goto out;
				error = pfs_create_link(pci_devices, &cur_file, device,
				    linsysfs_fill_device_link, NULL, NULL, NULL, 0);
				if (error != 0)
					goto out;
				cur_file->pn_data = dir;
				pfs_create_file(dir, &cur_file, "class",
				    linsysfs_fill_class_pci, NULL, NULL, NULL, PFS_RD);
				cur_file->pn_data = dev;
				pfs_create_file(dir, &cur_file, "vendor",
				    &linsysfs_fill_vendor, NULL, NULL, NULL,
				    PFS_RD);
				cur_file->pn_data = (void*)dev;
				pfs_create_file(dir, &cur_file, "device",
				    &linsysfs_fill_device, NULL, NULL, NULL,
				    PFS_RD);
				cur_file->pn_data = (void*)dev;
				pfs_create_file(dir, &cur_file,
				    "subsystem_vendor",
				    &linsysfs_fill_subvendor, NULL, NULL, NULL,
				    PFS_RD);
				cur_file->pn_data = (void*)dev;
				pfs_create_file(dir, &cur_file,
				    "subsystem_device",
				    &linsysfs_fill_subdevice, NULL, NULL, NULL,
				    PFS_RD);
				cur_file->pn_data = (void*)dev;
				pfs_create_file(dir, &cur_file, "revision",
				    &linsysfs_fill_revid, NULL, NULL, NULL,
				    PFS_RD);
				cur_file->pn_data = (void*)dev;
				pfs_create_file(dir, &cur_file, "config",
				    &linsysfs_fill_config, NULL, NULL, NULL,
				    PFS_RD);
				cur_file->pn_data = (void*)dev;
				pfs_create_file(dir, &cur_file, "uevent",
				    &linsysfs_fill_uevent_pci, NULL, NULL, NULL,
				    PFS_RD);
				cur_file->pn_data = (void*)dev;
				pfs_create_link(dir, NULL, "subsystem",
				    linsysfs_fill_subsystem_pci, NULL, NULL, NULL, 0);

				if (dinfo->cfg.baseclass == PCIC_DISPLAY) {
					u_int slot;

					for (slot = 0;
					    slot < nitems(linsysfs_display);
					    slot++) {
						if (linsysfs_display[slot].dev !=
						    NULL)
							continue;
						linsysfs_display[slot].dev = dev;
						linsysfs_display[slot].dir = dir;
						break;
					}
				}

				if (dinfo->cfg.baseclass == PCIC_STORAGE) {
					/* DJA only make this if needed */
					sprintf(host, "host%d", host_number++);
					strcat(new_path, "/");
					strcat(new_path, host);
					pfs_create_dir(dir, NULL, host, NULL,
					    NULL, NULL, 0);
					scsi_host = malloc(sizeof(
					    struct scsi_host_queue),
					    M_DEVBUF, M_WAITOK);
					scsi_host->path = malloc(
					    strlen(new_path) + 1,
					    M_DEVBUF, M_WAITOK);
					scsi_host->path[0] = '\000';
					bcopy(new_path, scsi_host->path,
					    strlen(new_path) + 1);
					scsi_host->name = "unknown";

					pfs_create_dir(scsi, &sub_dir, host,
					    NULL, NULL, NULL, 0);
					pfs_create_link(sub_dir, NULL, "device",
					    &linsysfs_link_scsi_host, NULL,
					    NULL, NULL, 0);
					pfs_create_file(sub_dir, NULL,
					    "proc_name", &linsysfs_scsiname,
					    NULL, NULL, NULL, PFS_RD);
					scsi_host->name
					    = linux_driver_get_name_dev(dev);
					TAILQ_INSERT_TAIL(&scsi_host_q,
					    scsi_host, scsi_host_next);
				}
			}
		}

		devclass = device_get_devclass(dev);
		if (devclass != NULL)
			name = devclass_get_name(devclass);
		else
			name = NULL;
		if (name != NULL && strcmp(name, DRMN_DEV) == 0 &&
		    device_is_attached(dev) &&
		    device_get_unit(dev) >= 0) {
			dinfo = device_get_ivars(parent);
			if (dinfo != NULL && dinfo->cfg.baseclass == PCIC_DISPLAY) {
				linsysfs_add_drm(dev, dir, chardev, drm);
			}
		}
	}

	error = device_get_children(dev, &children, &nchildren);
	if (error == 0) {
		for (i = 0; i < nchildren; i++) {
			if (children[i]) {
				error = linsysfs_run_bus(children[i], dir, scsi,
				    chardev, drm, pci_devices, new_path);
				if (error != 0) {
					printf(
					    "linsysfs_run_bus: %s omitted from sysfs tree, error %d\n",
					    device_get_nameunit(children[i]),
					    error);
				}
			}
		}

		/*
		 * We override the error to avoid cascading failures; the
		 * innermost device that failed in a tree is probably the most
		 * significant one for diagnostics, its parents would be noise.
		 */
		error = 0;
	}

out:
	free(host, M_TEMP);
	free(device, M_TEMP);
	if (children != NULL)
		free(children, M_TEMP);
	if (new_path != path)
		free(new_path, M_TEMP);
	free(devname, M_TEMP);

	return (error);
}

/*
 * Filler function for sys/devices/system/cpu/{online,possible,present}
 */
static int
linsysfs_cpuonline(PFS_FILL_ARGS)
{

	sbuf_printf(sb, "%d-%d\n", CPU_FIRST(), mp_maxid);
	return (0);
}

/*
 * Filler function for sys/devices/system/cpu/cpuX/online
 */
static int
linsysfs_cpuxonline(PFS_FILL_ARGS)
{

	sbuf_printf(sb, "1\n");
	return (0);
}

static void
linsysfs_listcpus(struct pfs_node *dir)
{
	struct pfs_node *cpu;
	char *name;
	int i, count, len;

	len = 1;
	count = mp_maxcpus;
	while (count > 10) {
		count /= 10;
		len++;
	}
	len += sizeof("cpu");
	name = malloc(len, M_TEMP, M_WAITOK);

	for (i = 0; i < mp_ncpus; ++i) {
		/* /sys/devices/system/cpu/cpuX */
		sprintf(name, "cpu%d", i);
		pfs_create_dir(dir, &cpu, name, NULL, NULL, NULL, 0);

		pfs_create_file(cpu, NULL, "online", &linsysfs_cpuxonline, NULL,
		    NULL, NULL, PFS_RD);
	}
	free(name, M_TEMP);
}

/*
 * Constructor
 */
static int
linsysfs_compute_attr(PFS_FILL_ARGS)
{
	enum linux_compute_attr attr;

	attr = (enum linux_compute_attr)(uintptr_t)pn->pn_data;
	if (uio != NULL && uio->uio_rw == UIO_WRITE) {
		if (sbuf_finish(sb) != 0)
			return (EINVAL);
		return (linux_compute_store(attr, sbuf_data(sb)));
	}
	linux_compute_show(sb, attr);
	return (0);
}

static int
linsysfs_sched_classes(PFS_FILL_ARGS)
{

	if (uio != NULL && uio->uio_rw == UIO_WRITE) {
		if (sbuf_finish(sb) != 0)
			return (EINVAL);
		return (linux_cgroup_class_store(sbuf_data(sb)));
	}
	sbuf_cat(sb, "0\n");
	return (0);
}

static int
linsysfs_sched_enable(PFS_FILL_ARGS)
{

	if (uio != NULL && uio->uio_rw == UIO_WRITE) {
		if (sbuf_finish(sb) != 0)
			return (EINVAL);
		g_disk_sched_enable(sbuf_data(sb)[0] == '1');
		return (0);
	}
	sbuf_printf(sb, "%d\n", g_disk_sched_enabled());
	return (0);
}

static int
linsysfs_sched_stats(PFS_FILL_ARGS)
{

	g_disk_sched_stats(sb);
	return (0);
}

static int
linsysfs_compute_counter(PFS_FILL_ARGS)
{

	sbuf_printf(sb, "%ju\n", (uintmax_t)linux_compute_counter(
	    (enum linux_compute_counter)(uintptr_t)pn->pn_data));
	return (0);
}

static void
linsysfs_compute_file(struct pfs_node *dir, const char *name, pfs_fill_t fill,
    int which, int flags)
{
	struct pfs_node *node;

	pfs_create_file(dir, &node, name, fill, NULL, NULL, NULL, flags);
	node->pn_data = (void *)(uintptr_t)which;
}

#define	LINSYSFS_INPUT_MAX	32

static int
linsysfs_input_vis(PFS_VIS_ARGS)
{
	char name[32];
	int exists;

	snprintf(name, sizeof(name), "input/event%d",
	    (int)(uintptr_t)pn->pn_data);
	dev_lock();
	exists = devfs_dev_exists(name);
	dev_unlock();
	return (exists);
}

static int
linsysfs_input_uevent(PFS_FILL_ARGS)
{
	int unit;

	unit = (int)(uintptr_t)pn->pn_data;
	sbuf_printf(sb, "MAJOR=13\nMINOR=%d\nDEVNAME=input/event%d\n",
	    64 + unit, unit);
	return (0);
}

static int
linsysfs_input_dev(PFS_FILL_ARGS)
{

	sbuf_printf(sb, "13:%d\n", 64 + (int)(uintptr_t)pn->pn_data);
	return (0);
}

static void
linsysfs_input_node(struct pfs_node *parent, const char *name, int unit)
{
	struct pfs_node *dir, *cur;

	pfs_create_dir(parent, &dir, name, NULL, &linsysfs_input_vis, NULL, 0);
	dir->pn_data = (void *)(uintptr_t)unit;
	pfs_create_file(dir, &cur, "uevent", &linsysfs_input_uevent, NULL, NULL,
	    NULL, PFS_RD);
	cur->pn_data = (void *)(uintptr_t)unit;
	pfs_create_file(dir, &cur, "dev", &linsysfs_input_dev, NULL, NULL, NULL,
	    PFS_RD);
	cur->pn_data = (void *)(uintptr_t)unit;
	pfs_create_link(dir, &cur, "subsystem", &linsysfs_fill_data, NULL, NULL,
	    NULL, 0);
	cur->pn_data = "/sys/class/input";
}

/* Input devices come and go; each slot shows only while its node exists. */
static void
linsysfs_input_nodes(struct pfs_node *class, struct pfs_node *chardev)
{
	struct pfs_node *input;
	char name[16];
	int i;

	pfs_create_dir(class, &input, "input", NULL, NULL, NULL, 0);
	for (i = 0; i < LINSYSFS_INPUT_MAX; i++) {
		snprintf(name, sizeof(name), "event%d", i);
		linsysfs_input_node(input, name, i);
		snprintf(name, sizeof(name), "13:%d", 64 + i);
		linsysfs_input_node(chardev, name, i);
	}
}

#define	LINSYSFS_HIDRAW_MAX	16

static int
linsysfs_hidraw_vis(PFS_VIS_ARGS)
{
	char name[16];
	int exists;

	snprintf(name, sizeof(name), "hidraw%d", (int)(uintptr_t)pn->pn_data);
	dev_lock();
	exists = devfs_dev_exists(name);
	dev_unlock();
	return (exists);
}

static device_t
linsysfs_hidraw_dev(int unit)
{
	devclass_t dc;

	dc = devclass_find("hidraw");
	return (dc != NULL ? devclass_get_device(dc, unit) : NULL);
}

static int
linsysfs_hidraw_parent_uevent(PFS_FILL_ARGS)
{
	const struct hid_device_info *hw;
	device_t dev;

	bus_topo_lock();
	dev = linsysfs_hidraw_dev((int)(uintptr_t)pn->pn_data);
	if (dev != NULL) {
		hw = hid_get_device_info(dev);
		sbuf_printf(sb, "DRIVER=hid-generic\n"
		    "HID_ID=%04X:%08X:%08X\nHID_NAME=%s\nHID_PHYS=%s\n"
		    "HID_UNIQ=%s\n", hw->idBus, hw->idVendor, hw->idProduct,
		    hw->name, device_get_nameunit(dev), hw->serial);
	}
	bus_topo_unlock();
	return (0);
}

static int
linsysfs_hidraw_rdesc(PFS_FILL_ARGS)
{
	device_t dev;
	void *desc;
	hid_size_t len;

	bus_topo_lock();
	dev = linsysfs_hidraw_dev((int)(uintptr_t)pn->pn_data);
	if (dev != NULL && hid_get_report_descr(dev, &desc, &len) == 0)
		sbuf_bcat(sb, desc, len);
	bus_topo_unlock();
	return (0);
}

static int
linsysfs_hidraw_uevent(PFS_FILL_ARGS)
{
	int unit;

	unit = (int)(uintptr_t)pn->pn_data;
	sbuf_printf(sb, "MAJOR=240\nMINOR=%d\nDEVNAME=hidraw%d\n", unit, unit);
	return (0);
}

static int
linsysfs_hidraw_dev_nr(PFS_FILL_ARGS)
{

	sbuf_printf(sb, "240:%d\n", (int)(uintptr_t)pn->pn_data);
	return (0);
}

static void
linsysfs_hidraw_link(struct pfs_node *parent, const char *name, void *target,
    pfs_vis_t vis, int unit)
{
	struct pfs_node *link;

	pfs_create_link(parent, &link, name, &linsysfs_fill_data, NULL, vis,
	    NULL, 0);
	if (vis != NULL)
		link->pn_data = (void *)(uintptr_t)unit;
	else
		link->pn_data = target;
}

static int
linsysfs_hidraw_target(PFS_FILL_ARGS)
{
	int unit;

	unit = (int)(uintptr_t)pn->pn_data;
	sbuf_printf(sb, "/sys/devices/hid/hid%d/hidraw/hidraw%d", unit, unit);
	return (0);
}

static void
linsysfs_hidraw_nodes(struct pfs_node *class, struct pfs_node *devices,
    struct pfs_node *chardev)
{
	struct pfs_node *cls, *top, *dir, *raw, *cur;
	char name[16];
	int i;

	pfs_create_dir(class, &cls, "hidraw", NULL, NULL, NULL, 0);
	pfs_create_dir(devices, &top, "hid", NULL, NULL, NULL, 0);
	for (i = 0; i < LINSYSFS_HIDRAW_MAX; i++) {
		snprintf(name, sizeof(name), "hid%d", i);
		pfs_create_dir(top, &dir, name, NULL, &linsysfs_hidraw_vis,
		    NULL, 0);
		dir->pn_data = (void *)(uintptr_t)i;
		pfs_create_file(dir, &cur, "uevent",
		    &linsysfs_hidraw_parent_uevent, NULL, NULL, NULL, PFS_RD);
		cur->pn_data = (void *)(uintptr_t)i;
		pfs_create_file(dir, &cur, "report_descriptor",
		    &linsysfs_hidraw_rdesc, NULL, NULL, NULL, PFS_RD);
		cur->pn_data = (void *)(uintptr_t)i;
		linsysfs_hidraw_link(dir, "subsystem", "/sys/bus/hid", NULL, 0);
		pfs_create_dir(dir, &raw, "hidraw", NULL, NULL, NULL, 0);
		snprintf(name, sizeof(name), "hidraw%d", i);
		pfs_create_dir(raw, &cur, name, NULL, NULL, NULL, 0);
		raw = cur;
		pfs_create_file(raw, &cur, "uevent", &linsysfs_hidraw_uevent,
		    NULL, NULL, NULL, PFS_RD);
		cur->pn_data = (void *)(uintptr_t)i;
		pfs_create_file(raw, &cur, "dev", &linsysfs_hidraw_dev_nr, NULL,
		    NULL, NULL, PFS_RD);
		cur->pn_data = (void *)(uintptr_t)i;
		linsysfs_hidraw_link(raw, "subsystem", "/sys/class/hidraw",
		    NULL, 0);
		linsysfs_hidraw_link(raw, "device", "../..", NULL, 0);
		pfs_create_link(cls, &cur, name, &linsysfs_hidraw_target, NULL,
		    &linsysfs_hidraw_vis, NULL, 0);
		cur->pn_data = (void *)(uintptr_t)i;
		snprintf(name, sizeof(name), "240:%d", i);
		pfs_create_link(chardev, &cur, name, &linsysfs_hidraw_target,
		    NULL, &linsysfs_hidraw_vis, NULL, 0);
		cur->pn_data = (void *)(uintptr_t)i;
	}
}

/*
 * /sys/devices/virtual/dmi/id: the SMBIOS strings the loader put in the
 * environment, with the serial numbers and the UUID readable by root only.
 */
struct linsysfs_dmi {
	const char	*name;
	const char	*kenv;
	const char	*alias;
	bool		 priv;
};

static const struct linsysfs_dmi linsysfs_dmi_files[] = {
	{ "bios_vendor", "smbios.bios.vendor", "bvn", false },
	{ "bios_version", "smbios.bios.version", "bvr", false },
	{ "bios_date", "smbios.bios.reldate", "bd", false },
	{ "bios_release", "smbios.bios.revision", "br", false },
	{ "sys_vendor", "smbios.system.maker", "svn", false },
	{ "product_name", "smbios.system.product", "pn", false },
	{ "product_version", "smbios.system.version", "pvr", false },
	{ "board_vendor", "smbios.planar.maker", "rvn", false },
	{ "board_name", "smbios.planar.product", "rn", false },
	{ "board_version", "smbios.planar.version", "rvr", false },
	{ "chassis_vendor", "smbios.chassis.maker", "cvn", false },
	{ "chassis_type", "smbios.chassis.type", "ct", false },
	{ "chassis_version", "smbios.chassis.version", "cvr", false },
	{ "product_sku", "smbios.system.sku", "sku", false },
	{ "product_family", "smbios.system.family", NULL, false },
	{ "board_asset_tag", "smbios.planar.tag", NULL, false },
	{ "chassis_asset_tag", "smbios.chassis.tag", NULL, false },
	{ "product_serial", "smbios.system.serial", NULL, true },
	{ "product_uuid", "smbios.system.uuid", NULL, true },
	{ "board_serial", "smbios.planar.serial", NULL, true },
	{ "chassis_serial", "smbios.chassis.serial", NULL, true },
};

static const char *linsysfs_chassis_types[] = {
	"Other", "Unknown", "Desktop", "Low Profile Desktop", "Pizza Box",
	"Mini Tower", "Tower", "Portable", "Laptop", "Notebook", "Hand Held",
	"Docking Station", "All in One", "Sub Notebook", "Lunch Box",
	"Space-saving", "Main Server Chassis", "Expansion Chassis",
	"SubChassis", "Bus Expansion Chassis", "Peripheral Chassis",
	"RAID Chassis", "Rack Mount Chassis", "Sealed-case PC",
	"Multi-system chassis", "Compact PCI", "Advanced TCA", "Blade",
	"Blade Enclosure", "Tablet", "Convertible", "Detachable",
	"IoT Gateway", "Embedded PC", "Mini PC", "Stick PC",
};

static void
linsysfs_dmi_print(struct sbuf *sb, const struct linsysfs_dmi *d,
    const char *v)
{
	u_int i;

	if (strcmp(d->name, "chassis_type") == 0) {
		for (i = 0; i < nitems(linsysfs_chassis_types); i++)
			if (strcmp(v, linsysfs_chassis_types[i]) == 0)
				break;
		sbuf_printf(sb, "%u", i < nitems(linsysfs_chassis_types) ?
		    i + 1 : 2);
	} else if (strcmp(d->name, "product_uuid") == 0) {
		for (; *v != '\0'; v++)
			sbuf_putc(sb, tolower(*v));
	} else
		sbuf_cat(sb, v);
}

static int
linsysfs_dmi_fill(PFS_FILL_ARGS)
{
	const struct linsysfs_dmi *d;
	char *v;

	d = pn->pn_data;
	v = kern_getenv(d->kenv);
	if (v == NULL)
		return (0);
	linsysfs_dmi_print(sb, d, v);
	sbuf_putc(sb, '\n');
	freeenv(v);
	return (0);
}

static int
linsysfs_dmi_modalias(PFS_FILL_ARGS)
{
	const struct linsysfs_dmi *d;
	struct sbuf *val;
	const char *c;
	char *v;
	u_int i;

	val = sbuf_new_auto();
	sbuf_cat(sb, "dmi:");
	for (i = 0; i < nitems(linsysfs_dmi_files); i++) {
		d = &linsysfs_dmi_files[i];
		if (d->alias == NULL || (v = kern_getenv(d->kenv)) == NULL)
			continue;
		sbuf_clear(val);
		linsysfs_dmi_print(val, d, v);
		sbuf_finish(val);
		freeenv(v);
		sbuf_cat(sb, d->alias);
		for (c = sbuf_data(val); *c != '\0'; c++)
			if (*c > ' ' && *c < 127 && *c != ':')
				sbuf_putc(sb, *c);
		sbuf_putc(sb, ':');
	}
	sbuf_putc(sb, '\n');
	sbuf_delete(val);
	return (0);
}

static int
linsysfs_dmi_attr(PFS_ATTR_ARGS)
{

	vap->va_mode = 0400;
	return (0);
}

static int
linsysfs_dmi_link(PFS_FILL_ARGS)
{

	sbuf_cat(sb, "../../devices/virtual/dmi/id");
	return (0);
}

static void
linsysfs_dmi_nodes(struct pfs_node *class, struct pfs_node *devices)
{
	const struct linsysfs_dmi *d;
	struct pfs_node *dir, *id, *cur;
	char *v;
	u_int i;

	pfs_create_dir(devices, &dir, "virtual", NULL, NULL, NULL, 0);
	pfs_create_dir(dir, &dir, "dmi", NULL, NULL, NULL, 0);
	pfs_create_dir(dir, &id, "id", NULL, NULL, NULL, 0);
	for (i = 0; i < nitems(linsysfs_dmi_files); i++) {
		d = &linsysfs_dmi_files[i];
		if ((v = kern_getenv(d->kenv)) == NULL)
			continue;
		freeenv(v);
		pfs_create_file(id, &cur, d->name, &linsysfs_dmi_fill,
		    d->priv ? &linsysfs_dmi_attr : NULL, NULL, NULL, PFS_RD);
		cur->pn_data = __DECONST(void *, d);
	}
	pfs_create_file(id, NULL, "modalias", &linsysfs_dmi_modalias, NULL,
	    NULL, NULL, PFS_RD);
	pfs_create_dir(class, &dir, "dmi", NULL, NULL, NULL, 0);
	pfs_create_link(dir, NULL, "id", &linsysfs_dmi_link, NULL, NULL, NULL,
	    0);
}

static int
linsysfs_init(PFS_INIT_ARGS)
{
	struct pfs_node *root;
	struct pfs_node *class;
	struct pfs_node *dir, *sys, *cpu;
	struct pfs_node *drm;
	struct pfs_node *bus, *pci_bus, *pci_devices;
	struct pfs_node *pci;
	struct pfs_node *scsi;
	struct pfs_node *devdir, *chardev;
	struct pfs_node *kernel;
	devclass_t devclass;
	int error;
	device_t dev;

	TAILQ_INIT(&scsi_host_q);

	root = pi->pi_root;

	/* /sys/bus/pci/devices */
	error = pfs_create_dir(root, &bus, "bus", NULL, NULL, NULL, 0);
	if (error == 0)
		error = pfs_create_dir(bus, &pci_bus, "pci", NULL, NULL, NULL, 0);
	if (error == 0)
		error = pfs_create_dir(pci_bus, &pci_devices, "devices", NULL,
		    NULL, NULL, 0);
	if (error != 0)
		return (error);

	/* /sys/class/... */
	pfs_create_dir(root, &class, "class", NULL, NULL, NULL, 0);
	pfs_create_dir(class, &scsi, "scsi_host", NULL, NULL, NULL, 0);
	pfs_create_dir(class, &drm, "drm", NULL, NULL, NULL, 0);
	pfs_create_dir(class, NULL, "power_supply", NULL, NULL, NULL, 0);

	/* /sys/class/net/.. */
	pfs_create_dir(class, &net, "net", NULL, NULL, NULL, 0);

	/* /sys/dev/... */
	pfs_create_dir(root, &devdir, "dev", NULL, NULL, NULL, 0);
	pfs_create_dir(devdir, &chardev, "char", NULL, NULL, NULL, 0);

	/* /sys/devices/... */
	pfs_create_dir(root, &dir, "devices", NULL, NULL, NULL, 0);
	pfs_create_dir(dir, &pci, "pci0000:00", NULL, NULL, NULL, 0);

	devclass = devclass_find("root");
	if (devclass == NULL) {
		return (0);
	}

	/*
	 * This assumes that the root node is unlikely to error out in
	 * linsysfs_run_bus, which may or may not be true.
	 */
	dev = devclass_get_device(devclass, 0);
	linsysfs_chardev = chardev;
	linsysfs_drm = drm;
	linsysfs_sixdrm_nodes(chardev);
	linsysfs_input_nodes(class, chardev);
	linsysfs_hidraw_nodes(class, dir, chardev);
	linsysfs_dmi_nodes(class, dir);
	linsysfs_run_bus(dev, pci, scsi, chardev, drm, pci_devices, "/pci0000:00");

	/* /sys/devices/system */
	pfs_create_dir(dir, &sys, "system", NULL, NULL, NULL, 0);

	/* /sys/devices/system/cpu */
	pfs_create_dir(sys, &cpu, "cpu", NULL, NULL, NULL, 0);

	pfs_create_file(cpu, NULL, "online", &linsysfs_cpuonline, NULL, NULL,
	    NULL, PFS_RD);
	pfs_create_file(cpu, NULL, "possible", &linsysfs_cpuonline, NULL, NULL,
	    NULL, PFS_RD);
	pfs_create_file(cpu, NULL, "present", &linsysfs_cpuonline, NULL, NULL,
	    NULL, PFS_RD);

	linsysfs_listcpus(cpu);

	/* /sys/kernel */
	pfs_create_dir(root, &kernel, "kernel", NULL, NULL, NULL, 0);
	pfs_create_dir(kernel, &cpu, "sinty_compute", NULL, NULL, NULL, 0);
	linsysfs_compute_file(cpu, "enabled", &linsysfs_compute_attr,
	    SC_ATTR_ENABLED, PFS_RDWR);
	linsysfs_compute_file(cpu, "mode", &linsysfs_compute_attr,
	    SC_ATTR_MODE, PFS_RDWR);
	linsysfs_compute_file(cpu, "reset", &linsysfs_compute_attr,
	    SC_ATTR_RESET, PFS_WR);
	linsysfs_compute_file(cpu, "contexts", &linsysfs_compute_attr,
	    SC_ATTR_CONTEXTS, PFS_RD);
	linsysfs_compute_file(cpu, "ranges", &linsysfs_compute_attr,
	    SC_ATTR_RANGES, PFS_RD);
	linsysfs_compute_file(cpu, "hits", &linsysfs_compute_counter,
	    SC_COUNTER_HITS, PFS_RD);
	linsysfs_compute_file(cpu, "misses", &linsysfs_compute_counter,
	    SC_COUNTER_MISSES, PFS_RD);
	linsysfs_compute_file(cpu, "verified", &linsysfs_compute_counter,
	    SC_COUNTER_VERIFIED, PFS_RD);
	linsysfs_compute_file(cpu, "mismatches", &linsysfs_compute_counter,
	    SC_COUNTER_MISMATCHES, PFS_RD);
	linsysfs_compute_file(cpu, "saved_ns", &linsysfs_compute_counter,
	    SC_COUNTER_SAVED_NS, PFS_RD);
	linsysfs_compute_file(cpu, "spent_ns", &linsysfs_compute_counter,
	    SC_COUNTER_SPENT_NS, PFS_RD);
	linsysfs_compute_file(cpu, "invalidations", &linsysfs_compute_counter,
	    SC_COUNTER_INVALIDATIONS, PFS_RD);
	pfs_create_dir(kernel, &cpu, "sinty_scheduler", NULL, NULL, NULL, 0);
	pfs_create_file(cpu, NULL, "classes", &linsysfs_sched_classes, NULL,
	    NULL, NULL, PFS_RDWR);
	pfs_create_file(cpu, NULL, "enable", &linsysfs_sched_enable, NULL,
	    NULL, NULL, PFS_RDWR);
	pfs_create_file(cpu, NULL, "stats", &linsysfs_sched_stats, NULL, NULL,
	    NULL, PFS_RD);
	/* /sys/kernel/debug, mountpoint for lindebugfs. */
	pfs_create_dir(kernel, NULL, "debug", NULL, NULL, NULL, 0);

	/* /sys/fs/cgroup, mountpoint for the cgroup2 filesystem. */
	pfs_create_dir(root, &dir, "fs", NULL, NULL, NULL, 0);
	pfs_create_dir(dir, NULL, "cgroup", NULL, NULL, NULL, 0);

	linsysfs_net_init();
	linsysfs_attach_tag = EVENTHANDLER_REGISTER(device_attach,
	    linsysfs_device_attach, NULL, EVENTHANDLER_PRI_ANY);
	linsysfs_drm_tag = EVENTHANDLER_REGISTER(linux_drm_minor,
	    linsysfs_drm_minor_event, NULL, EVENTHANDLER_PRI_ANY);

	return (0);
}

/*
 * Destructor
 */
static int
linsysfs_uninit(PFS_INIT_ARGS)
{
	struct scsi_host_queue *scsi_host, *scsi_host_tmp;
	struct linsysfs_drm_minor *minor;

	if (linsysfs_drm_tag != NULL)
		EVENTHANDLER_DEREGISTER(linux_drm_minor, linsysfs_drm_tag);
	if (linsysfs_attach_tag != NULL)
		EVENTHANDLER_DEREGISTER(device_attach, linsysfs_attach_tag);
	linsysfs_drm_tag = linsysfs_attach_tag = NULL;
	while ((minor = LIST_FIRST(&linsysfs_drm_minors)) != NULL) {
		LIST_REMOVE(minor, link);
		linsysfs_drm_remove(minor);
	}
	memset(linsysfs_display, 0, sizeof(linsysfs_display));
	TAILQ_FOREACH_SAFE(scsi_host, &scsi_host_q, scsi_host_next,
	    scsi_host_tmp) {
		TAILQ_REMOVE(&scsi_host_q, scsi_host, scsi_host_next);
		free(scsi_host->path, M_TEMP);
		free(scsi_host, M_TEMP);
	}

	linsysfs_net_uninit();

	return (0);
}

PSEUDOFS(linsysfs, 1, VFCF_JAIL);
#if defined(__aarch64__) || defined(__amd64__)
MODULE_DEPEND(linsysfs, linux_common, 1, 1, 1);
MODULE_DEPEND(linsysfs, hidbus, 1, 1, 1);
#else
MODULE_DEPEND(linsysfs, linux, 1, 1, 1);
#endif
