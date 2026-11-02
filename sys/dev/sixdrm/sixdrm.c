/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

/*
 * Render node for software rendered Linux graphics stacks.  Buffers are
 * anonymous shared memory objects, so a PRIME descriptor is a plain shared
 * memory descriptor that any process can map.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/conf.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/ioccom.h>
#include <sys/kernel.h>
#include <sys/linker.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mman.h>
#include <sys/module.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/stat.h>
#include <sys/sx.h>
#include <sys/sysctl.h>

#include <machine/metadata.h>

#include <vm/vm.h>
#include <vm/vm_object.h>

#define	SIXDRM_NAME		"kms_swrast"
#define	SIXDRM_DATE		"20261030"
#define	SIXDRM_DESC		"SIX software render node"
#define	SIXDRM_MAX_BO_SIZE	(1ULL << 31)
#define	SIXDRM_MAX_BO_COUNT	4096

#define	SIXDRM_CAP_DUMB_BUFFER		0x1
#define	SIXDRM_CAP_DUMB_PREFERRED_DEPTH	0x3
#define	SIXDRM_CAP_PRIME		0x5
#define	SIXDRM_CAP_TIMESTAMP_MONOTONIC	0x6
#define	SIXDRM_PRIME_CAP_IMPORT		0x1
#define	SIXDRM_PRIME_CAP_EXPORT		0x2
#define	SIXDRM_LINUX_O_CLOEXEC		02000000

struct sixdrm_fb_info {
	uint64_t	size;
	uint32_t	width;
	uint32_t	height;
	uint32_t	stride;
	uint32_t	mask_red;
	uint32_t	mask_green;
	uint32_t	mask_blue;
};

struct sixdrm_version {
	int		major;
	int		minor;
	int		patch;
	size_t		name_len;
	char		*name;
	size_t		date_len;
	char		*date;
	size_t		desc_len;
	char		*desc;
};

struct sixdrm_unique {
	size_t		len;
	char		*unique;
};

struct sixdrm_auth {
	uint32_t	magic;
};

struct sixdrm_gem_close {
	uint32_t	handle;
	uint32_t	pad;
};

struct sixdrm_cap {
	uint64_t	capability;
	uint64_t	value;
};

struct sixdrm_prime {
	uint32_t	handle;
	uint32_t	flags;
	int32_t		fd;
};

struct sixdrm_create_dumb {
	uint32_t	height;
	uint32_t	width;
	uint32_t	bpp;
	uint32_t	flags;
	uint32_t	handle;
	uint32_t	pitch;
	uint64_t	size;
};

struct sixdrm_map_dumb {
	uint32_t	handle;
	uint32_t	pad;
	uint64_t	offset;
};

struct sixdrm_destroy_dumb {
	uint32_t	handle;
};

#define	SIXDRM_IOCTL_VERSION		_IOWR('d', 0x00, struct sixdrm_version)
#define	SIXDRM_IOCTL_GET_UNIQUE		_IOWR('d', 0x01, struct sixdrm_unique)
#define	SIXDRM_IOCTL_GET_MAGIC		_IOR('d', 0x02, struct sixdrm_auth)
#define	SIXDRM_IOCTL_GEM_CLOSE		_IOW('d', 0x09, struct sixdrm_gem_close)
#define	SIXDRM_IOCTL_GET_CAP		_IOWR('d', 0x0c, struct sixdrm_cap)
#define	SIXDRM_IOCTL_SET_CLIENT_CAP	_IOW('d', 0x0d, struct sixdrm_cap)
#define	SIXDRM_IOCTL_AUTH_MAGIC		_IOW('d', 0x11, struct sixdrm_auth)
#define	SIXDRM_IOCTL_HANDLE_TO_FD	_IOWR('d', 0x2d, struct sixdrm_prime)
#define	SIXDRM_IOCTL_FD_TO_HANDLE	_IOWR('d', 0x2e, struct sixdrm_prime)
#define	SIXDRM_IOCTL_CREATE_DUMB	_IOWR('d', 0xb2, struct sixdrm_create_dumb)
#define	SIXDRM_IOCTL_MAP_DUMB		_IOWR('d', 0xb3, struct sixdrm_map_dumb)
#define	SIXDRM_IOCTL_FB_INFO		_IOR('d', 0xf0, struct sixdrm_fb_info)
#define	SIXDRM_IOCTL_DESTROY_DUMB	_IOWR('d', 0xb4, struct sixdrm_destroy_dumb)

struct sixdrm_bo {
	LIST_ENTRY(sixdrm_bo)	 file_link;
	LIST_ENTRY(sixdrm_bo)	 global_link;
	struct shmfd		*shm;
	uint64_t		 id;
	uint32_t		 handle;
};

struct sixdrm_file {
	LIST_HEAD(, sixdrm_bo)	 bos;
	uint32_t		 next_handle;
	u_int			 count;
};

static MALLOC_DEFINE(M_SIXDRM, "sixdrm", "SIX render node");
static struct sx sixdrm_lock;
SX_SYSINIT(sixdrm_lock, &sixdrm_lock, "sixdrm");
static LIST_HEAD(, sixdrm_bo) sixdrm_all = LIST_HEAD_INITIALIZER(sixdrm_all);
static uint64_t sixdrm_next_id = 1;
static struct cdev *sixdrm_render;

static struct sixdrm_bo *
sixdrm_bo_lookup(struct sixdrm_file *file, uint32_t handle)
{
	struct sixdrm_bo *bo;

	LIST_FOREACH(bo, &file->bos, file_link) {
		if (bo->handle == handle)
			return (bo);
	}
	return (NULL);
}

static int
sixdrm_bo_add(struct sixdrm_file *file, struct shmfd *shm, uint32_t *handle)
{
	struct sixdrm_bo *bo;

	if (file->count >= SIXDRM_MAX_BO_COUNT)
		return (ENOMEM);
	bo = malloc(sizeof(*bo), M_SIXDRM, M_WAITOK | M_ZERO);
	bo->shm = shm;
	bo->id = sixdrm_next_id++;
	bo->handle = ++file->next_handle;
	LIST_INSERT_HEAD(&file->bos, bo, file_link);
	LIST_INSERT_HEAD(&sixdrm_all, bo, global_link);
	file->count++;
	*handle = bo->handle;
	return (0);
}

static void
sixdrm_bo_free(struct sixdrm_file *file, struct sixdrm_bo *bo)
{

	LIST_REMOVE(bo, file_link);
	LIST_REMOVE(bo, global_link);
	file->count--;
	shm_drop(bo->shm);
	free(bo, M_SIXDRM);
}

static void
sixdrm_file_dtor(void *data)
{
	struct sixdrm_file *file = data;
	struct sixdrm_bo *bo;

	sx_xlock(&sixdrm_lock);
	while ((bo = LIST_FIRST(&file->bos)) != NULL)
		sixdrm_bo_free(file, bo);
	sx_xunlock(&sixdrm_lock);
	free(file, M_SIXDRM);
}

static int
sixdrm_open(struct cdev *dev __unused, int oflags __unused, int devtype __unused,
    struct thread *td __unused)
{
	struct sixdrm_file *file;
	int error;

	file = malloc(sizeof(*file), M_SIXDRM, M_WAITOK | M_ZERO);
	LIST_INIT(&file->bos);
	error = devfs_set_cdevpriv(file, sixdrm_file_dtor);
	if (error != 0)
		free(file, M_SIXDRM);
	return (error);
}

static int
sixdrm_copy_string(const char *value, char *uaddr, size_t *len)
{
	size_t have, want;
	int error;

	have = *len;
	want = strlen(value);
	*len = want;
	if (uaddr == NULL || have == 0)
		return (0);
	error = copyout(value, uaddr, MIN(have, want));
	return (error);
}

static int
sixdrm_create_dumb(struct thread *td, struct sixdrm_file *file,
    struct sixdrm_create_dumb *args)
{
	struct shmfd *shm;
	uint64_t pitch, size;
	int error;

	if (args->width == 0 || args->height == 0 || args->flags != 0 ||
	    args->bpp == 0 || args->bpp > 64 || args->width > 16384 ||
	    args->height > 16384)
		return (EINVAL);
	pitch = roundup2(((uint64_t)args->width * args->bpp + 7) / 8, 64);
	size = round_page(pitch * args->height);
	if (size > SIXDRM_MAX_BO_SIZE)
		return (ENOMEM);
	shm = shm_alloc(td->td_ucred, S_IRUSR | S_IWUSR, false);
	if (shm == NULL)
		return (ENOMEM);
	error = shm_dotruncate(shm, size);
	if (error == 0)
		error = sixdrm_bo_add(file, shm, &args->handle);
	if (error != 0) {
		shm_drop(shm);
		return (error);
	}
	args->pitch = pitch;
	args->size = size;
	return (0);
}

static int
sixdrm_handle_to_fd(struct thread *td, struct sixdrm_file *file,
    struct sixdrm_prime *args)
{
	struct sixdrm_bo *bo;
	struct file *fp;
	int error, fd, flags;

	bo = sixdrm_bo_lookup(file, args->handle);
	if (bo == NULL)
		return (ENOENT);
	flags = (args->flags & SIXDRM_LINUX_O_CLOEXEC) != 0 ? O_CLOEXEC : 0;
	error = falloc_caps(td, &fp, &fd, flags, NULL);
	if (error != 0)
		return (error);
	finit(fp, FFLAGS(O_RDWR), DTYPE_SHM, shm_hold(bo->shm), &shm_ops);
	fdrop(fp, td);
	args->fd = fd;
	return (0);
}

static int
sixdrm_fd_to_handle(struct thread *td, struct sixdrm_file *file,
    struct sixdrm_prime *args)
{
	struct sixdrm_bo *bo;
	struct file *fp;
	struct shmfd *shm;
	int error;

	error = fget(td, args->fd, &cap_mmap_rights, &fp);
	if (error != 0)
		return (error);
	if (fp->f_ops != &shm_ops) {
		fdrop(fp, td);
		return (EINVAL);
	}
	shm = fp->f_data;
	LIST_FOREACH(bo, &file->bos, file_link) {
		if (bo->shm == shm) {
			args->handle = bo->handle;
			fdrop(fp, td);
			return (0);
		}
	}
	error = sixdrm_bo_add(file, shm_hold(shm), &args->handle);
	if (error != 0)
		shm_drop(shm);
	fdrop(fp, td);
	return (error);
}

static int
sixdrm_ioctl(struct cdev *dev __unused, u_long cmd, caddr_t data,
    int fflag __unused, struct thread *td)
{
	struct sixdrm_file *file;
	struct sixdrm_bo *bo;
	struct sixdrm_version *version;
	struct sixdrm_cap *cap;
	int error;

	error = devfs_get_cdevpriv((void **)&file);
	if (error != 0)
		return (error);
	sx_xlock(&sixdrm_lock);
	switch (cmd) {
	case SIXDRM_IOCTL_VERSION:
		version = (struct sixdrm_version *)data;
		version->major = 1;
		version->minor = 0;
		version->patch = 0;
		error = sixdrm_copy_string(SIXDRM_NAME, version->name,
		    &version->name_len);
		if (error == 0)
			error = sixdrm_copy_string(SIXDRM_DATE, version->date,
			    &version->date_len);
		if (error == 0)
			error = sixdrm_copy_string(SIXDRM_DESC, version->desc,
			    &version->desc_len);
		break;
	case SIXDRM_IOCTL_GET_UNIQUE:
		error = sixdrm_copy_string("six", ((struct sixdrm_unique *)data)->unique,
		    &((struct sixdrm_unique *)data)->len);
		break;
	case SIXDRM_IOCTL_GET_MAGIC:
		((struct sixdrm_auth *)data)->magic = 1;
		break;
	case SIXDRM_IOCTL_AUTH_MAGIC:
		error = EACCES;
		break;
	case SIXDRM_IOCTL_GET_CAP:
		cap = (struct sixdrm_cap *)data;
		switch (cap->capability) {
		case SIXDRM_CAP_DUMB_BUFFER:
		case SIXDRM_CAP_TIMESTAMP_MONOTONIC:
			cap->value = 1;
			break;
		case SIXDRM_CAP_DUMB_PREFERRED_DEPTH:
			cap->value = 24;
			break;
		case SIXDRM_CAP_PRIME:
			cap->value = SIXDRM_PRIME_CAP_IMPORT |
			    SIXDRM_PRIME_CAP_EXPORT;
			break;
		default:
			error = EINVAL;
			break;
		}
		break;
	case SIXDRM_IOCTL_SET_CLIENT_CAP:
		error = EOPNOTSUPP;
		break;
	case SIXDRM_IOCTL_CREATE_DUMB:
		error = sixdrm_create_dumb(td, file,
		    (struct sixdrm_create_dumb *)data);
		break;
	case SIXDRM_IOCTL_MAP_DUMB:
		bo = sixdrm_bo_lookup(file,
		    ((struct sixdrm_map_dumb *)data)->handle);
		if (bo == NULL)
			error = ENOENT;
		else
			((struct sixdrm_map_dumb *)data)->offset =
			    bo->id << PAGE_SHIFT;
		break;
	case SIXDRM_IOCTL_DESTROY_DUMB:
		bo = sixdrm_bo_lookup(file,
		    ((struct sixdrm_destroy_dumb *)data)->handle);
		if (bo == NULL)
			error = ENOENT;
		else
			sixdrm_bo_free(file, bo);
		break;
	case SIXDRM_IOCTL_GEM_CLOSE:
		bo = sixdrm_bo_lookup(file,
		    ((struct sixdrm_gem_close *)data)->handle);
		if (bo == NULL)
			error = ENOENT;
		else
			sixdrm_bo_free(file, bo);
		break;
	case SIXDRM_IOCTL_HANDLE_TO_FD:
		error = sixdrm_handle_to_fd(td, file,
		    (struct sixdrm_prime *)data);
		break;
	case SIXDRM_IOCTL_FD_TO_HANDLE:
		error = sixdrm_fd_to_handle(td, file,
		    (struct sixdrm_prime *)data);
		break;
	default:
		error = ENOTTY;
		break;
	}
	sx_xunlock(&sixdrm_lock);
	return (error);
}

static int
sixdrm_mmap_single(struct cdev *dev __unused, vm_ooffset_t *offset, vm_size_t size,
    vm_object_t *object, int nprot __unused)
{
	struct sixdrm_file *file;
	struct sixdrm_bo *bo;
	uint64_t id;
	int error;

	error = devfs_get_cdevpriv((void **)&file);
	if (error != 0)
		return (error);
	id = *offset >> PAGE_SHIFT;
	sx_xlock(&sixdrm_lock);
	LIST_FOREACH(bo, &file->bos, file_link) {
		if (bo->id == id)
			break;
	}
	if (bo == NULL || size > (vm_size_t)bo->shm->shm_size) {
		sx_xunlock(&sixdrm_lock);
		return (EINVAL);
	}
	vm_object_reference(bo->shm->shm_object);
	*object = bo->shm->shm_object;
	*offset = 0;
	sx_xunlock(&sixdrm_lock);
	return (0);
}

static struct cdevsw sixdrm_cdevsw = {
	.d_version =	D_VERSION,
	.d_name =	"sixdrm",
	.d_open =	sixdrm_open,
	.d_ioctl =	sixdrm_ioctl,
	.d_mmap_single = sixdrm_mmap_single,
};

/*
 * The firmware framebuffer, for a display bridge running as root.  It stays
 * usable on any UEFI machine, whatever GPU sits behind it.
 */
static struct efi_fb *
sixdrm_efifb(void)
{

	return ((struct efi_fb *)preload_search_info(preload_kmdp,
	    MODINFO_METADATA | MODINFOMD_EFI_FB));
}

static int
sixdrm_fb_ioctl(struct cdev *dev __unused, u_long cmd, caddr_t data,
    int fflag __unused, struct thread *td __unused)
{
	struct sixdrm_fb_info *info;
	struct efi_fb *fb;

	if (cmd != SIXDRM_IOCTL_FB_INFO)
		return (ENOTTY);
	fb = sixdrm_efifb();
	if (fb == NULL)
		return (ENXIO);
	info = (struct sixdrm_fb_info *)data;
	info->size = fb->fb_size;
	info->width = fb->fb_width;
	info->height = fb->fb_height;
	info->stride = fb->fb_stride;
	info->mask_red = fb->fb_mask_red;
	info->mask_green = fb->fb_mask_green;
	info->mask_blue = fb->fb_mask_blue;
	return (0);
}

static int
sixdrm_fb_mmap(struct cdev *dev __unused, vm_ooffset_t offset,
    vm_paddr_t *paddr, int nprot __unused, vm_memattr_t *memattr)
{
	struct efi_fb *fb;

	fb = sixdrm_efifb();
	if (fb == NULL || offset >= fb->fb_size)
		return (EINVAL);
	*paddr = fb->fb_addr + offset;
	*memattr = VM_MEMATTR_WRITE_COMBINING;
	return (0);
}

static struct cdevsw sixdrm_fb_cdevsw = {
	.d_version =	D_VERSION,
	.d_name =	"sixfb",
	.d_ioctl =	sixdrm_fb_ioctl,
	.d_mmap =	sixdrm_fb_mmap,
};

static SYSCTL_NODE(_hw, OID_AUTO, sixdrm, CTLFLAG_RD | CTLFLAG_MPSAFE, 0,
    "SIX software render device");

static void
sixdrm_render_create(void)
{

	sixdrm_render = make_dev(&sixdrm_cdevsw, 128, UID_ROOT, GID_WHEEL, 0666,
	    "dri/renderD128");
}

/*
 * A GPU driver owns the dri names.  Userland retires this node before loading
 * one, and brings it back when the driver attached nothing.
 */
static int
sixdrm_render_sysctl(SYSCTL_HANDLER_ARGS)
{
	int error, on;

	on = sixdrm_render != NULL;
	error = sysctl_handle_int(oidp, &on, 0, req);
	if (error != 0 || req->newptr == NULL)
		return (error);
	if (on != 0 && sixdrm_render == NULL)
		sixdrm_render_create();
	else if (on == 0 && sixdrm_render != NULL) {
		destroy_dev(sixdrm_render);
		sixdrm_render = NULL;
	}
	return (0);
}
SYSCTL_PROC(_hw_sixdrm, OID_AUTO, render,
    CTLTYPE_INT | CTLFLAG_RW | CTLFLAG_MPSAFE, NULL, 0, sixdrm_render_sysctl,
    "I", "software render node present");

static void
sixdrm_init(void *arg __unused)
{

	sixdrm_render_create();
	if (sixdrm_efifb() != NULL)
		make_dev(&sixdrm_fb_cdevsw, 0, UID_ROOT, GID_WHEEL, 0600,
		    "dri/sixfb");
}
SYSINIT(sixdrm, SI_SUB_DRIVERS, SI_ORDER_ANY, sixdrm_init, NULL);
