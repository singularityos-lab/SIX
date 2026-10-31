/* SPDX-License-Identifier: MPL-2.0 */

#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/input.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <time.h>
#include <unistd.h>
#include <wayland-client.h>
#include <xkbcommon/xkbcommon.h>

#include "screencopy.h"
#include "vptr.h"
#include "vkbd.h"
#include "outman.h"

#define FB_INFO _IOR('d', 0xf0, struct fb_info)
#define MAX_DEV 32

struct fb_info {
	uint64_t size;
	uint32_t width, height, stride, mask_r, mask_g, mask_b;
};

static struct fb_info fb;
static uint8_t *fbmem;

static struct wl_shm *shm;
static struct wl_output *output;
static struct zwlr_screencopy_manager_v1 *copier;
static struct zwlr_virtual_pointer_manager_v1 *vpm;
static struct zwp_virtual_keyboard_manager_v1 *vkm;
static struct zwlr_output_manager_v1 *outman;
static struct wl_seat *seat;
static struct zwlr_virtual_pointer_v1 *vptr;
static struct zwp_virtual_keyboard_v1 *vkbd;
static struct zwlr_output_head_v1 *head;
static uint32_t outman_serial;
static int mode_sent;

static struct wl_buffer *buf;
static uint8_t *bufmem;
static uint32_t buf_w, buf_h, buf_stride, buf_fmt;
static size_t buf_size;
static int y_invert;
static int frame_busy;
static int dmg_x1, dmg_y1, dmg_x2, dmg_y2;
static struct zwlr_screencopy_frame_v1 *frame;

static int devs[MAX_DEV];
static struct wl_display *dpy;
static uint32_t mods_depressed;
static struct xkb_state *xstate;

static uint32_t
now_ms(void)
{
	struct timespec ts;

	clock_gettime(CLOCK_MONOTONIC, &ts);
	return ((uint32_t)(ts.tv_sec * 1000 + ts.tv_nsec / 1000000));
}

static void
blit(void)
{
	int ox, oy, x1, y1, x2, y2, y, x, swap;

	ox = buf_w < fb.width ? (fb.width - buf_w) / 2 : 0;
	oy = buf_h < fb.height ? (fb.height - buf_h) / 2 : 0;
	x1 = dmg_x1;
	y1 = dmg_y1;
	x2 = dmg_x2 > (int)buf_w ? (int)buf_w : dmg_x2;
	y2 = dmg_y2 > (int)buf_h ? (int)buf_h : dmg_y2;
	if (x2 > (int)fb.width)
		x2 = fb.width;
	if (y2 > (int)fb.height)
		y2 = fb.height;
	swap = (fb.mask_r == 0xff) != (buf_fmt == WL_SHM_FORMAT_XBGR8888 ||
	    buf_fmt == WL_SHM_FORMAT_ABGR8888);
	for (y = y1; y < y2; y++) {
		int sy = y_invert ? (int)buf_h - 1 - y : y;
		uint32_t *src = (uint32_t *)(bufmem + (size_t)sy * buf_stride) + x1;
		uint32_t *dst = (uint32_t *)(fbmem + (size_t)(y + oy) * fb.stride * 4) +
		    x1 + ox;

		if (!swap) {
			memcpy(dst, src, (size_t)(x2 - x1) * 4);
			continue;
		}
		for (x = 0; x < x2 - x1; x++) {
			uint32_t p = src[x];

			dst[x] = (p & 0xff00) | (p >> 16 & 0xff) | (p & 0xff) << 16;
		}
	}
}

static void request_frame(void);

static void
frame_buffer(void *d, struct zwlr_screencopy_frame_v1 *f, uint32_t fmt, uint32_t w,
    uint32_t h, uint32_t stride)
{
	size_t size = (size_t)stride * h;
	struct wl_shm_pool *pool;
	int fd;

	if (buf != NULL && (w != buf_w || h != buf_h || stride != buf_stride ||
	    fmt != buf_fmt)) {
		wl_buffer_destroy(buf);
		munmap(bufmem, buf_size);
		buf = NULL;
	}
	if (buf == NULL) {
		fd = memfd_create("six-display", MFD_CLOEXEC);
		if (fd < 0 || ftruncate(fd, (off_t)size) != 0) {
			perror("six-display: buffer");
			exit(1);
		}
		bufmem = mmap(NULL, size, PROT_READ | PROT_WRITE, MAP_SHARED, fd, 0);
		pool = wl_shm_create_pool(shm, fd, (int32_t)size);
		buf = wl_shm_pool_create_buffer(pool, 0, (int32_t)w, (int32_t)h,
		    (int32_t)stride, fmt);
		wl_shm_pool_destroy(pool);
		close(fd);
		buf_w = w;
		buf_h = h;
		buf_stride = stride;
		buf_fmt = fmt;
		buf_size = size;
		dmg_x1 = dmg_y1 = 0;
		dmg_x2 = (int)w;
		dmg_y2 = (int)h;
	}
}

static void
frame_flags(void *d, struct zwlr_screencopy_frame_v1 *f, uint32_t flags)
{
	y_invert = flags & ZWLR_SCREENCOPY_FRAME_V1_FLAGS_Y_INVERT;
}

static void
frame_done(void *d, struct zwlr_screencopy_frame_v1 *f)
{
	zwlr_screencopy_frame_v1_copy_with_damage(f, buf);
}

static void
frame_damage(void *d, struct zwlr_screencopy_frame_v1 *f, uint32_t x, uint32_t y,
    uint32_t w, uint32_t h)
{
	if ((int)x < dmg_x1)
		dmg_x1 = (int)x;
	if ((int)y < dmg_y1)
		dmg_y1 = (int)y;
	if ((int)(x + w) > dmg_x2)
		dmg_x2 = (int)(x + w);
	if ((int)(y + h) > dmg_y2)
		dmg_y2 = (int)(y + h);
}

static void
frame_ready(void *d, struct zwlr_screencopy_frame_v1 *f, uint32_t hi, uint32_t lo,
    uint32_t ns)
{
	if (y_invert) {
		dmg_x1 = dmg_y1 = 0;
		dmg_x2 = (int)buf_w;
		dmg_y2 = (int)buf_h;
	}
	if (dmg_x2 > dmg_x1 && dmg_y2 > dmg_y1)
		blit();
	zwlr_screencopy_frame_v1_destroy(f);
	frame = NULL;
	frame_busy = 0;
	dmg_x1 = dmg_y1 = 1 << 20;
	dmg_x2 = dmg_y2 = 0;
	request_frame();
}

static void
frame_failed(void *d, struct zwlr_screencopy_frame_v1 *f)
{
	zwlr_screencopy_frame_v1_destroy(f);
	frame = NULL;
	frame_busy = 0;
	usleep(50000);
	request_frame();
}

static void
frame_ignore_dmabuf(void *d, struct zwlr_screencopy_frame_v1 *f, uint32_t a,
    uint32_t b, uint32_t c)
{
}

static const struct zwlr_screencopy_frame_v1_listener frame_listener = {
	.buffer = frame_buffer,
	.flags = frame_flags,
	.ready = frame_ready,
	.failed = frame_failed,
	.damage = frame_damage,
	.linux_dmabuf = frame_ignore_dmabuf,
	.buffer_done = frame_done,
};

static void
request_frame(void)
{
	if (frame_busy || output == NULL || copier == NULL)
		return;
	frame_busy = 1;
	frame = zwlr_screencopy_manager_v1_capture_output(copier, 1, output);
	zwlr_screencopy_frame_v1_add_listener(frame, &frame_listener, NULL);
}

static void
head_ignore(void)
{
}

static void
mode_ignore(void)
{
}

static const struct zwlr_output_mode_v1_listener mode_listener = {
	.size = (void *)mode_ignore,
	.refresh = (void *)mode_ignore,
	.preferred = (void *)mode_ignore,
	.finished = (void *)mode_ignore,
};

static void
head_mode(void *d, struct zwlr_output_head_v1 *h, struct zwlr_output_mode_v1 *m)
{
	zwlr_output_mode_v1_add_listener(m, &mode_listener, NULL);
}

static const struct zwlr_output_head_v1_listener head_listener = {
	.name = (void *)head_ignore,
	.description = (void *)head_ignore,
	.physical_size = (void *)head_ignore,
	.mode = head_mode,
	.enabled = (void *)head_ignore,
	.current_mode = (void *)head_ignore,
	.position = (void *)head_ignore,
	.transform = (void *)head_ignore,
	.scale = (void *)head_ignore,
	.finished = (void *)head_ignore,
	.make = (void *)head_ignore,
	.model = (void *)head_ignore,
	.serial_number = (void *)head_ignore,
	.adaptive_sync = (void *)head_ignore,
};

static void
outman_head(void *d, struct zwlr_output_manager_v1 *m, struct zwlr_output_head_v1 *h)
{
	head = h;
	zwlr_output_head_v1_add_listener(h, &head_listener, NULL);
}

static void
outman_done(void *d, struct zwlr_output_manager_v1 *m, uint32_t serial)
{
	struct zwlr_output_configuration_v1 *cfg;
	struct zwlr_output_configuration_head_v1 *ch;

	outman_serial = serial;
	if (mode_sent || head == NULL)
		return;
	mode_sent = 1;
	cfg = zwlr_output_manager_v1_create_configuration(m, serial);
	ch = zwlr_output_configuration_v1_enable_head(cfg, head);
	zwlr_output_configuration_head_v1_set_custom_mode(ch, (int32_t)fb.width,
	    (int32_t)fb.height, 0);
	zwlr_output_configuration_v1_apply(cfg);
}

static const struct zwlr_output_manager_v1_listener outman_listener = {
	.head = outman_head,
	.done = outman_done,
	.finished = (void *)head_ignore,
};

static void
reg_global(void *d, struct wl_registry *r, uint32_t name, const char *iface,
    uint32_t ver)
{
	if (strcmp(iface, wl_shm_interface.name) == 0)
		shm = wl_registry_bind(r, name, &wl_shm_interface, 1);
	else if (strcmp(iface, wl_output_interface.name) == 0 && output == NULL)
		output = wl_registry_bind(r, name, &wl_output_interface, 1);
	else if (strcmp(iface, wl_seat_interface.name) == 0 && seat == NULL)
		seat = wl_registry_bind(r, name, &wl_seat_interface, 1);
	else if (strcmp(iface, zwlr_screencopy_manager_v1_interface.name) == 0)
		copier = wl_registry_bind(r, name,
		    &zwlr_screencopy_manager_v1_interface, ver < 3 ? ver : 3);
	else if (strcmp(iface, zwlr_virtual_pointer_manager_v1_interface.name) == 0)
		vpm = wl_registry_bind(r, name,
		    &zwlr_virtual_pointer_manager_v1_interface, 1);
	else if (strcmp(iface, zwp_virtual_keyboard_manager_v1_interface.name) == 0)
		vkm = wl_registry_bind(r, name,
		    &zwp_virtual_keyboard_manager_v1_interface, 1);
	else if (strcmp(iface, zwlr_output_manager_v1_interface.name) == 0) {
		outman = wl_registry_bind(r, name,
		    &zwlr_output_manager_v1_interface, ver < 2 ? ver : 2);
		zwlr_output_manager_v1_add_listener(outman, &outman_listener, NULL);
	}
}

static void
reg_remove(void *d, struct wl_registry *r, uint32_t name)
{
}

static const struct wl_registry_listener reg_listener = {
	.global = reg_global,
	.global_remove = reg_remove,
};

static void
setup_keyboard(void)
{
	struct xkb_context *ctx;
	struct xkb_keymap *km;
	struct xkb_rule_names names = { 0 };
	char *text;
	size_t len;
	int fd;

	names.layout = getenv("XKB_DEFAULT_LAYOUT");
	if (names.layout == NULL)
		names.layout = "it";
	ctx = xkb_context_new(XKB_CONTEXT_NO_FLAGS);
	km = ctx != NULL ? xkb_keymap_new_from_names(ctx, &names,
	    XKB_KEYMAP_COMPILE_NO_FLAGS) : NULL;
	if (km == NULL) {
		fprintf(stderr, "six-display: no keymap\n");
		return;
	}
	xstate = xkb_state_new(km);
	text = xkb_keymap_get_as_string(km, XKB_KEYMAP_FORMAT_TEXT_V1);
	len = strlen(text) + 1;
	fd = memfd_create("six-keymap", MFD_CLOEXEC);
	if (fd < 0 || write(fd, text, len) != (ssize_t)len) {
		perror("six-display: keymap");
		return;
	}
	vkbd = zwp_virtual_keyboard_manager_v1_create_virtual_keyboard(vkm, seat);
	zwp_virtual_keyboard_v1_keymap(vkbd, WL_KEYBOARD_KEYMAP_FORMAT_XKB_V1, fd,
	    (uint32_t)len);
	close(fd);
	free(text);
}

static void
scan_devices(void)
{
	char path[64];
	int i;

	for (i = 0; i < MAX_DEV; i++) {
		if (devs[i] >= 0)
			continue;
		snprintf(path, sizeof(path), "/dev/input/event%d", i);
		devs[i] = open(path, O_RDONLY | O_NONBLOCK | O_CLOEXEC);
		if (devs[i] >= 0)
			fprintf(stderr, "six-display: input %s\n", path);
	}
}

static void
handle_event(const struct input_event *e)
{
	static int wheel_active;
	uint32_t t = now_ms();

	switch (e->type) {
	case EV_KEY:
		if (e->code >= BTN_MOUSE && e->code < BTN_JOYSTICK) {
			if (vptr != NULL)
				zwlr_virtual_pointer_v1_button(vptr, t, e->code,
				    e->value ? 1 : 0);
			break;
		}
		if (vkbd == NULL || e->value == 2)
			break;
		zwp_virtual_keyboard_v1_key(vkbd, t, e->code, e->value ? 1 : 0);
		if (xstate != NULL) {
			uint32_t dep;

			xkb_state_update_key(xstate, e->code + 8,
			    e->value ? XKB_KEY_DOWN : XKB_KEY_UP);
			dep = xkb_state_serialize_mods(xstate, XKB_STATE_MODS_DEPRESSED);
			if (dep != mods_depressed) {
				mods_depressed = dep;
				zwp_virtual_keyboard_v1_modifiers(vkbd, dep,
				    xkb_state_serialize_mods(xstate, XKB_STATE_MODS_LATCHED),
				    xkb_state_serialize_mods(xstate, XKB_STATE_MODS_LOCKED),
				    xkb_state_serialize_layout(xstate, XKB_STATE_LAYOUT_EFFECTIVE));
			}
		}
		break;
	case EV_REL:
		if (vptr == NULL)
			break;
		if (e->code == REL_X)
			zwlr_virtual_pointer_v1_motion(vptr, t, wl_fixed_from_int(e->value), 0);
		else if (e->code == REL_Y)
			zwlr_virtual_pointer_v1_motion(vptr, t, 0, wl_fixed_from_int(e->value));
		else if (e->code == REL_WHEEL) {
			zwlr_virtual_pointer_v1_axis_source(vptr, 0);
			zwlr_virtual_pointer_v1_axis_discrete(vptr, t, 0,
			    wl_fixed_from_int(-e->value * 15), -e->value);
			wheel_active = 1;
		}
		break;
	case EV_ABS: {
		static int ax, ay;

		if (vptr == NULL)
			break;
		if (e->code == ABS_X)
			ax = e->value;
		else if (e->code == ABS_Y)
			ay = e->value;
		else
			break;
		zwlr_virtual_pointer_v1_motion_absolute(vptr, t, (uint32_t)ax,
		    (uint32_t)ay, 32767, 32767);
		break;
	}
	case EV_SYN:
		if (vptr != NULL)
			zwlr_virtual_pointer_v1_frame(vptr);
		wheel_active = 0;
		break;
	}
	(void)wheel_active;
}

int
main(void)
{
	struct pollfd pfd[MAX_DEV + 1];
	int map[MAX_DEV + 1];
	struct wl_registry *reg;
	uint32_t last_scan = 0;
	int fbfd, i, n;

	setvbuf(stderr, NULL, _IOLBF, 0);
	fbfd = open("/dev/dri/sixfb", O_RDWR | O_CLOEXEC);
	if (fbfd < 0 || ioctl(fbfd, FB_INFO, &fb) != 0) {
		perror("six-display: framebuffer");
		return (1);
	}
	fbmem = mmap(NULL, fb.size, PROT_READ | PROT_WRITE, MAP_SHARED, fbfd, 0);
	if (fbmem == MAP_FAILED) {
		perror("six-display: mmap");
		return (1);
	}
	fprintf(stderr, "six-display: framebuffer %ux%u stride %u\n", fb.width,
	    fb.height, fb.stride);
	for (i = 0; i < MAX_DEV; i++)
		devs[i] = -1;
	for (i = 0; i < 600; i++) {
		dpy = wl_display_connect(NULL);
		if (dpy != NULL)
			break;
		usleep(200000);
	}
	if (dpy == NULL) {
		fprintf(stderr, "six-display: no compositor\n");
		return (1);
	}
	reg = wl_display_get_registry(dpy);
	wl_registry_add_listener(reg, &reg_listener, NULL);
	wl_display_roundtrip(dpy);
	wl_display_roundtrip(dpy);
	wl_display_roundtrip(dpy);
	if (shm == NULL || copier == NULL || output == NULL) {
		fprintf(stderr, "six-display: missing globals\n");
		return (1);
	}
	if (vpm != NULL)
		vptr = zwlr_virtual_pointer_manager_v1_create_virtual_pointer(vpm, seat);
	if (vkm != NULL && seat != NULL)
		setup_keyboard();
	dmg_x1 = dmg_y1 = 1 << 20;
	request_frame();
	for (;;) {
		uint32_t t = now_ms();

		if (t - last_scan > 3000) {
			scan_devices();
			last_scan = t;
		}
		while (wl_display_prepare_read(dpy) != 0)
			wl_display_dispatch_pending(dpy);
		wl_display_flush(dpy);
		pfd[0].fd = wl_display_get_fd(dpy);
		pfd[0].events = POLLIN;
		n = 1;
		for (i = 0; i < MAX_DEV; i++) {
			if (devs[i] < 0)
				continue;
			pfd[n].fd = devs[i];
			pfd[n].events = POLLIN;
			map[n++] = i;
		}
		poll(pfd, (nfds_t)n, 1000);
		if (pfd[0].revents & POLLIN) {
			if (wl_display_read_events(dpy) < 0)
				return (1);
		} else {
			wl_display_cancel_read(dpy);
		}
		if (pfd[0].revents & (POLLHUP | POLLERR))
			return (1);
		wl_display_dispatch_pending(dpy);
		for (i = 1; i < n; i++) {
			struct input_event ev[32];
			ssize_t r;
			size_t k;

			if (!(pfd[i].revents & POLLIN))
				continue;
			r = read(pfd[i].fd, ev, sizeof(ev));
			if (r <= 0) {
				if (r == 0 || errno != EAGAIN) {
					close(pfd[i].fd);
					devs[map[i]] = -1;
				}
				continue;
			}
			for (k = 0; k < (size_t)r / sizeof(ev[0]); k++)
				handle_event(&ev[k]);
		}
		if (wl_display_flush(dpy) < 0 && errno != EAGAIN)
			return (1);
	}
}
