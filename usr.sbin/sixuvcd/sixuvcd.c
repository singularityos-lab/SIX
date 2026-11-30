/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * USB Video Class devices exposed as V4L2 character devices.
 */

#include <sys/types.h>
#include <sys/ioctl.h>
#include <sys/queue.h>
#include <sys/time.h>

#include <err.h>
#include <errno.h>
#include <fcntl.h>
#include <pthread.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <syslog.h>
#include <unistd.h>

#include <cuse.h>
#include <libusb20.h>
#include <libusb20_desc.h>

typedef uint8_t __u8;
typedef int8_t __s8;
typedef uint16_t __u16;
typedef int16_t __s16;
typedef uint32_t __u32;
typedef int32_t __s32;

#include <videodev2.h>

#define	UVC_MAX_FORMATS	8
#define	UVC_MAX_FRAMES	32
#define	UVC_MAX_RATES	16
#define	UVC_MAX_ALTS	32
#define	UVC_MAX_BUFS	16
#define	UVC_ISO_XFERS	4
#define	UVC_ISO_FRAMES	64

#define	CS_INTERFACE	0x24
#define	VS_FORMAT_YUV	0x04
#define	VS_FRAME_YUV	0x05
#define	VS_FORMAT_MJPEG	0x06
#define	VS_FRAME_MJPEG	0x07
#define	VS_PROBE	0x0100
#define	VS_COMMIT	0x0200
#define	UVC_SET_CUR	0x01
#define	UVC_GET_CUR	0x81
#define	UVC_HDR_FID	0x01
#define	UVC_HDR_EOF	0x02
#define	UVC_HDR_ERR	0x40

struct uvc_frame {
	uint8_t		index;
	uint16_t	width;
	uint16_t	height;
	uint32_t	maxsize;
	uint32_t	nrates;
	uint32_t	rate[UVC_MAX_RATES];
};

struct uvc_format {
	uint8_t		index;
	uint32_t	fourcc;
	uint32_t	bpp;
	uint32_t	nframes;
	struct uvc_frame frame[UVC_MAX_FRAMES];
};

struct uvc_alt {
	uint8_t		alt;
	uint8_t		ep;
	uint32_t	bytes;
};

struct uvc_buf {
	void		*mem;
	uint32_t	used;
	uint32_t	seq;
	struct timeval	ts;
	enum { BUF_IDLE, BUF_QUEUED, BUF_DONE } state;
	TAILQ_ENTRY(uvc_buf) link;
};

struct uvc_dev {
	struct libusb20_device *usb;
	struct cuse_dev	*cuse;
	char		name[32];
	char		businfo[32];
	int		unit;
	int		present;
	uint8_t		bus;
	uint8_t		addr;
	uint8_t		vs_iface;
	uint16_t	bcd;

	uint32_t	nformats;
	struct uvc_format format[UVC_MAX_FORMATS];
	uint32_t	nalts;
	struct uvc_alt	alts[UVC_MAX_ALTS];
	uint8_t		bulk_ep;

	pthread_mutex_t	lock;
	pthread_cond_t	cv;
	pthread_t	thread;
	int		thread_on;
	int		stop;

	void		*owner;
	const struct uvc_format *cur_fmt;
	const struct uvc_frame *cur_frame;
	uint32_t	cur_rate;
	uint32_t	sizeimage;

	uint32_t	nbufs;
	struct uvc_buf	buf[UVC_MAX_BUFS];
	TAILQ_HEAD(, uvc_buf) queued;
	TAILQ_HEAD(, uvc_buf) done;
	struct uvc_buf	*fill;
	uint32_t	seq;
	int		fid;
	int		bad;
	uint8_t		*iso_mem;
	uint32_t	iso_pkt;
	SLIST_ENTRY(uvc_dev) next;
};

static SLIST_HEAD(, uvc_dev) devices = SLIST_HEAD_INITIALIZER(devices);
static uint8_t rejected[256][256];
static uint8_t seen[256][256];

static uint16_t
get16(const uint8_t *p)
{
	return (p[0] | (p[1] << 8));
}

static uint32_t
get32(const uint8_t *p)
{
	return (p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24));
}

static void
put16(uint8_t *p, uint16_t v)
{
	p[0] = v;
	p[1] = v >> 8;
}

static void
put32(uint8_t *p, uint32_t v)
{
	p[0] = v;
	p[1] = v >> 8;
	p[2] = v >> 16;
	p[3] = v >> 24;
}

static int
uvc_ctrl(struct uvc_dev *d, uint8_t req, uint16_t sel, void *data, uint16_t len)
{
	struct LIBUSB20_CONTROL_SETUP_DECODED s;

	LIBUSB20_INIT(LIBUSB20_CONTROL_SETUP, &s);
	s.bmRequestType = (req & 0x80) ? 0xa1 : 0x21;
	s.bRequest = req;
	s.wValue = sel;
	s.wIndex = d->vs_iface;
	s.wLength = len;
	return (libusb20_dev_request_sync(d->usb, &s, data, NULL, 2000, 0));
}

static void
parse_frame(struct uvc_format *f, const uint8_t *p, uint32_t len)
{
	struct uvc_frame *fr;
	uint32_t i, n;

	if (f->nframes == UVC_MAX_FRAMES || len < 26)
		return;
	fr = &f->frame[f->nframes++];
	fr->index = p[3];
	fr->width = get16(p + 5);
	fr->height = get16(p + 7);
	fr->maxsize = get32(p + 17);
	n = p[25];
	if (n == 0) {
		fr->rate[0] = get32(p + 21);
		fr->nrates = 1;
		return;
	}
	for (i = 0; i < n && i < UVC_MAX_RATES && 26 + (i + 1) * 4 <= len; i++)
		fr->rate[i] = get32(p + 26 + i * 4);
	fr->nrates = i;
}

static int
parse_config(struct uvc_dev *d, const uint8_t *cfg, uint32_t total)
{
	struct uvc_format *cur = NULL;
	uint32_t off, mps, bytes;
	uint8_t cls = 0, sub = 0, iface = 0, alt = 0;
	int found = 0;

	for (off = 0; off + 2 <= total && cfg[off] >= 2; off += cfg[off]) {
		const uint8_t *p = cfg + off;
		uint32_t len = p[0];

		if (off + len > total)
			break;
		switch (p[1]) {
		case LIBUSB20_DT_INTERFACE:
			if (len < 9)
				return (0);
			iface = p[2];
			alt = p[3];
			cls = p[5];
			sub = p[6];
			if (cls == 14 && sub == 2 && !found) {
				d->vs_iface = iface;
				found = 1;
			}
			break;
		case LIBUSB20_DT_ENDPOINT:
			if (cls != 14 || sub != 2 || iface != d->vs_iface ||
			    len < 7 || !(p[2] & 0x80))
				break;
			mps = get16(p + 4);
			bytes = (mps & 0x7ff) * (1 + ((mps >> 11) & 3));
			if ((p[3] & 3) == 2) {
				d->bulk_ep = p[2];
			} else if ((p[3] & 3) == 1 && d->nalts < UVC_MAX_ALTS) {
				d->alts[d->nalts].alt = alt;
				d->alts[d->nalts].ep = p[2];
				d->alts[d->nalts].bytes = bytes;
				d->nalts++;
			}
			break;
		case LIBUSB20_DT_SS_ENDPOINT_COMPANION:
			if (d->nalts > 0 && len >= 6 && cls == 14 && sub == 2 &&
			    d->alts[d->nalts - 1].alt == alt) {
				bytes = get16(p + 4);
				if (bytes != 0)
					d->alts[d->nalts - 1].bytes = bytes;
			}
			break;
		case CS_INTERFACE:
			if (cls == 14 && sub == 1 && len >= 5 && p[2] == 0x01)
				d->bcd = get16(p + 3);
			if (cls != 14 || sub != 2 || iface != d->vs_iface ||
			    len < 3)
				break;
			if (p[2] == VS_FORMAT_YUV || p[2] == VS_FORMAT_MJPEG) {
				if (d->nformats == UVC_MAX_FORMATS) {
					cur = NULL;
					break;
				}
				cur = &d->format[d->nformats++];
				cur->index = p[3];
				if (p[2] == VS_FORMAT_MJPEG) {
					cur->fourcc = V4L2_PIX_FMT_MJPEG;
					cur->bpp = 0;
				} else if (len >= 22) {
					cur->fourcc = get32(p + 5);
					if (cur->fourcc == v4l2_fourcc('Y',
					    'U', 'Y', '2'))
						cur->fourcc =
						    V4L2_PIX_FMT_YUYV;
					cur->bpp = p[21];
				}
			} else if ((p[2] == VS_FRAME_YUV ||
			    p[2] == VS_FRAME_MJPEG) && cur != NULL) {
				parse_frame(cur, p, len);
			}
			break;
		default:
			break;
		}
	}
	return (found && d->nformats > 0 &&
	    (d->nalts > 0 || d->bulk_ep != 0));
}

static uint32_t
frame_size(const struct uvc_format *f, const struct uvc_frame *fr)
{
	if (f->bpp != 0)
		return ((uint32_t)fr->width * fr->height * f->bpp / 8);
	return (fr->maxsize != 0 ? fr->maxsize :
	    (uint32_t)fr->width * fr->height * 2);
}

static uint32_t
frame_stride(const struct uvc_format *f, const struct uvc_frame *fr)
{
	return (f->bpp != 0 ? (uint32_t)fr->width * f->bpp / 8 : 0);
}

static void
fill_pix(const struct uvc_format *f, const struct uvc_frame *fr,
    struct v4l2_format *v)
{
	memset(&v->fmt, 0, sizeof(v->fmt));
	v->fmt.pix.width = fr->width;
	v->fmt.pix.height = fr->height;
	v->fmt.pix.pixelformat = f->fourcc;
	v->fmt.pix.field = V4L2_FIELD_NONE;
	v->fmt.pix.bytesperline = frame_stride(f, fr);
	v->fmt.pix.sizeimage = frame_size(f, fr);
	v->fmt.pix.colorspace = V4L2_COLORSPACE_SRGB;
}

static const struct uvc_format *
find_format(const struct uvc_dev *d, uint32_t fourcc)
{
	uint32_t i;

	for (i = 0; i < d->nformats; i++)
		if (d->format[i].fourcc == fourcc)
			return (&d->format[i]);
	return (&d->format[0]);
}

static const struct uvc_frame *
find_frame(const struct uvc_format *f, uint32_t w, uint32_t h)
{
	const struct uvc_frame *best = &f->frame[0];
	uint64_t bestd = UINT64_MAX;
	uint32_t i;

	for (i = 0; i < f->nframes; i++) {
		const struct uvc_frame *fr = &f->frame[i];
		int64_t dx = (int64_t)fr->width - w;
		int64_t dy = (int64_t)fr->height - h;
		uint64_t dist = dx * dx + dy * dy;

		if (dist < bestd) {
			bestd = dist;
			best = fr;
		}
	}
	return (best);
}

static void
publish(struct uvc_dev *d)
{
	struct uvc_buf *b = d->fill;

	d->fill = NULL;
	if (b == NULL)
		return;
	if (d->bad || b->used == 0) {
		b->used = 0;
		d->fill = b;
		d->bad = 0;
		return;
	}
	gettimeofday(&b->ts, NULL);
	b->seq = d->seq++;
	b->state = BUF_DONE;
	TAILQ_INSERT_TAIL(&d->done, b, link);
	pthread_cond_broadcast(&d->cv);
	cuse_poll_wakeup();
}

static void
payload(struct uvc_dev *d, const uint8_t *p, uint32_t len)
{
	uint32_t hdr, n, room;
	int fid;

	if (len < 2 || p[0] < 2 || p[0] > len)
		return;
	hdr = p[0];
	fid = p[1] & UVC_HDR_FID;
	pthread_mutex_lock(&d->lock);
	if (d->fid != fid) {
		if (d->fid != -1 && d->fill != NULL && d->fill->used != 0)
			publish(d);
		d->fid = fid;
	}
	if (p[1] & UVC_HDR_ERR)
		d->bad = 1;
	if (d->fill == NULL && (d->fill = TAILQ_FIRST(&d->queued)) != NULL) {
		TAILQ_REMOVE(&d->queued, d->fill, link);
		d->fill->used = 0;
	}
	if (d->fill != NULL) {
		n = len - hdr;
		room = d->sizeimage - d->fill->used;
		if (n > room) {
			n = room;
			d->bad = 1;
		}
		memcpy((uint8_t *)d->fill->mem + d->fill->used, p + hdr, n);
		d->fill->used += n;
		if (p[1] & UVC_HDR_EOF)
			publish(d);
	}
	pthread_mutex_unlock(&d->lock);
}

static void
iso_cb(struct libusb20_transfer *x)
{
	struct uvc_dev *d = libusb20_tr_get_priv_sc0(x);
	uint8_t *mem = libusb20_tr_get_priv_sc1(x);
	uint32_t i;

	switch (libusb20_tr_get_status(x)) {
	case LIBUSB20_TRANSFER_COMPLETED:
		for (i = 0; i < libusb20_tr_get_actual_frames(x); i++)
			payload(d, mem + i * d->iso_pkt,
			    libusb20_tr_get_length(x, i));
		/* FALLTHROUGH */
	case LIBUSB20_TRANSFER_START:
		for (i = 0; i < UVC_ISO_FRAMES; i++)
			libusb20_tr_setup_isoc(x, mem + i * d->iso_pkt,
			    d->iso_pkt, i);
		libusb20_tr_set_total_frames(x, UVC_ISO_FRAMES);
		libusb20_tr_submit(x);
		break;
	default:
		break;
	}
}

static void
bulk_cb(struct libusb20_transfer *x)
{
	struct uvc_dev *d = libusb20_tr_get_priv_sc0(x);
	uint8_t *mem = libusb20_tr_get_priv_sc1(x);

	switch (libusb20_tr_get_status(x)) {
	case LIBUSB20_TRANSFER_COMPLETED:
		payload(d, mem, libusb20_tr_get_actual_length(x));
		/* FALLTHROUGH */
	case LIBUSB20_TRANSFER_START:
		libusb20_tr_setup_bulk(x, mem, d->iso_pkt, 0);
		libusb20_tr_submit(x);
		break;
	default:
		break;
	}
}

static int
negotiate(struct uvc_dev *d, uint32_t *payload_size)
{
	uint8_t ctl[48];
	uint16_t len;

	len = d->bcd >= 0x0150 ? 48 : d->bcd >= 0x0110 ? 34 : 26;
	memset(ctl, 0, sizeof(ctl));
	put16(ctl, 1);
	ctl[2] = d->cur_fmt->index;
	ctl[3] = d->cur_frame->index;
	put32(ctl + 4, d->cur_rate);
	if (uvc_ctrl(d, UVC_SET_CUR, VS_PROBE, ctl, len) != 0 ||
	    uvc_ctrl(d, UVC_GET_CUR, VS_PROBE, ctl, len) != 0 ||
	    uvc_ctrl(d, UVC_SET_CUR, VS_COMMIT, ctl, len) != 0)
		return (EIO);
	*payload_size = get32(ctl + 22);
	return (0);
}

static void *
stream_main(void *arg)
{
	struct uvc_dev *d = arg;
	struct libusb20_transfer *x[UVC_ISO_XFERS];
	const struct uvc_alt *alt = NULL;
	uint32_t want = 0, i, total;
	uint8_t ep;
	int bulk = 0, n = 0;

	if (negotiate(d, &want) != 0) {
		syslog(LOG_ERR, "%s: stream negotiation failed", d->name);
		return (NULL);
	}
	for (i = 0; i < d->nalts; i++) {
		if (d->alts[i].bytes >= want &&
		    (alt == NULL || d->alts[i].bytes < alt->bytes))
			alt = &d->alts[i];
	}
	if (alt == NULL) {
		for (i = 0; i < d->nalts; i++)
			if (alt == NULL || d->alts[i].bytes > alt->bytes)
				alt = &d->alts[i];
	}
	if (alt != NULL) {
		if (libusb20_dev_set_alt_index(d->usb, d->vs_iface,
		    alt->alt) != 0) {
			syslog(LOG_ERR, "%s: cannot select alt %u", d->name,
			    alt->alt);
			return (NULL);
		}
		d->iso_pkt = alt->bytes;
		ep = alt->ep;
		total = d->iso_pkt * UVC_ISO_FRAMES;
	} else {
		bulk = 1;
		ep = d->bulk_ep;
		d->iso_pkt = want != 0 ? want : 65536;
		total = d->iso_pkt;
	}
	d->iso_mem = calloc(UVC_ISO_XFERS, total);
	if (d->iso_mem == NULL)
		return (NULL);
	for (i = 0; i < UVC_ISO_XFERS; i++) {
		x[i] = libusb20_tr_get_pointer(d->usb, i);
		if (x[i] == NULL || libusb20_tr_open(x[i], total,
		    bulk ? 1 : UVC_ISO_FRAMES, ep) != 0)
			break;
		libusb20_tr_set_callback(x[i], bulk ? bulk_cb : iso_cb);
		libusb20_tr_set_priv_sc0(x[i], d);
		libusb20_tr_set_priv_sc1(x[i], d->iso_mem + i * total);
		libusb20_tr_start(x[i]);
		n++;
	}
	while (!d->stop && n > 0) {
		if (libusb20_dev_process(d->usb) != 0) {
			d->present = 0;
			break;
		}
		libusb20_dev_wait_process(d->usb, 100);
	}
	for (i = 0; i < (uint32_t)n; i++)
		libusb20_tr_stop(x[i]);
	for (i = 0; i < 10 && libusb20_dev_process(d->usb) == 0; i++)
		libusb20_dev_wait_process(d->usb, 10);
	for (i = 0; i < (uint32_t)n; i++)
		libusb20_tr_close(x[i]);
	if (alt != NULL)
		libusb20_dev_set_alt_index(d->usb, d->vs_iface, 0);
	free(d->iso_mem);
	d->iso_mem = NULL;
	return (NULL);
}

static void
stream_off(struct uvc_dev *d) __requires_exclusive(d->lock)
{
	uint32_t i;

	if (d->thread_on) {
		d->stop = 1;
		pthread_mutex_unlock(&d->lock);
		pthread_join(d->thread, NULL);
		pthread_mutex_lock(&d->lock);
		d->thread_on = 0;
		d->stop = 0;
	}
	TAILQ_INIT(&d->queued);
	TAILQ_INIT(&d->done);
	d->fill = NULL;
	for (i = 0; i < d->nbufs; i++)
		d->buf[i].state = BUF_IDLE;
	pthread_cond_broadcast(&d->cv);
}

static void
free_bufs(struct uvc_dev *d)
{
	uint32_t i;

	for (i = 0; i < d->nbufs; i++)
		cuse_vmfree(d->buf[i].mem);
	d->nbufs = 0;
}

static int
v4l_open(struct cuse_dev *c, int fflags)
{
	void *tok;

	(void)fflags;
	tok = malloc(1);
	if (tok == NULL)
		return (CUSE_ERR_NO_MEMORY);
	cuse_dev_set_per_file_handle(c, tok);
	return (CUSE_ERR_NONE);
}

static int
v4l_close(struct cuse_dev *c, int fflags)
{
	struct uvc_dev *d = cuse_dev_get_priv0(c);
	void *tok = cuse_dev_get_per_file_handle(c);

	(void)fflags;
	pthread_mutex_lock(&d->lock);
	if (d->owner == tok) {
		stream_off(d);
		free_bufs(d);
		d->owner = NULL;
	}
	pthread_mutex_unlock(&d->lock);
	free(tok);
	return (CUSE_ERR_NONE);
}

static int
v4l_poll(struct cuse_dev *c, int fflags, int events)
{
	struct uvc_dev *d = cuse_dev_get_priv0(c);
	int r = 0;

	(void)fflags;
	pthread_mutex_lock(&d->lock);
	if ((events & CUSE_POLL_READ) && !TAILQ_EMPTY(&d->done))
		r |= CUSE_POLL_READ;
	pthread_mutex_unlock(&d->lock);
	return (r);
}

static void
fill_vbuf(struct uvc_dev *d, uint32_t i, struct v4l2_buffer *v)
{
	struct uvc_buf *b = &d->buf[i];

	memset(v, 0, sizeof(*v));
	v->index = i;
	v->type = V4L2_BUF_TYPE_VIDEO_CAPTURE;
	v->memory = V4L2_MEMORY_MMAP;
	v->m.offset = cuse_vmoffset(b->mem);
	v->length = d->sizeimage;
	v->field = V4L2_FIELD_NONE;
	v->bytesused = b->used;
	v->sequence = b->seq;
	v->timestamp = b->ts;
	v->flags = V4L2_BUF_FLAG_MAPPED;
	if (b->state == BUF_QUEUED)
		v->flags |= V4L2_BUF_FLAG_QUEUED;
	else if (b->state == BUF_DONE)
		v->flags |= V4L2_BUF_FLAG_DONE;
}

static int
set_format(struct uvc_dev *d, struct v4l2_format *v, int commit)
{
	const struct uvc_format *f;
	const struct uvc_frame *fr;

	if (v->type != V4L2_BUF_TYPE_VIDEO_CAPTURE)
		return (CUSE_ERR_INVALID);
	f = find_format(d, v->fmt.pix.pixelformat);
	fr = find_frame(f, v->fmt.pix.width, v->fmt.pix.height);
	fill_pix(f, fr, v);
	if (!commit)
		return (0);
	if (d->thread_on || d->nbufs != 0)
		return (CUSE_ERR_BUSY);
	d->cur_fmt = f;
	d->cur_frame = fr;
	d->cur_rate = fr->rate[0];
	d->sizeimage = frame_size(f, fr);
	return (0);
}

static int
request_bufs(struct uvc_dev *d, void *tok, struct v4l2_requestbuffers *r)
    __requires_exclusive(d->lock)
{
	uint32_t i;

	if (r->type != V4L2_BUF_TYPE_VIDEO_CAPTURE ||
	    r->memory != V4L2_MEMORY_MMAP)
		return (CUSE_ERR_INVALID);
	if (d->owner != NULL && d->owner != tok)
		return (CUSE_ERR_BUSY);
	stream_off(d);
	free_bufs(d);
	d->owner = r->count != 0 ? tok : NULL;
	if (r->count > UVC_MAX_BUFS)
		r->count = UVC_MAX_BUFS;
	for (i = 0; i < r->count; i++) {
		d->buf[i].mem = cuse_vmalloc(d->sizeimage);
		if (d->buf[i].mem == NULL)
			break;
		d->buf[i].state = BUF_IDLE;
		d->buf[i].used = 0;
		d->nbufs++;
	}
	r->count = d->nbufs;
	if (r->count == 0)
		d->owner = NULL;
	memset(r->reserved, 0, sizeof(r->reserved));
	return (0);
}

static int
dequeue(struct uvc_dev *d, int fflags, struct v4l2_buffer *v) __requires_exclusive(d->lock)
{
	struct uvc_buf *b;
	struct timespec ts;

	while ((b = TAILQ_FIRST(&d->done)) == NULL) {
		if (fflags & CUSE_FFLAG_NONBLOCK)
			return (CUSE_ERR_WOULDBLOCK);
		if (!d->thread_on || !d->present)
			return (CUSE_ERR_INVALID);
		if (cuse_got_peer_signal() == 0)
			return (CUSE_ERR_SIGNAL);
		clock_gettime(CLOCK_REALTIME, &ts);
		ts.tv_nsec += 100000000;
		if (ts.tv_nsec >= 1000000000) {
			ts.tv_sec++;
			ts.tv_nsec -= 1000000000;
		}
		pthread_cond_timedwait(&d->cv, &d->lock, &ts);
	}
	TAILQ_REMOVE(&d->done, b, link);
	b->state = BUF_IDLE;
	fill_vbuf(d, b - d->buf, v);
	v->flags &= ~V4L2_BUF_FLAG_DONE;
	return (0);
}

static int
enum_interval(const struct uvc_dev *d, struct v4l2_frmivalenum *e)
{
	const struct uvc_format *f = find_format(d, e->pixel_format);
	const struct uvc_frame *fr;
	uint32_t i;

	if (f->fourcc != e->pixel_format)
		return (CUSE_ERR_INVALID);
	for (i = 0; i < f->nframes; i++) {
		fr = &f->frame[i];
		if (fr->width == e->width && fr->height == e->height) {
			if (e->index >= fr->nrates)
				return (CUSE_ERR_INVALID);
			e->type = V4L2_FRMIVAL_TYPE_DISCRETE;
			e->x.discrete.numerator = fr->rate[e->index];
			e->x.discrete.denominator = 10000000;
			return (0);
		}
	}
	return (CUSE_ERR_INVALID);
}

static int
v4l_ioctl_locked(struct uvc_dev *d, void *tok, int fflags, unsigned long cmd,
    void *a) __requires_exclusive(d->lock)
{
	switch (cmd) {
	case VIDIOC_QUERYCAP: {
		struct v4l2_capability *c = a;

		memset(c, 0, sizeof(*c));
		strlcpy((char *)c->driver, "uvcvideo", sizeof(c->driver));
		strlcpy((char *)c->card, d->name, sizeof(c->card));
		strlcpy((char *)c->bus_info, d->businfo, sizeof(c->bus_info));
		c->version = 0x00070000;
		c->reserved[0] = V4L2_CAP_VIDEO_CAPTURE | V4L2_CAP_STREAMING;
		c->capabilities = c->reserved[0] | 0x80000000u;
		return (0);
	}
	case VIDIOC_ENUM_FMT: {
		struct v4l2_fmtdesc *e = a;
		const struct uvc_format *f;

		if (e->type != V4L2_BUF_TYPE_VIDEO_CAPTURE ||
		    e->index >= d->nformats)
			return (CUSE_ERR_INVALID);
		f = &d->format[e->index];
		e->flags = f->bpp == 0 ? V4L2_FMT_FLAG_COMPRESSED : 0;
		e->pixelformat = f->fourcc;
		snprintf((char *)e->description, sizeof(e->description),
		    "%.4s", (const char *)&f->fourcc);
		memset(e->reserved, 0, sizeof(e->reserved));
		return (0);
	}
	case VIDIOC_ENUM_FRAMESIZES: {
		struct v4l2_frmsizeenum *e = a;
		const struct uvc_format *f = find_format(d, e->pixel_format);

		if (f->fourcc != e->pixel_format || e->index >= f->nframes)
			return (CUSE_ERR_INVALID);
		e->type = V4L2_FRMSIZE_TYPE_DISCRETE;
		e->x.discrete.width = f->frame[e->index].width;
		e->x.discrete.height = f->frame[e->index].height;
		return (0);
	}
	case VIDIOC_ENUM_FRAMEINTERVALS:
		return (enum_interval(d, a));
	case VIDIOC_G_FMT: {
		struct v4l2_format *v = a;

		if (v->type != V4L2_BUF_TYPE_VIDEO_CAPTURE)
			return (CUSE_ERR_INVALID);
		fill_pix(d->cur_fmt, d->cur_frame, v);
		return (0);
	}
	case VIDIOC_TRY_FMT:
		return (set_format(d, a, 0));
	case VIDIOC_S_FMT:
		if (d->owner != NULL && d->owner != tok)
			return (CUSE_ERR_BUSY);
		return (set_format(d, a, 1));
	case VIDIOC_G_PARM:
	case VIDIOC_S_PARM: {
		struct v4l2_streamparm *p = a;
		const struct uvc_frame *fr = d->cur_frame;
		uint32_t i, want, best = d->cur_rate;
		struct v4l2_fract *t = &p->parm.capture.timeperframe;

		if (p->type != V4L2_BUF_TYPE_VIDEO_CAPTURE)
			return (CUSE_ERR_INVALID);
		if (cmd == VIDIOC_S_PARM && t->denominator != 0 &&
		    !d->thread_on) {
			want = (uint64_t)t->numerator * 10000000 /
			    t->denominator;
			best = fr->rate[0];
			for (i = 0; i < fr->nrates; i++)
				if (abs((int)(fr->rate[i] - want)) <
				    abs((int)(best - want)))
					best = fr->rate[i];
			d->cur_rate = best;
		}
		memset(&p->parm, 0, sizeof(p->parm));
		p->parm.capture.capability = V4L2_CAP_TIMEPERFRAME;
		t->numerator = d->cur_rate;
		t->denominator = 10000000;
		p->parm.capture.readbuffers = 4;
		return (0);
	}
	case VIDIOC_ENUMINPUT: {
		struct v4l2_input *i = a;

		if (i->index != 0)
			return (CUSE_ERR_INVALID);
		memset(i->name, 0, sizeof(i->name));
		strlcpy((char *)i->name, "Camera", sizeof(i->name));
		i->type = V4L2_INPUT_TYPE_CAMERA;
		i->audioset = 0;
		i->tuner = 0;
		i->std = 0;
		i->status = 0;
		return (0);
	}
	case VIDIOC_G_INPUT:
		*(int *)a = 0;
		return (0);
	case VIDIOC_S_INPUT:
		return (*(int *)a == 0 ? 0 : CUSE_ERR_INVALID);
	case VIDIOC_REQBUFS:
		return (request_bufs(d, tok, a));
	case VIDIOC_QUERYBUF: {
		struct v4l2_buffer *v = a;

		if (v->index >= d->nbufs)
			return (CUSE_ERR_INVALID);
		fill_vbuf(d, v->index, v);
		return (0);
	}
	case VIDIOC_QBUF: {
		struct v4l2_buffer *v = a;
		struct uvc_buf *b;

		if (d->owner != tok || v->index >= d->nbufs ||
		    d->buf[v->index].state != BUF_IDLE)
			return (CUSE_ERR_INVALID);
		b = &d->buf[v->index];
		b->state = BUF_QUEUED;
		b->used = 0;
		TAILQ_INSERT_TAIL(&d->queued, b, link);
		fill_vbuf(d, v->index, v);
		return (0);
	}
	case VIDIOC_DQBUF:
		if (d->owner != tok)
			return (CUSE_ERR_INVALID);
		return (dequeue(d, fflags, a));
	case VIDIOC_STREAMON:
		if (d->owner != tok || d->nbufs == 0)
			return (CUSE_ERR_INVALID);
		if (d->thread_on)
			return (0);
		d->seq = 0;
		d->fid = -1;
		d->bad = 0;
		if (pthread_create(&d->thread, NULL, stream_main, d) != 0)
			return (CUSE_ERR_NO_MEMORY);
		d->thread_on = 1;
		return (0);
	case VIDIOC_STREAMOFF:
		if (d->owner != tok)
			return (CUSE_ERR_INVALID);
		stream_off(d);
		return (0);
	default:
		return (CUSE_ERR_INVALID);
	}
}

static int
v4l_ioctl(struct cuse_dev *c, int fflags, unsigned long cmd, void *peer)
{
	struct uvc_dev *d = cuse_dev_get_priv0(c);
	void *tok = cuse_dev_get_per_file_handle(c);
	uint8_t arg[1024];
	size_t len = IOCPARM_LEN(cmd);
	int error;

	if (len > sizeof(arg))
		return (CUSE_ERR_INVALID);
	memset(arg, 0, len);
	if ((cmd & IOC_IN) && len != 0 &&
	    (error = cuse_copy_in(peer, arg, len)) != 0)
		return (error);
	pthread_mutex_lock(&d->lock);
	error = v4l_ioctl_locked(d, tok, fflags, cmd, arg);
	pthread_mutex_unlock(&d->lock);
	if (error == 0 && (cmd & IOC_OUT) && len != 0)
		error = cuse_copy_out(arg, peer, len);
	return (error);
}

static const struct cuse_methods v4l_methods = {
	.cm_open = v4l_open,
	.cm_close = v4l_close,
	.cm_ioctl = v4l_ioctl,
	.cm_poll = v4l_poll,
};

static void *
worker(void *arg)
{
	(void)arg;
	while (cuse_wait_and_process() == 0)
		;
	return (NULL);
}

static struct uvc_dev *
device_attach(struct libusb20_device *usb)
{
	struct LIBUSB20_DEVICE_DESC_DECODED *dd;
	struct LIBUSB20_CONTROL_SETUP_DECODED s;
	struct uvc_dev *d;
	uint8_t head[9], *cfg;
	uint32_t total;
	uint16_t actlen;
	uint32_t i, j;

	if (libusb20_dev_open(usb, UVC_ISO_XFERS) != 0)
		return (NULL);
	d = calloc(1, sizeof(*d));
	if (d == NULL) {
		libusb20_dev_close(usb);
		return (NULL);
	}
	d->usb = usb;
	dd = libusb20_dev_get_device_desc(usb);
	LIBUSB20_INIT(LIBUSB20_CONTROL_SETUP, &s);
	s.bmRequestType = 0x80;
	s.bRequest = 6;
	s.wValue = 0x0200;
	s.wLength = sizeof(head);
	cfg = NULL;
	if (libusb20_dev_request_sync(usb, &s, head, &actlen, 2000, 0) == 0 &&
	    actlen >= 9) {
		total = get16(head + 2);
		cfg = malloc(total);
		s.wLength = total;
		if (cfg != NULL && (libusb20_dev_request_sync(usb, &s, cfg,
		    &actlen, 2000, 0) != 0 ||
		    !parse_config(d, cfg, actlen))) {
			free(cfg);
			cfg = NULL;
		}
	}
	if (cfg == NULL)
		goto fail;
	free(cfg);
	for (i = 0; i < d->nformats; i++) {
		if (d->format[i].nframes == 0)
			goto fail;
		for (j = 0; j < d->format[i].nframes; j++)
			if (d->format[i].frame[j].nrates == 0)
				goto fail;
	}
	pthread_mutex_init(&d->lock, NULL);
	pthread_cond_init(&d->cv, NULL);
	TAILQ_INIT(&d->queued);
	TAILQ_INIT(&d->done);
	d->present = 1;
	d->bus = libusb20_dev_get_bus_number(usb);
	d->addr = libusb20_dev_get_address(usb);
	snprintf(d->name, sizeof(d->name), "USB Camera %04x:%04x",
	    dd->idVendor, dd->idProduct);
	snprintf(d->businfo, sizeof(d->businfo), "usb-%u-%u", d->bus, d->addr);
	d->cur_fmt = &d->format[0];
	d->cur_frame = &d->format[0].frame[0];
	d->cur_rate = d->cur_frame->rate[0];
	d->sizeimage = frame_size(d->cur_fmt, d->cur_frame);
	if (cuse_alloc_unit_number_by_id(&d->unit,
	    CUSE_ID_WEBCAMD(0)) != 0)
		d->unit = 0;
	d->cuse = cuse_dev_create(&v4l_methods, d, NULL, 0, 28, 0660,
	    "video%d", d->unit);
	if (d->cuse == NULL)
		goto fail;
	syslog(LOG_INFO, "%s: video%d, %u formats, %u iso alts", d->name,
	    d->unit, d->nformats, d->nalts);
	return (d);
fail:
	libusb20_dev_close(usb);
	free(d);
	return (NULL);
}

static int
is_uvc_candidate(struct libusb20_device *usb)
{
	struct LIBUSB20_DEVICE_DESC_DECODED *dd;

	dd = libusb20_dev_get_device_desc(usb);
	return (dd->bDeviceClass == 0xef || dd->bDeviceClass == 0 ||
	    dd->bDeviceClass == 14);
}

static void
device_detach(struct uvc_dev *d)
{
	pthread_mutex_lock(&d->lock);
	d->present = 0;
	stream_off(d);
	pthread_mutex_unlock(&d->lock);
	cuse_dev_destroy(d->cuse);
	cuse_free_unit_number_by_id(d->unit, CUSE_ID_WEBCAMD(0));
	libusb20_dev_close(d->usb);
	syslog(LOG_INFO, "%s: removed", d->name);
}

static void
rescan(void)
{
	struct libusb20_backend *be;
	struct libusb20_device *usb, *prev = NULL;
	struct uvc_dev *d, *tmp;
	int i, j;

	be = libusb20_be_alloc_default();
	if (be == NULL)
		return;
	memset(seen, 0, sizeof(seen));
	SLIST_FOREACH(d, &devices, next)
		d->present = 0;
	while ((usb = libusb20_be_device_foreach(be, prev)) != NULL) {
		uint8_t bus = libusb20_dev_get_bus_number(usb);
		uint8_t addr = libusb20_dev_get_address(usb);
		int known = 0;

		prev = usb;
		seen[bus][addr] = 1;
		SLIST_FOREACH(d, &devices, next) {
			if (d->bus == bus && d->addr == addr) {
				d->present = 1;
				known = 1;
				break;
			}
		}
		if (known || rejected[bus][addr])
			continue;
		if (!is_uvc_candidate(usb)) {
			rejected[bus][addr] = 1;
			continue;
		}
		libusb20_be_dequeue_device(be, usb);
		d = device_attach(usb);
		if (d != NULL) {
			SLIST_INSERT_HEAD(&devices, d, next);
		} else {
			rejected[bus][addr] = 1;
			libusb20_dev_free(usb);
		}
		prev = NULL;
	}
	for (i = 0; i < 256; i++)
		for (j = 0; j < 256; j++)
			if (!seen[i][j])
				rejected[i][j] = 0;
	SLIST_FOREACH_SAFE(d, &devices, next, tmp) {
		if (!d->present) {
			SLIST_REMOVE(&devices, d, uvc_dev, next);
			device_detach(d);
			libusb20_dev_free(d->usb);
			free(d);
		}
	}
	libusb20_be_free(be);
}

int
main(int argc, char **argv)
{
	pthread_t t;
	int i;

	(void)argc;
	(void)argv;
	openlog("sixuvcd", LOG_PID | LOG_PERROR, LOG_DAEMON);
	if (cuse_init() != 0)
		errx(1, "cannot open /dev/cuse");
	for (i = 0; i < 6; i++)
		if (pthread_create(&t, NULL, worker, NULL) != 0)
			err(1, "pthread_create");
	for (;;) {
		rescan();
		sleep(2);
	}
}
