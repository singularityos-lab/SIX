/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2022 Bjoern A. Zeeb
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
#include <sys/elf_common.h>
#include <sys/endian.h>
#include <sys/types.h>
#include <sys/kernel.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/systm.h>
#include <sys/time.h>

#include <linux/kernel.h>	/* pr_debug */
#include <linux/dma-mapping.h>
#include <linux/firmware.h>
#include <linux/interrupt.h>
#include <linux/mhi.h>
#include <asm/barrier.h>

static MALLOC_DEFINE(M_LKPIMHI, "lkpimhi", "LinuxKPI MHI compat");

#define	MHI_CFG			0x10
#define	MHI_CHDBOFF		0x18
#define	MHI_ERDBOFF		0x20
#define	MHI_BHIOFF		0x28
#define	MHI_BHIEOFF		0x2c
#define	MHI_CTRL		0x38
#define	MHI_CTRL_RESET		0x02
#define	MHI_STATE_MASK		0xff00
#define	MHI_STATE_M0		0x0200
#define	MHI_STATE_M1		0x0300
#define	MHI_STATE_M2		0x0400
#define	MHI_STATUS		0x48
#define	MHI_STATUS_READY	0x01
#define	MHI_STATUS_SYSERR	0x04
#define	MHI_CCABAP		0x58
#define	MHI_ECABAP		0x60
#define	MHI_CRCBAP		0x68
#define	MHI_CRDB		0x70
#define	MHI_CTRLBASE		0x80
#define	MHI_CTRLLIMIT		0x88
#define	MHI_DATABASE		0x98
#define	MHI_DATALIMIT		0xa0
#define	MHI_REG_END		0xa8
#define	MHI_BHI_IMGADDR		0x08
#define	MHI_BHI_IMGSIZE		0x10
#define	MHI_BHI_IMGTXDB		0x18
#define	MHI_BHI_INTVEC		0x20
#define	MHI_BHI_EXECENV		0x28
#define	MHI_BHI_STATUS		0x2c
#define	MHI_BHIE_TXVECADDR	0x2c
#define	MHI_BHIE_TXVECSIZE	0x34
#define	MHI_BHIE_TXVECDB		0x3c
#define	MHI_BHIE_TXVECSTATUS	0x44
#define	MHI_XFER_SEQ_MASK	0x3fffffff
#define	MHI_XFER_STATUS_MASK	0xc0000000
#define	MHI_XFER_DONE		0x80000000
#define	MHI_XFER_ERROR		0xc0000000
#define	MHI_EE_PBL		0
#define	MHI_EE_SBL		1
#define	MHI_EE_AMSS		2
#define	MHI_EE_WFW		4
#define	MHI_EE_PTHRU		5
#define	MHI_MAX_CHANNELS	256
#define	MHI_MAX_EVENTS		255
#define	MHI_CMD_ELEMENTS	128
#define	MHI_TRE_SIZE		16
#define	MHI_ER_TYPE_VALID	1
#define	MHI_CH_TO_DEVICE	1
#define	MHI_CH_FROM_DEVICE	2
#define	MHI_CH_ENABLED		1
#define	MHI_CH_BURST_SHIFT	8
#define	MHI_CH_POLL_SHIFT	10
#define	MHI_EV_INTMOD_SHIFT	16
#define	MHI_START_CHAN_CMD	0x12
#define	MHI_CMD_COMPLETE	0x21
#define	MHI_XFER_COMPLETE	0x22
#define	MHI_CC_SUCCESS		1
#define	MHI_CC_EOT		2
#define	MHI_CC_OVERFLOW		3
#define	MHI_TRE_TRANSFER	2
#define	MHI_TRE_IEOT		(1U << 9)
#define	MHI_IPCR_MAX_ELEMENTS	256
#define	MHI_DEV_WAKE_DB		127
#define	MHI_WAKE_ATOMIC_US	2000
#define	MHI_WAKE_POLL_US		10
#define	MHI_TRE_TYPE_SHIFT	16
#define	MHI_TRE_CHANNEL_SHIFT	24
#define	MHI_TRE_CODE_SHIFT	24

struct lkpi_mhi_buffer {
	void		*data;
	dma_addr_t	addr;
	size_t		size;
};

struct lkpi_mhi_wake {
	struct mhi_device	device;
	struct mtx		lock;
	uint32_t		doorbell;
	unsigned int		users;
	bool			enabled;
	bool			asserted;
};

struct lkpi_mhi_context {
	uint32_t	config;
	uint32_t	type;
	uint32_t	index;
	uint64_t	base;
	uint64_t	length;
	uint64_t	rp;
	uint64_t	wp;
} __packed;

CTASSERT(sizeof(struct lkpi_mhi_context) == 44);

struct lkpi_mhi_tre {
	uint64_t	ptr;
	uint32_t	word0;
	uint32_t	word1;
};

CTASSERT(sizeof(struct lkpi_mhi_tre) == MHI_TRE_SIZE);

struct lkpi_mhi_pipe {
	const struct mhi_channel_config *channel;
	struct lkpi_mhi_buffer	*payloads;
	size_t			nallocated;
	size_t			channel_index;
	size_t			read;
	size_t			write;
	uint32_t		doorbell;
};

struct lkpi_mhi_contexts {
	struct lkpi_mhi_buffer	channels;
	struct lkpi_mhi_buffer	events;
	struct lkpi_mhi_buffer	commands;
	struct lkpi_mhi_buffer	command_ring;
	struct lkpi_mhi_buffer	*channel_rings;
	size_t			nchannels;
	size_t			nevents;
	size_t			command_write;
	size_t			control_read;
	uint32_t		event_doorbell;
	size_t			ipcr_event_read;
	struct lkpi_mhi_pipe	ipcr_rx;
	struct lkpi_mhi_pipe	ipcr_tx;
	struct lkpi_mhi_buffer	event_rings[];
};

struct lkpi_mhi_vector {
	uint64_t	addr;
	uint64_t	size;
};

struct lkpi_mhi_image {
	struct lkpi_mhi_buffer	sbl;
	struct lkpi_mhi_buffer	table;
	size_t			nsegments;
	struct lkpi_mhi_buffer	segments[];
};

static int
lkpi_mhi_alloc_buffer(struct mhi_controller *ctrl,
    struct lkpi_mhi_buffer *buf, size_t size)
{
	buf->data = dma_alloc_coherent(ctrl->cntrl_dev, size, &buf->addr,
	    GFP_KERNEL);
	if (buf->data == NULL)
		return (-ENOMEM);
	buf->size = size;
	if (buf->addr < ctrl->iova_start || buf->addr > ctrl->iova_stop ||
	    size - 1 > ctrl->iova_stop - buf->addr)
		return (-ERANGE);
	return (0);
}

static void
lkpi_mhi_free_buffer(struct mhi_controller *ctrl, struct lkpi_mhi_buffer *buf)
{
	if (buf->data != NULL)
		dma_free_coherent(ctrl->cntrl_dev, buf->size, buf->data, buf->addr);
}

static void
lkpi_mhi_free_pipe(struct mhi_controller *ctrl, struct lkpi_mhi_pipe *pipe)
{
	size_t i;

	for (i = 0; i < pipe->nallocated; i++)
		lkpi_mhi_free_buffer(ctrl, &pipe->payloads[i]);
	free(pipe->payloads, M_LKPIMHI);
}

static void
lkpi_mhi_free_contexts(struct mhi_controller *ctrl,
    struct lkpi_mhi_contexts *ctx)
{
	size_t i;

	lkpi_mhi_free_pipe(ctrl, &ctx->ipcr_tx);
	lkpi_mhi_free_pipe(ctrl, &ctx->ipcr_rx);
	for (i = 0; i < ctx->nevents; i++)
		lkpi_mhi_free_buffer(ctrl, &ctx->event_rings[i]);
	for (i = 0; i < ctx->nchannels; i++)
		lkpi_mhi_free_buffer(ctrl, &ctx->channel_rings[i]);
	free(ctx->channel_rings, M_LKPIMHI);
	lkpi_mhi_free_buffer(ctrl, &ctx->command_ring);
	lkpi_mhi_free_buffer(ctrl, &ctx->commands);
	lkpi_mhi_free_buffer(ctrl, &ctx->events);
	lkpi_mhi_free_buffer(ctrl, &ctx->channels);
	free(ctx, M_LKPIMHI);
}

static int
lkpi_mhi_init_ring(struct mhi_controller *ctrl, struct lkpi_mhi_buffer *ring,
    struct lkpi_mhi_context *ctx, size_t elements)
{
	int error;

	error = lkpi_mhi_alloc_buffer(ctrl, ring, elements * MHI_TRE_SIZE);
	if (error != 0)
		return (error);
	if ((ring->addr & (ring->size - 1)) != 0)
		return (-ERANGE);
	ctx->base = htole64(ring->addr);
	ctx->length = htole64(ring->size);
	ctx->rp = ctx->wp = ctx->base;
	return (0);
}

static int
lkpi_mhi_alloc_ipcr(struct mhi_controller *ctrl, struct lkpi_mhi_pipe *pipe,
    const struct mhi_channel_config *ch, size_t index)
{
	int error, len;
	size_t i;

	if (pipe->channel != NULL || ch->event_ring == 0 ||
	    ctrl->config->event_cfg[ch->event_ring].hardware_event ||
	    ch->num_elements > MHI_IPCR_MAX_ELEMENTS ||
	    ch->doorbell != MHI_DB_BRST_DISABLE)
		return (-EOPNOTSUPP);
	len = ctrl->config->buf_len;
	if (len < 0 || len > UINT16_MAX)
		return (-EINVAL);
	if (len == 0)
		len = UINT16_MAX;

	pipe->channel = ch;
	pipe->channel_index = index;
	pipe->payloads = mallocarray(ch->num_elements, sizeof(pipe->payloads[0]),
	    M_LKPIMHI, M_WAITOK | M_ZERO);
	for (i = 0; i < ch->num_elements; i++) {
		pipe->nallocated++;
		error = lkpi_mhi_alloc_buffer(ctrl, &pipe->payloads[i], len);
		if (error != 0)
			return (error);
	}
	return (0);
}

static int
lkpi_mhi_alloc_contexts(struct mhi_controller *ctrl)
{
	const struct mhi_controller_config *cfg;
	const struct mhi_channel_config *ch;
	const struct mhi_event_config *ev;
	struct lkpi_mhi_contexts *ctx;
	struct lkpi_mhi_context *entries, *entry;
	int error, i;

	cfg = ctrl->config;
	ctx = malloc(sizeof(*ctx) + cfg->num_events * sizeof(ctx->event_rings[0]),
	    M_LKPIMHI, M_WAITOK | M_ZERO);
	ctx->channel_rings = mallocarray(cfg->num_channels,
	    sizeof(ctx->channel_rings[0]), M_LKPIMHI, M_WAITOK | M_ZERO);
	error = lkpi_mhi_alloc_buffer(ctrl, &ctx->channels,
	    cfg->max_channels * sizeof(*entries));
	if (error != 0)
		goto fail;
	entries = ctx->channels.data;
	for (i = 0; i < cfg->num_channels; i++) {
		ch = &cfg->ch_cfg[i];
		entry = &entries[ch->num];
		entry->config = htole32((uint32_t)ch->doorbell <<
		    MHI_CH_BURST_SHIFT | (uint32_t)ch->pollcfg <<
		    MHI_CH_POLL_SHIFT);
		entry->type = htole32(ch->dir == DMA_TO_DEVICE ?
		    MHI_CH_TO_DEVICE : MHI_CH_FROM_DEVICE);
		entry->index = htole32(ch->event_ring);
		ctx->nchannels++;
		error = lkpi_mhi_init_ring(ctrl, &ctx->channel_rings[i], entry,
		    ch->num_elements);
		if (error != 0)
			goto fail;
		if (ch->name != NULL && strcmp(ch->name, "IPCR") == 0) {
			error = lkpi_mhi_alloc_ipcr(ctrl, ch->dir == DMA_FROM_DEVICE ?
			    &ctx->ipcr_rx : &ctx->ipcr_tx, ch, i);
			if (error != 0)
				goto fail;
		}
	}
	if ((ctx->ipcr_rx.channel == NULL) != (ctx->ipcr_tx.channel == NULL) ||
	    (ctx->ipcr_rx.channel != NULL && ctx->ipcr_rx.channel->event_ring !=
	    ctx->ipcr_tx.channel->event_ring)) {
		error = -EOPNOTSUPP;
		goto fail;
	}
	error = lkpi_mhi_alloc_buffer(ctrl, &ctx->events,
	    cfg->num_events * sizeof(*entries));
	if (error != 0)
		goto fail;
	entries = ctx->events.data;
	for (i = 0; i < cfg->num_events; i++) {
		ev = &cfg->event_cfg[i];
		entry = &entries[i];
		entry->config = htole32((uint32_t)ev->irq_moderation_ms <<
		    MHI_EV_INTMOD_SHIFT);
		entry->type = htole32(MHI_ER_TYPE_VALID);
		entry->index = htole32(ctrl->nr_irqs == 1 ? 0 : ev->irq);
		ctx->nevents++;
		error = lkpi_mhi_init_ring(ctrl, &ctx->event_rings[i], entry,
		    ev->num_elements);
		if (error != 0)
			goto fail;
	}
	error = lkpi_mhi_alloc_buffer(ctrl, &ctx->commands, sizeof(*entry));
	if (error != 0)
		goto fail;
	error = lkpi_mhi_init_ring(ctrl, &ctx->command_ring, ctx->commands.data,
	    MHI_CMD_ELEMENTS);
	if (error != 0)
		goto fail;
	ctrl->contexts = ctx;
	return (0);
fail:
	lkpi_mhi_free_contexts(ctrl, ctx);
	return (error);
}

static void
lkpi_mhi_free_image(struct mhi_controller *ctrl, struct lkpi_mhi_image *image)
{
	size_t i;

	for (i = 0; i < image->nsegments; i++)
		lkpi_mhi_free_buffer(ctrl, &image->segments[i]);
	lkpi_mhi_free_buffer(ctrl, &image->table);
	lkpi_mhi_free_buffer(ctrl, &image->sbl);
	free(image, M_LKPIMHI);
}

static int
lkpi_mhi_stage_image(struct mhi_controller *ctrl)
{
	const struct linuxkpi_firmware *fw;
	struct lkpi_mhi_image *image;
	struct lkpi_mhi_vector *vec;
	struct lkpi_mhi_buffer *buf;
	const uint8_t *data;
	size_t i, nsegments, sbl_size, size, len;
	int error;

	fw = NULL;
	data = ctrl->fw_data;
	size = ctrl->fw_sz;
	if (data == NULL) {
		if (ctrl->fw_image == NULL)
			return (-ENOENT);
		error = request_firmware(&fw, ctrl->fw_image, ctrl->cntrl_dev);
		if (error != 0)
			return (error);
		data = fw->data;
		size = fw->size;
	}
	error = -EINVAL;
	if (size == 0 || size > UINT32_MAX ||
	    (ctrl->fbc_download && (ctrl->sbl_size == 0 || ctrl->seg_len == 0)))
		goto done;
	sbl_size = ctrl->fbc_download ? MIN(size, ctrl->sbl_size) : size;
	if (ctrl->fbc_download) {
		len = size;
		/* Some images concatenate a separate ELF after the SBL. */
		if (size - sbl_size >= SELFMAG &&
		    memcmp(data + sbl_size, ELFMAG, SELFMAG) == 0)
			len -= sbl_size;
		nsegments = len / ctrl->seg_len + (len % ctrl->seg_len != 0);
		if (nsegments > (SIZE_MAX - sizeof(*image)) / sizeof(*buf) ||
		    nsegments > UINT32_MAX / sizeof(*vec))
			goto done;
	} else {
		len = 0;
		nsegments = 0;
	}

	image = malloc(sizeof(*image) + nsegments * sizeof(*buf),
	    M_LKPIMHI, M_WAITOK | M_ZERO);
	error = lkpi_mhi_alloc_buffer(ctrl, &image->sbl, sbl_size);
	if (error != 0)
		goto release_image;
	memcpy(image->sbl.data, data, sbl_size);
	if (nsegments != 0) {
		error = lkpi_mhi_alloc_buffer(ctrl, &image->table,
		    nsegments * sizeof(*vec));
		if (error != 0)
			goto release_image;
		vec = image->table.data;
		data += size - len;
		for (i = 0; i < nsegments; i++) {
			buf = &image->segments[i];
			image->nsegments++;
			error = lkpi_mhi_alloc_buffer(ctrl, buf,
			    MIN(len, ctrl->seg_len));
			if (error != 0)
				goto release_image;
			memcpy(buf->data, data, buf->size);
			vec[i].addr = htole64(buf->addr);
			vec[i].size = htole64(buf->size);
			data += buf->size;
			len -= buf->size;
		}
	}
	ctrl->image = image;
	goto done;
release_image:
	lkpi_mhi_free_image(ctrl, image);
done:
	if (fw != NULL)
		release_firmware(fw);
	return (error);
}

static int
lkpi_mhi_read(struct mhi_controller *ctrl, size_t reg, uint32_t *value)
{
	int error;

	if (ctrl->reg_len < sizeof(*value) ||
	    reg > ctrl->reg_len - sizeof(*value))
		return (-EINVAL);
	error = ctrl->read_reg(ctrl, (uint8_t *)ctrl->regs + reg, value);
	if (error != 0)
		return (error);
	if (*value == UINT32_MAX)
		return (-ENXIO);
	return (0);
}

static int
lkpi_mhi_window(struct mhi_controller *ctrl, size_t reg, size_t end,
    uint32_t *base)
{
	int error;

	error = lkpi_mhi_read(ctrl, reg, base);
	if (error != 0)
		return (error);
	if (*base < MHI_REG_END || !IS_ALIGNED(*base, sizeof(uint32_t)) ||
	    *base > ctrl->reg_len || ctrl->reg_len - *base < end + sizeof(*base))
		return (-EINVAL);
	return (0);
}

static int
lkpi_mhi_reset(struct mhi_controller *ctrl)
{
	sbintime_t deadline;
	uint32_t val;
	int error;

	deadline = sbinuptime() + mstosbt(MAX(ctrl->timeout_ms, 1));
	ctrl->write_reg(ctrl, (uint8_t *)ctrl->regs + MHI_CTRL, MHI_CTRL_RESET);
	for (;;) {
		error = lkpi_mhi_read(ctrl, MHI_CTRL, &val);
		if (error != 0 || (val & MHI_CTRL_RESET) == 0)
			return (error);
		if (sbinuptime() >= deadline)
			return (-ETIMEDOUT);
		pause_sbt("mhireset", SBT_1MS, 0, 0);
	}
}

static int
lkpi_mhi_wait(struct mhi_controller *ctrl, size_t reg, uint32_t mask,
    uint32_t expected, uint32_t failure)
{
	sbintime_t deadline;
	uint32_t value;
	int error;

	deadline = sbinuptime() + mstosbt(MAX(ctrl->timeout_ms, 1));
	for (;;) {
		error = lkpi_mhi_read(ctrl, reg, &value);
		if (error != 0)
			return (error);
		if (failure != 0 && (value & failure) == failure)
			return (-EIO);
		if ((value & mask) == expected)
			return (0);
		if (sbinuptime() >= deadline)
			return (-ETIMEDOUT);
		pause_sbt("mhiboot", SBT_1MS, 0, 0);
	}
}

static void
lkpi_mhi_write64(struct mhi_controller *ctrl, size_t reg, uint64_t value)
{
	uint8_t *base;

	base = ctrl->regs;
	ctrl->write_reg(ctrl, base + reg + 4, value >> 32);
	ctrl->write_reg(ctrl, base + reg, (uint32_t)value);
}

static void
lkpi_mhi_wake_put(struct mhi_controller *ctrl)
{
	struct lkpi_mhi_wake *wake = ctrl->wake;
	uint32_t status;

	mtx_lock_spin(&wake->lock);
	KASSERT(wake->users != 0, ("unbalanced MHI wake release"));
	if (wake->users != 0 && --wake->users == 0 && wake->asserted &&
	    lkpi_mhi_read(ctrl, MHI_STATUS, &status) == 0 &&
	    (status & (MHI_STATE_MASK | MHI_STATUS_SYSERR)) == MHI_STATE_M0) {
		lkpi_mhi_write64(ctrl, wake->doorbell, 0);
		wake->asserted = false;
	}
	mtx_unlock_spin(&wake->lock);
}

static int
lkpi_mhi_wake_get(struct mhi_controller *ctrl, bool sleepable)
{
	struct lkpi_mhi_wake *wake = ctrl->wake;
	sbintime_t deadline;
	uint32_t status, state;
	int error;

	deadline = sbinuptime() + (sleepable ? mstosbt(MAX(ctrl->timeout_ms, 1)) :
	    ustosbt(MHI_WAKE_ATOMIC_US));
	mtx_lock_spin(&wake->lock);
	if (!wake->enabled || wake->users == UINT_MAX) {
		mtx_unlock_spin(&wake->lock);
		return (-ENXIO);
	}
	wake->users++;
	for (;;) {
		if (!wake->enabled) {
			error = -ENXIO;
			break;
		}
		error = lkpi_mhi_read(ctrl, MHI_STATUS, &status);
		if (error != 0)
			break;
		state = status & MHI_STATE_MASK;
		if ((status & MHI_STATUS_SYSERR) != 0 ||
		    (state != MHI_STATE_M0 && state != MHI_STATE_M1 &&
		    state != MHI_STATE_M2)) {
			error = -EIO;
			break;
		}
		if (state != MHI_STATE_M1 && !wake->asserted) {
			lkpi_mhi_write64(ctrl, wake->doorbell, 1);
			wake->asserted = true;
		}
		if (state == MHI_STATE_M0) {
			mtx_unlock_spin(&wake->lock);
			return (0);
		}
		if (sbinuptime() >= deadline) {
			error = -ETIMEDOUT;
			break;
		}
		mtx_unlock_spin(&wake->lock);
		if (sleepable)
			pause_sbt("mhiwake", SBT_1MS, 0, 0);
		else
			DELAY(MHI_WAKE_POLL_US);
		mtx_lock_spin(&wake->lock);
	}
	mtx_unlock_spin(&wake->lock);
	lkpi_mhi_wake_put(ctrl);
	return (error);
}

int
linuxkpi_mhi_device_get(struct mhi_device *device)
{
	return (device == NULL ? -ENXIO :
	    lkpi_mhi_wake_get(device->controller, false));
}

void
linuxkpi_mhi_device_put(struct mhi_device *device)
{
	if (device != NULL)
		lkpi_mhi_wake_put(device->controller);
}

static int
lkpi_mhi_wake_enable(struct mhi_controller *ctrl)
{
	struct lkpi_mhi_wake *wake = ctrl->wake;
	struct lkpi_mhi_contexts *ctx = ctrl->contexts;
	uint32_t base;
	size_t db;
	int error;

	error = lkpi_mhi_read(ctrl, MHI_CHDBOFF, &base);
	if (error != 0)
		return (error);
	db = (size_t)base + MHI_DEV_WAKE_DB * sizeof(uint64_t);
	if (base < MHI_REG_END || !IS_ALIGNED(base, sizeof(uint64_t)) ||
	    db < base || db > UINT32_MAX || db > ctrl->reg_len ||
	    ctrl->reg_len - db < sizeof(uint64_t) ||
	    (db >= ctx->event_doorbell && db - ctx->event_doorbell <
	    ctx->nevents * sizeof(uint64_t)))
		return (-EINVAL);
	mtx_lock_spin(&wake->lock);
	wake->doorbell = db;
	wake->enabled = true;
	mtx_unlock_spin(&wake->lock);
	return (0);
}

static int
lkpi_mhi_wake_disable(struct mhi_controller *ctrl)
{
	struct lkpi_mhi_wake *wake = ctrl->wake;
	sbintime_t deadline;

	deadline = sbinuptime() + mstosbt(MAX(ctrl->timeout_ms, 1));
	mtx_lock_spin(&wake->lock);
	wake->enabled = false;
	while (wake->users != 0) {
		mtx_unlock_spin(&wake->lock);
		if (sbinuptime() >= deadline)
			return (-EBUSY);
		pause_sbt("mhidown", SBT_1MS, 0, 0);
		mtx_lock_spin(&wake->lock);
	}
	mtx_unlock_spin(&wake->lock);
	return (0);
}

static void
lkpi_mhi_sync_buffer(struct mhi_controller *ctrl, struct lkpi_mhi_buffer *buf,
    enum dma_data_direction direction)
{
	dma_sync_single_for_device(ctrl->cntrl_dev, buf->addr, buf->size,
	    direction);
}

static int
lkpi_mhi_publish_contexts(struct mhi_controller *ctrl)
{
	struct lkpi_mhi_contexts *ctx;
	struct lkpi_mhi_context *events;
	uint8_t *regs;
	uint32_t cfg, doorbell;
	size_t i;
	int error;

	ctx = ctrl->contexts;
	error = lkpi_mhi_read(ctrl, MHI_ERDBOFF, &doorbell);
	if (error != 0)
		return (error);
	if (doorbell < MHI_REG_END || !IS_ALIGNED(doorbell, sizeof(uint64_t)) ||
	    doorbell > ctrl->reg_len ||
	    ctrl->reg_len - doorbell < ctx->nevents * sizeof(uint64_t))
		return (-EINVAL);
	error = lkpi_mhi_read(ctrl, MHI_CFG, &cfg);
	if (error != 0)
		return (error);

	events = ctx->events.data;
	for (i = 0; i < ctx->nevents; i++) {
		if (!ctrl->config->event_cfg[i].hardware_event)
			events[i].wp = htole64(ctx->event_rings[i].addr +
			    ctx->event_rings[i].size - MHI_TRE_SIZE);
		lkpi_mhi_sync_buffer(ctrl, &ctx->event_rings[i], DMA_FROM_DEVICE);
	}
	lkpi_mhi_sync_buffer(ctrl, &ctx->command_ring, DMA_TO_DEVICE);
	lkpi_mhi_sync_buffer(ctrl, &ctx->channels, DMA_BIDIRECTIONAL);
	lkpi_mhi_sync_buffer(ctrl, &ctx->events, DMA_BIDIRECTIONAL);
	lkpi_mhi_sync_buffer(ctrl, &ctx->commands, DMA_BIDIRECTIONAL);
	dma_wmb();

	lkpi_mhi_write64(ctrl, MHI_CCABAP, ctx->channels.addr);
	lkpi_mhi_write64(ctrl, MHI_ECABAP, ctx->events.addr);
	lkpi_mhi_write64(ctrl, MHI_CRCBAP, ctx->commands.addr);
	lkpi_mhi_write64(ctrl, MHI_CTRLBASE, ctrl->iova_start);
	lkpi_mhi_write64(ctrl, MHI_CTRLLIMIT, ctrl->iova_stop);
	lkpi_mhi_write64(ctrl, MHI_DATABASE, ctrl->iova_start);
	lkpi_mhi_write64(ctrl, MHI_DATALIMIT, ctrl->iova_stop);
	regs = ctrl->regs;
	cfg = (cfg & UINT16_MAX) | ((uint32_t)ctx->nevents << 16);
	for (i = 0; i < ctx->nevents; i++)
		if (ctrl->config->event_cfg[i].hardware_event)
			cfg += 1U << 24;
	ctrl->write_reg(ctrl, regs + MHI_CFG, cfg);
	for (i = 0; i < ctx->nevents; i++)
		if (!ctrl->config->event_cfg[i].hardware_event)
			lkpi_mhi_write64(ctrl, doorbell + i * sizeof(uint64_t),
			    le64toh(events[i].wp));
	ctx->event_doorbell = doorbell;
	return (0);
}

static void
lkpi_mhi_ipcr_enqueue(struct mhi_controller *ctrl, struct lkpi_mhi_pipe *pipe,
    size_t size)
{
	struct lkpi_mhi_buffer *ring, *payload;
	struct lkpi_mhi_tre *tre;

	ring = &ctrl->contexts->channel_rings[pipe->channel_index];
	payload = &pipe->payloads[pipe->write];
	tre = (struct lkpi_mhi_tre *)ring->data + pipe->write;
	tre->ptr = htole64(payload->addr);
	tre->word0 = htole32(size);
	tre->word1 = htole32(MHI_TRE_TRANSFER << MHI_TRE_TYPE_SHIFT |
	    MHI_TRE_IEOT);
	lkpi_mhi_sync_buffer(ctrl, payload, pipe->channel->dir);
	pipe->write = (pipe->write + 1) & (pipe->nallocated - 1);
}

static void
lkpi_mhi_ipcr_ring(struct mhi_controller *ctrl, struct lkpi_mhi_pipe *pipe)
{
	struct lkpi_mhi_contexts *ctx = ctrl->contexts;
	struct lkpi_mhi_context *chctx = ctx->channels.data;
	struct lkpi_mhi_buffer *ring = &ctx->channel_rings[pipe->channel_index];
	uint64_t wp;

	wp = ring->addr + pipe->write * MHI_TRE_SIZE;
	chctx[pipe->channel->num].wp = htole64(wp);
	lkpi_mhi_sync_buffer(ctrl, ring, DMA_TO_DEVICE);
	lkpi_mhi_sync_buffer(ctrl, &ctx->channels, DMA_BIDIRECTIONAL);
	dma_wmb();
	lkpi_mhi_write64(ctrl, pipe->doorbell, wp);
}

static int
lkpi_mhi_ipcr_doorbell(struct mhi_controller *ctrl, struct lkpi_mhi_pipe *pipe,
    uint32_t base)
{
	struct lkpi_mhi_contexts *ctx = ctrl->contexts;
	size_t db;

	db = (size_t)base + pipe->channel->num * sizeof(uint64_t);
	if (db < base || db > UINT32_MAX || db > ctrl->reg_len ||
	    ctrl->reg_len - db < sizeof(uint64_t) ||
	    (db >= ctx->event_doorbell && db - ctx->event_doorbell <
	    ctx->nevents * sizeof(uint64_t)))
		return (-EINVAL);
	pipe->doorbell = db;
	return (0);
}

static int
lkpi_mhi_ipcr_start(struct mhi_controller *ctrl)
{
	struct lkpi_mhi_contexts *ctx = ctrl->contexts;
	struct lkpi_mhi_pipe *rx = &ctx->ipcr_rx;
	uint32_t base;
	size_t i;
	int error;

	if (rx->channel == NULL)
		return (0);
	error = lkpi_mhi_read(ctrl, MHI_CHDBOFF, &base);
	if (error != 0)
		return (error);
	if (base < MHI_REG_END || !IS_ALIGNED(base, sizeof(uint64_t)))
		return (-EINVAL);
	error = lkpi_mhi_ipcr_doorbell(ctrl, rx, base);
	if (error != 0)
		return (error);
	error = lkpi_mhi_ipcr_doorbell(ctrl, &ctx->ipcr_tx, base);
	if (error != 0)
		return (error);
	for (i = 0; i < rx->nallocated - 1; i++)
		lkpi_mhi_ipcr_enqueue(ctrl, rx, rx->payloads[i].size);
	lkpi_mhi_ipcr_ring(ctrl, rx);
	ctrl->ipcr_live = true;
	return (0);
}

static irqreturn_t
lkpi_mhi_ipcr_irq(int irq, void *arg)
{
	return (IRQ_WAKE_THREAD);
}

static irqreturn_t
lkpi_mhi_ipcr_irq_thread(int irq, void *arg)
{
	struct mhi_controller *ctrl = arg;
	struct lkpi_mhi_contexts *ctx;
	struct lkpi_mhi_context *ev;
	struct lkpi_mhi_buffer *ring;
	void (*notify)(void *) = NULL;
	void *notify_arg = NULL;
	int index;

	mutex_lock(&ctrl->ipcr_lock);
	if (ctrl->ipcr_live && ctrl->ipcr_notify != NULL) {
		ctx = ctrl->contexts;
		index = ctx->ipcr_rx.channel->event_ring;
		ev = (struct lkpi_mhi_context *)ctx->events.data + index;
		ring = &ctx->event_rings[index];
		dma_sync_single_for_cpu(ctrl->cntrl_dev, ctx->events.addr,
		    ctx->events.size, DMA_BIDIRECTIONAL);
		if (le64toh(ev->rp) != ring->addr + ctx->ipcr_event_read) {
			notify = ctrl->ipcr_notify;
			notify_arg = ctrl->ipcr_notify_arg;
		}
		lkpi_mhi_sync_buffer(ctrl, &ctx->events, DMA_BIDIRECTIONAL);
	}
	mutex_unlock(&ctrl->ipcr_lock);

	if (notify == NULL)
		return (IRQ_NONE);
	notify(notify_arg);
	return (IRQ_HANDLED);
}

int
linuxkpi_mhi_start_ipcr_irq(struct mhi_controller *ctrl,
    void (*notify)(void *), void *arg)
{
	struct lkpi_mhi_contexts *ctx;
	int index, vector, error;

	if (notify == NULL)
		return (-EINVAL);
	mutex_lock(&ctrl->ipcr_lock);
	if (!ctrl->ipcr_live || ctrl->ipcr_notify != NULL) {
		error = -ENXIO;
		goto out;
	}
	ctx = ctrl->contexts;
	index = ctx->ipcr_rx.channel->event_ring;
	vector = ctrl->nr_irqs == 1 ? 0 : ctrl->config->event_cfg[index].irq;
	if (ctrl->irq[vector] < 0) {
		error = ctrl->irq[vector];
		goto out;
	}
	error = request_threaded_irq(ctrl->irq[vector], lkpi_mhi_ipcr_irq,
	    lkpi_mhi_ipcr_irq_thread, ctrl->irq_flags, "mhi-ipcr", ctrl);
	if (error == 0) {
		ctrl->ipcr_irq = ctrl->irq[vector];
		ctrl->ipcr_notify = notify;
		ctrl->ipcr_notify_arg = arg;
	}
out:
	mutex_unlock(&ctrl->ipcr_lock);
	return (error);
}

void
linuxkpi_mhi_stop_ipcr_irq(struct mhi_controller *ctrl)
{
	int irq;

	mutex_lock(&ctrl->ipcr_lock);
	if (ctrl->ipcr_notify == NULL) {
		mutex_unlock(&ctrl->ipcr_lock);
		return;
	}
	irq = ctrl->ipcr_irq;
	ctrl->ipcr_notify = NULL;
	ctrl->ipcr_notify_arg = NULL;
	mutex_unlock(&ctrl->ipcr_lock);
	free_irq(irq, ctrl);
}

/* Drain TX completions until the next RX packet or the producer snapshot. */
static int
lkpi_mhi_ipcr_poll(struct mhi_controller *ctrl, void *data, size_t size,
    size_t *received)
{
	struct lkpi_mhi_contexts *ctx = ctrl->contexts;
	struct lkpi_mhi_pipe *rx = &ctx->ipcr_rx, *tx = &ctx->ipcr_tx, *pipe;
	struct lkpi_mhi_context *ev = ctx->events.data;
	struct lkpi_mhi_buffer *events, *ring, *payload;
	struct lkpi_mhi_tre *tre;
	uint64_t producer;
	uint32_t status, word0, word1, code, channel;
	size_t len, credit;
	int error;

	error = lkpi_mhi_read(ctrl, MHI_STATUS, &status);
	if (error != 0 || (status & MHI_STATUS_SYSERR) != 0) {
		error = error != 0 ? error : -EIO;
		goto fault;
	}
	ev += rx->channel->event_ring;
	events = &ctx->event_rings[rx->channel->event_ring];
	dma_sync_single_for_cpu(ctrl->cntrl_dev, ctx->events.addr,
	    ctx->events.size, DMA_BIDIRECTIONAL);
	producer = le64toh(ev->rp);
	error = -EPROTO;
	if (producer < events->addr || producer - events->addr >= events->size ||
	    !IS_ALIGNED(producer - events->addr, MHI_TRE_SIZE))
		goto fault;
	dma_rmb();
	dma_sync_single_for_cpu(ctrl->cntrl_dev, events->addr, events->size,
	    DMA_FROM_DEVICE);
	credit = ctx->ipcr_event_read;
	error = -EAGAIN;
	while (ctx->ipcr_event_read != producer - events->addr) {
		tre = (struct lkpi_mhi_tre *)events->data +
		    ctx->ipcr_event_read / MHI_TRE_SIZE;
		word0 = le32toh(tre->word0);
		word1 = le32toh(tre->word1);
		channel = word1 >> MHI_TRE_CHANNEL_SHIFT;
		if (((word1 >> MHI_TRE_TYPE_SHIFT) & UINT8_MAX) != MHI_XFER_COMPLETE ||
		    (channel != rx->channel->num && channel != tx->channel->num)) {
			error = -EPROTO;
			goto fault;
		}
		pipe = channel == rx->channel->num ? rx : tx;
		ring = &ctx->channel_rings[pipe->channel_index];
		code = word0 >> MHI_TRE_CODE_SHIFT;
		len = word0 & UINT16_MAX;
		payload = &pipe->payloads[pipe->read];
		if (pipe->read == pipe->write ||
		    le64toh(tre->ptr) != ring->addr + pipe->read * MHI_TRE_SIZE ||
		    (code != MHI_CC_EOT &&
		    (pipe == tx || code != MHI_CC_OVERFLOW)) ||
		    (pipe == rx && code == MHI_CC_EOT &&
		    (len == 0 || len > payload->size))) {
			error = -EPROTO;
			goto fault;
		}
		if (pipe == rx && data == NULL)
			break;
		if (pipe == rx && code == MHI_CC_EOT && size < len) {
			*received = len;
			error = -EMSGSIZE;
			break;
		}
		dma_sync_single_for_cpu(ctrl->cntrl_dev, payload->addr, payload->size,
		    pipe->channel->dir);
		pipe->read = (pipe->read + 1) & (pipe->nallocated - 1);
		ctx->ipcr_event_read = (ctx->ipcr_event_read + MHI_TRE_SIZE) &
		    (events->size - 1);
		if (pipe == tx)
			continue;

		if (code == MHI_CC_EOT) {
			memcpy(data, payload->data, len);
			*received = len;
		}
		lkpi_mhi_ipcr_enqueue(ctrl, rx, rx->payloads[rx->write].size);
		lkpi_mhi_ipcr_ring(ctrl, rx);
		error = code == MHI_CC_EOT ? 0 : -EOVERFLOW;
		break;
	}
	lkpi_mhi_sync_buffer(ctrl, events, DMA_FROM_DEVICE);
	if (credit != ctx->ipcr_event_read) {
		credit = (ctx->ipcr_event_read + events->size - MHI_TRE_SIZE) &
		    (events->size - 1);
		ev->wp = htole64(events->addr + credit);
		lkpi_mhi_sync_buffer(ctrl, &ctx->events, DMA_BIDIRECTIONAL);
		dma_wmb();
		lkpi_mhi_write64(ctrl, ctx->event_doorbell +
		    rx->channel->event_ring * sizeof(uint64_t), events->addr + credit);
	} else {
		lkpi_mhi_sync_buffer(ctrl, &ctx->events, DMA_BIDIRECTIONAL);
	}
	return (error);

fault:
	if (received != NULL)
		*received = 0;
	ctrl->ipcr_live = false;
	return (error);
}

int
linuxkpi_mhi_recv_ipcr(struct mhi_controller *ctrl, void *data, size_t size,
    size_t *received)
{
	int error;

	if (data == NULL || received == NULL)
		return (-EINVAL);
	*received = 0;
	mutex_lock(&ctrl->ipcr_lock);
	error = ctrl->ipcr_live ? ctrl->runtime_get(ctrl) : -ENXIO;
	if (error == 0) {
		error = lkpi_mhi_wake_get(ctrl, true);
		if (error == 0) {
			error = lkpi_mhi_ipcr_poll(ctrl, data, size, received);
			lkpi_mhi_wake_put(ctrl);
		}
		ctrl->runtime_put(ctrl);
	}
	mutex_unlock(&ctrl->ipcr_lock);
	return (error);
}

int
linuxkpi_mhi_send_ipcr(struct mhi_controller *ctrl, const void *data, size_t size)
{
	struct lkpi_mhi_pipe *tx;
	struct lkpi_mhi_buffer *payload;
	int error;

	if (data == NULL || size == 0)
		return (-EINVAL);
	mutex_lock(&ctrl->ipcr_lock);
	error = ctrl->ipcr_live ? ctrl->runtime_get(ctrl) : -ENXIO;
	if (error != 0)
		goto out;
	error = lkpi_mhi_wake_get(ctrl, true);
	if (error != 0)
		goto runtime_put;
	tx = &ctrl->contexts->ipcr_tx;
	payload = &tx->payloads[tx->write];
	if (size > payload->size) {
		error = -EMSGSIZE;
		goto put;
	}
	error = lkpi_mhi_ipcr_poll(ctrl, NULL, 0, NULL);
	if (error != -EAGAIN)
		goto put;
	if (((tx->write + 1) & (tx->nallocated - 1)) == tx->read) {
		error = -ENOBUFS;
		goto put;
	}
	memcpy(payload->data, data, size);
	lkpi_mhi_ipcr_enqueue(ctrl, tx, size);
	lkpi_mhi_ipcr_ring(ctrl, tx);
	error = 0;
put:
	lkpi_mhi_wake_put(ctrl);
runtime_put:
	ctrl->runtime_put(ctrl);
out:
	mutex_unlock(&ctrl->ipcr_lock);
	return (error);
}

static int
lkpi_mhi_wait_command(struct mhi_controller *ctrl, uint64_t command)
{
	struct lkpi_mhi_contexts *ctx;
	struct lkpi_mhi_context *ev;
	struct lkpi_mhi_buffer *ring;
	struct lkpi_mhi_tre *entries, *tre;
	sbintime_t deadline;
	uint64_t producer, credit;
	uint32_t status;
	bool complete;
	int error;

	ctx = ctrl->contexts;
	ev = ctx->events.data;
	ring = &ctx->event_rings[0];
	entries = ring->data;
	deadline = sbinuptime() + mstosbt(MAX(ctrl->timeout_ms, 1));
	complete = false;
	for (;;) {
		error = lkpi_mhi_read(ctrl, MHI_STATUS, &status);
		if (error != 0 || (status & MHI_STATUS_SYSERR) != 0)
			return (error != 0 ? error : -EIO);
		dma_sync_single_for_cpu(ctrl->cntrl_dev, ctx->events.addr,
		    ctx->events.size, DMA_BIDIRECTIONAL);
		producer = le64toh(ev->rp);
		if (producer < ring->addr || producer - ring->addr >= ring->size ||
		    !IS_ALIGNED(producer - ring->addr, MHI_TRE_SIZE))
			return (-EPROTO);
		if (ctx->control_read != producer - ring->addr) {
			dma_sync_single_for_cpu(ctrl->cntrl_dev, ring->addr,
			    ring->size, DMA_FROM_DEVICE);
			do {
				tre = &entries[ctx->control_read / MHI_TRE_SIZE];
				if (((le32toh(tre->word1) >> MHI_TRE_TYPE_SHIFT) &
				    UINT8_MAX) == MHI_CMD_COMPLETE) {
					if (le64toh(tre->ptr) != command)
						return (-EPROTO);
					if (le32toh(tre->word0) >>
					    MHI_TRE_CODE_SHIFT != MHI_CC_SUCCESS)
						return (-EIO);
					complete = true;
				}
				ctx->control_read = (ctx->control_read + MHI_TRE_SIZE) &
				    (ring->size - 1);
			} while (ctx->control_read != producer - ring->addr);
			credit = ring->addr + ((ctx->control_read +
			    ring->size - MHI_TRE_SIZE) & (ring->size - 1));
			ev->wp = htole64(credit);
			lkpi_mhi_sync_buffer(ctrl, ring, DMA_FROM_DEVICE);
			lkpi_mhi_sync_buffer(ctrl, &ctx->events, DMA_BIDIRECTIONAL);
			dma_wmb();
			lkpi_mhi_write64(ctrl, ctx->event_doorbell, credit);
			if (complete)
				return (0);
		}
		if (sbinuptime() >= deadline)
			return (-ETIMEDOUT);
		pause_sbt("mhicmd", SBT_1MS, 0, 0);
	}
}

static int
lkpi_mhi_start_channels(struct mhi_controller *ctrl)
{
	struct lkpi_mhi_contexts *ctx;
	struct lkpi_mhi_context *channels, *cmd;
	struct lkpi_mhi_tre *commands, *tre;
	const struct mhi_channel_config *ch;
	uint64_t pending, next;
	int error, i;

	ctx = ctrl->contexts;
	channels = ctx->channels.data;
	cmd = ctx->commands.data;
	commands = ctx->command_ring.data;
	for (i = 0; i < ctrl->config->num_channels; i++) {
		ch = &ctrl->config->ch_cfg[i];
		channels[ch->num].config |= htole32(MHI_CH_ENABLED);
		lkpi_mhi_sync_buffer(ctrl, &ctx->channel_rings[i], DMA_TO_DEVICE);
		lkpi_mhi_sync_buffer(ctrl, &ctx->channels, DMA_BIDIRECTIONAL);
		tre = &commands[ctx->command_write / MHI_TRE_SIZE];
		tre->ptr = 0;
		tre->word0 = 0;
		tre->word1 = htole32((uint32_t)ch->num << MHI_TRE_CHANNEL_SHIFT |
		    (uint32_t)MHI_START_CHAN_CMD << MHI_TRE_TYPE_SHIFT);
		pending = ctx->command_ring.addr + ctx->command_write;
		ctx->command_write = (ctx->command_write + MHI_TRE_SIZE) &
		    (ctx->command_ring.size - 1);
		next = ctx->command_ring.addr + ctx->command_write;
		cmd->wp = htole64(next);
		lkpi_mhi_sync_buffer(ctrl, &ctx->command_ring, DMA_TO_DEVICE);
		lkpi_mhi_sync_buffer(ctrl, &ctx->commands, DMA_BIDIRECTIONAL);
		dma_wmb();
		lkpi_mhi_write64(ctrl, MHI_CRDB, next);
		error = lkpi_mhi_wait_command(ctrl, pending);
		if (error != 0)
			return (error);
	}
	return (0);
}

int
linuxkpi_mhi_sync_power_up(struct mhi_controller *ctrl)
{
	struct lkpi_mhi_image *image;
	sbintime_t deadline;
	uint8_t *regs;
	uint32_t bhi, bhie, ee, value, seq;
	size_t i;
	int error;

	mutex_lock(&ctrl->ipcr_lock);
	if (!ctrl->prepared || ctrl->dma_exposed) {
		error = -EINVAL;
		goto unlock;
	}
	error = ctrl->runtime_get(ctrl);
	if (error != 0)
		goto unlock;
	regs = ctrl->regs;
	image = ctrl->image;
	error = lkpi_mhi_window(ctrl, MHI_BHIOFF, MHI_BHI_STATUS, &bhi);
	if (error != 0)
		goto out;
	bhie = 0;
	if (ctrl->fbc_download) {
		error = lkpi_mhi_window(ctrl, MHI_BHIEOFF, MHI_BHIE_TXVECSTATUS,
		    &bhie);
		if (error != 0)
			goto out;
		if ((size_t)bhi + MHI_BHI_STATUS >= bhie &&
		    (size_t)bhie + MHI_BHIE_TXVECSTATUS >= bhi) {
			error = -EINVAL;
			goto out;
		}
	}
	error = lkpi_mhi_read(ctrl, bhi + MHI_BHI_EXECENV, &ee);
	if (error != 0)
		goto out;
	if (ee != MHI_EE_PBL && ee != MHI_EE_PTHRU) {
		error = -EIO;
		goto out;
	}

	lkpi_mhi_sync_buffer(ctrl, &image->sbl, DMA_TO_DEVICE);
	dma_wmb();
	ctrl->dma_exposed = true;
	ctrl->write_reg(ctrl, regs + bhi + MHI_BHI_STATUS, 0);
	lkpi_mhi_write64(ctrl, bhi + MHI_BHI_IMGADDR, image->sbl.addr);
	ctrl->write_reg(ctrl, regs + bhi + MHI_BHI_IMGSIZE, image->sbl.size);
	seq = 1 + arc4random_uniform(MHI_XFER_SEQ_MASK);
	ctrl->write_reg(ctrl, regs + bhi + MHI_BHI_IMGTXDB, seq);
	error = lkpi_mhi_wait(ctrl, bhi + MHI_BHI_STATUS,
	    MHI_XFER_STATUS_MASK, MHI_XFER_DONE, MHI_XFER_ERROR);
	if (error != 0)
		goto out;
	error = lkpi_mhi_wait(ctrl, MHI_STATUS, MHI_STATUS_READY,
	    MHI_STATUS_READY, MHI_STATUS_SYSERR);
	if (error != 0)
		goto out;
	error = lkpi_mhi_read(ctrl, MHI_CTRL, &value);
	if (error != 0)
		goto out;
	error = lkpi_mhi_publish_contexts(ctrl);
	if (error != 0)
		goto out;
	ctrl->write_reg(ctrl, regs + MHI_CTRL,
	    (value & ~(MHI_STATE_MASK | MHI_CTRL_RESET)) | MHI_STATE_M0);

	if (ctrl->fbc_download) {
		error = lkpi_mhi_wait(ctrl, bhi + MHI_BHI_EXECENV, UINT32_MAX,
		    MHI_EE_SBL, 0);
		if (error != 0)
			goto out;
		error = lkpi_mhi_read(ctrl, bhie + MHI_BHIE_TXVECDB, &value);
		if (error != 0)
			goto out;
		for (i = 0; i < image->nsegments; i++)
			lkpi_mhi_sync_buffer(ctrl, &image->segments[i], DMA_TO_DEVICE);
		lkpi_mhi_sync_buffer(ctrl, &image->table, DMA_TO_DEVICE);
		dma_wmb();
		lkpi_mhi_write64(ctrl, bhie + MHI_BHIE_TXVECADDR,
		    image->table.addr);
		ctrl->write_reg(ctrl, regs + bhie + MHI_BHIE_TXVECSIZE,
		    image->table.size);
		seq = 1 + arc4random_uniform(MHI_XFER_SEQ_MASK);
		ctrl->write_reg(ctrl, regs + bhie + MHI_BHIE_TXVECDB,
		    (value & ~MHI_XFER_SEQ_MASK) | seq);
		error = lkpi_mhi_wait(ctrl, bhie + MHI_BHIE_TXVECSTATUS,
		    UINT32_MAX, MHI_XFER_DONE | seq, MHI_XFER_ERROR);
		if (error != 0)
			goto out;
	}
	error = lkpi_mhi_wait(ctrl, MHI_STATUS, MHI_STATE_MASK, MHI_STATE_M0,
	    MHI_STATUS_SYSERR);
	if (error != 0)
		goto out;
	deadline = sbinuptime() + mstosbt(MAX(ctrl->timeout_ms, 1));
	for (;;) {
		error = lkpi_mhi_read(ctrl, bhi + MHI_BHI_EXECENV, &ee);
		if (error != 0 || ee == MHI_EE_AMSS || ee == MHI_EE_WFW)
			break;
		if (sbinuptime() >= deadline) {
			error = -ETIMEDOUT;
			break;
		}
		pause_sbt("mhimode", SBT_1MS, 0, 0);
	}
	if (error == 0)
		error = lkpi_mhi_wake_enable(ctrl);
	if (error == 0)
		error = lkpi_mhi_wake_get(ctrl, true);
	if (error == 0) {
		error = lkpi_mhi_start_channels(ctrl);
		if (error == 0)
			error = lkpi_mhi_ipcr_start(ctrl);
		lkpi_mhi_wake_put(ctrl);
	}
out:
	if (error != 0 && ctrl->dma_exposed &&
	    lkpi_mhi_wake_disable(ctrl) == 0 && lkpi_mhi_reset(ctrl) == 0) {
		ctrl->dma_exposed = false;
		ctrl->wake->asserted = false;
	}
	ctrl->runtime_put(ctrl);
unlock:
	mutex_unlock(&ctrl->ipcr_lock);
	return (error);
}

struct mhi_controller *
linuxkpi_mhi_alloc_controller(void)
{
	struct mhi_controller *mhi_ctrl;

	mhi_ctrl = malloc(sizeof(*mhi_ctrl), M_LKPIMHI, M_NOWAIT | M_ZERO);
	if (mhi_ctrl == NULL)
		return (NULL);
	mhi_ctrl->wake = malloc(sizeof(*mhi_ctrl->wake), M_LKPIMHI,
	    M_NOWAIT | M_ZERO);
	if (mhi_ctrl->wake == NULL) {
		free(mhi_ctrl, M_LKPIMHI);
		return (NULL);
	}
	mutex_init(&mhi_ctrl->ipcr_lock);
	mtx_init(&mhi_ctrl->wake->lock, "mhi wake", NULL, MTX_SPIN);
	mhi_ctrl->mhi_dev = &mhi_ctrl->wake->device;
	mhi_ctrl->mhi_dev->controller = mhi_ctrl;

	return (mhi_ctrl);
}

void
linuxkpi_mhi_free_controller(struct mhi_controller *mhi_ctrl)
{

	if (mhi_ctrl == NULL)
		return;
	mutex_destroy(&mhi_ctrl->ipcr_lock);
	mtx_destroy(&mhi_ctrl->wake->lock);
	free(mhi_ctrl->wake, M_LKPIMHI);
	free(mhi_ctrl, M_LKPIMHI);
}

int
linuxkpi_mhi_register_controller(struct mhi_controller *mhi_ctrl,
    const struct mhi_controller_config *cfg)
{
	bool used[MHI_MAX_CHANNELS] = { false };
	const struct mhi_channel_config *ch;
	const struct mhi_event_config *ev;
	int i;

	if (mhi_ctrl == NULL || cfg == NULL)
		return (-EINVAL);
	if (mhi_ctrl->config != NULL)
		return (-EBUSY);

#define	CHECK_FIELD(_f)						\
	if (!mhi_ctrl->_f)					\
		return (-ENXIO);
	CHECK_FIELD(cntrl_dev);
	CHECK_FIELD(regs);
	CHECK_FIELD(irq);
	CHECK_FIELD(reg_len);
	CHECK_FIELD(nr_irqs);

	CHECK_FIELD(runtime_get);
	CHECK_FIELD(runtime_put);
	CHECK_FIELD(status_cb);
	CHECK_FIELD(read_reg);
	CHECK_FIELD(write_reg);
#undef CHECK_FIELD
	if (mhi_ctrl->reg_len < MHI_STATUS + sizeof(uint32_t))
		return (-EINVAL);
	if (cfg->max_channels <= 0 || cfg->max_channels > MHI_MAX_CHANNELS ||
	    cfg->num_channels <= 0 || cfg->num_channels > cfg->max_channels ||
	    cfg->num_events <= 0 || cfg->num_events > MHI_MAX_EVENTS ||
	    cfg->ch_cfg == NULL || cfg->event_cfg == NULL ||
	    mhi_ctrl->nr_irqs <= 0)
		return (-EINVAL);
	for (i = 0; i < cfg->num_channels; i++) {
		ch = &cfg->ch_cfg[i];
		if (ch->num < 0 || ch->num >= cfg->max_channels ||
		    ch->num == MHI_DEV_WAKE_DB ||
		    used[ch->num] || ch->event_ring < 0 ||
		    ch->event_ring >= cfg->num_events ||
		    ch->num_elements < 2 ||
		    (ch->num_elements & (ch->num_elements - 1)) != 0 ||
		    (size_t)ch->num_elements > SIZE_MAX / MHI_TRE_SIZE ||
		    (ch->dir != DMA_TO_DEVICE && ch->dir != DMA_FROM_DEVICE) ||
		    (ch->doorbell != MHI_DB_BRST_DISABLE &&
		    ch->doorbell != MHI_DB_BRST_ENABLE) ||
		    ch->pollcfg < 0 || ch->pollcfg > 63)
			return (-EINVAL);
		if (ch->offload_channel)
			return (-EOPNOTSUPP);
		used[ch->num] = true;
	}
	for (i = 0; i < cfg->num_events; i++) {
		ev = &cfg->event_cfg[i];
		if (ev->num_elements < 2 ||
		    (ev->num_elements & (ev->num_elements - 1)) != 0 ||
		    (size_t)ev->num_elements > SIZE_MAX / MHI_TRE_SIZE ||
		    ev->irq < 0 ||
		    (mhi_ctrl->nr_irqs != 1 && ev->irq >= mhi_ctrl->nr_irqs) ||
		    ev->irq_moderation_ms < 0 || ev->irq_moderation_ms > UINT16_MAX)
			return (-EINVAL);
		if (ev->client_managed || ev->offload_channel)
			return (-EOPNOTSUPP);
	}
	/* Controller configurations are owned by the registered driver. */
	mhi_ctrl->config = cfg;
	mhi_ctrl->timeout_ms = cfg->timeout_ms;
	return (0);
}

void
linuxkpi_mhi_unregister_controller(struct mhi_controller *mhi_ctrl)
{

	linuxkpi_mhi_stop_ipcr_irq(mhi_ctrl);
	linuxkpi_mhi_power_down(mhi_ctrl);
	linuxkpi_mhi_unprepare(mhi_ctrl);
	mhi_ctrl->config = NULL;
}

int
linuxkpi_mhi_prepare_for_power_up(struct mhi_controller *ctrl)
{
	uint32_t bhi, bhie, status;
	int error;

	if (ctrl->prepared || ctrl->dma_exposed)
		return (-EBUSY);
	if (ctrl->config == NULL)
		return (-ENXIO);
	error = ctrl->runtime_get(ctrl);
	if (error != 0)
		return (error);
	error = lkpi_mhi_read(ctrl, MHI_STATUS, &status);
	if (error != 0)
		goto out;
	if ((status & MHI_STATUS_SYSERR) != 0) {
		error = lkpi_mhi_reset(ctrl);
		if (error != 0)
			goto out;
		error = lkpi_mhi_read(ctrl, MHI_STATUS, &status);
		if (error != 0)
			goto out;
		if ((status & MHI_STATUS_SYSERR) != 0) {
			error = -EIO;
			goto out;
		}
	}
	error = lkpi_mhi_window(ctrl, MHI_BHIOFF, MHI_BHI_STATUS, &bhi);
	if (error != 0)
		goto out;
	if (ctrl->fbc_download) {
		error = lkpi_mhi_window(ctrl, MHI_BHIEOFF, MHI_BHIE_TXVECSTATUS,
		    &bhie);
		if (error != 0)
			goto out;
		if ((size_t)bhi + MHI_BHI_STATUS >= bhie &&
		    (size_t)bhie + MHI_BHIE_TXVECSTATUS >= bhi) {
			error = -EINVAL;
			goto out;
		}
	}
	error = lkpi_mhi_alloc_contexts(ctrl);
	if (error != 0)
		goto out;
	error = lkpi_mhi_stage_image(ctrl);
	if (error != 0) {
		linuxkpi_mhi_unprepare(ctrl);
		goto out;
	}
	ctrl->write_reg(ctrl, (uint8_t *)ctrl->regs + bhi + MHI_BHI_INTVEC, 0);
	ctrl->prepared = true;
out:
	ctrl->runtime_put(ctrl);
	return (error);
}

void
linuxkpi_mhi_power_down(struct mhi_controller *ctrl)
{
	int error;

	mutex_lock(&ctrl->ipcr_lock);
	ctrl->ipcr_live = false;
	error = lkpi_mhi_wake_disable(ctrl);
	if (error != 0) {
		pr_warn("MHI wake references still active: %d\n", error);
		goto out;
	}
	if (!ctrl->dma_exposed)
		goto out;
	error = ctrl->runtime_get(ctrl);
	if (error != 0)
		goto out;
	error = lkpi_mhi_reset(ctrl);
	if (error == 0) {
		ctrl->dma_exposed = false;
		ctrl->wake->asserted = false;
	}
	ctrl->runtime_put(ctrl);
	if (error != 0)
		pr_warn("MHI reset failed: %d\n", error);
out:
	mutex_unlock(&ctrl->ipcr_lock);
}

void
linuxkpi_mhi_unprepare(struct mhi_controller *ctrl)
{
	mutex_lock(&ctrl->ipcr_lock);
	if (ctrl->dma_exposed) {
		pr_warn("MHI DMA buffers retained after failed reset\n");
		goto out;
	}
	if (ctrl->contexts != NULL) {
		lkpi_mhi_free_contexts(ctrl, ctrl->contexts);
		ctrl->contexts = NULL;
	}
	if (ctrl->image != NULL) {
		lkpi_mhi_free_image(ctrl, ctrl->image);
		ctrl->image = NULL;
	}
	ctrl->prepared = false;
out:
	mutex_unlock(&ctrl->ipcr_lock);
}
