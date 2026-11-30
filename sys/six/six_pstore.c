/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * Boot progress and panic text kept in EFI variables, so that the system that
 * boots next (Linux after a failed SIX trial, or SIX itself) can tell how far
 * the last SIX boot went and why it stopped.  Linux reads them from
 * /sys/firmware/efi/efivars as SixBoot-<guid> and SixPanic-<guid>.
 */

#include "opt_efirt.h"

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/eventhandler.h>
#include <sys/endian.h>
#include <sys/gsb_crc32.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/msgbuf.h>
#include <sys/mutex.h>
#include <sys/reboot.h>
#include <sys/taskqueue.h>
#include <sys/time.h>
#include <sys/six_pstore.h>

#include <sys/efi.h>

#define	SIX_PSTORE_TAIL		3072
#define	SIX_PSTORE_ATTR		0x00000007
#define	SIX_SLOG_COMPONENT	3
#define	SIX_SLOG_MAX		1024

static efi_guid_t six_pstore_guid = {
	0x6a1c5e1d, 0x5b8e, 0x4c2f,
	{ 0x9d, 0x4e, 0x53, 0x49, 0x58, 0x4f, 0x53, 0x01 }
};

static char six_pstore_buf[SIX_PSTORE_TAIL];
static int six_pstore_done;

static uint8_t six_slog_buf[SIX_SLOG_MAX];
static size_t six_slog_len;
static sbintime_t six_slog_last;
static sbintime_t six_slog_first;
static uint8_t six_slog_out[SIX_SLOG_MAX + 10];
static int six_slog_ready;
static struct mtx six_slog_mtx;
MTX_SYSINIT(six_slog, &six_slog_mtx, "six_slog", MTX_DEF);
static struct timeout_task six_slog_task;

static void	six_slog_flush(void *, int);

static void
six_pstore_name(uint16_t *dst, const char *src)
{
	while ((*dst++ = (uint8_t)*src++) != 0)
		;
}

static void
six_pstore_put(const char *var, const void *data, size_t len)
{
#ifdef EFIRT
	uint16_t name[16];

	six_pstore_name(name, var);
	(void)efi_var_set(name, &six_pstore_guid, SIX_PSTORE_ATTR, len,
	    __DECONST(void *, data));
#endif
}

static size_t
six_pstore_get(const char *var, void *data, size_t len)
{
#ifdef EFIRT
	uint16_t name[16];
	uint32_t attr;
	size_t size;

	six_pstore_name(name, var);
	size = len;
	if (efi_var_get(name, &six_pstore_guid, &attr, &size, data) == 0)
		return (size);
#endif
	return (0);
}

static void
six_slog_varint(uint64_t v)
{
	while (v >= 0x80 && six_slog_len < sizeof(six_slog_buf)) {
		six_slog_buf[six_slog_len++] = (v & 0x7f) | 0x80;
		v >>= 7;
	}
	if (six_slog_len < sizeof(six_slog_buf))
		six_slog_buf[six_slog_len++] = v;
}

static void
six_slog_begin(void)
{
	uint8_t prev[SIX_SLOG_MAX], boot[12];
	uint32_t bootno;
	size_t n;

	bootno = 0;
	if (six_pstore_get("SintyLogBoot", boot, sizeof(boot)) >= 4)
		bootno = le32dec(boot);
	n = six_pstore_get("SintyLogEarly", prev, sizeof(prev));
	if (n >= 4 && le32dec(prev) != bootno)
		six_pstore_put("SintyLogPrev", prev, n);
	le32enc(six_slog_buf, bootno);
	six_slog_len = 4;
	six_slog_varint(0);
	six_slog_last = six_slog_first = sbinuptime();
	TIMEOUT_TASK_INIT(taskqueue_thread, &six_slog_task, 0, six_slog_flush,
	    NULL);
	six_slog_ready = 1;
}

static size_t
six_slog_encode(void)
{
	struct bintime bt;
	uint64_t base;
	size_t n;

	base = 0;
	if (time_second > 1600000000) {
		getboottimebin(&bt);
		base = (uint64_t)bt.sec * 1000 +
		    (((uint64_t)(bt.frac >> 32) * 1000) >> 32) +
		    sbttoms(six_slog_first);
	}
	memcpy(six_slog_out, six_slog_buf, 4);
	n = 4;
	do {
		six_slog_out[n++] = (base & 0x7f) | (base >= 0x80 ? 0x80 : 0);
		base >>= 7;
	} while (base != 0);
	memcpy(six_slog_out + n, six_slog_buf + 5, six_slog_len - 5);
	return (n + six_slog_len - 5);
}

static void
six_slog_flush(void *arg __unused, int pending __unused)
{
	size_t len;

	mtx_lock(&six_slog_mtx);
	len = six_slog_encode();
	mtx_unlock(&six_slog_mtx);
	six_pstore_put("SintyLogEarly", six_slog_out, len);
}

void
six_slog_event(uint8_t code, u_int argc, uint64_t a0, uint64_t a1,
    uint64_t a2)
{
	uint64_t args[3] = { a0, a1, a2 };
	sbintime_t now;
	int panicked;
	u_int i;

	if (!six_slog_ready)
		return;
	panicked = KERNEL_PANICKED();
	if (!panicked)
		mtx_lock(&six_slog_mtx);
	if (argc > 3)
		argc = 3;
	if (six_slog_len + 3 + 10 * (argc + 1) > sizeof(six_slog_buf)) {
		if (!panicked)
			mtx_unlock(&six_slog_mtx);
		return;
	}
	now = sbinuptime();
	six_slog_buf[six_slog_len++] = SIX_SLOG_COMPONENT;
	six_slog_buf[six_slog_len++] = code;
	six_slog_buf[six_slog_len++] = argc;
	six_slog_varint(sbttoms(now - six_slog_last));
	six_slog_last = now;
	for (i = 0; i < argc; i++)
		six_slog_varint(args[i]);
	if (panicked) {
		six_pstore_put("SintyLogEarly", six_slog_out,
		    six_slog_encode());
		return;
	}
	mtx_unlock(&six_slog_mtx);
	taskqueue_enqueue_timeout(taskqueue_thread, &six_slog_task, 10 * hz);
}

static void
six_slog_blob(uint8_t code, const char *data, size_t len)
{
	sbintime_t now;
	size_t room;

	if (!six_slog_ready || six_slog_len + 3 + 30 >= sizeof(six_slog_buf))
		return;
	room = sizeof(six_slog_buf) - six_slog_len - 3 - 30;
	if (len > room) {
		data += len - room;
		len = room;
	}
	now = sbinuptime();
	six_slog_buf[six_slog_len++] = SIX_SLOG_COMPONENT;
	six_slog_buf[six_slog_len++] = SIX_SLOG_BLOB;
	six_slog_buf[six_slog_len++] = 1;
	six_slog_varint(sbttoms(now - six_slog_last));
	six_slog_last = now;
	six_slog_varint(code);
	six_slog_varint(len);
	memcpy(six_slog_buf + six_slog_len, data, len);
	six_slog_len += len;
	six_pstore_put("SintyLogEarly", six_slog_out, six_slog_encode());
}

static void
six_pstore_stage(const char *stage)
{
	char line[96];
	int len;

	if (strcmp(stage, "drivers") == 0)
		six_slog_event(SIX_SLOG_STAGE, 1, SIX_SLOG_STAGE_DRIVERS, 0, 0);
	else if (strcmp(stage, "root-mounted") == 0)
		six_slog_event(SIX_SLOG_ROOT_MOUNTED, 0, 0, 0, 0);
	else
		six_slog_event(SIX_SLOG_STAGE, 1, SIX_SLOG_STAGE_UP, 0, 0);
	len = snprintf(line, sizeof(line), "%s %s", stage, version);
	if (len > (int)sizeof(line) - 1)
		len = sizeof(line) - 1;
	six_pstore_put("SixBoot", line, len);
	six_slog_flush(NULL, 0);
}

/* Keeps the newest SIX_PSTORE_TAIL bytes of the message buffer. */
static size_t
six_pstore_tail(void)
{
	char chunk[256];
	size_t have = 0;
	u_int avail, seq;
	int n;

	avail = (msgbufp->msg_flags & MSGBUF_WRAP) ? msgbufp->msg_size :
	    msgbufp->msg_wseq;
	seq = MSGBUF_SEQSUB(msgbufp, msgbufp->msg_wseq,
	    MIN(avail, SIX_PSTORE_TAIL));
	while ((n = msgbuf_peekbytes(msgbufp, chunk, sizeof(chunk), &seq)) > 0) {
		if (have + n > sizeof(six_pstore_buf)) {
			size_t drop = have + n - sizeof(six_pstore_buf);

			if (drop > have)
				drop = have;
			memmove(six_pstore_buf, six_pstore_buf + drop, have - drop);
			have -= drop;
		}
		if ((size_t)n > sizeof(six_pstore_buf))
			n = sizeof(six_pstore_buf);
		memcpy(six_pstore_buf + have, chunk, n);
		have += n;
	}
	return (have);
}

static void
six_pstore_panic(void *arg __unused, int howto __unused)
{
	size_t len;

	if (!KERNEL_PANICKED() || six_pstore_done)
		return;
	six_pstore_done = 1;
	six_slog_event(SIX_SLOG_PANIC, 1, panicstr != NULL ?
	    crc32(panicstr, strlen(panicstr)) : 0, 0, 0);
	len = six_pstore_tail();
	if (len > 0) {
		six_pstore_put("SixPanic", six_pstore_buf, len);
		six_slog_blob(SIX_SLOG_PANIC, six_pstore_buf, len);
	}
}

static void
six_pstore_root(void *arg __unused)
{
	six_pstore_stage("root-mounted");
}

static void
six_pstore_init(void *arg __unused)
{
	six_slog_begin();
	six_pstore_stage("drivers");
	EVENTHANDLER_REGISTER(mountroot, six_pstore_root, NULL,
	    EVENTHANDLER_PRI_ANY);
	EVENTHANDLER_REGISTER(shutdown_post_sync, six_pstore_panic, NULL,
	    EVENTHANDLER_PRI_FIRST);
}
SYSINIT(six_pstore, SI_SUB_DRIVERS, SI_ORDER_ANY, six_pstore_init, NULL);

static void
six_pstore_up(void *arg __unused)
{
	six_pstore_stage("kernel-up");
}
SYSINIT(six_pstore_up, SI_SUB_LAST, SI_ORDER_ANY, six_pstore_up, NULL);
