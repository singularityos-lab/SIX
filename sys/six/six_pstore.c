/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * Boot progress and panic text kept in EFI variables, so that the system that
 * boots next (Linux after a failed SIX trial, or SIX itself) can tell how far
 * the last SIX boot went and why it stopped.  Linux reads them from
 * /sys/firmware/efi/efivars as SixBoot-<guid> and SixPanic-<guid>.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/eventhandler.h>
#include <sys/kernel.h>
#include <sys/msgbuf.h>
#include <sys/reboot.h>

#include <sys/efi.h>

#define	SIX_PSTORE_TAIL		3072
#define	SIX_PSTORE_ATTR		0x00000007

static efi_guid_t six_pstore_guid = {
	0x6a1c5e1d, 0x5b8e, 0x4c2f,
	{ 0x9d, 0x4e, 0x53, 0x49, 0x58, 0x4f, 0x53, 0x01 }
};

static char six_pstore_buf[SIX_PSTORE_TAIL];
static int six_pstore_done;

static void
six_pstore_name(uint16_t *dst, const char *src)
{
	while ((*dst++ = (uint8_t)*src++) != 0)
		;
}

static void
six_pstore_put(const char *var, const void *data, size_t len)
{
	uint16_t name[16];

	six_pstore_name(name, var);
	(void)efi_var_set(name, &six_pstore_guid, SIX_PSTORE_ATTR, len,
	    __DECONST(void *, data));
}

static void
six_pstore_stage(const char *stage)
{
	char line[96];
	int len;

	len = snprintf(line, sizeof(line), "%s %s", stage, version);
	if (len > (int)sizeof(line) - 1)
		len = sizeof(line) - 1;
	six_pstore_put("SixBoot", line, len);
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
	len = six_pstore_tail();
	if (len > 0)
		six_pstore_put("SixPanic", six_pstore_buf, len);
}

static void
six_pstore_root(void *arg __unused)
{
	six_pstore_stage("root-mounted");
}

static void
six_pstore_init(void *arg __unused)
{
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
