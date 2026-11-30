/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Singularity OS Lab
 *
 * A scripted Bluetooth controller for tests of the HCI stack on machines
 * without a radio.  It answers the commands the stack sends at start, reports
 * one classic device during inquiry and completes connections and
 * authentication with it.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/malloc.h>
#include <sys/mbuf.h>
#include <sys/module.h>

#include <netgraph/ng_message.h>
#include <netgraph/netgraph.h>

#define	NG_BTEMU_NODE_TYPE	"btemu"
#define	NGM_BTEMU_COOKIE	1793500001

#define	PKT_CMD		1
#define	PKT_ACL		2
#define	PKT_EVT		4

static ng_constructor_t	btemu_constructor;
static ng_rcvmsg_t	btemu_rcvmsg;
static ng_shutdown_t	btemu_shutdown;
static ng_newhook_t	btemu_newhook;
static ng_rcvdata_t	btemu_rcvdata;
static ng_disconnect_t	btemu_disconnect;

static struct ng_type btemu_type = {
	.version =	NG_ABI_VERSION,
	.name =		NG_BTEMU_NODE_TYPE,
	.constructor =	btemu_constructor,
	.rcvmsg =	btemu_rcvmsg,
	.shutdown =	btemu_shutdown,
	.newhook =	btemu_newhook,
	.rcvdata =	btemu_rcvdata,
	.disconnect =	btemu_disconnect,
};
NETGRAPH_INIT(btemu, &btemu_type);
MODULE_VERSION(ng_btemu, 1);

static const uint8_t btemu_local[6] = { 0x01, 0x00, 0x00, 0xbe, 0xad, 0xde };
static const uint8_t btemu_peer[6] = { 0x02, 0x00, 0x00, 0xbe, 0xad, 0xde };

static int
btemu_constructor(node_p node)
{

	return (0);
}

static int
btemu_shutdown(node_p node)
{

	NG_NODE_UNREF(node);
	return (0);
}

static int
btemu_rcvmsg(node_p node, item_p item, hook_p lasthook)
{
	struct ng_mesg *msg;

	NGI_GET_MSG(item, msg);
	NG_FREE_MSG(msg);
	NG_FREE_ITEM(item);
	return (0);
}

static int
btemu_newhook(node_p node, hook_p hook, const char *name)
{

	return (0);
}

static int
btemu_disconnect(hook_p hook)
{
	node_p node;

	node = NG_HOOK_NODE(hook);
	if (NG_NODE_NUMHOOKS(node) == 0 && NG_NODE_IS_VALID(node))
		ng_rmnode_self(node);
	return (0);
}

static void
btemu_event(hook_p hook, uint8_t ev, const void *p, int len)
{
	struct mbuf *m;
	uint8_t *d;
	int error;

	m = m_gethdr(M_NOWAIT, MT_DATA);
	if (m == NULL)
		return;
	if (len + 3 > MHLEN && !(MCLGET(m, M_NOWAIT))) {
		m_freem(m);
		return;
	}
	d = mtod(m, uint8_t *);
	d[0] = PKT_EVT;
	d[1] = ev;
	d[2] = len;
	if (len > 0)
		memcpy(d + 3, p, len);
	m->m_len = m->m_pkthdr.len = len + 3;
	NG_SEND_DATA_ONLY(error, hook, m);
}

static void
btemu_complete(hook_p hook, uint16_t op, const void *r, int len)
{
	uint8_t b[128];

	b[0] = 1;
	b[1] = op & 0xff;
	b[2] = op >> 8;
	b[3] = 0;
	if (len > 0)
		memcpy(b + 4, r, len);
	btemu_event(hook, 0x0e, b, len + 4);
}

static void
btemu_status(hook_p hook, uint16_t op)
{
	uint8_t b[4];

	b[0] = 0;
	b[1] = 1;
	b[2] = op & 0xff;
	b[3] = op >> 8;
	btemu_event(hook, 0x0f, b, 4);
}

static void
btemu_command(hook_p hook, uint16_t op, const uint8_t *p, int len)
{
	uint8_t b[255];

	memset(b, 0, sizeof(b));
	switch (op) {
	case 0x0401:
		btemu_status(hook, op);
		b[0] = 1;
		memcpy(b + 1, btemu_peer, 6);
		b[7] = 1;
		b[9] = 0x04;
		b[10] = 0x04;
		b[11] = 0x24;
		b[14] = 0xd0;
		memcpy(b + 15, "\x09\x09SixHeads", 10);
		btemu_event(hook, 0x2f, b, 255);
		b[0] = 0;
		btemu_event(hook, 0x01, b, 1);
		break;
	case 0x0405:
		btemu_status(hook, op);
		b[0] = 0;
		b[1] = 0x2a;
		memcpy(b + 3, p, 6);
		b[9] = 1;
		btemu_event(hook, 0x03, b, 11);
		break;
	case 0x0406:
		btemu_status(hook, op);
		b[1] = p[0];
		b[2] = p[1];
		b[3] = 0x16;
		btemu_event(hook, 0x05, b, 4);
		break;
	case 0x0411:
		btemu_status(hook, op);
		memcpy(b, btemu_peer, 6);
		btemu_event(hook, 0x17, b, 6);
		break;
	case 0x040c:
		btemu_complete(hook, op, btemu_peer, 6);
		memcpy(b, btemu_peer, 6);
		btemu_event(hook, 0x31, b, 6);
		break;
	case 0x040b:
		btemu_complete(hook, op, btemu_peer, 6);
		b[0] = 0;
		b[1] = 0x2a;
		btemu_event(hook, 0x06, b, 3);
		break;
	case 0x042b:
		btemu_complete(hook, op, btemu_peer, 6);
		memcpy(b, btemu_peer, 6);
		b[6] = 0x40;
		b[7] = 0xe2;
		b[8] = 0x01;
		btemu_event(hook, 0x33, b, 10);
		break;
	case 0x042c:
		btemu_complete(hook, op, btemu_peer, 6);
		memcpy(b, btemu_peer, 6);
		memset(b + 6, 0x5a, 16);
		b[22] = 4;
		btemu_event(hook, 0x18, b, 23);
		b[0] = 0;
		b[1] = 0x2a;
		btemu_event(hook, 0x06, b, 3);
		break;
	case 0x042d:
		btemu_complete(hook, op, btemu_peer, 6);
		b[0] = 0x05;
		b[1] = 0x2a;
		btemu_event(hook, 0x06, b, 3);
		break;
	case 0x0419:
		btemu_status(hook, op);
		memcpy(b + 1, btemu_peer, 6);
		strlcpy((char *)b + 7, "SixHeads", 248);
		btemu_event(hook, 0x07, b, 255);
		break;
	case 0x1009:
		memcpy(b, btemu_local, 6);
		btemu_complete(hook, op, b, 6);
		break;
	case 0x1001:
		b[0] = 9;
		b[3] = 9;
		btemu_complete(hook, op, b, 8);
		break;
	case 0x1002:
		btemu_complete(hook, op, b, 64);
		break;
	case 0x1003:
		memset(b, 0xff, 8);
		btemu_complete(hook, op, b, 8);
		break;
	case 0x1005:
		b[0] = 0xfd;
		b[1] = 0x03;
		b[2] = 64;
		b[3] = 8;
		b[5] = 8;
		btemu_complete(hook, op, b, 7);
		break;
	default:
		btemu_complete(hook, op, b, 0);
		break;
	}
}

static int
btemu_rcvdata(hook_p hook, item_p item)
{
	struct mbuf *m;
	uint8_t *d;
	int plen;

	NGI_GET_M(item, m);
	NG_FREE_ITEM(item);
	if (m->m_pkthdr.len >= 4)
		m = m_pullup(m, min(m->m_pkthdr.len, MHLEN));
	if (m == NULL)
		return (ENOBUFS);
	d = mtod(m, uint8_t *);
	if (m->m_len >= 4 && d[0] == PKT_CMD) {
		plen = min(d[3], m->m_len - 4);
		btemu_command(hook, d[1] | d[2] << 8, d + 4, plen);
	}
	m_freem(m);
	return (0);
}
