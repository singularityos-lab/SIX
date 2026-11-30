/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>
#include <sys/endian.h>
#include <sys/malloc.h>
#include <sys/systm.h>

#include <linux/mhi.h>
#include <linux/qrtr.h>

static MALLOC_DEFINE(M_LKPIQRTR, "lkpiqrtr", "LinuxKPI QRTR");

#define	QRTR_WIRE_V1		1
#define	QRTR_WIRE_V3		3
#define	QRTR_V1_HEADER_LEN	32
#define	QRTR_V3_HEADER_LEN	16
#define	QRTR_CONTROL_LEN	20
#define	QRTR_ALIGN		4
#define	QRTR_CONFIRM_RX		1

static bool
lkpi_qrtr_valid_type(uint32_t type, uint32_t port)
{
	return (type >= QRTR_TYPE_DATA && type <= QRTR_TYPE_DEL_LOOKUP &&
	    (port == QRTR_PORT_CTRL || type == QRTR_TYPE_DATA ||
	    type == QRTR_TYPE_RESUME_TX));
}

int
linuxkpi_qrtr_decode(const void *frame, size_t size, struct lkpi_qrtr_packet *pkt)
{
	const uint8_t *p = frame;
	struct lkpi_qrtr_packet decoded = { 0 };
	size_t hdrlen;

	if (p == NULL || pkt == NULL || size == 0 || size > UINT16_MAX)
		return (-EINVAL);
	switch (p[0]) {
	case QRTR_WIRE_V1:
		hdrlen = QRTR_V1_HEADER_LEN;
		if (size < hdrlen || le32dec(p) != QRTR_WIRE_V1)
			return (-EPROTO);
		decoded.type = le32dec(p + 4);
		decoded.source_node = le32dec(p + 8);
		decoded.source_port = le32dec(p + 12);
		decoded.confirm = le32dec(p + 16) != 0;
		decoded.length = le32dec(p + 20);
		decoded.destination_node = le32dec(p + 24);
		decoded.destination_port = le32dec(p + 28);
		break;
	case QRTR_WIRE_V3:
		if (size < QRTR_V3_HEADER_LEN)
			return (-EPROTO);
		hdrlen = QRTR_V3_HEADER_LEN + p[3];
		decoded.type = p[1];
		decoded.confirm = (p[2] & QRTR_CONFIRM_RX) != 0;
		decoded.length = le32dec(p + 4);
		decoded.source_node = le16dec(p + 8);
		decoded.source_port = le16dec(p + 10);
		decoded.destination_node = le16dec(p + 12);
		decoded.destination_port = le16dec(p + 14);
		if (decoded.source_port == (uint16_t)QRTR_PORT_CTRL)
			decoded.source_port = QRTR_PORT_CTRL;
		if (decoded.destination_port == (uint16_t)QRTR_PORT_CTRL)
			decoded.destination_port = QRTR_PORT_CTRL;
		break;
	default:
		return (-EPROTONOSUPPORT);
	}
	if (decoded.destination_port == UINT16_MAX)
		decoded.destination_port = QRTR_PORT_CTRL;
	if (hdrlen > size || decoded.length == 0 ||
	    decoded.length > size - hdrlen ||
	    roundup2(decoded.length, QRTR_ALIGN) != size - hdrlen ||
	    !lkpi_qrtr_valid_type(decoded.type, decoded.destination_port))
		return (-EPROTO);
	if ((decoded.type == QRTR_TYPE_NEW_SERVER ||
	    decoded.type == QRTR_TYPE_DEL_SERVER ||
	    decoded.type == QRTR_TYPE_RESUME_TX) &&
	    decoded.length < QRTR_CONTROL_LEN)
		return (-EPROTO);

	decoded.payload = p + hdrlen;
	*pkt = decoded;
	return (0);
}

int
linuxkpi_qrtr_mhi_recv(struct mhi_controller *ctrl, void *frame, size_t size,
    struct lkpi_qrtr_packet *pkt, size_t *received)
{
	int error;

	if (pkt == NULL)
		return (-EINVAL);
	error = linuxkpi_mhi_recv_ipcr(ctrl, frame, size, received);
	if (error != 0)
		return (error);
	return (linuxkpi_qrtr_decode(frame, *received, pkt));
}

int
linuxkpi_qrtr_mhi_send(struct mhi_controller *ctrl,
    const struct lkpi_qrtr_packet *pkt)
{
	uint8_t control[QRTR_V1_HEADER_LEN + QRTR_CONTROL_LEN];
	uint8_t *frame;
	size_t size;
	int error;

	if (pkt == NULL || pkt->payload == NULL || pkt->length == 0 ||
	    !lkpi_qrtr_valid_type(pkt->type, pkt->destination_port))
		return (-EINVAL);
	if (pkt->length > UINT16_MAX - QRTR_V1_HEADER_LEN)
		return (-EMSGSIZE);
	size = QRTR_V1_HEADER_LEN + roundup2(pkt->length, QRTR_ALIGN);
	if (size > UINT16_MAX)
		return (-EMSGSIZE);
	frame = control;
	if (size > sizeof(control))
		frame = malloc(size, M_LKPIQRTR, M_WAITOK);
	le32enc(frame, QRTR_WIRE_V1);
	le32enc(frame + 4, pkt->type);
	le32enc(frame + 8, pkt->source_node);
	le32enc(frame + 12, pkt->source_port);
	le32enc(frame + 16, pkt->confirm);
	le32enc(frame + 20, pkt->length);
	le32enc(frame + 24, pkt->destination_node);
	le32enc(frame + 28, pkt->destination_port);
	memcpy(frame + QRTR_V1_HEADER_LEN, pkt->payload, pkt->length);
	memset(frame + QRTR_V1_HEADER_LEN + pkt->length, 0,
	    size - QRTR_V1_HEADER_LEN - pkt->length);
	error = linuxkpi_mhi_send_ipcr(ctrl, frame, size);
	if (frame != control)
		free(frame, M_LKPIQRTR);
	return (error);
}

int
linuxkpi_qrtr_mhi_hello(struct mhi_controller *ctrl, uint32_t local,
    uint32_t remote)
{
	uint8_t body[QRTR_CONTROL_LEN] = { 0 };
	struct lkpi_qrtr_packet pkt = {
		.type = QRTR_TYPE_HELLO,
		.source_node = local,
		.source_port = QRTR_PORT_CTRL,
		.destination_node = remote,
		.destination_port = QRTR_PORT_CTRL,
		.payload = body,
		.length = sizeof(body),
	};

	le32enc(body, QRTR_TYPE_HELLO);
	return (linuxkpi_qrtr_mhi_send(ctrl, &pkt));
}

int
linuxkpi_qrtr_mhi_resume(struct mhi_controller *ctrl,
    const struct lkpi_qrtr_packet *received)
{
	uint8_t body[QRTR_CONTROL_LEN] = { 0 };
	struct lkpi_qrtr_packet pkt = {
		.type = QRTR_TYPE_RESUME_TX,
		.payload = body,
		.length = sizeof(body),
	};

	if (received == NULL || received->type != QRTR_TYPE_DATA ||
	    !received->confirm)
		return (-EINVAL);
	pkt.source_node = received->destination_node;
	pkt.source_port = received->destination_port;
	pkt.destination_node = received->source_node;
	pkt.destination_port = received->source_port;
	le32enc(body, QRTR_TYPE_RESUME_TX);
	le32enc(body + 4, pkt.source_node);
	le32enc(body + 8, pkt.source_port);
	return (linuxkpi_qrtr_mhi_send(ctrl, &pkt));
}

int
linuxkpi_qrtr_service(const struct lkpi_qrtr_packet *pkt,
    struct lkpi_qrtr_service *service)
{
	const uint8_t *p;
	struct lkpi_qrtr_service decoded;

	if (pkt == NULL || service == NULL || pkt->payload == NULL ||
	    pkt->length < QRTR_CONTROL_LEN || pkt->destination_port != QRTR_PORT_CTRL ||
	    (pkt->type != QRTR_TYPE_NEW_SERVER && pkt->type != QRTR_TYPE_DEL_SERVER))
		return (-EINVAL);
	p = pkt->payload;
	if (le32dec(p) != pkt->type)
		return (-EPROTO);
	decoded.service = le32dec(p + 4);
	decoded.instance = le32dec(p + 8);
	decoded.node = le32dec(p + 12);
	decoded.port = le32dec(p + 16);
	if (decoded.service == 0 || decoded.node == QRTR_NODE_BCAST ||
	    decoded.port == 0 || decoded.port >= QRTR_PORT_CTRL)
		return (-EPROTO);
	*service = decoded;
	return (0);
}
