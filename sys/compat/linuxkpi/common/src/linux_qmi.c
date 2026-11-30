/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#include <sys/param.h>
#include <sys/endian.h>
#include <sys/malloc.h>
#include <sys/systm.h>

#include <linux/jiffies.h>
#include <linux/mhi.h>
#include <linux/soc/qcom/qmi.h>

#define QMI_HEADER_LEN	7
#define QMI_TLV_LEN	3
#define QMI_MAX_DEPTH	8

const struct qmi_elem_info qmi_response_type_v01_ei[] = {
	{
		.data_type = QMI_UNSIGNED_2_BYTE,
		.elem_len = 1,
		.elem_size = sizeof(uint16_t),
		.offset = offsetof(struct qmi_response_type_v01, result),
	},
	{
		.data_type = QMI_UNSIGNED_2_BYTE,
		.elem_len = 1,
		.elem_size = sizeof(uint16_t),
		.offset = offsetof(struct qmi_response_type_v01, error),
	},
	{ .data_type = QMI_EOTI },
};

struct lkpi_qmi_cursor {
	const uint8_t *input;
	uint8_t *output;
	size_t left;
};

static void
lkpi_qmi_advance(struct lkpi_qmi_cursor *wire, size_t size)
{
	if (wire->output != NULL)
		wire->output += size;
	else
		wire->input += size;
	wire->left -= size;
}

static int
lkpi_qmi_scalar(struct lkpi_qmi_cursor *wire, uint8_t *field, size_t size)
{
	uint8_t bytes[8];
	size_t i;

	if (size > sizeof(bytes) || size > wire->left)
		return (-EMSGSIZE);
	for (i = 0; i < size; i++) {
#if BYTE_ORDER == LITTLE_ENDIAN
		size_t pos = i;
#else
		size_t pos = size - i - 1;
#endif
		if (wire->output != NULL)
			bytes[i] = field[pos];
		else
			field[pos] = wire->input[i];
	}
	if (wire->output != NULL)
		memcpy(wire->output, bytes, size);
	lkpi_qmi_advance(wire, size);
	return (0);
}

static int
lkpi_qmi_count(struct lkpi_qmi_cursor *wire, uint32_t *count, size_t width)
{
	uint16_t value;

	if (width != 1 && width != 2)
		return (-EINVAL);
	if (width > wire->left)
		return (-EMSGSIZE);
	if (wire->output != NULL) {
		if (*count > (width == 1 ? UINT8_MAX : UINT16_MAX))
			return (-ERANGE);
		wire->output[0] = *count;
		if (width == 2)
			wire->output[1] = *count >> 8;
	} else {
		value = wire->input[0];
		if (width == 2)
			value = le16dec(wire->input);
		*count = value;
	}
	lkpi_qmi_advance(wire, width);
	return (0);
}

static int
lkpi_qmi_string(struct lkpi_qmi_cursor *wire, uint8_t *field, size_t capacity,
    bool nested)
{
	uint32_t count;
	int error;

	if (capacity == 0 || capacity > UINT16_MAX)
		return (-EINVAL);
	if (wire->output != NULL)
		count = strnlen((const char *)field, capacity);
	else
		count = nested ? 0 : wire->left;
	if (nested) {
		error = lkpi_qmi_count(wire, &count, capacity <= UINT8_MAX ? 1 : 2);
		if (error != 0)
			return (error);
	}
	if (count >= capacity || count > wire->left)
		return (-EMSGSIZE);
	if (wire->output != NULL)
		memcpy(wire->output, field, count);
	else {
		memcpy(field, wire->input, count);
		field[count] = '\0';
	}
	lkpi_qmi_advance(wire, count);
	return (0);
}

static int
lkpi_qmi_fields(struct lkpi_qmi_cursor *wire, const struct qmi_elem_info *first,
    const struct qmi_elem_info *last, uint8_t *object, size_t size, unsigned depth)
{
	const struct qmi_elem_info *e, *member;
	uint8_t *field;
	uint32_t count, variable = 0;
	size_t i, stride;
	int error;
	bool has_count = false;

	if (depth >= QMI_MAX_DEPTH)
		return (-EINVAL);
	for (e = first; e != last && e->data_type != QMI_EOTI; e++) {
		if (e->offset > size)
			return (-EINVAL);
		field = object + e->offset;
		if (e->data_type == QMI_DATA_LEN) {
			if (has_count || sizeof(variable) > size - e->offset)
				return (-EINVAL);
			if (wire->output != NULL)
				memcpy(&variable, field, sizeof(variable));
			error = lkpi_qmi_count(wire, &variable, e->elem_size);
			if (error != 0)
				return (error);
			if (wire->output == NULL)
				memcpy(field, &variable, sizeof(variable));
			has_count = true;
			continue;
		}
		if (e->data_type == QMI_STRING) {
			if (has_count || e->elem_len > size - e->offset)
				return (-EINVAL);
			error = lkpi_qmi_string(wire, field, e->elem_len, depth != 0);
			if (error != 0)
				return (error);
			continue;
		}

		if (e->array_type == VAR_LEN_ARRAY) {
			if (!has_count || variable > e->elem_len)
				return (-EPROTO);
			count = variable;
		} else {
			if (has_count || (e->array_type != NO_ARRAY &&
			    e->array_type != STATIC_ARRAY))
				return (-EINVAL);
			count = e->array_type == NO_ARRAY ? 1 : e->elem_len;
		}
		has_count = false;
		stride = e->elem_size;
		if (stride == 0 || count > (size - e->offset) / stride)
			return (-EINVAL);
		switch (e->data_type) {
		case QMI_UNSIGNED_1_BYTE:
			if (stride != 1)
				return (-EINVAL);
			break;
		case QMI_UNSIGNED_2_BYTE:
			if (stride != 2)
				return (-EINVAL);
			break;
		case QMI_UNSIGNED_4_BYTE:
		case QMI_SIGNED_4_BYTE_ENUM:
			if (stride != 4)
				return (-EINVAL);
			break;
		case QMI_UNSIGNED_8_BYTE:
			if (stride != 8)
				return (-EINVAL);
			break;
		case QMI_STRUCT:
			if (e->ei_array == NULL)
				return (-EINVAL);
			break;
		default:
			return (-EINVAL);
		}
		for (i = 0; i < count; i++, field += stride) {
			member = e->ei_array;
			error = e->data_type == QMI_STRUCT ?
			    lkpi_qmi_fields(wire, member, NULL, field, stride, depth + 1) :
			    lkpi_qmi_scalar(wire, field, stride);
			if (error != 0)
				return (error);
		}
	}
	return (has_count ? -EINVAL : 0);
}

static const struct qmi_elem_info *
lkpi_qmi_group_end(const struct qmi_elem_info *e)
{
	const struct qmi_elem_info *next;

	for (next = e + 1; next->data_type != QMI_EOTI &&
	    next->tlv_type == e->tlv_type; next++)
		continue;
	return (next);
}

static bool
lkpi_qmi_type_valid(uint8_t type)
{
	return (type == QMI_REQUEST || type == QMI_RESPONSE ||
	    type == QMI_INDICATION);
}

int
linuxkpi_qmi_encode(void *frame, size_t capacity, size_t *encoded, uint8_t type,
    uint16_t transaction, uint16_t id, const struct qmi_elem_info *ei,
    const void *object, size_t size)
{
	const struct qmi_elem_info *e, *end, *first;
	struct lkpi_qmi_cursor wire;
	uint8_t *p = frame, *tlv, *source = __DECONST(uint8_t *, object);
	size_t length;
	int error;

	if (p == NULL || encoded == NULL || ei == NULL || !lkpi_qmi_type_valid(type) ||
	    (source == NULL && ei->data_type != QMI_EOTI))
		return (-EINVAL);
	*encoded = 0;
	if (capacity < QMI_HEADER_LEN)
		return (-EMSGSIZE);
	wire = (struct lkpi_qmi_cursor) {
		.output = p + QMI_HEADER_LEN,
		.left = MIN(capacity - QMI_HEADER_LEN, UINT16_MAX),
	};
	for (e = ei; e->data_type != QMI_EOTI; e = end) {
		end = lkpi_qmi_group_end(e);
		first = e;
		if (e->data_type == QMI_OPT_FLAG) {
			if (e->offset >= size || e + 1 == end)
				return (-EINVAL);
			if (!source[e->offset])
				continue;
			first++;
		}
		if (wire.left < QMI_TLV_LEN)
			return (-EMSGSIZE);
		tlv = wire.output;
		lkpi_qmi_advance(&wire, QMI_TLV_LEN);
		error = lkpi_qmi_fields(&wire, first, end, source, size, 0);
		if (error != 0)
			return (error);
		tlv[0] = e->tlv_type;
		le16enc(tlv + 1, wire.output - tlv - QMI_TLV_LEN);
	}
	length = wire.output - p - QMI_HEADER_LEN;
	p[0] = type;
	le16enc(p + 1, transaction);
	le16enc(p + 3, id);
	le16enc(p + 5, length);
	*encoded = length + QMI_HEADER_LEN;
	return (0);
}

int
linuxkpi_qmi_parse(const void *frame, size_t size, struct lkpi_qmi_message *msg)
{
	const uint8_t *p = frame;

	if (p == NULL || msg == NULL || size < QMI_HEADER_LEN)
		return (-EINVAL);
	if (!lkpi_qmi_type_valid(p[0]) || le16dec(p + 5) != size - QMI_HEADER_LEN)
		return (-EPROTO);
	*msg = (struct lkpi_qmi_message) {
		.type = p[0],
		.transaction = le16dec(p + 1),
		.id = le16dec(p + 3),
		.payload = p + QMI_HEADER_LEN,
		.length = size - QMI_HEADER_LEN,
	};
	return (0);
}

int
linuxkpi_qmi_decode(const struct lkpi_qmi_message *msg,
    const struct qmi_elem_info *ei, void *object, size_t size)
{
	const struct qmi_elem_info *e, *end;
	struct lkpi_qmi_cursor wire;
	uint8_t seen[32] = { 0 }, *target = object, type;
	const uint8_t *p;
	size_t left, length;
	int error;

	if (msg == NULL || ei == NULL ||
	    (target == NULL && (size != 0 || ei->data_type != QMI_EOTI)) ||
	    msg->length > UINT16_MAX || (msg->payload == NULL && msg->length != 0))
		return (-EINVAL);
	if (size != 0)
		memset(target, 0, size);
	p = msg->payload;
	left = msg->length;
	while (left != 0) {
		if (left < QMI_TLV_LEN)
			return (-EPROTO);
		type = p[0];
		length = le16dec(p + 1);
		if (length > left - QMI_TLV_LEN || isset(seen, type))
			return (-EPROTO);
		setbit(seen, type);
		p += QMI_TLV_LEN;
		left -= QMI_TLV_LEN;
		for (e = ei; e->data_type != QMI_EOTI && e->tlv_type != type; e++)
			continue;
		if (e->data_type == QMI_EOTI) {
			if (type < 0x10)
				return (-EPROTO);
		} else {
			end = lkpi_qmi_group_end(e);
			if (e->data_type == QMI_OPT_FLAG) {
				if (e->offset >= size || e + 1 == end)
					return (-EINVAL);
				target[e->offset] = 1;
				e++;
			}
			wire = (struct lkpi_qmi_cursor) { .input = p, .left = length };
			error = lkpi_qmi_fields(&wire, e, end, target, size, 0);
			if (error != 0 || wire.left != 0)
				return (error != 0 ? error : -EPROTO);
		}
		p += length;
		left -= length;
	}
	for (e = ei; e->data_type != QMI_EOTI; e = lkpi_qmi_group_end(e))
		if (e->tlv_type < 0x10 && e->data_type != QMI_OPT_FLAG &&
		    isclr(seen, e->tlv_type))
			return (-EPROTO);
	return (0);
}

static MALLOC_DEFINE(M_LKPIQMI, "lkpiqmi", "LinuxKPI QMI");

#define QMI_LOCAL_NODE	1
#define QMI_LOCAL_PORT	0x4000
#define QMI_POLL_BUDGET	32
#define QMI_POLL_MS	10
#define QMI_IRQ_POLL_MS	100
#define QMI_FRAME_EXTRA	64

static void
lkpi_qmi_fail_transactions(struct qmi_handle *handle, int error)
{
	struct qmi_txn *txn;

	for (txn = handle->transactions; txn != NULL; txn = txn->next) {
		if (!txn->pending)
			continue;
		txn->pending = false;
		txn->status = error;
		complete(&txn->done);
	}
}

static void
lkpi_qmi_control(struct qmi_handle *handle, const struct lkpi_qrtr_packet *pkt)
{
	struct lkpi_qrtr_service advertised;
	struct qmi_service server;
	bool announce = false, withdraw = false;
	int error;

	if (pkt->destination_node != QMI_LOCAL_NODE &&
	    pkt->destination_node != QRTR_NODE_BCAST)
		return;
	if (pkt->type != QRTR_TYPE_BYE) {
		error = linuxkpi_qrtr_service(pkt, &advertised);
		if (error != 0 || advertised.service != handle->service ||
		    advertised.instance != handle->instance)
			return;
	}

	mutex_lock(&handle->lock);
	if (handle->mhi == NULL) {
		mutex_unlock(&handle->lock);
		return;
	}
	if (pkt->type == QRTR_TYPE_NEW_SERVER && !handle->connected) {
		handle->server.node = advertised.node;
		handle->server.port = advertised.port;
		handle->connected = true;
		announce = true;
	} else if (handle->connected && ((pkt->type == QRTR_TYPE_BYE &&
	    pkt->source_node == handle->server.node) ||
	    (pkt->type == QRTR_TYPE_DEL_SERVER &&
	    advertised.node == handle->server.node &&
	    advertised.port == handle->server.port))) {
		handle->connected = false;
		lkpi_qmi_fail_transactions(handle, -ENXIO);
		withdraw = true;
	}
	server = handle->server;
	mutex_unlock(&handle->lock);

	if (announce && handle->ops.new_server != NULL &&
	    handle->ops.new_server(handle, &server) != 0) {
		mutex_lock(&handle->lock);
		handle->connected = false;
		lkpi_qmi_fail_transactions(handle, -ENXIO);
		mutex_unlock(&handle->lock);
	}
	if (withdraw && handle->ops.del_server != NULL)
		handle->ops.del_server(handle, &server);
}

static void
lkpi_qmi_response(struct qmi_handle *handle, const struct lkpi_qmi_message *msg)
{
	struct qmi_txn *txn;

	for (txn = handle->transactions; txn != NULL; txn = txn->next) {
		if (!txn->pending || txn->sequence != msg->transaction ||
		    txn->message != msg->id)
			continue;
		txn->status = linuxkpi_qmi_decode(msg, txn->response,
		    txn->object, txn->size);
		txn->pending = false;
		complete(&txn->done);
		break;
	}
}

static void
lkpi_qmi_data(struct qmi_handle *handle, const struct lkpi_qrtr_packet *pkt)
{
	const struct qmi_msg_handler *handler;
	struct lkpi_qmi_message msg;
	struct sockaddr_qrtr address = { 0 };
	void *decoded;
	int error;

	mutex_lock(&handle->lock);
	if (!handle->connected || pkt->source_node != handle->server.node ||
	    pkt->source_port != handle->server.port ||
	    pkt->destination_node != QMI_LOCAL_NODE ||
	    pkt->destination_port != QMI_LOCAL_PORT) {
		mutex_unlock(&handle->lock);
		return;
	}
	if (pkt->confirm) {
		error = linuxkpi_qrtr_mhi_resume(handle->mhi, pkt);
		if (error == -ENOBUFS) {
			handle->resume = *pkt;
			handle->resume.payload = NULL;
			handle->resume_pending = true;
		}
	}
	error = linuxkpi_qmi_parse(pkt->payload, pkt->length, &msg);
	if (error == 0 && msg.length <= handle->max_payload &&
	    msg.type == QMI_RESPONSE)
		lkpi_qmi_response(handle, &msg);
	mutex_unlock(&handle->lock);

	if (error != 0 || msg.length > handle->max_payload ||
	    msg.type != QMI_INDICATION)
		return;
	for (handler = handle->handler; handler != NULL && handler->fn != NULL;
	    handler++) {
		if (handler->type != msg.type || handler->msg_id != msg.id)
			continue;
		decoded = malloc(MAX(handler->decoded_size, 1), M_LKPIQMI, M_WAITOK);
		error = linuxkpi_qmi_decode(&msg, handler->ei, decoded,
		    handler->decoded_size);
		if (error == 0) {
			address.sq_node = pkt->source_node;
			address.sq_port = pkt->source_port;
			handler->fn(handle, &address, NULL, decoded);
		}
		free(decoded, M_LKPIQMI);
		break;
	}
}

static void
lkpi_qmi_poll(struct work_struct *work)
{
	struct qmi_handle *handle = container_of(work, struct qmi_handle, poll.work);
	struct lkpi_qrtr_packet pkt;
	unsigned i;
	size_t received;
	int error;

	for (i = 0; i < QMI_POLL_BUDGET; i++) {
		mutex_lock(&handle->lock);
		if (handle->mhi == NULL)
			goto out;
		if (handle->resume_pending) {
			error = linuxkpi_qrtr_mhi_resume(handle->mhi, &handle->resume);
			if (error == 0)
				handle->resume_pending = false;
		} else {
			error = 0;
		}
		if (error == 0)
			error = linuxkpi_qrtr_mhi_recv(handle->mhi, handle->frame,
			    handle->capacity, &pkt, &received);
		mutex_unlock(&handle->lock);
		if (error == -EOVERFLOW || error == -EPROTONOSUPPORT)
			continue;
		if (error != 0)
			break;
		if (pkt.type == QRTR_TYPE_DATA)
			lkpi_qmi_data(handle, &pkt);
		else
			lkpi_qmi_control(handle, &pkt);
	}
	mutex_lock(&handle->lock);
	if (handle->mhi != NULL) {
		if (i < QMI_POLL_BUDGET && error != -EAGAIN && error != -ENOBUFS &&
		    error != -EPROTO) {
			handle->connected = false;
			handle->mhi = NULL;
			lkpi_qmi_fail_transactions(handle, error);
		} else {
			queue_delayed_work(system_wq, &handle->poll,
			    i == QMI_POLL_BUDGET ? 0 :
			    msecs_to_jiffies(handle->irq_mhi != NULL &&
			    error == -EAGAIN ? QMI_IRQ_POLL_MS : QMI_POLL_MS));
		}
	}
out:
	mutex_unlock(&handle->lock);
}

int
qmi_handle_init(struct qmi_handle *handle, size_t maximum,
    const struct qmi_ops *ops, const struct qmi_msg_handler *handler)
{
	if (maximum == 0 || maximum > UINT16_MAX - QMI_FRAME_EXTRA)
		return (-EINVAL);
	memset(handle, 0, sizeof(*handle));
	handle->handler = handler;
	if (ops != NULL)
		handle->ops = *ops;
	handle->max_payload = maximum;
	handle->capacity = maximum + QMI_FRAME_EXTRA;
	handle->frame = malloc(handle->capacity, M_LKPIQMI, M_WAITOK);
	mutex_init(&handle->lock);
	INIT_DELAYED_WORK(&handle->poll, lkpi_qmi_poll);
	return (0);
}

int
qmi_add_lookup(struct qmi_handle *handle, uint32_t service, uint32_t version,
    uint32_t instance)
{
	if (service == 0 || version > UINT8_MAX || instance > UINT32_MAX >> 8)
		return (-EINVAL);
	handle->service = service;
	handle->instance = instance << 8 | version;
	return (0);
}

static void
lkpi_qmi_irq_notify(void *arg)
{
	struct qmi_handle *handle = arg;

	mod_delayed_work(system_wq, &handle->poll, 0);
}

int
linuxkpi_qmi_start(struct qmi_handle *handle, struct mhi_controller *ctrl)
{
	int error;

	mutex_lock(&handle->lock);
	if (handle->mhi != NULL || handle->irq_mhi != NULL || handle->service == 0) {
		error = -EINVAL;
		goto out;
	}
	error = linuxkpi_qrtr_mhi_hello(ctrl, QMI_LOCAL_NODE, QRTR_NODE_BCAST);
	if (error == 0) {
		handle->mhi = ctrl;
		if (linuxkpi_mhi_start_ipcr_irq(ctrl, lkpi_qmi_irq_notify,
		    handle) == 0)
			handle->irq_mhi = ctrl;
		queue_delayed_work(system_wq, &handle->poll, 0);
	}
out:
	mutex_unlock(&handle->lock);
	return (error);
}

void
linuxkpi_qmi_stop(struct qmi_handle *handle)
{
	struct mhi_controller *irq_mhi;

	mutex_lock(&handle->lock);
	handle->mhi = NULL;
	irq_mhi = handle->irq_mhi;
	handle->irq_mhi = NULL;
	handle->connected = false;
	handle->resume_pending = false;
	lkpi_qmi_fail_transactions(handle, -ENXIO);
	mutex_unlock(&handle->lock);
	if (irq_mhi != NULL)
		linuxkpi_mhi_stop_ipcr_irq(irq_mhi);
	cancel_delayed_work_sync(&handle->poll);
}

void
qmi_handle_release(struct qmi_handle *handle)
{
	linuxkpi_qmi_stop(handle);
	KASSERT(handle->transactions == NULL, ("QMI transactions still active"));
	free(handle->frame, M_LKPIQMI);
	mutex_destroy(&handle->lock);
}

int
linuxkpi_qmi_txn_init(struct qmi_handle *handle, struct qmi_txn *txn,
    const struct qmi_elem_info *response, void *object, size_t size)
{
	if (response == NULL || object == NULL)
		return (-EINVAL);
	memset(txn, 0, sizeof(*txn));
	txn->handle = handle;
	txn->response = response;
	txn->object = object;
	txn->size = size;
	init_completion(&txn->done);
	return (0);
}

static uint16_t
lkpi_qmi_sequence(struct qmi_handle *handle)
{
	struct qmi_txn *txn;
	unsigned i;

	for (i = 0; i < UINT16_MAX; i++) {
		if (++handle->sequence == 0)
			++handle->sequence;
		for (txn = handle->transactions; txn != NULL; txn = txn->next)
			if (txn->sequence == handle->sequence)
				break;
		if (txn == NULL)
			return (handle->sequence);
	}
	return (0);
}

int
linuxkpi_qmi_send_request(struct qmi_handle *handle,
    const struct sockaddr_qrtr *address, struct qmi_txn *txn, uint32_t id,
    size_t maximum, const struct qmi_elem_info *ei, const void *object, size_t size)
{
	struct lkpi_qrtr_packet pkt = {
		.type = QRTR_TYPE_DATA,
		.source_node = QMI_LOCAL_NODE,
		.source_port = QMI_LOCAL_PORT,
	};
	uint8_t *payload;
	int error;

	if (txn->handle != handle || txn->sequence != 0 ||
	    id > UINT16_MAX || maximum > UINT16_MAX - QMI_HEADER_LEN)
		return (-EINVAL);
	payload = malloc(maximum + QMI_HEADER_LEN, M_LKPIQMI, M_WAITOK);
	mutex_lock(&handle->lock);
	error = -ENXIO;
	if (!handle->connected || (address != NULL &&
	    (address->sq_node != handle->server.node ||
	    address->sq_port != handle->server.port)))
		goto out;
	txn->sequence = lkpi_qmi_sequence(handle);
	if (txn->sequence == 0) {
		error = -ENOBUFS;
		goto out;
	}
	pkt.destination_node = handle->server.node;
	pkt.destination_port = handle->server.port;
	pkt.payload = payload;
	error = linuxkpi_qmi_encode(payload, maximum + QMI_HEADER_LEN,
	    &pkt.length, QMI_REQUEST, txn->sequence, id, ei, object, size);
	if (error == 0)
		error = linuxkpi_qrtr_mhi_send(handle->mhi, &pkt);
	if (error == 0) {
		txn->message = id;
		txn->pending = true;
		txn->next = handle->transactions;
		handle->transactions = txn;
	}
out:
	mutex_unlock(&handle->lock);
	free(payload, M_LKPIQMI);
	return (error);
}

void
qmi_txn_cancel(struct qmi_txn *txn)
{
	struct qmi_handle *handle = txn->handle;
	struct qmi_txn **link;

	mutex_lock(&handle->lock);
	for (link = &handle->transactions; *link != NULL; link = &(*link)->next)
		if (*link == txn) {
			*link = txn->next;
			break;
		}
	txn->pending = false;
	mutex_unlock(&handle->lock);
}

int
qmi_txn_wait(struct qmi_txn *txn, uint64_t timeout)
{
	int error;

	error = wait_for_completion_timeout(&txn->done, timeout) == 0 ?
	    -ETIMEDOUT : txn->status;
	qmi_txn_cancel(txn);
	return (error);
}
