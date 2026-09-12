/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <sys/param.h>
#include <sys/condvar.h>
#include <sys/errno.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/refcount.h>
#include <sys/systm.h>
#include <sys/taskqueue.h>

#include <security/mac_six/six_domain.h>
#include <six/six_channel.h>
#include <six/six_wait.h>

static MALLOC_DEFINE(M_SIX_CHANNEL, "six_channel", "SIX channel queues");

struct six_channel_packet {
	TAILQ_ENTRY(six_channel_packet) scp_link;
	struct six_channel_message scp_message;
	struct six_domain_charge *scp_memory;
	struct six_domain_charge *scp_ipc;
	struct six_channel *scp_channel;
	struct six_channel *scp_target;
	struct six_domain_effect scp_effects[2];
	void (*scp_dispose)(void *);
};

TAILQ_HEAD(six_channel_packets, six_channel_packet);

struct six_channel_disposal {
	LIST_ENTRY(six_channel_disposal) scd_link;
	struct thread *scd_thread;
	struct six_channel_packets scd_packets;
};

struct six_channel {
	LIST_ENTRY(six_channel) sc_link;
	u_int sc_refs;
	uint64_t sc_roots;
	struct mtx sc_lock;
	struct cv sc_drain;
	struct six_domain *sc_domain;
	struct six_domain *sc_sender;
	struct six_domain_charge *sc_memory;
	uint64_t sc_generation;
	uint64_t sc_epoch;
	uint64_t sc_sender_generation;
	uint64_t sc_sender_epoch;
	struct six_channel_packets sc_packets;
	struct six_channel_packet *sc_receiving;
	size_t sc_bytes;
	size_t sc_byte_limit;
	u_int sc_count;
	u_int sc_count_limit;
	bool sc_closed;
	bool sc_send_closed;
	bool sc_retired;
	bool sc_constructing;
	bool sc_marked;
	bool sc_collecting;
};

static struct mtx six_channels_lock;
MTX_SYSINIT(six_channels_lock, &six_channels_lock, "six channels", MTX_DEF);
static LIST_HEAD(, six_channel) six_channels = LIST_HEAD_INITIALIZER(six_channels);
static LIST_HEAD(, six_channel_disposal) six_channel_disposals =
    LIST_HEAD_INITIALIZER(six_channel_disposals);

static void six_channel_collect(void *, int);
static struct task six_channel_gc =
    TASK_INITIALIZER(0, six_channel_collect, NULL);

static void
six_channel_collect(void *arg __unused, int pending __unused)
{
	struct six_channel *channel, *target;
	struct six_channel_packet *packet;
	bool changed;

	mtx_lock(&six_channels_lock);
	LIST_FOREACH(channel, &six_channels, sc_link)
		channel->sc_marked = channel->sc_roots != 0 ||
		    channel->sc_constructing;
	do {
		changed = false;
		LIST_FOREACH(channel, &six_channels, sc_link) {
			if (!channel->sc_marked)
				continue;
			mtx_lock(&channel->sc_lock);
			TAILQ_FOREACH(packet, &channel->sc_packets, scp_link) {
				target = packet->scp_target;
				if (target != NULL && !target->sc_marked) {
					target->sc_marked = true;
					changed = true;
				}
			}
			packet = channel->sc_receiving;
			if (packet != NULL && packet->scp_target != NULL &&
			    !packet->scp_target->sc_marked) {
				packet->scp_target->sc_marked = true;
				changed = true;
			}
			mtx_unlock(&channel->sc_lock);
		}
	} while (changed);
	LIST_FOREACH(channel, &six_channels, sc_link)
		if (!channel->sc_marked)
			channel->sc_collecting = true;
	mtx_unlock(&six_channels_lock);

	for (;;) {
		mtx_lock(&six_channels_lock);
		LIST_FOREACH(channel, &six_channels, sc_link)
			if (channel->sc_collecting &&
			    refcount_acquire_if_not_zero(&channel->sc_refs)) {
				channel->sc_collecting = false;
				break;
			}
		mtx_unlock(&six_channels_lock);
		if (channel == NULL)
			break;
		six_channel_close(channel);
		six_channel_drop(channel);
	}
}

void
six_channel_root_hold(struct six_channel *channel)
{

	mtx_lock(&six_channels_lock);
	KASSERT(channel->sc_roots != UINT64_MAX,
	    ("SIX channel root count overflow"));
	channel->sc_roots++;
	mtx_unlock(&six_channels_lock);
}

void
six_channel_root_drop(struct six_channel *channel)
{
	bool collect;

	mtx_lock(&six_channels_lock);
	KASSERT(channel->sc_roots != 0, ("SIX channel root count underflow"));
	collect = --channel->sc_roots == 0;
	mtx_unlock(&six_channels_lock);
	if (collect)
		taskqueue_enqueue(taskqueue_thread, &six_channel_gc);
}

void
six_channel_publish(struct six_channel *channel)
{

	mtx_lock(&six_channels_lock);
	channel->sc_constructing = false;
	mtx_unlock(&six_channels_lock);
	taskqueue_enqueue(taskqueue_thread, &six_channel_gc);
}

static int
six_channel_enter(struct six_channel *channel, struct six_domain *subject,
    uint64_t generation, bool send, struct six_domain_effect effects[2])
{
	int error;

	if (subject == NULL || subject != (send ? channel->sc_sender :
	    channel->sc_domain) || generation != (send ?
	    channel->sc_sender_generation : channel->sc_generation))
		return (EAUTH);
	error = six_domain_effect_enter(channel->sc_sender,
	    channel->sc_sender_generation, channel->sc_sender_epoch, &effects[0]);
	if (error != 0)
		return (error);
	error = six_domain_effect_enter(channel->sc_domain,
	    channel->sc_generation, channel->sc_epoch, &effects[1]);
	if (error != 0)
		six_domain_effect_exit(&effects[0]);
	return (error);
}

static void
six_channel_exit(struct six_domain_effect effects[2])
{

	six_domain_effect_exit(&effects[1]);
	six_domain_effect_exit(&effects[0]);
}

int
six_channel_create(struct six_domain *domain, uint64_t generation,
    struct six_domain *sender, uint64_t sender_generation, u_int count,
    size_t bytes, struct six_channel **channelp)
{
	struct six_channel *channel;
	struct six_domain_charge *memory;
	struct six_domain_effect effect, sender_effect;
	uint64_t epoch, sender_epoch;
	int error;

	if (channelp == NULL)
		return (EINVAL);
	*channelp = NULL;
	if (domain == NULL || sender == NULL || count == 0 ||
	    count > SIX_CHANNEL_MAX_MESSAGES ||
	    bytes == 0 || bytes > SIX_CHANNEL_MAX_BYTES)
		return (EINVAL);
	epoch = six_domain_policy_epoch(domain);
	sender_epoch = six_domain_policy_epoch(sender);
	error = six_domain_effect_enter(sender, sender_generation, sender_epoch,
	    &sender_effect);
	if (error != 0)
		return (error);
	error = six_domain_effect_enter(domain, generation, epoch, &effect);
	if (error != 0) {
		six_domain_effect_exit(&sender_effect);
		return (error);
	}
	error = six_domain_charge_try_acquire(domain, SIX_DOMAIN_CHARGE_MEMORY,
	    sizeof(*channel), generation, &memory);
	if (error != 0)
		goto out;
	channel = malloc(sizeof(*channel), M_SIX_CHANNEL, M_NOWAIT | M_ZERO);
	if (channel == NULL) {
		six_domain_charge_release(memory);
		error = ENOMEM;
		goto out;
	}
	refcount_init(&channel->sc_refs, 1);
	mtx_init(&channel->sc_lock, "six channel", NULL, MTX_DEF);
	cv_init(&channel->sc_drain, "six receive");
	TAILQ_INIT(&channel->sc_packets);
	channel->sc_domain = domain;
	six_domain_hold(domain);
	channel->sc_sender = sender;
	six_domain_hold(sender);
	channel->sc_generation = generation;
	channel->sc_epoch = epoch;
	channel->sc_sender_generation = sender_generation;
	channel->sc_sender_epoch = sender_epoch;
	channel->sc_memory = memory;
	channel->sc_count_limit = count;
	channel->sc_byte_limit = bytes;
	channel->sc_constructing = true;
	mtx_lock(&six_channels_lock);
	LIST_INSERT_HEAD(&six_channels, channel, sc_link);
	mtx_unlock(&six_channels_lock);
	*channelp = channel;
out:
	six_domain_effect_exit(&effect);
	six_domain_effect_exit(&sender_effect);
	return (error);
}

void
six_channel_hold(struct six_channel *channel)
{

	refcount_acquire(&channel->sc_refs);
}

static void
six_channel_packet_free(struct six_channel_packet *packet)
{
	struct six_domain_charge *memory, *ipc;
	struct six_channel *channel, *target;

	channel = packet->scp_channel;
	target = packet->scp_target;
	if (packet->scp_dispose != NULL &&
	    packet->scp_message.scm_attachment != NULL)
		packet->scp_dispose(packet->scp_message.scm_attachment);
	memory = packet->scp_memory;
	ipc = packet->scp_ipc;
	free(packet, M_SIX_CHANNEL);
	six_domain_charge_release(ipc);
	six_domain_charge_release(memory);
	if (target != NULL)
		six_channel_drop(target);
	if (channel != NULL)
		six_channel_drop(channel);
}

void
six_channel_message_drop(struct six_channel_message *message)
{
	struct six_channel_disposal local, *disposal;
	struct six_channel_packet *packet;
	struct six_channel *channel;

	packet = __containerof(message, struct six_channel_packet, scp_message);
	channel = packet->scp_channel;
	if (channel != NULL) {
		mtx_lock(&channel->sc_lock);
		KASSERT(channel->sc_receiving == packet,
		    ("SIX channel receive ownership lost"));
		channel->sc_receiving = NULL;
		cv_broadcast(&channel->sc_drain);
		channel->sc_count--;
		channel->sc_bytes -= message->scm_size;
		six_wait_notify(channel);
		mtx_unlock(&channel->sc_lock);
		six_channel_exit(packet->scp_effects);
	}
	mtx_lock(&six_channels_lock);
	LIST_FOREACH(disposal, &six_channel_disposals, scd_link)
		if (disposal->scd_thread == curthread)
			break;
	if (disposal != NULL) {
		TAILQ_INSERT_TAIL(&disposal->scd_packets, packet, scp_link);
		mtx_unlock(&six_channels_lock);
		return;
	}
	/* Nested endpoint destruction appends work instead of growing the stack. */
	local.scd_thread = curthread;
	TAILQ_INIT(&local.scd_packets);
	TAILQ_INSERT_TAIL(&local.scd_packets, packet, scp_link);
	LIST_INSERT_HEAD(&six_channel_disposals, &local, scd_link);
	while ((packet = TAILQ_FIRST(&local.scd_packets)) != NULL) {
		TAILQ_REMOVE(&local.scd_packets, packet, scp_link);
		mtx_unlock(&six_channels_lock);
		six_channel_packet_free(packet);
		mtx_lock(&six_channels_lock);
	}
	LIST_REMOVE(&local, scd_link);
	mtx_unlock(&six_channels_lock);
}

int
six_channel_message_requeue(struct six_channel_message *message)
{
	struct six_channel_packet *packet;
	struct six_channel *channel;
	struct six_domain_effect effects[2];
	int error;

	packet = __containerof(message, struct six_channel_packet, scp_message);
	channel = packet->scp_channel;
	KASSERT(channel != NULL, ("SIX channel message is not reserved"));
	mtx_lock(&channel->sc_lock);
	KASSERT(channel->sc_receiving == packet,
	    ("SIX channel receive ownership lost"));
	error = channel->sc_closed ? ECANCELED : 0;
	if (error == 0) {
		channel->sc_receiving = NULL;
		cv_broadcast(&channel->sc_drain);
		packet->scp_channel = NULL;
		effects[0] = packet->scp_effects[0];
		effects[1] = packet->scp_effects[1];
		TAILQ_INSERT_HEAD(&channel->sc_packets, packet, scp_link);
		six_wait_notify(channel);
	}
	mtx_unlock(&channel->sc_lock);
	if (error != 0)
		six_channel_message_drop(message);
	else {
		six_channel_exit(effects);
		six_channel_drop(channel);
	}
	return (error);
}

void
six_channel_close(struct six_channel *channel)
{
	struct six_channel_packets packets;
	struct six_channel_packet *packet;

	TAILQ_INIT(&packets);
	mtx_lock(&channel->sc_lock);
	channel->sc_closed = true;
	TAILQ_CONCAT(&packets, &channel->sc_packets, scp_link);
	channel->sc_count = channel->sc_receiving != NULL ? 1 : 0;
	channel->sc_bytes = channel->sc_receiving != NULL ?
	    channel->sc_receiving->scp_message.scm_size : 0;
	six_wait_notify(channel);
	mtx_unlock(&channel->sc_lock);
	while ((packet = TAILQ_FIRST(&packets)) != NULL) {
		TAILQ_REMOVE(&packets, packet, scp_link);
		six_channel_message_drop(&packet->scp_message);
	}
}

void
six_channel_revoke(struct six_channel *channel)
{

	six_channel_close(channel);
	mtx_lock(&channel->sc_lock);
	while (channel->sc_receiving != NULL)
		cv_wait(&channel->sc_drain, &channel->sc_lock);
	mtx_unlock(&channel->sc_lock);
}

void
six_channel_shutdown_send(struct six_channel *channel)
{

	mtx_lock(&channel->sc_lock);
	channel->sc_send_closed = true;
	six_wait_notify(channel);
	mtx_unlock(&channel->sc_lock);
}

void
six_channel_drop(struct six_channel *channel)
{
	struct six_domain_charge *memory;
	struct six_domain *domain, *sender;

	if (!refcount_release(&channel->sc_refs))
		return;
	mtx_lock(&six_channels_lock);
	LIST_REMOVE(channel, sc_link);
	mtx_unlock(&six_channels_lock);
	six_channel_close(channel);
	domain = channel->sc_domain;
	sender = channel->sc_sender;
	memory = channel->sc_memory;
	cv_destroy(&channel->sc_drain);
	mtx_destroy(&channel->sc_lock);
	free(channel, M_SIX_CHANNEL);
	six_domain_charge_release(memory);
	six_domain_drop(domain);
	six_domain_drop(sender);
}

void
six_channel_retire(struct six_domain *domain, uint64_t epoch)
{
	struct six_channel *channel;

	for (;;) {
		mtx_lock(&six_channels_lock);
		LIST_FOREACH(channel, &six_channels, sc_link) {
			if (channel->sc_retired)
				continue;
			if (!(channel->sc_domain == domain &&
			    (epoch == 0 || channel->sc_epoch < epoch)) &&
			    !(channel->sc_sender == domain &&
			    (epoch == 0 || channel->sc_sender_epoch < epoch)))
				continue;
			if (refcount_acquire_if_not_zero(&channel->sc_refs)) {
				channel->sc_retired = true;
				break;
			}
		}
		mtx_unlock(&six_channels_lock);
		if (channel == NULL)
			break;
		/* Disposal may release other channels; never hold the registry lock. */
		six_channel_close(channel);
		six_channel_drop(channel);
	}
}

int
six_channel_send(struct six_channel *channel, struct six_domain *subject,
    uint64_t generation, const void *data, size_t size, uint64_t tag,
    void *attachment, void (*dispose)(void *), struct six_channel *target)
{
	struct six_channel_packet *packet;
	struct six_domain_charge *memory, *ipc;
	struct six_domain_effect effects[2];
	int error;

	if (size > SIX_CHANNEL_MAX_PAYLOAD || size > channel->sc_byte_limit ||
	    (size != 0 && data == NULL) || (attachment != NULL && dispose == NULL) ||
	    (target != NULL && attachment == NULL))
		return (EINVAL);
	error = six_channel_enter(channel, subject, generation, true, effects);
	if (error != 0)
		return (error);
	error = six_domain_charge_try_acquire(channel->sc_domain,
	    SIX_DOMAIN_CHARGE_IPC, 1, channel->sc_generation, &ipc);
	if (error != 0)
		goto out;
	error = six_domain_charge_try_acquire(channel->sc_domain,
	    SIX_DOMAIN_CHARGE_MEMORY, sizeof(*packet) + size,
	    channel->sc_generation, &memory);
	if (error != 0) {
		six_domain_charge_release(ipc);
		goto out;
	}
	packet = malloc(sizeof(*packet) + size, M_SIX_CHANNEL, M_NOWAIT | M_ZERO);
	if (packet == NULL) {
		six_domain_charge_release(memory);
		six_domain_charge_release(ipc);
		error = ENOMEM;
		goto out;
	}
	packet->scp_memory = memory;
	packet->scp_ipc = ipc;
	packet->scp_message.scm_data = packet + 1;
	packet->scp_message.scm_size = size;
	packet->scp_message.scm_tag = tag;
	if (size != 0)
		memcpy(packet + 1, data, size);
	mtx_lock(&channel->sc_lock);
	if (channel->sc_closed)
		error = ECANCELED;
	else if (channel->sc_send_closed)
		error = EPIPE;
	else if (channel->sc_count == channel->sc_count_limit ||
	    size > channel->sc_byte_limit - channel->sc_bytes)
		error = EAGAIN;
	else {
		packet->scp_message.scm_attachment = attachment;
		packet->scp_dispose = dispose;
		packet->scp_target = target;
		if (target != NULL)
			six_channel_hold(target);
		TAILQ_INSERT_TAIL(&channel->sc_packets, packet, scp_link);
		channel->sc_count++;
		channel->sc_bytes += size;
		six_wait_notify(channel);
		packet = NULL;
	}
	mtx_unlock(&channel->sc_lock);
	if (packet != NULL)
		six_channel_message_drop(&packet->scp_message);
out:
	six_channel_exit(effects);
	return (error);
}

int
six_channel_take(struct six_channel *channel, struct six_domain *subject,
    uint64_t generation, size_t capacity, struct six_channel_message **messagep,
    size_t *needed)
{
	struct six_channel_packet *packet;
	struct six_domain_effect effects[2];
	int error;

	if (messagep == NULL || needed == NULL)
		return (EINVAL);
	*messagep = NULL;
	*needed = 0;
	error = six_channel_enter(channel, subject, generation, false, effects);
	if (error != 0)
		return (error);
	mtx_lock(&channel->sc_lock);
	packet = TAILQ_FIRST(&channel->sc_packets);
	if (channel->sc_closed)
		error = ECANCELED;
	else if (packet == NULL && channel->sc_receiving == NULL &&
	    channel->sc_send_closed)
		error = EPIPE;
	else if (packet == NULL || channel->sc_receiving != NULL)
		error = EAGAIN;
	else {
		*needed = packet->scp_message.scm_size;
		if (capacity < *needed)
			error = EMSGSIZE;
		else {
			TAILQ_REMOVE(&channel->sc_packets, packet, scp_link);
			channel->sc_receiving = packet;
			packet->scp_channel = channel;
			packet->scp_effects[0] = effects[0];
			packet->scp_effects[1] = effects[1];
			six_channel_hold(channel);
			*messagep = &packet->scp_message;
			six_wait_notify(channel);
		}
	}
	mtx_unlock(&channel->sc_lock);
	if (*messagep == NULL)
		six_channel_exit(effects);
	return (error);
}

int
six_channel_pending(struct six_channel *channel, struct six_domain *subject,
    uint64_t generation, u_int *count, size_t *bytes)
{
	struct six_domain_effect effects[2];
	int error;

	if (count == NULL || bytes == NULL)
		return (EINVAL);
	*count = 0;
	*bytes = 0;
	error = six_channel_enter(channel, subject, generation, false, effects);
	if (error != 0)
		return (error);
	mtx_lock(&channel->sc_lock);
	if (channel->sc_receiving == NULL) {
		*count = channel->sc_count;
		*bytes = channel->sc_bytes;
	}
	error = channel->sc_closed ? ECANCELED : 0;
	if (error == 0 && channel->sc_send_closed && channel->sc_count == 0)
		error = EPIPE;
	mtx_unlock(&channel->sc_lock);
	six_channel_exit(effects);
	return (error);
}

int
six_channel_space(struct six_channel *channel, struct six_domain *subject,
    uint64_t generation, size_t size, u_int *count)
{
	struct six_domain_effect effects[2];
	int error;

	if (count == NULL || size > SIX_CHANNEL_MAX_PAYLOAD ||
	    size > channel->sc_byte_limit)
		return (EINVAL);
	*count = 0;
	error = six_channel_enter(channel, subject, generation, true, effects);
	if (error != 0)
		return (error);
	mtx_lock(&channel->sc_lock);
	if (channel->sc_closed)
		error = ECANCELED;
	else if (channel->sc_send_closed)
		error = EPIPE;
	else if (size <= channel->sc_byte_limit - channel->sc_bytes)
		*count = channel->sc_count_limit - channel->sc_count;
	mtx_unlock(&channel->sc_lock);
	six_channel_exit(effects);
	return (error);
}

void
six_channel_wait_link(struct six_channel *channel, struct six_waiter *waiter,
    struct six_wait_link *links)
{

	six_wait_link(&links[0], waiter, channel);
	six_wait_link(&links[1], waiter, channel->sc_sender);
	six_wait_link(&links[2], waiter, channel->sc_domain);
}

int
six_channel_charge(struct six_channel *channel, struct six_domain *subject,
    uint64_t generation, u_int class, uint64_t amount,
    struct six_domain_charge **chargep)
{
	struct six_domain_effect effects[2];
	int error;

	if (chargep == NULL || class >= SIX_DOMAIN_CHARGE_COUNT)
		return (EINVAL);
	*chargep = NULL;
	error = six_channel_enter(channel, subject, generation, true, effects);
	if (error != 0)
		return (error);
	error = six_domain_charge_try_acquire(channel->sc_domain, class, amount,
	    channel->sc_generation, chargep);
	six_channel_exit(effects);
	return (error);
}
