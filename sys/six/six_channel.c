/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <sys/param.h>
#include <sys/errno.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/queue.h>
#include <sys/refcount.h>
#include <sys/systm.h>

#include <security/mac_six/six_domain.h>
#include <six/six_channel.h>
#include <six/six_wait.h>

static MALLOC_DEFINE(M_SIX_CHANNEL, "six_channel", "SIX channel queues");

struct six_channel_packet {
	TAILQ_ENTRY(six_channel_packet) scp_link;
	struct six_channel_message scp_message;
	struct six_domain_charge *scp_memory;
	struct six_domain_charge *scp_ipc;
	void (*scp_dispose)(void *);
};

TAILQ_HEAD(six_channel_packets, six_channel_packet);

struct six_channel {
	LIST_ENTRY(six_channel) sc_link;
	u_int sc_refs;
	struct mtx sc_lock;
	struct six_domain *sc_domain;
	struct six_domain_charge *sc_memory;
	uint64_t sc_generation;
	uint64_t sc_epoch;
	struct six_channel_packets sc_packets;
	size_t sc_bytes;
	size_t sc_byte_limit;
	u_int sc_count;
	u_int sc_count_limit;
	bool sc_closed;
	bool sc_retired;
};

static struct mtx six_channels_lock;
MTX_SYSINIT(six_channels_lock, &six_channels_lock, "six channels", MTX_DEF);
static LIST_HEAD(, six_channel) six_channels = LIST_HEAD_INITIALIZER(six_channels);

int
six_channel_create(struct six_domain *domain, uint64_t generation,
    u_int count, size_t bytes, struct six_channel **channelp)
{
	struct six_channel *channel;
	struct six_domain_charge *memory;
	struct six_domain_effect effect;
	uint64_t epoch;
	int error;

	if (channelp == NULL)
		return (EINVAL);
	*channelp = NULL;
	if (domain == NULL || count == 0 || count > SIX_CHANNEL_MAX_MESSAGES ||
	    bytes == 0 || bytes > SIX_CHANNEL_MAX_BYTES)
		return (EINVAL);
	epoch = six_domain_policy_epoch(domain);
	error = six_domain_effect_enter(domain, generation, epoch, &effect);
	if (error != 0)
		return (error);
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
	TAILQ_INIT(&channel->sc_packets);
	channel->sc_domain = domain;
	six_domain_hold(domain);
	channel->sc_generation = generation;
	channel->sc_epoch = epoch;
	channel->sc_memory = memory;
	channel->sc_count_limit = count;
	channel->sc_byte_limit = bytes;
	mtx_lock(&six_channels_lock);
	LIST_INSERT_HEAD(&six_channels, channel, sc_link);
	mtx_unlock(&six_channels_lock);
	*channelp = channel;
out:
	six_domain_effect_exit(&effect);
	return (error);
}

void
six_channel_hold(struct six_channel *channel)
{

	refcount_acquire(&channel->sc_refs);
}

void
six_channel_message_drop(struct six_channel_message *message)
{
	struct six_channel_packet *packet;
	struct six_domain_charge *memory, *ipc;

	packet = __containerof(message, struct six_channel_packet, scp_message);
	if (packet->scp_dispose != NULL && message->scm_attachment != NULL)
		packet->scp_dispose(message->scm_attachment);
	memory = packet->scp_memory;
	ipc = packet->scp_ipc;
	free(packet, M_SIX_CHANNEL);
	six_domain_charge_release(ipc);
	six_domain_charge_release(memory);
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
	channel->sc_count = 0;
	channel->sc_bytes = 0;
	six_wait_notify(channel);
	mtx_unlock(&channel->sc_lock);
	while ((packet = TAILQ_FIRST(&packets)) != NULL) {
		TAILQ_REMOVE(&packets, packet, scp_link);
		six_channel_message_drop(&packet->scp_message);
	}
}

void
six_channel_drop(struct six_channel *channel)
{
	struct six_domain_charge *memory;
	struct six_domain *domain;

	if (!refcount_release(&channel->sc_refs))
		return;
	mtx_lock(&six_channels_lock);
	LIST_REMOVE(channel, sc_link);
	mtx_unlock(&six_channels_lock);
	six_channel_close(channel);
	domain = channel->sc_domain;
	memory = channel->sc_memory;
	mtx_destroy(&channel->sc_lock);
	free(channel, M_SIX_CHANNEL);
	six_domain_charge_release(memory);
	six_domain_drop(domain);
}

void
six_channel_retire(struct six_domain *domain, uint64_t epoch)
{
	struct six_channel *channel;

	for (;;) {
		mtx_lock(&six_channels_lock);
		LIST_FOREACH(channel, &six_channels, sc_link) {
			if (channel->sc_domain != domain || channel->sc_retired ||
			    (epoch != 0 && channel->sc_epoch >= epoch))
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
six_channel_send(struct six_channel *channel, const void *data, size_t size,
    void *attachment, void (*dispose)(void *))
{
	struct six_channel_packet *packet;
	struct six_domain_charge *memory, *ipc;
	struct six_domain_effect effect;
	int error;

	if (size > SIX_CHANNEL_MAX_PAYLOAD || size > channel->sc_byte_limit ||
	    (size != 0 && data == NULL) || (attachment != NULL && dispose == NULL))
		return (EINVAL);
	error = six_domain_effect_enter(channel->sc_domain,
	    channel->sc_generation, channel->sc_epoch, &effect);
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
	if (size != 0)
		memcpy(packet + 1, data, size);
	mtx_lock(&channel->sc_lock);
	if (channel->sc_closed)
		error = ECANCELED;
	else if (channel->sc_count == channel->sc_count_limit ||
	    size > channel->sc_byte_limit - channel->sc_bytes)
		error = EAGAIN;
	else {
		packet->scp_message.scm_attachment = attachment;
		packet->scp_dispose = dispose;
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
	six_domain_effect_exit(&effect);
	return (error);
}

int
six_channel_take(struct six_channel *channel, size_t capacity,
    struct six_channel_message **messagep, size_t *needed)
{
	struct six_channel_packet *packet;
	struct six_domain_effect effect;
	int error;

	if (messagep == NULL || needed == NULL)
		return (EINVAL);
	*messagep = NULL;
	*needed = 0;
	error = six_domain_effect_enter(channel->sc_domain,
	    channel->sc_generation, channel->sc_epoch, &effect);
	if (error != 0)
		return (error);
	mtx_lock(&channel->sc_lock);
	packet = TAILQ_FIRST(&channel->sc_packets);
	if (channel->sc_closed)
		error = ECANCELED;
	else if (packet == NULL)
		error = EAGAIN;
	else {
		*needed = packet->scp_message.scm_size;
		if (capacity < *needed)
			error = EMSGSIZE;
		else {
			TAILQ_REMOVE(&channel->sc_packets, packet, scp_link);
			channel->sc_count--;
			channel->sc_bytes -= *needed;
			*messagep = &packet->scp_message;
			six_wait_notify(channel);
		}
	}
	mtx_unlock(&channel->sc_lock);
	six_domain_effect_exit(&effect);
	return (error);
}

int
six_channel_pending(struct six_channel *channel, u_int *count, size_t *bytes)
{
	struct six_domain_effect effect;
	int error;

	if (count == NULL || bytes == NULL)
		return (EINVAL);
	*count = 0;
	*bytes = 0;
	error = six_domain_effect_enter(channel->sc_domain,
	    channel->sc_generation, channel->sc_epoch, &effect);
	if (error != 0)
		return (error);
	mtx_lock(&channel->sc_lock);
	*count = channel->sc_count;
	*bytes = channel->sc_bytes;
	error = channel->sc_closed ? ECANCELED : 0;
	mtx_unlock(&channel->sc_lock);
	six_domain_effect_exit(&effect);
	return (error);
}
