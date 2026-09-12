/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _SIX_CHANNEL_H_
#define	_SIX_CHANNEL_H_

#include <sys/types.h>

#define	SIX_CHANNEL_MAX_MESSAGES	64
#define	SIX_CHANNEL_MAX_BYTES	65536
#define	SIX_CHANNEL_MAX_PAYLOAD	4096

struct six_channel;
struct six_domain;
struct six_domain_charge;
struct six_waiter;
struct six_wait_link;

struct six_channel_message {
	const void *scm_data;
	size_t scm_size;
	uint64_t scm_tag;
	void *scm_attachment;
};

/* The caller must authorize the sender-to-receiver binding before creation. */
int six_channel_create(struct six_domain *, uint64_t, struct six_domain *,
    uint64_t, u_int, size_t, struct six_channel **);
void six_channel_hold(struct six_channel *);
void six_channel_drop(struct six_channel *);
void six_channel_publish(struct six_channel *);
/* Task-visible receive grants and active pins are roots; lineage links are not. */
void six_channel_root_hold(struct six_channel *);
void six_channel_root_drop(struct six_channel *);
void six_channel_close(struct six_channel *);
void six_channel_revoke(struct six_channel *);
void six_channel_shutdown_send(struct six_channel *);
/* Epoch zero retires the domain; otherwise retire only older bindings. */
void six_channel_retire(struct six_domain *, uint64_t);
/*
 * Subject and generation come from the caller's authenticated table.
 * Attachment ownership moves only when send succeeds. Data is kernel memory.
 * A nonnull target names a receive endpoint in the attachment. The packet pins
 * it on success. Keep its root until enqueue transfers ownership to the queue.
 */
int six_channel_send(struct six_channel *, struct six_domain *, uint64_t,
    const void *, size_t, uint64_t, void *, void (*)(void *),
    struct six_channel *);
/*
 * Take reserves the head and retains both domain guards until drop or requeue.
 * Finish the reservation before waiting or requesting domain retirement.
 */
int six_channel_take(struct six_channel *, struct six_domain *, uint64_t, size_t,
    struct six_channel_message **, size_t *);
/* Requeue consumes the reservation, including when the channel is closed. */
int six_channel_message_requeue(struct six_channel_message *);
void six_channel_message_drop(struct six_channel_message *);
int six_channel_pending(struct six_channel *, struct six_domain *, uint64_t,
    u_int *, size_t *);
int six_channel_space(struct six_channel *, struct six_domain *, uint64_t,
    size_t, u_int *);
/* The caller owns three links and retains the channel until unlinking them. */
void six_channel_wait_link(struct six_channel *, struct six_waiter *,
    struct six_wait_link *);
int six_channel_charge(struct six_channel *, struct six_domain *, uint64_t,
    u_int, uint64_t, struct six_domain_charge **);

#endif
