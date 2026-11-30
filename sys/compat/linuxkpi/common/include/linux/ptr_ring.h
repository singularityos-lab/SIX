/* SPDX-License-Identifier: BSD-2-Clause */

#ifndef _LINUXKPI_LINUX_PTR_RING_H_
#define	_LINUXKPI_LINUX_PTR_RING_H_

#include <linux/errno.h>
#include <linux/kfifo.h>
#include <linux/spinlock.h>

struct ptr_ring {
	spinlock_t lock;
	DECLARE_KFIFO_PTR(ptr_fifo, void *);
};

static inline int
ptr_ring_init(struct ptr_ring *ring, int size, gfp_t flags)
{
	void **head;

	if (size < 0)
		return (-EINVAL);
	if (WOULD_OVERFLOW((size_t)size, sizeof(*head)))
		return (-ENOMEM);
	head = size == 0 ? NULL : kcalloc(size, sizeof(*head), flags);
	if (size != 0 && head == NULL)
		return (-ENOMEM);
	ring->ptr_fifo = (struct kfifo_ptr_fifo){ .head = head, .total = size };
	spin_lock_init(&ring->lock);
	return (0);
}

static inline bool
ptr_ring_empty(struct ptr_ring *ring)
{
	bool empty;

	spin_lock(&ring->lock);
	empty = kfifo_is_empty(&ring->ptr_fifo);
	spin_unlock(&ring->lock);
	return (empty);
}

static inline bool
ptr_ring_full(struct ptr_ring *ring)
{
	bool full;

	spin_lock(&ring->lock);
	full = kfifo_is_full(&ring->ptr_fifo);
	spin_unlock(&ring->lock);
	return (full);
}

static inline int
ptr_ring_produce(struct ptr_ring *ring, void *ptr)
{
	bool inserted;

	if (ptr == NULL)
		return (-EINVAL);
	spin_lock(&ring->lock);
	inserted = kfifo_put(&ring->ptr_fifo, ptr);
	spin_unlock(&ring->lock);
	return (inserted ? 0 : -ENOSPC);
}

static inline void *
ptr_ring_consume(struct ptr_ring *ring)
{
	void *ptr;

	ptr = NULL;
	spin_lock(&ring->lock);
	kfifo_get(&ring->ptr_fifo, &ptr);
	spin_unlock(&ring->lock);
	return (ptr);
}

/* Callers must quiesce producers and consumers before cleanup. */
static inline void
ptr_ring_cleanup(struct ptr_ring *ring, void (*destroy)(void *))
{
	void *ptr;

	if (destroy != NULL) {
		while (kfifo_get(&ring->ptr_fifo, &ptr))
			destroy(ptr);
	}
	kfifo_free(&ring->ptr_fifo);
	spin_lock_destroy(&ring->lock);
}

#endif /* _LINUXKPI_LINUX_PTR_RING_H_ */
