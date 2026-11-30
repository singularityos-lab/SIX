/* SPDX-License-Identifier: BSD-2-Clause */

#ifndef _LINUXKPI_LINUX_MEMPOOL_H_
#define	_LINUXKPI_LINUX_MEMPOOL_H_

#include <sys/param.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/systm.h>
#include <sys/time.h>

#include <linux/gfp.h>
#include <linux/slab.h>

typedef struct mempool {
	struct mtx lock;
	void **elements;
	size_t element_size;
	int min_nr;
	int curr_nr;
} mempool_t;

static inline bool
mempool_initialized(const mempool_t *pool)
{
	return (pool->elements != NULL);
}

/* The caller must quiesce users before exiting the pool. */
static inline void
mempool_exit(mempool_t *pool)
{
	if (!mempool_initialized(pool))
		return;
	while (pool->curr_nr != 0)
		kfree(pool->elements[--pool->curr_nr]);
	kfree(pool->elements);
	pool->elements = NULL;
	pool->min_nr = 0;
	mtx_destroy(&pool->lock);
}

static inline int
mempool_init_kmalloc_pool(mempool_t *pool, int min_nr, size_t size)
{
	void *element;

	if (min_nr <= 0 || size == 0)
		return (-EINVAL);
	if (WOULD_OVERFLOW((size_t)min_nr, sizeof(*pool->elements)))
		return (-ENOMEM);
	pool->elements = kcalloc(min_nr, sizeof(*pool->elements), GFP_KERNEL);
	if (pool->elements == NULL)
		return (-ENOMEM);
	pool->min_nr = min_nr;
	pool->curr_nr = 0;
	pool->element_size = size;
	mtx_init(&pool->lock, "lkpi mempool", NULL, MTX_DEF);
	while (pool->curr_nr < min_nr) {
		element = kmalloc(size, GFP_KERNEL);
		if (element == NULL) {
			mempool_exit(pool);
			return (-ENOMEM);
		}
		pool->elements[pool->curr_nr++] = element;
	}
	return (0);
}

static inline void *
mempool_alloc(mempool_t *pool, gfp_t flags)
{
	void *element;
	gfp_t try_flags;
	bool can_wait;

	can_wait = gfpflags_allow_blocking(flags);
	/* Preserve the global emergency reserve for other callers. */
	try_flags = (flags & ~(M_WAITOK | M_USE_RESERVE)) | M_NOWAIT;
	for (;;) {
		element = kmalloc(pool->element_size, try_flags);
		if (element != NULL)
			return (element);
		mtx_lock(&pool->lock);
		if (pool->curr_nr != 0) {
			element = pool->elements[--pool->curr_nr];
			mtx_unlock(&pool->lock);
			return (element);
		}
		if (!can_wait) {
			mtx_unlock(&pool->lock);
			return (NULL);
		}
		/* Retry the allocator even when no element has been returned. */
		msleep_sbt(pool, &pool->lock, 0, "lkmpool", SBT_1S, 0, 0);
		mtx_unlock(&pool->lock);
	}
}

static inline void
mempool_free(void *element, mempool_t *pool)
{
	if (element == NULL)
		return;
	mtx_lock(&pool->lock);
	if (pool->curr_nr < pool->min_nr) {
		pool->elements[pool->curr_nr++] = element;
		wakeup_one(pool);
		mtx_unlock(&pool->lock);
		return;
	}
	mtx_unlock(&pool->lock);
	kfree(element);
}

#endif /* _LINUXKPI_LINUX_MEMPOOL_H_ */
