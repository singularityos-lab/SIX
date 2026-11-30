/*-
 * Copyright (c) 2017 Mark Johnston <markj@FreeBSD.org>
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice unmodified, this list of conditions, and the following
 *    disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR ``AS IS'' AND ANY EXPRESS OR
 * IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED WARRANTIES
 * OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE DISCLAIMED.
 * IN NO EVENT SHALL THE AUTHOR BE LIABLE FOR ANY DIRECT, INDIRECT,
 * INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT
 * NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
 * DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
 * THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF
 * THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 */

#ifndef _LINUXKPI_LINUX_MMU_NOTIFIER_H_
#define	_LINUXKPI_LINUX_MMU_NOTIFIER_H_

#include <linux/compiler.h>
#include <linux/interval_tree.h>
#include <sys/queue.h>

struct mm_struct;
struct mmu_interval_notifier;
struct lkpi_mmu_context;
struct vmspace;

struct mmu_notifier {
};

enum mmu_notifier_event {
	MMU_NOTIFY_UNMAP,
	MMU_NOTIFY_CLEAR,
	MMU_NOTIFY_PROTECTION_VMA,
	MMU_NOTIFY_PROTECTION_PAGE,
	MMU_NOTIFY_SOFT_DIRTY,
	MMU_NOTIFY_RELEASE,
	MMU_NOTIFY_MIGRATE,
	MMU_NOTIFY_EXCLUSIVE,
};

#define	MMU_NOTIFIER_RANGE_BLOCKABLE	0x01

struct mmu_notifier_range {
	struct mm_struct *mm;
	unsigned long start;
	unsigned long end;
	unsigned int flags;
	enum mmu_notifier_event event;
	void *owner;
};

struct mmu_interval_notifier_finish {
	struct mmu_interval_notifier_finish *next;
	struct mmu_interval_notifier *notifier;
};

struct mmu_interval_notifier_ops {
	bool (*invalidate)(struct mmu_interval_notifier *,
	    const struct mmu_notifier_range *, unsigned long);
	bool (*invalidate_start)(struct mmu_interval_notifier *,
	    const struct mmu_notifier_range *, unsigned long,
	    struct mmu_interval_notifier_finish **);
	void (*invalidate_finish)(struct mmu_interval_notifier_finish *);
};

struct mmu_interval_notifier {
	struct interval_tree_node interval_tree;
	const struct mmu_interval_notifier_ops *ops;
	struct mm_struct *mm;
	unsigned long invalidate_seq;
	struct lkpi_mmu_context *lkpi_context;
	TAILQ_ENTRY(mmu_interval_notifier) lkpi_link;
};

struct lkpi_mmu_invalidation {
	struct lkpi_mmu_context *context;
};

/* Native writers must serialize subscription admission with map mutations. */
int lkpi_mmu_set_native_hooks(bool);
int lkpi_mmu_invalidate_begin(struct vmspace *, uint64_t,
    const struct mmu_notifier_range *, struct lkpi_mmu_invalidation *);
void lkpi_mmu_invalidate_end(struct lkpi_mmu_invalidation *);

int mmu_interval_notifier_insert(struct mmu_interval_notifier *,
    struct mm_struct *, unsigned long, unsigned long,
    const struct mmu_interval_notifier_ops *);
int mmu_interval_notifier_insert_locked(struct mmu_interval_notifier *,
    struct mm_struct *, unsigned long, unsigned long,
    const struct mmu_interval_notifier_ops *);
void mmu_interval_notifier_remove(struct mmu_interval_notifier *);
unsigned long mmu_interval_read_begin(struct mmu_interval_notifier *);

static inline bool
mmu_notifier_range_blockable(const struct mmu_notifier_range *range)
{

	return ((range->flags & MMU_NOTIFIER_RANGE_BLOCKABLE) != 0);
}

/* The invalidation and its reader share the driver's mapping lock. */
static inline void
mmu_interval_set_seq(struct mmu_interval_notifier *notifier, unsigned long seq)
{

	WRITE_ONCE(notifier->invalidate_seq, seq);
}

static inline bool
mmu_interval_check_retry(struct mmu_interval_notifier *notifier,
    unsigned long seq)
{

	return (READ_ONCE(notifier->invalidate_seq) != seq);
}

static inline bool
mmu_interval_read_retry(struct mmu_interval_notifier *notifier,
    unsigned long seq)
{

	return (mmu_interval_check_retry(notifier, seq));
}

#endif /* _LINUXKPI_LINUX_MMU_NOTIFIER_H_ */
