/* SPDX-License-Identifier: BSD-2-Clause */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/eventhandler.h>
#include <sys/kernel.h>
#include <sys/limits.h>
#include <sys/lock.h>
#include <sys/mutex.h>

#include <vm/vm.h>
#include <vm/pmap.h>
#include <vm/vm_extern.h>
#include <vm/vm_map.h>

#include <linux/mm_types.h>
#include <linux/mmu_notifier.h>
#include <linux/slab.h>

struct lkpi_mmu_context {
	TAILQ_ENTRY(lkpi_mmu_context) link;
	TAILQ_HEAD(, mmu_interval_notifier) notifiers;
	TAILQ_HEAD(, mmu_interval_notifier) pending;
	struct vmspace *vm;
	uint64_t identity;
	unsigned long sequence;
	bool invalidating;
};

static TAILQ_HEAD(, lkpi_mmu_context) lkpi_mmu_contexts =
    TAILQ_HEAD_INITIALIZER(lkpi_mmu_contexts);
static struct mtx lkpi_mmu_lock;
static bool lkpi_mmu_native_hooks;
static eventhandler_tag lkpi_mmu_retire_tag;
static eventhandler_tag lkpi_mmu_map_start_tag;
static eventhandler_tag lkpi_mmu_map_end_tag;
MTX_SYSINIT(lkpi_mmu, &lkpi_mmu_lock, "lkpi mmu", MTX_DEF);

int
lkpi_mmu_set_native_hooks(bool enabled)
{
	int error;

	mtx_lock(&lkpi_mmu_lock);
	error = !enabled && !TAILQ_EMPTY(&lkpi_mmu_contexts) ? -EBUSY : 0;
	if (error == 0) {
		lkpi_mmu_native_hooks = enabled;
		vm_map_set_notifier_enabled(enabled);
	}
	mtx_unlock(&lkpi_mmu_lock);
	return (error);
}

static struct lkpi_mmu_context *
lkpi_mmu_find(struct vmspace *vm, uint64_t identity)
{
	struct lkpi_mmu_context *context;

	mtx_assert(&lkpi_mmu_lock, MA_OWNED);
	TAILQ_FOREACH(context, &lkpi_mmu_contexts, link) {
		if (context->vm == vm && context->identity == identity)
			return (context);
	}
	return (NULL);
}

static int
lkpi_mmu_insert(struct mmu_interval_notifier *notifier,
    struct mm_struct *mm, unsigned long start, unsigned long length,
    const struct mmu_interval_notifier_ops *ops, bool wait)
{
	struct lkpi_mmu_context *context, *candidate;
	struct vmspace *vm;
	int error;

	if (length == 0 || length > ULONG_MAX - start || ops == NULL ||
	    (ops->invalidate == NULL && ops->invalidate_start == NULL) ||
	    (ops->invalidate_start != NULL && ops->invalidate_finish == NULL))
		return (-EINVAL);
	vm = linux_mm_acquire_vmspace(mm);
	if (vm == NULL)
		return (-ESRCH);
	candidate = kzalloc(sizeof(*candidate), GFP_KERNEL);
	if (candidate == NULL) {
		vmspace_free(vm);
		return (-ENOMEM);
	}
	if (!vmspace_notifier_enter(vm, wait)) {
		kfree(candidate);
		vmspace_free(vm);
		return (-EAGAIN);
	}

	error = 0;
	mtx_lock(&lkpi_mmu_lock);
	if (!lkpi_mmu_native_hooks) {
		error = -EOPNOTSUPP;
		goto out;
	}
	context = lkpi_mmu_find(vm, mm->vmspace_identity);
	if (context == NULL) {
		context = candidate;
		candidate = NULL;
		context->vm = vm;
		context->identity = mm->vmspace_identity;
		context->sequence = 1;
		TAILQ_INIT(&context->notifiers);
		TAILQ_INIT(&context->pending);
		TAILQ_INSERT_TAIL(&lkpi_mmu_contexts, context, link);
	}
	mmgrab(mm);
	notifier->mm = mm;
	notifier->ops = ops;
	notifier->interval_tree.start = start;
	notifier->interval_tree.last = start + length - 1;
	notifier->lkpi_context = context;
	if (context->invalidating) {
		/* The current batch owns the traversal list until it ends. */
		mmu_interval_set_seq(notifier, context->sequence);
		TAILQ_INSERT_TAIL(&context->pending, notifier, lkpi_link);
	} else {
		mmu_interval_set_seq(notifier, 0);
		TAILQ_INSERT_TAIL(&context->notifiers, notifier, lkpi_link);
	}
out:
	mtx_unlock(&lkpi_mmu_lock);
	vmspace_notifier_exit(vm);
	kfree(candidate);
	vmspace_free(vm);
	return (error);
}

int
mmu_interval_notifier_insert(struct mmu_interval_notifier *notifier,
    struct mm_struct *mm, unsigned long start, unsigned long length,
    const struct mmu_interval_notifier_ops *ops)
{

	return (lkpi_mmu_insert(notifier, mm, start, length, ops, true));
}

int
mmu_interval_notifier_insert_locked(struct mmu_interval_notifier *notifier,
    struct mm_struct *mm, unsigned long start, unsigned long length,
    const struct mmu_interval_notifier_ops *ops)
{

	/* A lock held by the caller may also be needed by the callback. */
	return (lkpi_mmu_insert(notifier, mm, start, length, ops, false));
}

void
mmu_interval_notifier_remove(struct mmu_interval_notifier *notifier)
{
	struct lkpi_mmu_context *context;
	struct mm_struct *mm;
	bool empty;

	mtx_lock(&lkpi_mmu_lock);
	context = notifier->lkpi_context;
	while (context->invalidating)
		msleep(context, &lkpi_mmu_lock, PZERO, "lkpimmrm", 0);
	TAILQ_REMOVE(&context->notifiers, notifier, lkpi_link);
	empty = TAILQ_EMPTY(&context->notifiers);
	if (empty)
		TAILQ_REMOVE(&lkpi_mmu_contexts, context, link);
	mm = notifier->mm;
	notifier->mm = NULL;
	notifier->lkpi_context = NULL;
	mtx_unlock(&lkpi_mmu_lock);
	if (empty)
		kfree(context);
	mmdrop(mm);
}

unsigned long
mmu_interval_read_begin(struct mmu_interval_notifier *notifier)
{
	struct lkpi_mmu_context *context;
	unsigned long sequence;

	mtx_lock(&lkpi_mmu_lock);
	context = notifier->lkpi_context;
	sequence = READ_ONCE(notifier->invalidate_seq);
	while (context->invalidating && context->sequence == sequence)
		msleep(context, &lkpi_mmu_lock, PZERO, "lkpimmrd", 0);
	mtx_unlock(&lkpi_mmu_lock);
	return (sequence);
}

int
lkpi_mmu_invalidate_begin(struct vmspace *vm, uint64_t identity,
    const struct mmu_notifier_range *range, struct lkpi_mmu_invalidation *batch)
{
	struct lkpi_mmu_context *context;
	struct mmu_interval_notifier *notifier;
	struct mmu_interval_notifier_finish *finish, *first, **last;
	struct mmu_notifier_range event;
	bool accepted;
	int error;

	batch->context = NULL;
	if (range->start >= range->end)
		return (0);
	mtx_lock(&lkpi_mmu_lock);
	for (;;) {
		context = lkpi_mmu_find(vm, identity);
		if (context == NULL) {
			mtx_unlock(&lkpi_mmu_lock);
			return (0);
		}
		if (!context->invalidating)
			break;
		if (!mmu_notifier_range_blockable(range)) {
			mtx_unlock(&lkpi_mmu_lock);
			return (-EAGAIN);
		}
		msleep(context, &lkpi_mmu_lock, PZERO, "lkpimminv", 0);
	}
	context->invalidating = true;
	context->sequence += 2;
	batch->context = context;
	mtx_unlock(&lkpi_mmu_lock);

	error = 0;
	first = NULL;
	last = &first;
	event = *range;
	TAILQ_FOREACH(notifier, &context->notifiers, lkpi_link) {
		if (notifier->interval_tree.start >= event.end ||
		    notifier->interval_tree.last < event.start)
			continue;
		event.mm = notifier->mm;
		if (notifier->ops->invalidate_start != NULL) {
			finish = NULL;
			accepted = notifier->ops->invalidate_start(notifier,
			    &event, context->sequence, &finish);
			if (finish != NULL) {
				finish->notifier = notifier;
				finish->next = NULL;
				*last = finish;
				last = &finish->next;
			}
		} else {
			accepted = notifier->ops->invalidate(notifier, &event,
			    context->sequence);
		}
		if (!accepted) {
			error = -EAGAIN;
			break;
		}
	}
	while ((finish = first) != NULL) {
		first = finish->next;
		finish->notifier->ops->invalidate_finish(finish);
	}
	if (error != 0)
		lkpi_mmu_invalidate_end(batch);
	return (error);
}

void
lkpi_mmu_invalidate_end(struct lkpi_mmu_invalidation *batch)
{
	struct lkpi_mmu_context *context;

	context = batch->context;
	if (context == NULL)
		return;
	mtx_lock(&lkpi_mmu_lock);
	TAILQ_CONCAT(&context->notifiers, &context->pending, lkpi_link);
	context->invalidating = false;
	batch->context = NULL;
	wakeup(context);
	mtx_unlock(&lkpi_mmu_lock);
}

static void
lkpi_mmu_vmspace_retired(void *arg __unused, struct vmspace *vm,
    uint64_t identity)
{
	const struct mmu_notifier_range range = {
		.start = 0,
		.end = ULONG_MAX,
		.flags = MMU_NOTIFIER_RANGE_BLOCKABLE,
		.event = MMU_NOTIFY_RELEASE,
	};
	struct lkpi_mmu_invalidation batch;
	int error;

	error = lkpi_mmu_invalidate_begin(vm, identity, &range, &batch);
	if (error != 0)
		panic("MMU notifier refused vmspace retirement: %d", error);
	lkpi_mmu_invalidate_end(&batch);
}

static void
lkpi_mmu_map_start(void *arg __unused, struct vm_map_invalidation *invalidation)
{
	struct lkpi_mmu_invalidation batch;
	struct mmu_notifier_range range = {
		.start = invalidation->start,
		.end = invalidation->end,
		.flags = MMU_NOTIFIER_RANGE_BLOCKABLE,
	};

	switch (invalidation->type) {
	case VM_MAP_INVALIDATE_UNMAP:
		range.event = MMU_NOTIFY_UNMAP;
		break;
	case VM_MAP_INVALIDATE_PROTECTION:
		range.event = MMU_NOTIFY_PROTECTION_VMA;
		break;
	case VM_MAP_INVALIDATE_CLEAR:
		range.event = MMU_NOTIFY_CLEAR;
		break;
	}
	invalidation->error = lkpi_mmu_invalidate_begin(invalidation->space,
	    invalidation->identity, &range, &batch);
	invalidation->provider_cookie = batch.context;
}

static void
lkpi_mmu_map_end(void *arg __unused, struct vm_map_invalidation *invalidation)
{
	struct lkpi_mmu_invalidation batch = {
		.context = invalidation->provider_cookie,
	};

	lkpi_mmu_invalidate_end(&batch);
	invalidation->provider_cookie = NULL;
}

static void
lkpi_mmu_init(void *arg __unused)
{

	lkpi_mmu_retire_tag = EVENTHANDLER_REGISTER(vmspace_retire,
	    lkpi_mmu_vmspace_retired, NULL, EVENTHANDLER_PRI_ANY);
	lkpi_mmu_map_end_tag = EVENTHANDLER_REGISTER(vm_map_invalidated,
	    lkpi_mmu_map_end, NULL, EVENTHANDLER_PRI_ANY);
	lkpi_mmu_map_start_tag = EVENTHANDLER_REGISTER(vm_map_invalidating,
	    lkpi_mmu_map_start, NULL, EVENTHANDLER_PRI_ANY);
}
SYSINIT(lkpi_mmu, SI_SUB_EVENTHANDLER + 1, SI_ORDER_SECOND, lkpi_mmu_init, NULL);

static void
lkpi_mmu_uninit(void *arg __unused)
{

	EVENTHANDLER_DEREGISTER(vmspace_retire, lkpi_mmu_retire_tag);
	EVENTHANDLER_DEREGISTER(vm_map_invalidating, lkpi_mmu_map_start_tag);
	EVENTHANDLER_DEREGISTER(vm_map_invalidated, lkpi_mmu_map_end_tag);
}
SYSUNINIT(lkpi_mmu, SI_SUB_EVENTHANDLER + 1, SI_ORDER_SECOND, lkpi_mmu_uninit,
    NULL);
