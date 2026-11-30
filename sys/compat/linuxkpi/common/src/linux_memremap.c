/* SPDX-License-Identifier: BSD-2-Clause */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/kernel.h>
#include <sys/limits.h>
#include <sys/lock.h>
#include <sys/mutex.h>
#include <sys/queue.h>

#include <vm/vm.h>
#include <vm/vm_page.h>
#include <vm/vm_phys.h>

#include <linux/device.h>
#include <linux/err.h>
#include <linux/memremap.h>
#include <linux/slab.h>

struct lkpi_zone_page {
	struct page *head;
	void *data;
	u_int refs;
	u_int order;
};

struct lkpi_dev_pagemap {
	TAILQ_ENTRY(lkpi_dev_pagemap) link;
	struct dev_pagemap *pagemap;
	vm_paddr_t start;
	vm_paddr_t end;
	vm_page_t first;
	struct lkpi_zone_page *pages;
	u_int refs;
	bool closing;
};

static TAILQ_HEAD(, lkpi_dev_pagemap) lkpi_dev_pagemaps =
    TAILQ_HEAD_INITIALIZER(lkpi_dev_pagemaps);
static struct mtx lkpi_dev_pagemap_lock;
MTX_SYSINIT(lkpi_dev_pagemap, &lkpi_dev_pagemap_lock, "lkpi dev pagemap", MTX_DEF);

static int
lkpi_dev_pagemap_match(struct device *dev __unused, void *data, void *arg)
{
	struct lkpi_dev_pagemap *mapping;

	mapping = data;
	return (mapping->pagemap == arg);
}

static void
lkpi_dev_pagemap_release(struct device *dev __unused, void *data)
{
	struct lkpi_dev_pagemap *mapping;

	mapping = data;
	mtx_lock(&lkpi_dev_pagemap_lock);
	mapping->closing = true;
	while (mapping->refs != 0)
		msleep(mapping, &lkpi_dev_pagemap_lock, PZERO, "pgmapdrain", 0);
	TAILQ_REMOVE(&lkpi_dev_pagemaps, mapping, link);
	mapping->pagemap->lkpi_mapping = NULL;
	mtx_unlock(&lkpi_dev_pagemap_lock);

	vm_phys_fictitious_unreg_range(mapping->start, mapping->end);
	kvfree(mapping->pages);
}

void *
devm_memremap_pages(struct device *dev, struct dev_pagemap *pagemap)
{
	struct lkpi_dev_pagemap *mapping;
	int error;

	if (pagemap->type != MEMORY_DEVICE_PRIVATE || pagemap->nr_range != 1 ||
	    pagemap->ops == NULL || pagemap->ops->migrate_to_ram == NULL)
		return (ERR_PTR(-EOPNOTSUPP));
	if (pagemap->range.end == (phys_addr_t)-1)
		return (ERR_PTR(-EINVAL));

	mapping = devres_alloc(lkpi_dev_pagemap_release, sizeof(*mapping),
	    GFP_KERNEL | __GFP_ZERO);
	if (mapping == NULL)
		return (ERR_PTR(-ENOMEM));
	mapping->pagemap = pagemap;
	mapping->start = pagemap->range.start;
	mapping->end = pagemap->range.end + 1;
	if (mapping->start >= mapping->end ||
	    ((mapping->start | mapping->end) & PAGE_MASK) != 0) {
		devres_free(mapping);
		return (ERR_PTR(-EINVAL));
	}
	mapping->pages = kvcalloc(atop(mapping->end - mapping->start),
	    sizeof(*mapping->pages), GFP_KERNEL);
	if (mapping->pages == NULL) {
		devres_free(mapping);
		return (ERR_PTR(-ENOMEM));
	}

	mtx_lock(&lkpi_dev_pagemap_lock);
	if (pagemap->lkpi_mapping != NULL) {
		mtx_unlock(&lkpi_dev_pagemap_lock);
		kvfree(mapping->pages);
		devres_free(mapping);
		return (ERR_PTR(-EBUSY));
	}
	pagemap->lkpi_mapping = mapping;
	mtx_unlock(&lkpi_dev_pagemap_lock);

	error = vm_phys_fictitious_reg_device_range(mapping->start, mapping->end,
	    VM_MEMATTR_DEFAULT);
	if (error != 0) {
		mtx_lock(&lkpi_dev_pagemap_lock);
		pagemap->lkpi_mapping = NULL;
		mtx_unlock(&lkpi_dev_pagemap_lock);
		kvfree(mapping->pages);
		devres_free(mapping);
		return (ERR_PTR(-error));
	}
	mapping->first = PHYS_TO_VM_PAGE(mapping->start);
	KASSERT(mapping->first != NULL, ("missing device PFN descriptors"));
	mtx_lock(&lkpi_dev_pagemap_lock);
	TAILQ_INSERT_HEAD(&lkpi_dev_pagemaps, mapping, link);
	mtx_unlock(&lkpi_dev_pagemap_lock);
	devres_add(dev, mapping);

	/* Private memory has no CPU mapping. */
	return (mapping->first);
}

void
devm_memunmap_pages(struct device *dev, struct dev_pagemap *pagemap)
{

	devres_release(dev, lkpi_dev_pagemap_release, lkpi_dev_pagemap_match,
	    pagemap);
}

static struct lkpi_dev_pagemap *
lkpi_dev_pagemap_lookup(vm_paddr_t addr)
{
	struct lkpi_dev_pagemap *mapping;

	mtx_assert(&lkpi_dev_pagemap_lock, MA_OWNED);
	TAILQ_FOREACH(mapping, &lkpi_dev_pagemaps, link) {
		if (addr >= mapping->start && addr < mapping->end)
			return (mapping);
	}
	return (NULL);
}

static struct lkpi_dev_pagemap *
lkpi_dev_pagemap_find_page(const struct page *page)
{
	struct lkpi_dev_pagemap *mapping;
	vm_paddr_t addr;

	addr = VM_PAGE_TO_PHYS(page);
	mapping = lkpi_dev_pagemap_lookup(addr);
	if (mapping != NULL &&
	    page != &mapping->first[atop(addr - mapping->start)])
		return (NULL);
	return (mapping);
}

struct dev_pagemap *
get_dev_pagemap(unsigned long pfn)
{
	struct lkpi_dev_pagemap *mapping;
	struct dev_pagemap *pagemap;

	if ((vm_paddr_t)pfn > ((vm_paddr_t)-1 >> PAGE_SHIFT))
		return (NULL);
	pagemap = NULL;
	mtx_lock(&lkpi_dev_pagemap_lock);
	mapping = lkpi_dev_pagemap_lookup((vm_paddr_t)pfn << PAGE_SHIFT);
	if (mapping != NULL && !mapping->closing && mapping->refs != UINT_MAX) {
		mapping->refs++;
		pagemap = mapping->pagemap;
	}
	mtx_unlock(&lkpi_dev_pagemap_lock);
	return (pagemap);
}

void
put_dev_pagemap(struct dev_pagemap *pagemap)
{
	struct lkpi_dev_pagemap *mapping;

	mtx_lock(&lkpi_dev_pagemap_lock);
	mapping = pagemap->lkpi_mapping;
	KASSERT(mapping != NULL && mapping->refs != 0,
	    ("unbalanced device pagemap reference"));
	if (--mapping->refs == 0 && mapping->closing)
		wakeup(mapping);
	mtx_unlock(&lkpi_dev_pagemap_lock);
}

/* The caller holds a reference that keeps the page descriptor alive. */
struct dev_pagemap *
page_pgmap(const struct page *page)
{
	struct lkpi_dev_pagemap *mapping;
	struct dev_pagemap *pagemap;

	if ((page->flags & PG_FICTITIOUS) == 0)
		return (NULL);
	pagemap = NULL;
	mtx_lock(&lkpi_dev_pagemap_lock);
	mapping = lkpi_dev_pagemap_find_page(page);
	if (mapping != NULL)
		pagemap = mapping->pagemap;
	mtx_unlock(&lkpi_dev_pagemap_lock);
	return (pagemap);
}

bool
is_zone_device_page(const struct page *page)
{

	return (page_pgmap(page) != NULL);
}

bool
is_device_private_page(const struct page *page)
{
	const struct dev_pagemap *pagemap;

	pagemap = page_pgmap(page);
	return (pagemap != NULL && pagemap->type == MEMORY_DEVICE_PRIVATE);
}

void
zone_device_folio_init(struct folio *folio, struct dev_pagemap *pagemap,
    unsigned int order)
{
	struct lkpi_dev_pagemap *mapping;
	struct page *page;
	unsigned long index, count, i;

	page = &folio->page;
	MPASS(order < sizeof(size_t) * NBBY - PAGE_SHIFT);
	count = 1UL << order;
	mtx_lock(&lkpi_dev_pagemap_lock);
	mapping = lkpi_dev_pagemap_find_page(page);
	MPASS(mapping != NULL && mapping->pagemap == pagemap &&
	    !mapping->closing && mapping->refs != UINT_MAX);
	index = page - mapping->first;
	MPASS(count <= atop(mapping->end - mapping->start) - index);
	for (i = 0; i < count; i++)
		MPASS(mapping->pages[index + i].head == NULL);
	for (i = 0; i < count; i++)
		mapping->pages[index + i].head = page;
	mapping->pages[index].order = order;
	mapping->pages[index].refs = 1;
	mapping->refs++;
	mtx_unlock(&lkpi_dev_pagemap_lock);
}

const struct page *
lkpi_zone_page_head(const struct page *page)
{
	struct lkpi_dev_pagemap *mapping;
	struct page *head;

	mtx_lock(&lkpi_dev_pagemap_lock);
	mapping = lkpi_dev_pagemap_find_page(page);
	head = mapping == NULL ? NULL : mapping->pages[page - mapping->first].head;
	mtx_unlock(&lkpi_dev_pagemap_lock);
	return (head != NULL ? head : page);
}

static struct lkpi_zone_page *
lkpi_zone_page_slot(struct lkpi_dev_pagemap *mapping, const struct page *page)
{
	struct page *head;

	head = mapping->pages[page - mapping->first].head;
	MPASS(head != NULL);
	return (&mapping->pages[head - mapping->first]);
}

unsigned int
lkpi_zone_folio_order(const struct folio *folio)
{
	struct lkpi_dev_pagemap *mapping;
	unsigned int order;

	mtx_lock(&lkpi_dev_pagemap_lock);
	mapping = lkpi_dev_pagemap_find_page(&folio->page);
	order = mapping == NULL ? 0 :
	    lkpi_zone_page_slot(mapping, &folio->page)->order;
	mtx_unlock(&lkpi_dev_pagemap_lock);
	return (order);
}

void *
folio_zone_device_data(const struct folio *folio)
{
	struct lkpi_dev_pagemap *mapping;
	void *data;

	mtx_lock(&lkpi_dev_pagemap_lock);
	mapping = lkpi_dev_pagemap_find_page(&folio->page);
	MPASS(mapping != NULL);
	data = lkpi_zone_page_slot(mapping, &folio->page)->data;
	mtx_unlock(&lkpi_dev_pagemap_lock);
	return (data);
}

void
folio_set_zone_device_data(struct folio *folio, void *data)
{
	struct lkpi_dev_pagemap *mapping;

	mtx_lock(&lkpi_dev_pagemap_lock);
	mapping = lkpi_dev_pagemap_find_page(&folio->page);
	MPASS(mapping != NULL);
	lkpi_zone_page_slot(mapping, &folio->page)->data = data;
	mtx_unlock(&lkpi_dev_pagemap_lock);
}

bool
lkpi_zone_page_get(struct page *page)
{
	struct lkpi_dev_pagemap *mapping;
	struct lkpi_zone_page *slot;

	mtx_lock(&lkpi_dev_pagemap_lock);
	mapping = lkpi_dev_pagemap_find_page(page);
	if (mapping != NULL) {
		slot = lkpi_zone_page_slot(mapping, page);
		MPASS(slot->refs != 0 && slot->refs != UINT_MAX);
		slot->refs++;
	}
	mtx_unlock(&lkpi_dev_pagemap_lock);
	return (mapping != NULL);
}

bool
lkpi_zone_page_put(struct page *page)
{
	struct lkpi_dev_pagemap *mapping;
	struct lkpi_zone_page *slot;
	struct dev_pagemap *pagemap;
	struct folio *folio;
	unsigned long count;

	mtx_lock(&lkpi_dev_pagemap_lock);
	mapping = lkpi_dev_pagemap_find_page(page);
	if (mapping == NULL) {
		mtx_unlock(&lkpi_dev_pagemap_lock);
		return (false);
	}
	slot = lkpi_zone_page_slot(mapping, page);
	MPASS(slot->refs != 0);
	if (--slot->refs != 0) {
		mtx_unlock(&lkpi_dev_pagemap_lock);
		return (true);
	}
	folio = (struct folio *)slot->head;
	count = 1UL << slot->order;
	pagemap = mapping->pagemap;
	mtx_unlock(&lkpi_dev_pagemap_lock);

	/* Keep the descriptor and its data alive for the callback. */
	if (pagemap->ops->folio_free != NULL)
		pagemap->ops->folio_free(folio);

	mtx_lock(&lkpi_dev_pagemap_lock);
	memset(slot, 0, count * sizeof(*slot));
	mtx_unlock(&lkpi_dev_pagemap_lock);
	put_dev_pagemap(pagemap);
	return (true);
}
