/*-
 * Copyright (c) 2023-2025 Bjoern A. Zeeb
 *
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef	_LINUXKPI_NET_PAGE_POOL_HELPERS_H
#define	_LINUXKPI_NET_PAGE_POOL_HELPERS_H

#include <linux/kernel.h>	/* pr_debug */
#include <linux/types.h>
#include <linux/dma-mapping.h>
#include <linux/err.h>
#include <linux/gfp.h>
#include <linux/mm.h>
#include <linux/slab.h>
#include <net/page_pool/types.h>

static inline struct page_pool *
page_pool_create(const struct page_pool_params *ppparams)
{
	struct page_pool *ppool;

	ppool = kzalloc(sizeof(*ppool), GFP_KERNEL);
	if (ppool == NULL)
		return (ERR_PTR(-ENOMEM));
	ppool->dma_dir = ppparams->dma_dir;
	return (ppool);
}

static inline void
page_pool_destroy(struct page_pool *ppool)
{
	kfree(ppool);
}

/*
 * Each fragment owns an order 0 page, which is what skb_free_frag() and
 * kfree_skb() release.  The bus address is the physical address because no
 * IOMMU translates these devices; DMAR stays off.
 */
static inline struct page *
page_pool_alloc_frag(struct page_pool *ppool, uint32_t *offset, size_t size,
    gfp_t gfp)
{

	if (size > PAGE_SIZE)
		return (NULL);
	*offset = 0;
	return (alloc_page(gfp));
}

static inline struct page *
page_pool_dev_alloc_frag(struct page_pool *ppool, uint32_t *offset,
    size_t size)
{
	return (page_pool_alloc_frag(ppool, offset, size,
	    GFP_ATOMIC | __GFP_NOWARN));
}

static inline dma_addr_t
page_pool_get_dma_addr(struct page *page)
{
	return (VM_PAGE_TO_PHYS(page));
}

static inline enum dma_data_direction
page_pool_get_dma_dir(const struct page_pool *ppool)
{
	return (ppool->dma_dir);
}

static inline void
page_pool_put_full_page(struct page_pool *ppool, struct page *page,
    bool allow_direct)
{
	__free_page(page);
}

static inline int
page_pool_ethtool_stats_get_count(void)
{

	pr_debug("%s: TODO\n", __func__);
	return (0);
}

static inline uint8_t *
page_pool_ethtool_stats_get_strings(uint8_t *x)
{

	pr_debug("%s: TODO\n", __func__);
	return (x);
}

#define	pp_page_to_nmdesc(page)						\
	(&(struct { struct page_pool *pp; }){ .pp = NULL })

#endif	/* _LINUXKPI_NET_PAGE_POOL_HELPERS_H */
