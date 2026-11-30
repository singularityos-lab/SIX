/* SPDX-License-Identifier: BSD-2-Clause */

#ifndef _LINUXKPI_LINUX_MEMREMAP_H_
#define	_LINUXKPI_LINUX_MEMREMAP_H_

#include <linux/mm_types.h>

struct device;
struct dev_pagemap;
struct lkpi_dev_pagemap;
struct vm_fault;

enum memory_type {
	MEMORY_DEVICE_PRIVATE = 1,
	MEMORY_DEVICE_COHERENT,
	MEMORY_DEVICE_FS_DAX,
	MEMORY_DEVICE_GENERIC,
	MEMORY_DEVICE_PCI_P2PDMA,
};

struct dev_pagemap_ops {
	void (*folio_free)(struct folio *);
	vm_fault_t (*migrate_to_ram)(struct vm_fault *);
	int (*memory_failure)(struct dev_pagemap *, unsigned long,
	    unsigned long, int);
	void (*folio_split)(struct folio *, struct folio *);
};

/* Xe reserves one physical interval per VRAM region. */
struct dev_pagemap {
	const struct dev_pagemap_ops *ops;
	void *owner;
	enum memory_type type;
	int nr_range;
	struct {
		phys_addr_t start;
		phys_addr_t end;
	} range;
	struct lkpi_dev_pagemap *lkpi_mapping;
};

void *devm_memremap_pages(struct device *, struct dev_pagemap *);
void devm_memunmap_pages(struct device *, struct dev_pagemap *);
struct dev_pagemap *get_dev_pagemap(unsigned long);
void put_dev_pagemap(struct dev_pagemap *);
struct dev_pagemap *page_pgmap(const struct page *);
bool is_zone_device_page(const struct page *);
bool is_device_private_page(const struct page *);
static inline bool
pgmap_pfn_valid(struct dev_pagemap *pagemap, unsigned long pfn)
{

	return (pagemap->nr_range == 1 &&
	    pagemap->range.start <= pagemap->range.end &&
	    pfn >= (pagemap->range.start >> PAGE_SHIFT) &&
	    pfn <= (pagemap->range.end >> PAGE_SHIFT));
}
void zone_device_folio_init(struct folio *, struct dev_pagemap *, unsigned int);
void *folio_zone_device_data(const struct folio *);
void folio_set_zone_device_data(struct folio *, void *);
const struct page *lkpi_zone_page_head(const struct page *);
unsigned int lkpi_zone_folio_order(const struct folio *);
bool lkpi_zone_page_get(struct page *);
bool lkpi_zone_page_put(struct page *);

#endif /* _LINUXKPI_LINUX_MEMREMAP_H_ */
