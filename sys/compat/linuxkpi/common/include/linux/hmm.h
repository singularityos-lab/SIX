/* SPDX-License-Identifier: BSD-2-Clause */

#ifndef _LINUXKPI_LINUX_HMM_H_
#define	_LINUXKPI_LINUX_HMM_H_

#include <linux/bits.h>
#include <linux/page.h>

struct mmu_interval_notifier;

#define	HMM_PFN_VALID		(1UL << (BITS_PER_LONG - 1))
#define	HMM_PFN_WRITE		(1UL << (BITS_PER_LONG - 2))
#define	HMM_PFN_ERROR		(1UL << (BITS_PER_LONG - 3))
#define	HMM_PFN_DMA_MAPPED	(1UL << (BITS_PER_LONG - 4))
#define	HMM_PFN_P2PDMA		(1UL << (BITS_PER_LONG - 5))
#define	HMM_PFN_P2PDMA_BUS	(1UL << (BITS_PER_LONG - 6))
#define	HMM_PFN_ORDER_SHIFT	(BITS_PER_LONG - 11)
#define	HMM_PFN_FLAGS		(~0UL << HMM_PFN_ORDER_SHIFT)
#define	HMM_PFN_REQ_FAULT	HMM_PFN_VALID
#define	HMM_PFN_REQ_WRITE	HMM_PFN_WRITE

#define	HMM_RANGE_DEFAULT_TIMEOUT 1000

struct hmm_range {
	struct mmu_interval_notifier *notifier;
	unsigned long notifier_seq;
	unsigned long start;
	unsigned long end;
	unsigned long *hmm_pfns;
	unsigned long default_flags;
	unsigned long pfn_flags_mask;
	void *dev_private_owner;
};

static inline phys_addr_t
hmm_pfn_to_phys(unsigned long pfn)
{

	return ((phys_addr_t)(pfn & ~HMM_PFN_FLAGS) << PAGE_SHIFT);
}

static inline struct page *
hmm_pfn_to_page(unsigned long pfn)
{

	return (PHYS_TO_VM_PAGE(hmm_pfn_to_phys(pfn)));
}

static inline unsigned int
hmm_pfn_to_map_order(unsigned long pfn)
{

	return ((pfn & (0x1fUL << HMM_PFN_ORDER_SHIFT)) >> HMM_PFN_ORDER_SHIFT);
}

int hmm_range_fault(struct hmm_range *range);
int hmm_range_fault_unlocked_timeout(struct hmm_range *range,
    unsigned long timeout);

#endif /* _LINUXKPI_LINUX_HMM_H_ */
