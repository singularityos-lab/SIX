/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _SYS_SIX_ABI_H_
#define	_SYS_SIX_ABI_H_

#define	SIX_ABI_NOTE_VENDOR		"SIX"
#define	SIX_ABI_NOTE_NAMESZ		4
#define	SIX_ABI_NOTE_ALIGN		4
#define	NT_SIX_ABI			1

#define	SIX_ABI_EPOCH			0
#define	SIX_ABI_KERNEL_BUILD_ID		1
#define	SIX_ABI_SUPPORTED_FEATURES	0

#define	SIX_ABI_NOTE_SIZE		40
#define	SIX_ABI_INFO_SIZE		48
#define	SIX_ABI_INFO_SIZE_OFFSET	0
#define	SIX_ABI_INFO_EPOCH_OFFSET	4
#define	SIX_ABI_INFO_FEATURES_OFFSET	8
#define	SIX_ABI_INFO_BUILD_ID_OFFSET	16
#define	SIX_ABI_INFO_PERSONALITY_OFFSET	24
#define	SIX_ABI_INFO_RESERVED0_OFFSET	28
#define	SIX_ABI_INFO_RESERVED_OFFSET	32

#define	SIX_PERSONALITY_NATIVE		1

#ifndef __ASSEMBLER__
#include <sys/types.h>

struct six_abi_note {
	uint32_t	san_epoch;
	uint32_t	san_size;
	uint64_t	san_required_features;
	uint64_t	san_min_kernel_build_id;
	uint64_t	san_reserved[2];
};

struct six_abi_info {
	uint32_t	sai_size;
	uint32_t	sai_epoch;
	uint64_t	sai_features;
	uint64_t	sai_kernel_build_id;
	uint32_t	sai_personality;
	uint32_t	sai_reserved0;
	uint64_t	sai_reserved[2];
};
#endif

#endif /* !_SYS_SIX_ABI_H_ */
