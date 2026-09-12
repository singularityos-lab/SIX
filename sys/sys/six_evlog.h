/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _SYS_SIX_EVLOG_H_
#define	_SYS_SIX_EVLOG_H_

#include <sys/types.h>

#define	SIX_EVLOG_MAGIC		0x53495845u
#define	SIX_EVLOG_VERSION	2u
#define	SIX_EVLOG_MAX		64
#define	SIX_EVLOG_DIGEST_LEN	32
#define	SIX_EVLOG_DESC_LEN	48
#define	SIX_EVLOG_INITIAL_COUNT	3
#define	SIX_EVLOG_F_INITIAL	0x00000001u

struct six_evlog_entry {
	uint32_t	se_pcr;
	uint32_t	se_evtype;
	uint8_t		se_digest[SIX_EVLOG_DIGEST_LEN];
	char		se_desc[SIX_EVLOG_DESC_LEN];
};

struct six_evlog_hdr {
	uint32_t	sh_magic;
	uint32_t	sh_version;
	uint32_t	sh_header_size;
	uint32_t	sh_entry_size;
	uint32_t	sh_total_size;
	uint32_t	sh_count;
	uint32_t	sh_flags;
	uint32_t	sh_reserved;
	uint8_t		sh_initial[SIX_EVLOG_INITIAL_COUNT]
			    [SIX_EVLOG_DIGEST_LEN];
};

#endif /* _SYS_SIX_EVLOG_H_ */
