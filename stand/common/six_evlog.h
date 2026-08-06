/*-
 * Copyright (c) 2026 Sinty.
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED ``AS IS'' AND ANY EXPRESS OR IMPLIED
 * WARRANTIES ARE DISCLAIMED.
 */

/*
 * SIX measured-boot event log.
 *
 * A PCR is 32 opaque bytes; without a log a mismatch is undebuggable and
 * an operator cannot tell a legitimate update from an attack.  The loader
 * records every extend here and publishes the log to the kernel as a
 * preloaded metadata blob (MODINFOMD_SIX_EVLOG) and, for convenience, as
 * loader environment variables.
 *
 * The on-wire blob is little-endian to match the loader/kernel host.
 */
#ifndef _SIX_EVLOG_H_
#define _SIX_EVLOG_H_

#include <sys/types.h>

#define	SIX_EVLOG_MAGIC		0x53495845u	/* "SIXE" */
#define	SIX_EVLOG_VERSION	1u
#define	SIX_EVLOG_MAX		64
#define	SIX_EVLOG_DIGEST_LEN	32
#define	SIX_EVLOG_DESC_LEN	48

struct six_evlog_entry {
	uint32_t	se_pcr;
	uint32_t	se_evtype;
	uint8_t		se_digest[SIX_EVLOG_DIGEST_LEN];
	char		se_desc[SIX_EVLOG_DESC_LEN];
};

struct six_evlog_hdr {
	uint32_t	sh_magic;
	uint32_t	sh_version;
	uint32_t	sh_count;
	uint32_t	sh_reserved;
};

void	six_evlog_init(void);
void	six_evlog_record(uint32_t pcr, uint32_t evtype,
	    const unsigned char *digest, size_t dlen, const char *desc);
void	six_evlog_export(void);

#endif /* _SIX_EVLOG_H_ */
