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
 * SIX measured-boot event log, modelled on stand/common/metadata.c: the
 * loader accumulates the events it extended and hands them to the kernel
 * as a preloaded metadata blob attached to the kernel file, exactly like
 * md_load_dual() attaches MODINFOMD_ENVP and friends.
 *
 * The log is also exported to loader environment variables so a mismatch
 * is debuggable straight from the loader prompt without a running kernel.
 */

#include <stand.h>
#include <sys/param.h>
#include <sys/linker.h>

#include "bootstrap.h"
#include "modinfo.h"
#include "six_evlog.h"

static struct six_evlog_entry six_evlog[SIX_EVLOG_MAX];
static uint8_t six_evlog_initial[SIX_EVLOG_INITIAL_COUNT]
    [SIX_EVLOG_DIGEST_LEN];
static uint32_t six_evlog_count;
static int six_evlog_initial_ready;
static int six_evlog_ready;

void
six_evlog_init(void)
{

	if (six_evlog_ready)
		return;
	six_evlog_count = 0;
	memset(six_evlog, 0, sizeof(six_evlog));
	memset(six_evlog_initial, 0, sizeof(six_evlog_initial));
	six_evlog_initial_ready = 0;
	six_evlog_ready = 1;
}

void
six_evlog_set_initial(const unsigned char initial
    [SIX_EVLOG_INITIAL_COUNT][SIX_EVLOG_DIGEST_LEN])
{

	six_evlog_init();
	memcpy(six_evlog_initial, initial, sizeof(six_evlog_initial));
	six_evlog_initial_ready = 1;
}

/*
 * Record one measured-boot event.  The EFI hook supplies the exact digest
 * extended into the SHA-256 bank so the kernel can replay the transcript.
 */
void
six_evlog_record(uint32_t pcr, uint32_t evtype, const unsigned char *digest,
    size_t dlen, const char *desc)
{
	struct six_evlog_entry *e;

	six_evlog_init();
	if (six_evlog_count >= SIX_EVLOG_MAX)
		return;

	e = &six_evlog[six_evlog_count];
	e->se_pcr = pcr;
	e->se_evtype = evtype;
	if (digest != NULL && dlen > 0) {
		if (dlen > SIX_EVLOG_DIGEST_LEN)
			dlen = SIX_EVLOG_DIGEST_LEN;
		memcpy(e->se_digest, digest, dlen);
	}
	if (desc != NULL) {
		strncpy(e->se_desc, desc, SIX_EVLOG_DESC_LEN - 1);
		e->se_desc[SIX_EVLOG_DESC_LEN - 1] = '\0';
	}
	six_evlog_count++;
}

/*
 * Serialize the log and (a) attach it to the kernel file as a preloaded
 * metadata blob, and (b) publish a readable summary to the loader
 * environment.  Called once, just before the kernel is executed.
 */
void
six_evlog_export(void)
{
	struct preloaded_file *kfp;
	struct six_evlog_hdr *hdr;
	uint8_t *blob;
	size_t blobsz;
	uint32_t i;
	char name[32];
	char val[96];

	if (!six_evlog_ready || !six_evlog_initial_ready ||
	    six_evlog_count == 0)
		return;

	blobsz = sizeof(struct six_evlog_hdr) +
	    (size_t)six_evlog_count * sizeof(struct six_evlog_entry);
	blob = malloc(blobsz);
	if (blob != NULL) {
		hdr = (struct six_evlog_hdr *)blob;
		hdr->sh_magic = SIX_EVLOG_MAGIC;
		hdr->sh_version = SIX_EVLOG_VERSION;
		hdr->sh_header_size = sizeof(*hdr);
		hdr->sh_entry_size = sizeof(struct six_evlog_entry);
		hdr->sh_total_size = blobsz;
		hdr->sh_count = six_evlog_count;
		hdr->sh_flags = SIX_EVLOG_F_INITIAL;
		hdr->sh_reserved = 0;
		memcpy(hdr->sh_initial, six_evlog_initial,
		    sizeof(hdr->sh_initial));
		memcpy(blob + sizeof(*hdr), six_evlog,
		    (size_t)six_evlog_count * sizeof(struct six_evlog_entry));

		kfp = file_findfile(NULL, md_kerntype);
		if (kfp != NULL)
			file_addmetadata(kfp, MODINFOMD_SIX_EVLOG, blobsz,
			    blob);
		free(blob);
	}

	/* Readable summary: one env var per event, plus a count. */
	snprintf(val, sizeof(val), "%u", six_evlog_count);
	setenv("six.evlog.count", val, 1);
	for (i = 0; i < six_evlog_count; i++) {
		snprintf(name, sizeof(name), "six.evlog.%u", i);
		snprintf(val, sizeof(val), "pcr=%u type=0x%x %s",
		    six_evlog[i].se_pcr, six_evlog[i].se_evtype,
		    six_evlog[i].se_desc);
		setenv(name, val, 1);
	}
}
