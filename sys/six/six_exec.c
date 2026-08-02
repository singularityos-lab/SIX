/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include "opt_six.h"

#include <sys/param.h>
#include <sys/imgact_elf.h>
#include <sys/six_abi.h>
#include <sys/systm.h>

#include <machine/elf.h>

_Static_assert(sizeof(struct six_abi_note) == SIX_ABI_NOTE_SIZE,
    "SIX ABI note size changed");
_Static_assert(sizeof(struct six_abi_info) == SIX_ABI_INFO_SIZE,
    "SIX ABI info size changed");
_Static_assert(offsetof(struct six_abi_info, sai_size) ==
    SIX_ABI_INFO_SIZE_OFFSET, "SIX ABI size offset changed");
_Static_assert(offsetof(struct six_abi_info, sai_epoch) ==
    SIX_ABI_INFO_EPOCH_OFFSET, "SIX ABI epoch offset changed");
_Static_assert(offsetof(struct six_abi_info, sai_features) ==
    SIX_ABI_INFO_FEATURES_OFFSET, "SIX ABI feature offset changed");
_Static_assert(offsetof(struct six_abi_info, sai_kernel_build_id) ==
    SIX_ABI_INFO_BUILD_ID_OFFSET, "SIX ABI build ID offset changed");
_Static_assert(offsetof(struct six_abi_info, sai_personality) ==
    SIX_ABI_INFO_PERSONALITY_OFFSET, "SIX ABI personality offset changed");
_Static_assert(offsetof(struct six_abi_info, sai_reserved0) ==
    SIX_ABI_INFO_RESERVED0_OFFSET, "SIX ABI reserved offset changed");
_Static_assert(offsetof(struct six_abi_info, sai_reserved) ==
    SIX_ABI_INFO_RESERVED_OFFSET, "SIX ABI reserved array offset changed");

static bool
six_trans_abi(const Elf_Note *note, int32_t *osrel)
{
	const struct six_abi_note *desc;
	uintptr_t p;

#ifndef SIX_DEVELOPMENT_NATIVE
	return (false);
#endif
	if (note->n_descsz != sizeof(*desc))
		return (false);
	p = (uintptr_t)(note + 1);
	p += roundup2(note->n_namesz, SIX_ABI_NOTE_ALIGN);
	desc = (const struct six_abi_note *)p;
	if (desc->san_size != sizeof(*desc) ||
	    desc->san_epoch != SIX_ABI_EPOCH ||
	    (desc->san_required_features &
	    ~SIX_ABI_SUPPORTED_FEATURES) != 0 ||
	    desc->san_min_kernel_build_id > SIX_ABI_KERNEL_BUILD_ID ||
	    desc->san_reserved[0] != 0 || desc->san_reserved[1] != 0)
		return (false);
	*osrel = SIX_ABI_EPOCH;
	return (true);
}

const Elf_Brandnote __elfN(six_brandnote) = {
	.hdr = {
		.n_namesz = SIX_ABI_NOTE_NAMESZ,
		.n_descsz = ELF_NOTE_DESC_SIZE_ANY,
		.n_type = NT_SIX_ABI,
	},
	.vendor = SIX_ABI_NOTE_VENDOR,
	.flags = BN_TRANSLATE_OSREL | BN_REJECT_INVALID,
	.trans_osrel = six_trans_abi,
};
