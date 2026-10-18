#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
source = (ROOT / "sys/six/six_handle.c").read_text()
start = source.index("\nsys_six_sxi_image_admit(")
end = source.index("\nstatic int\n", start)
body = source[start:end]


def check(text):
    operations = (
        "six_sxi_issuer_check(table)",
        "mac_six_effect_guard_enter(",
        "six_sxi_open(uap->admission_path",
        "six_sxi_admit_file_check(td, admission_nd.ni_vp,",
        "attr.va_size != SIX_SXI_ADMIT_DESC_SIZE",
        'if (error == 0) {\n\t\tstage = "admission-read";',
        "vn_rdwr(UIO_READ, admission_nd.ni_vp, desc,",
        "IO_NODELOCKED | IO_NOMACCHECK",
        "VOP_UNLOCK(admission_nd.ni_vp)",
        "if (resid != 0)",
        "six_sxi_admit_desc_check(desc, table->sht_policy_epoch)",
        "six_sxi_image_alloc(td, table, admission_nd.ni_vp",
        "six_handle_install_object(table, object, SIX_RIGHTS_SXI_IMAGE,",
        "mac_six_effect_guard_exit(&effect_guard)",
    )
    if any(text.count(operation) != 1 for operation in operations):
        return False
    positions = [text.index(operation) for operation in operations]
    return positions == sorted(positions) and (
        "VERIEXEC_SIX_SXI_ADMISSION, NULL, SIX_SXI_ADMIT_DESC_SIZE" in text)


if not check(body):
    raise SystemExit("SXI descriptor read is not guarded and authenticated")
mutants = (
    body.replace("IO_NODELOCKED | IO_NOMACCHECK", "IO_NODELOCKED"),
    body.replace("six_sxi_issuer_check(table)", "0"),
    body.replace("mac_six_effect_guard_enter(", "unused_guard("),
    body.replace("six_sxi_admit_file_check(td, admission_nd.ni_vp,", "unchecked("),
    body.replace("attr.va_size != SIX_SXI_ADMIT_DESC_SIZE", "false"),
    body.replace("VERIEXEC_SIX_SXI_ADMISSION, NULL, SIX_SXI_ADMIT_DESC_SIZE", "0, NULL, 0"),
    body.replace('if (error == 0) {\n\t\tstage = "admission-read";',
                 '{\n\t\tstage = "admission-read";'),
    body.replace("if (resid != 0)", "if (false)"),
    body.replace("six_sxi_admit_desc_check(desc, table->sht_policy_epoch)", "0"),
)
if any(check(mutant) for mutant in mutants):
    raise SystemExit("unauthenticated SXI descriptor read accepted")
print("SIX_SXI_ADMISSION_READ_OK signed=1 guarded=1 bounded=1 negatives=9 scope=source-only")
