#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
checked = 0
for directory in ("sys/six", "sys/security/mac_six"):
    for file in (ROOT / directory).glob("*.c"):
        source = file.read_text()
        if "SIX_DEVELOPMENT_NATIVE" not in source:
            continue
        if '#include "opt_six.h"' not in source:
            raise SystemExit("development options not included: " + str(file.relative_to(ROOT)))
        checked += 1
if checked == 0:
    raise SystemExit("no SIX development option users inspected")
print("SIX_DEVELOPMENT_OPTIONS_OK sources={} scope=source-only".format(checked))
