#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

from pathlib import Path
import os
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
source = (ROOT / "tools/six/run-root-trust-image.sh").read_text()

for prefix, variable in (("", "kernel_root"),
                         ("arm64_", "arm64_kernel_root")):
    start = source.index(f"\n{prefix}incremental=0\n")
    end = source.index("\nSIX_OBJROOT=", start)
    block = source[start:end]
    for complete, incomplete in ((False, False), (True, False),
                                 (False, True), (True, True)):
        with tempfile.TemporaryDirectory(prefix="six-root-resume-") as work:
            directory = Path(work)
            if complete:
                (directory / "six-kernel-build.manifest").touch()
            if incomplete:
                (directory / "six-kernel-build.manifest.tmp").touch()
            env = dict(os.environ, **{variable: work})
            result = subprocess.run(
                ["sh", "-eu", "-c", block +
                 f'\nprintf "%s %s" "${prefix}incremental" '
                 f'"${prefix}reuse_toolchain"'],
                env=env, check=True, capture_output=True, text=True)
            expected = "1 1" if complete or incomplete else "0 0"
            if result.stdout != expected:
                raise SystemExit(f"wrong resume mode: {prefix} "
                                 f"{complete=} {incomplete=} {result.stdout=}")

print("SIX_ROOT_TRUST_RESUME_OK cases=8 scope=driver-selection")
