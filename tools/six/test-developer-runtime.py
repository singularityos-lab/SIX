#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

from pathlib import Path
import hashlib
import os
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
if len(sys.argv) != 2:
    raise SystemExit("usage: test-developer-runtime.py runtime-directory")
source = (ROOT / "tools/six/run-native-root-image.sh").read_text()
start = source.index('if [ "$developer_target" = linuxdynamic64 ]; then\n\t\tfor name')
body = source[start:source.index("\n\telse\n", start)] + "\nfi\n"
runtime = Path(sys.argv[1]).resolve()

for fault in (None, "digest", "symlink", "missing", "interpreter", "dependency"):
    with tempfile.TemporaryDirectory(prefix="six-dynamic-input-") as temporary:
        work = Path(temporary)
        supplied = work / "runtime"
        supplied.mkdir()
        inputs = work / "inputs"
        inputs.mkdir()
        for name in ("entry", "interpreter", "libc"):
            shutil.copyfile(runtime / name, supplied / name)
        entry = supplied / "entry"
        if fault == "interpreter":
            data = entry.read_bytes()
            old = b"/lib64/ld-linux-x86-64.so.2\0"
            if data.count(old) != 1:
                raise SystemExit("fixture has no unique ELF interpreter")
            entry.write_bytes(data.replace(old, old.replace(b"lib64", b"lib65")))
        if fault == "dependency":
            data = entry.read_bytes()
            old = b"libc.so.6\0"
            if data.count(old) != 1:
                raise SystemExit("fixture has no unique libc dependency")
            entry.write_bytes(data.replace(old, b"libc.so.7\0"))
        manifest = "".join(
            f"{name}_sha256={hashlib.sha256((supplied / name).read_bytes()).hexdigest()}\n"
            for name in ("entry", "interpreter", "libc"))
        if fault == "digest":
            offset = len("entry_sha256=")
            wrong = "0" if manifest[offset] != "0" else "1"
            manifest = manifest[:offset] + wrong + manifest[offset + 1:]
        (supplied / "runtime.manifest").write_text(manifest)
        if fault == "symlink":
            entry.unlink()
            entry.symlink_to(runtime / "entry")
        if fault == "missing":
            (supplied / "interpreter").unlink()
        script = ('set -eu\ndeveloper_target=linuxdynamic64\n'
                  'manifest_value() { sed -n "s/^$2=//p" "$1"; }\n' + body)
        result = subprocess.run(["sh", "-c", script], capture_output=True,
                                env=dict(os.environ, inputs=str(inputs),
                                         developer_runtime=str(supplied)))
        if (result.returncode == 0) != (fault is None):
            raise SystemExit(f"dynamic runtime validation: {fault}: {result.stderr!r}")
        if fault is None and (inputs / "developer-target").read_bytes() != entry.read_bytes():
            raise SystemExit("dynamic entry copy differs")

print("SIX_DEVELOPER_RUNTIME_INPUT_OK positive=1 negatives=5 proof=host-input-only")
