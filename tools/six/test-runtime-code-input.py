#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

import hashlib
import os
from pathlib import Path
import subprocess
import tempfile


root = Path(__file__).resolve().parents[2]
driver = (root / "tools/six/run-native-root-image.sh").read_text()
start = driver.index('\t\ttest -f "$developer_runtime/runtime.manifest"')
end = driver.index('\n\t\ttest "$(manifest_value "$inputs/runtime.manifest" target_base_sha256)"', start)
selection = driver[start:end]
script = '''set -eu
developer_runtime=$1
inputs=$2
manifest_value() {
    awk -F= -v key="$2" '$1 == key { print $2 }' "$1"
}
''' + selection
catalog = b"/usr/local/bin/helper.sh sha256=" + b"a" * 64 + b"\n"
pin = hashlib.sha256(catalog).hexdigest()
cases = ("code", "legacy", "both", "missing", "linked-code", "linked-legacy",
         "dangling-code", "dangling-legacy", "directory", "wrong-pin", "linked-manifest")
with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as temporary:
    work = Path(temporary)
    for case in cases:
        runtime = work / case
        runtime.mkdir()
        inputs = work / f"{case}-inputs"
        inputs.mkdir()
        manifest = runtime / "runtime.manifest"
        manifest.write_text(f"inventory_sha256={pin}\n")
        name = "runtime-elf.inventory" if case in ("legacy", "linked-legacy", "dangling-legacy") \
            else "runtime-code.inventory"
        inventory = runtime / name
        if case in ("linked-code", "linked-legacy"):
            outside = work / f"{case}-outside"
            outside.write_bytes(catalog)
            inventory.symlink_to(outside)
        elif case in ("dangling-code", "dangling-legacy"):
            inventory.symlink_to(work / "absent")
        elif case == "directory":
            inventory.mkdir()
        elif case != "missing":
            inventory.write_bytes(catalog)
        if case == "both":
            (runtime / "runtime-elf.inventory").write_bytes(catalog)
        elif case == "wrong-pin":
            manifest.write_text(f"inventory_sha256={'0' * 64}\n")
        elif case == "linked-manifest":
            outside = work / "manifest-outside"
            manifest.rename(outside)
            manifest.symlink_to(outside)
        result = subprocess.run(["sh", "-c", script, "test", str(runtime), str(inputs)],
                                capture_output=True)
        if (result.returncode == 0) != (case in ("code", "legacy")):
            raise SystemExit(f"runtime code selection differs: {case}: {result.stderr!r}")
        if result.returncode == 0 and \
                (inputs / "runtime-code.inventory").read_bytes() != catalog:
            raise SystemExit("runtime code selection changed catalog bytes")
print("SIX_RUNTIME_CODE_INPUT_OK positive=2 negative=9 scope=host-input-only")
