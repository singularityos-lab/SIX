#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

import os
from pathlib import Path
import shutil
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
if len(sys.argv) != 2:
    raise SystemExit("usage: test-rollback-inputs.py <authentication-directory>")
supplied = Path(sys.argv[1])
checker = ROOT / "tools/six/tpm/check-rollback-auth.py"
faults = (None, "digest", "header", "sequence", "timestamp", "duplicate",
          "missing", "linked", "identical", "oversized")
for fault in faults:
    with tempfile.TemporaryDirectory(prefix="six-rollback-input-") as temporary:
        work = Path(temporary)
        for name in ("inputs", "rollback-auth.h", "valid.auth", "damaged.auth"):
            shutil.copyfile(supplied / name, work / name)
        inventory = work / "inputs"
        if fault == "digest":
            file = work / "valid.auth"
            file.write_bytes(file.read_bytes() + b"\0")
        elif fault == "header":
            file = work / "rollback-auth.h"
            file.write_text(file.read_text() + "int injected;\n")
        elif fault == "sequence":
            lines = inventory.read_text().splitlines()
            inventory.write_text("\n".join("sequence=0" if line.startswith("sequence=")
                                         else line for line in lines) + "\n")
        elif fault == "timestamp":
            inventory.write_text(inventory.read_text().replace("timestamp=", "timestamp=invalid"))
        elif fault == "duplicate":
            inventory.write_text(inventory.read_text() + "sequence=2\n")
        elif fault == "missing":
            (work / "valid.auth").unlink()
        elif fault == "linked":
            (work / "valid.auth").unlink()
            (work / "valid.auth").symlink_to(supplied / "valid.auth")
        elif fault == "identical":
            (work / "damaged.auth").write_bytes((work / "valid.auth").read_bytes())
        elif fault == "oversized":
            inventory.write_bytes(b"x" * 1025)
        result = subprocess.run([sys.executable, "-B", str(checker), str(work)],
                                capture_output=True, env=os.environ)
        if (result.returncode == 0) != (fault is None):
            raise SystemExit("rollback input validation failed: " + str(fault))
print("SIX_ROLLBACK_INPUTS_OK positive=1 negatives=9 scope=host-input-only")
