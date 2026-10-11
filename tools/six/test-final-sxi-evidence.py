#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

from pathlib import Path
import hashlib
import os
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
source = (ROOT / "tools/six/run-kernel-final-gate.sh").read_text()
start = source.index("manifest_value()\n")
functions = source[start:source.index("\nrequire_positive_uint64()", start)]
start = source.index('test "$(manifest_value "$sxi_evidence" certification_scope)"')
body = source[start:source.index("\nrequire_line 'SIX_SXI_LAUNCH_OK", start)]
pairs = (
    ("native_sxi_launch", "native-sxi-launch"),
    ("native_sxi_entry", "native-sxi-entry"),
    ("sxi_admission", "sxi-admission"),
    ("sxi_manifest", "sxi-manifest"),
    ("sxi_publisher", "sxi-publisher"),
)
faults = [None, "scope", "dirty", "source_run", "target_mode", "target_hash",
          "log_hash", "duplicate", "missing"] + [key for key, _ in pairs]
for fault in faults:
    with tempfile.TemporaryDirectory(prefix="six-final-sxi-") as temporary:
        run = Path(temporary)
        (run / "inputs").mkdir()
        (run / "sxi-launch").mkdir()
        target = run / "sxi-launch/target.qcow2"
        target.write_bytes(b"retained-target-fixture")
        log = run / "positive.log"
        log.write_bytes(b"retained-log-fixture")
        outer = {"certification_scope": "kernel-sxi-launch", "source_status": "clean"}
        for key, name in pairs:
            data = name.encode()
            (run / "inputs" / name).write_bytes(data)
            outer[key + "_sha256"] = hashlib.sha256(data).hexdigest()
        inner = {
            "source_run": str(run), "target_mode": "sxi-launch",
            "target_sha256": hashlib.sha256(target.read_bytes()).hexdigest(),
            "positive_log_sha256": hashlib.sha256(log.read_bytes()).hexdigest(),
        }
        if fault == "scope":
            outer["certification_scope"] = "measured-boot-diagnostic"
        elif fault == "dirty":
            outer["source_status"] = "dirty"
        elif fault == "source_run":
            inner["source_run"] = str(run.parent)
        elif fault == "target_mode":
            inner["target_mode"] = "launch-root"
        elif fault == "target_hash":
            target.write_bytes(b"changed-target-fixture")
        elif fault == "log_hash":
            log.write_bytes(b"changed-log-fixture")
        elif fault == "missing":
            del outer["source_status"]
        elif fault in dict(pairs):
            outer[fault + "_sha256"] = "0" * 64
        evidence = run / "evidence.manifest"
        measured = run / "measured.manifest"
        evidence.write_text("".join(f"{key}={value}\n" for key, value in outer.items()))
        measured.write_text("".join(f"{key}={value}\n" for key, value in inner.items()) +
                            ("target_mode=sxi-launch\n" if fault == "duplicate" else ""))
        result = subprocess.run(["sh", "-c", "set -eu\n" + functions + body],
                                capture_output=True, env=dict(os.environ,
                                sxi_dir=str(run), sxi_evidence=str(evidence),
                                sxi_measured=str(measured), sxi_log=str(log)))
        if (result.returncode == 0) != (fault is None):
            raise SystemExit(f"final SXI evidence: {fault}: {result.stderr!r}")

print(f"SIX_FINAL_SXI_EVIDENCE_OK positive=1 negatives={len(faults) - 1} "
      "proof=host-evidence-bindings")
