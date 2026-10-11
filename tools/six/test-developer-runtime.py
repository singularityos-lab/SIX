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
if len(sys.argv) not in (2, 3):
    raise SystemExit("usage: test-developer-runtime.py runtime-directory "
                     "[linuxdynamic32|linuxdynamic64]")
target = sys.argv[2] if len(sys.argv) == 3 else "linuxdynamic64"
if target not in ("linuxdynamic32", "linuxdynamic64"):
    raise SystemExit("invalid dynamic Linux target")
source = (ROOT / "tools/six/run-native-root-image.sh").read_text()
settings = source[source.index("developer_dynamic=0\n"):source.index("\nboot_linux=")]
start = source.index('if [ "$developer_dynamic" -eq 1 ]; then\n\t\tfor name')
body = source[start:source.index("\n\telse\n", start)] + "\nfi\n"
runtime = Path(sys.argv[1]).resolve()

for fault in (None, "digest", "symlink", "missing", "interpreter", "dependency",
              "architecture"):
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
            old = (b"/lib/ld-linux.so.2\0" if target == "linuxdynamic32" else
                   b"/lib64/ld-linux-x86-64.so.2\0")
            if data.count(old) != 1:
                raise SystemExit("fixture has no unique ELF interpreter")
            entry.write_bytes(data.replace(old, old.replace(b".so.2", b".so.3")))
        if fault == "architecture":
            data = bytearray(entry.read_bytes())
            data[18:20] = (183).to_bytes(2, "little")
            entry.write_bytes(data)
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
        script = ('set -eu\ndeveloper_target=' + target + '\n' + settings + '\n'
                  'manifest_value() { sed -n "s/^$2=//p" "$1"; }\n' + body)
        result = subprocess.run(["sh", "-c", script], capture_output=True,
                                env=dict(os.environ, inputs=str(inputs),
                                         developer_runtime=str(supplied)))
        if (result.returncode == 0) != (fault is None):
            raise SystemExit(f"dynamic runtime validation: {fault}: {result.stderr!r}")
        if fault is None and (inputs / "developer-target").read_bytes() != entry.read_bytes():
            raise SystemExit("dynamic entry copy differs")

provision = (ROOT / "tools/six/native-root/provision-image.sh").read_text()
start = provision.index('case "${linux_runtime_bits:-64}" in')
select = provision[start:provision.index("\n\tesac", start)] + "\nesac\n"
for bits, directory, interpreter in (
        ("32", "/fixture/compat/linux/lib", "ld-linux.so.2"),
        ("64", "/fixture/compat/linux/lib64", "ld-linux-x86-64.so.2"),
        (None, "/fixture/compat/linux/lib64", "ld-linux-x86-64.so.2"),
        ("128", None, None)):
    setting = "unset linux_runtime_bits\n" if bits is None else f"linux_runtime_bits={bits}\n"
    script = ("set -eu\nroot=/fixture\n" + setting + select +
              'printf "%s %s\\n" "$linux_library_dir" "$linux_interpreter"\n')
    result = subprocess.run(["sh", "-c", script], capture_output=True, text=True)
    if directory is None:
        if result.returncode == 0:
            raise SystemExit("invalid runtime width accepted by provisioner")
    elif result.returncode != 0 or result.stdout != f"{directory} {interpreter}\n":
        raise SystemExit("runtime provision path differs")

print(f"SIX_DEVELOPER_RUNTIME_INPUT_OK target={target} positive=1 negatives=6 "
      "provision_paths=4 proof=host-input-only")
