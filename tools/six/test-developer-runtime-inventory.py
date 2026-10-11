#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

from pathlib import Path
import base64
import hashlib
import os
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
if len(sys.argv) != 5:
    raise SystemExit("usage: test-developer-runtime-inventory.py "
                     "native-root entry signing-key signer-certs")
native, entry, key, certs = map(Path, sys.argv[1:])
if not os.environ.get("TMPDIR"):
    raise SystemExit("TMPDIR must name session-owned disk storage")
paths = ("/compat/linux/lib/ld-linux.so.2", "/compat/linux/lib64/libc.so.6",
         "/usr/local/bin/Xvfb", "/home/steam/.steam/steam/ubuntu12_32/steam",
         "/compat/linux/usr/bin/[", "/libexec/ld-elf.so.1", "/usr/bin/[",
         "/home/steam/.steam/steam/ubuntu12_64/steamwebhelper.sh",
         "/home/steam/.steam/steam/steamrt64/pv-runtime/steam-runtime-steamrt/_v2-entry-point")
digest = "a" * 64
valid = "".join(f"{path} sha256={digest}\n" for path in paths)
maximum = "".join(f"/usr/local/lib/{i} sha256={digest}\n" for i in range(8192))
faults = {
    "empty": "",
    "relative": f"compat/linux/a sha256={digest}\n",
    "outside": f"/etc/a sha256={digest}\n",
    "parent": f"/usr/local/../a sha256={digest}\n",
    "dot": f"/usr/local/./a sha256={digest}\n",
    "repeated-slash": f"/usr/local//a sha256={digest}\n",
    "directory": f"/usr/local/a/ sha256={digest}\n",
    "space": f"/usr/local/a b sha256={digest}\n",
    "tab": f"/usr/local/a\tsha256={digest}\n",
    "flag": f"/usr/local/a sha256={digest} six_launch_root\n",
    "duplicate": valid + valid,
    "root": f"/usr/local/libexec/six-native-root sha256={digest}\n",
    "entry": f"/usr/local/libexec/six-developer-target sha256={digest}\n",
    "short-hash": "/usr/local/a sha256=aa\n",
    "upper-hash": f"/usr/local/a sha256={digest.upper()}\n",
    "wrong-algorithm": f"/usr/local/a sha512={digest}\n",
    "nul": f"/usr/local/a\0 sha256={digest}\n",
    "carriage-return": f"/usr/local/a sha256={digest}\r\n",
    "long-path": f"/usr/local/{'a' * 1024} sha256={digest}\n",
    "size": "a" * 8388609,
    "volume": "".join(f"/usr/local/lib/{i} sha256={digest}\n"
                      for i in range(8193)),
}
with tempfile.TemporaryDirectory(prefix="six-runtime-inventory-") as temporary:
    work = Path(temporary)
    catalog = work / "runtime.inventory"
    for fault, content in (("positive", valid), ("positive-maximum", maximum),
                           *faults.items(),
                           ("wrong-pin", valid), ("symlink", valid)):
        catalog.write_text(content)
        supplied = catalog
        pin = hashlib.sha256(catalog.read_bytes()).hexdigest()
        if fault == "wrong-pin":
            pin = "0" * 64
        elif fault == "symlink":
            supplied = work / "link"
            supplied.symlink_to(catalog)
        output = work / fault
        result = subprocess.run([
            "sh", str(ROOT / "tools/six/sign-launch-manifest.sh"), str(native),
            "/usr/local/libexec/six-native-root", str(key), str(certs),
            str(output), "developer-runtime-launch", str(entry),
            "/usr/local/libexec/six-developer-target", str(supplied), pin,
        ], capture_output=True, text=True)
        if not fault.startswith("positive"):
            if result.returncode == 0 or output.exists():
                raise SystemExit(f"runtime inventory accepted {fault}")
            continue
        if result.returncode != 0:
            raise SystemExit(f"runtime inventory positive: {result.stderr}")
        manifest = output / "six.manifest"
        lines = manifest.read_text().splitlines()
        expected = content.splitlines()
        if len(lines) != len(expected) + 2:
            raise SystemExit("runtime manifest entry count differs")
        if lines[2:] != [f"{row} six_developer_image" for row in expected]:
            raise SystemExit("runtime manifest changes inventory bytes or flags")
        if (output / "runtime-code.inventory").read_bytes() != catalog.read_bytes():
            raise SystemExit("pinned inventory was not retained")
        inputs = (output / "six-launch-manifest.inputs").read_text().splitlines()
        if f"runtime_inventory_sha256={pin}" not in inputs or \
                f"runtime_inventory_entries={len(expected)}" not in inputs:
            raise SystemExit("runtime inventory provenance differs")
        signature = work / "signature.raw"
        encoded = (output / "six.manifest.sig").read_text().splitlines()
        if encoded[0] != "-----BEGIN SIGNATURE-----" or \
                encoded[-1] != "-----END SIGNATURE-----":
            raise SystemExit("runtime signature envelope differs")
        signature.write_bytes(base64.b64decode("".join(encoded[1:-1]), validate=True))
        public = work / "public.pem"
        with public.open("wb") as destination:
            subprocess.run(["openssl", "x509", "-in", str(certs), "-pubkey",
                            "-noout"], stdout=destination, check=True)
        subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(public),
                        "-signature", str(signature), str(manifest)],
                       check=True, capture_output=True)
        altered = work / "altered.manifest"
        altered.write_bytes(manifest.read_bytes().replace(b"sha256=a", b"sha256=b", 1))
        tampered = subprocess.run(["openssl", "dgst", "-sha256", "-verify", str(public),
                                  "-signature", str(signature), str(altered)],
                                 capture_output=True)
        if tampered.returncode == 0:
            raise SystemExit("signature accepted altered runtime digest")
print(f"SIX_DEVELOPER_RUNTIME_INVENTORY_OK positive=2 negatives={len(faults) + 4} "
      "signature=verified scope=signing-only")
