#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

import datetime
import hashlib
from pathlib import Path
import struct
import sys
import uuid


if len(sys.argv) != 2:
    raise SystemExit("usage: check-rollback-auth.py <authentication-directory>")
root = Path(sys.argv[1])
inventory = root / "inputs"
if inventory.is_symlink() or not 0 < inventory.stat().st_size <= 1024:
    raise SystemExit("invalid rollback authentication inventory file")
fields = {}
for line in inventory.read_text().splitlines():
    key, value = line.split("=", 1)
    if key in fields:
        raise SystemExit("duplicate rollback authentication field")
    fields[key] = value
if set(fields) != {"sequence", "timestamp", "valid_sha256", "damaged_sha256"}:
    raise SystemExit("invalid rollback authentication inventory")
sequence = int(fields["sequence"])
if not 0 < sequence < 1 << 64:
    raise SystemExit("invalid rollback authentication sequence")
timestamp = datetime.datetime.strptime(fields["timestamp"], "%Y-%m-%dT%H:%M:%SZ")
if not 1900 <= timestamp.year <= 9999:
    raise SystemExit("invalid rollback authentication year")
efi_time = struct.pack("<HBBBBBBIhBB", timestamp.year, timestamp.month,
                       timestamp.day, timestamp.hour, timestamp.minute,
                       timestamp.second, 0, 0, 0, 0, 0)
pkcs7 = uuid.UUID("4aafd29d-68df-49ee-8aa9-347d375665a7").bytes_le
blobs = []
for name in ("valid", "damaged"):
    file = root / (name + ".auth")
    if file.is_symlink() or not 56 < file.stat().st_size <= 65536:
        raise SystemExit("invalid rollback authentication file")
    blob = file.read_bytes()
    if hashlib.sha256(blob).hexdigest() != fields[name + "_sha256"]:
        raise SystemExit("rollback authentication digest differs")
    size, revision, kind = struct.unpack_from("<IHH", blob, 16)
    if (blob[:16] != efi_time or size <= 24 or size + 24 != len(blob) or
            revision != 0x200 or kind != 0x0ef1 or blob[24:40] != pkcs7 or
            struct.unpack_from("<Q", blob, len(blob) - 8)[0] != sequence):
        raise SystemExit("rollback authentication envelope differs")
    blobs.append(blob)
valid, damaged = blobs
if len(valid) != len(damaged) or valid == damaged:
    raise SystemExit("rollback signature negative is absent")
if valid[:-9] != damaged[:-9] or valid[-8:] != damaged[-8:]:
    raise SystemExit("rollback signature negative changes the envelope")
lines = ["/* Generated EFI authentication fixtures. */",
         "#define SIX_TEST_SEQUENCE {}ULL".format(sequence)]
for name, blob in zip(("six_rollback_valid", "six_rollback_damaged"), blobs):
    lines.append("static const unsigned char {}[] = {{".format(name))
    for start in range(0, len(blob), 12):
        lines.append("\t" + ", ".join("0x{:02x}".format(byte)
                                    for byte in blob[start:start + 12]) + ",")
    lines.append("};")
header = root / "rollback-auth.h"
if header.is_symlink() or header.stat().st_size > 800000:
    raise SystemExit("invalid rollback authentication header")
if header.read_text() != "\n".join(lines) + "\n":
    raise SystemExit("rollback authentication header differs from the blobs")
print("SIX_ROLLBACK_AUTH_INPUT_OK sequence={} scope=bytes-only".format(sequence))
