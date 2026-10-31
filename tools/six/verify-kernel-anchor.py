#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

import json
import struct
import subprocess
import sys


def kernel_anchor(path):
    symbols = subprocess.run(["readelf", "-W", "-s", path],
                             capture_output=True, text=True, check=True)
    matches = set()
    for line in symbols.stdout.splitlines():
        fields = line.split()
        if len(fields) == 8 and fields[-1] == "six_root_anchor":
            if fields[3:5] != ["OBJECT", "GLOBAL"] or fields[6] == "UND":
                raise ValueError("root anchor is not a defined global object")
            matches.add((int(fields[1], 16), int(fields[2])))
    if len(matches) != 1:
        raise ValueError("kernel has no unique root anchor")
    address, size = matches.pop()
    if size < 104:
        raise ValueError("kernel root anchor layout differs")
    size = 104
    with open(path, "rb") as kernel:
        header = kernel.read(64)
        if len(header) != 64 or header[:7] != b"\x7fELF\x02\x01\x01":
            raise ValueError("kernel is not little-endian ELF64")
        kind, machine = struct.unpack_from("<HH", header, 16)
        if kind not in (2, 3) or machine not in (62, 183):
            raise ValueError("unsupported kernel ELF type or architecture")
        offset = struct.unpack_from("<Q", header, 32)[0]
        entry_size, count = struct.unpack_from("<HH", header, 54)
        if entry_size != 56 or not 0 < count <= 128:
            raise ValueError("invalid kernel load table")
        locations = []
        for index in range(count):
            kernel.seek(offset + index * entry_size)
            entry = kernel.read(entry_size)
            if len(entry) != entry_size:
                raise ValueError("truncated kernel load table")
            kind, flags, position, start, _, length, _, _ = struct.unpack(
                "<IIQQQQQQ", entry)
            if kind != 1 or not start <= address < start + length:
                continue
            if address + size > start + length or flags & 2 or not flags & 4:
                raise ValueError("root anchor is not read-only file-backed data")
            locations.append(position + address - start)
        if len(locations) != 1:
            raise ValueError("root anchor has no unique kernel load mapping")
        kernel.seek(locations[0])
        data = kernel.read(size)
        if len(data) != size:
            raise ValueError("truncated kernel root anchor")
        return data


def expected_anchor(path):
    if path == "none":
        return bytes(104)
    with open(path, encoding="ascii") as stream:
        anchor = json.load(stream)
    if anchor["magic"] != "SIXROOT" or anchor["version"] != 1:
        raise ValueError("unsupported root anchor identity")
    salt = bytes.fromhex(anchor["salt"])
    digest = bytes.fromhex(anchor["root_hash"])
    if len(salt) != 32 or len(digest) != 32 or anchor["sequence"] <= 0:
        raise ValueError("invalid root anchor digest or sequence")
    return struct.pack("<8sIIIIQ32s32sQ", b"SIXROOT\x00",
                       anchor["version"], anchor["data_block_size"],
                       anchor["hash_block_size"], anchor["salt_len"],
                       anchor["data_blocks"], salt, digest, anchor["sequence"])


if __name__ == "__main__":
    if len(sys.argv) != 3:
        raise SystemExit("usage: verify-kernel-anchor.py kernel anchor-json|none")
    try:
        if kernel_anchor(sys.argv[1]) != expected_anchor(sys.argv[2]):
            raise ValueError("linked root anchor differs from the build input")
    except (OSError, ValueError, KeyError, TypeError, struct.error,
            subprocess.CalledProcessError) as error:
        raise SystemExit(f"SIX_KERNEL_ANCHOR_REJECTED: {error}") from error
    print("SIX_KERNEL_ANCHOR_OK scope=linked-image")
