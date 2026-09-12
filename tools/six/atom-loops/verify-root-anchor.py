#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Independent verifier for a single-payload SIX root image.

Layout:  [ UFS data ][ Merkle hash tree ][ anchor footer, 1 sector ]

This is a from-scratch reimplementation of the format, deliberately not sharing
code with make-root-anchor.sh (which drives veritysetup).  If the two agree on
the root hash of the same image, that agreement is evidence; a shared library
would prove nothing.  The tree walk mirrors the kernel provider
(g_verity_load_tree): the hash region opens with a verity superblock at block 0
and the tree is laid out top-first from block 1, salt PREPENDED, sha256.

The footer pins the geometry, not just the root.  Every geometry field is
validated, and with --anchor the footer is compared field-for-field against a
known-good anchor, so a footer that keeps a valid root_hash but rewrites
data_block_size is rejected.  That is the whole point of carrying the shape.

Exit codes are distinct so a caller can tell the failures apart:
  0 ok
  2 footer magic / parse error
  3 truncation or size inconsistency
  4 a data block does not match its leaf digest (block named)
  5 an interior tree block does not match its parent (level/block named)
  6 the tree root does not match the footer root_hash
  7 footer disagrees with the expected anchor (geometry not pinned)
  8 unsupported geometry (block size, salt length, version)
"""
import hashlib
import json
import os
import struct
import sys

BLOCK = 4096
DIGEST = 32
PER_BLOCK = BLOCK // DIGEST          # 128 child digests per hash block
FOOTER_SECTOR = 512
MAGIC = b"SIXROOT\x00"
VERSION = 1
ANCHOR_KEYS = {
    "magic", "version", "data_block_size", "hash_block_size", "salt_len",
    "data_blocks", "salt", "root_hash", "sequence",
}

# struct six_anchor_footer, little-endian:
#   magic[8] version:u32 data_block_size:u32 hash_block_size:u32 salt_len:u32
#   data_blocks:u64 salt[32] root_hash[32]
FOOTER_FMT = "<8sIIIIQ32s32s"
FOOTER_LEN = struct.calcsize(FOOTER_FMT)   # 96


class Reject(Exception):
    def __init__(self, code, msg):
        super().__init__(msg)
        self.code = code


def digest(salt, block):
    h = hashlib.sha256()
    h.update(salt)            # hash type 1: salt PREPENDED
    h.update(block)
    return h.digest()


def levels_for(data_blocks):
    """Bottom-up level sizes, then top-first layout starting at hash block 1."""
    sizes, n = [], data_blocks
    while n > 1:
        n = (n + PER_BLOCK - 1) // PER_BLOCK
        sizes.append(n)
    if not sizes:
        raise Reject(8, "image has no hash tree (data_blocks <= 1)")
    starts, cur = [0] * len(sizes), 1        # block 0 is the superblock
    for i in range(len(sizes) - 1, -1, -1):  # top level laid out first
        starts[i] = cur
        cur += sizes[i]
    return sizes, starts, cur                # cur = total hash blocks incl sb


def parse_footer(blob):
    (magic, version, data_bs, hash_bs, salt_len,
     data_blocks, salt, root) = struct.unpack(FOOTER_FMT, blob[:FOOTER_LEN])
    if magic != MAGIC:
        raise Reject(2, f"bad footer magic {magic!r}, not a SIX payload")
    if version != VERSION:
        raise Reject(8, f"unsupported anchor version {version}")
    if data_bs != BLOCK or hash_bs != BLOCK:
        raise Reject(8, f"unsupported geometry "
                        f"data_block_size={data_bs} hash_block_size={hash_bs}")
    if not 0 <= salt_len <= 32:
        raise Reject(8, f"bad salt_len {salt_len}")
    if data_blocks <= 0:
        raise Reject(8, f"bad data_blocks {data_blocks}")
    return dict(version=version, data_block_size=data_bs, hash_block_size=hash_bs,
                salt_len=salt_len, data_blocks=data_blocks,
                salt=salt[:salt_len], root_hash=root)


def validate_anchor(anchor):
    if not isinstance(anchor, dict) or set(anchor) != ANCHOR_KEYS:
        raise Reject(7, "anchor JSON has an unexpected schema")
    integer_fields = (
        "version", "data_block_size", "hash_block_size", "salt_len",
        "data_blocks", "sequence",
    )
    for name in integer_fields:
        if isinstance(anchor[name], bool) or not isinstance(anchor[name], int):
            raise Reject(7, f"anchor field {name!r} is not an integer")
    if anchor["magic"] != "SIXROOT" or anchor["version"] != VERSION:
        raise Reject(7, "anchor magic or version is invalid")
    if anchor["data_block_size"] != BLOCK or anchor["hash_block_size"] != BLOCK:
        raise Reject(7, "anchor block geometry is unsupported")
    if anchor["salt_len"] != DIGEST or anchor["data_blocks"] <= 1:
        raise Reject(7, "anchor salt length or data block count is invalid")
    if anchor["sequence"] < 0 or anchor["sequence"] > (1 << 64) - 1:
        raise Reject(7, "anchor sequence is outside uint64 range")
    for name in ("salt", "root_hash"):
        value = anchor[name]
        if not isinstance(value, str) or len(value) != DIGEST * 2:
            raise Reject(7, f"anchor field {name!r} is not 32-byte hex")
        try:
            bytes.fromhex(value)
        except ValueError as error:
            raise Reject(7, f"anchor field {name!r} is not hexadecimal") from error


def emit_anchor_c(anchor, path):
    def c_array(value):
        return ", ".join(f"0x{byte:02x}" for byte in bytes.fromhex(value))

    content = f"""/*
 * Generated from a verified root payload and anchor JSON.
 * Do not edit this file; regenerate the root trust inputs.
 */

#include <sys/param.h>
#include <six/six_root_anchor.h>

const struct six_root_anchor six_root_anchor = {{
	.sra_magic = SIX_ANCHOR_MAGIC,
	.sra_version = SIX_ANCHOR_VERSION,
	.sra_data_block_size = {anchor['data_block_size']},
	.sra_hash_block_size = {anchor['hash_block_size']},
	.sra_salt_len = {anchor['salt_len']},
	.sra_data_blocks = {anchor['data_blocks']},
	.sra_salt = {{ {c_array(anchor['salt'])} }},
	.sra_root_hash = {{ {c_array(anchor['root_hash'])} }},
	.sra_sequence = {anchor['sequence']},
}};
"""
    temporary = f"{path}.tmp.{os.getpid()}"
    try:
        with open(temporary, "x", encoding="ascii", newline="\n") as output:
            output.write(content)
        os.replace(temporary, path)
    finally:
        try:
            os.unlink(temporary)
        except FileNotFoundError:
            pass


def check_anchor(foot, anchor):
    """Field-for-field, so a preserved root over a changed shape is refused."""
    validate_anchor(anchor)
    checks = [
        ("data_block_size", foot["data_block_size"], anchor["data_block_size"]),
        ("hash_block_size", foot["hash_block_size"], anchor["hash_block_size"]),
        ("salt_len", foot["salt_len"], anchor["salt_len"]),
        ("data_blocks", foot["data_blocks"], anchor["data_blocks"]),
        ("salt", foot["salt"].hex(), anchor["salt"]),
        ("root_hash", foot["root_hash"].hex(), anchor["root_hash"]),
    ]
    for name, got, want in checks:
        if got != want:
            raise Reject(7, f"footer field {name!r} = {got} does not match "
                            f"anchor {want} (geometry not pinned by root alone)")


def verify(path, anchor=None):
    with open(path, "rb") as f:
        f.seek(0, 2)
        total = f.tell()
        if total < FOOTER_SECTOR + BLOCK:
            raise Reject(3, f"payload too small ({total} bytes)")

        f.seek(total - FOOTER_SECTOR)
        foot = parse_footer(f.read(FOOTER_SECTOR))

        salt = foot["salt"]
        data_blocks = foot["data_blocks"]
        sizes, starts, hash_blocks = levels_for(data_blocks)

        data_size = data_blocks * BLOCK
        hash_size = hash_blocks * BLOCK
        expect_total = data_size + hash_size + FOOTER_SECTOR
        print(f"  data_blocks={data_blocks} data={data_size}B "
              f"hash={hash_size}B ({hash_blocks} blks) footer={FOOTER_SECTOR}B")
        print(f"  levels sizes={sizes} starts={starts}")
        print(f"  total={total} expected={expect_total} "
              f"{'MATCH' if total == expect_total else 'MISMATCH'}")
        if total != expect_total:
            raise Reject(3, f"size mismatch: got {total}, geometry needs "
                            f"{expect_total} (truncated or wrong geometry)")

        if anchor is not None:
            check_anchor(foot, anchor)

        hash_base = data_size    # hash region starts right after the data

        # Verify the interior chain top-down: each block of level i hashes to
        # its slot in level i+1, and the top block hashes to the footer root.
        f.seek(hash_base + starts[-1] * BLOCK)
        top = f.read(BLOCK)
        root = digest(salt, top)
        print(f"  computed root = {root.hex()}")
        print(f"  footer root   = {foot['root_hash'].hex()}")
        if root != foot["root_hash"]:
            raise Reject(6, "tree root does not match footer root_hash")

        for i in range(len(sizes) - 1):
            f.seek(hash_base + starts[i] * BLOCK)
            child = f.read(sizes[i] * BLOCK)
            f.seek(hash_base + starts[i + 1] * BLOCK)
            parent = f.read(sizes[i + 1] * BLOCK)
            for b in range(sizes[i]):
                d = digest(salt, child[b * BLOCK:(b + 1) * BLOCK])
                if d != parent[b * DIGEST:(b + 1) * DIGEST]:
                    raise Reject(5, f"interior mismatch at level {i} block {b}")
        print(f"  interior chain OK ({len(sizes)} levels)")

        # Verify EVERY data block against its leaf digest, naming the first bad
        # one.  A sampling verifier could miss the corrupted block the test
        # flips, so this walks the whole data region.
        leaf_off = hash_base + starts[0] * BLOCK
        for idx in range(data_blocks):
            f.seek(idx * BLOCK)
            blk = f.read(BLOCK)
            f.seek(leaf_off + idx * DIGEST)
            want = f.read(DIGEST)
            if digest(salt, blk) != want:
                raise Reject(4, f"data block {idx} (offset {idx * BLOCK}) "
                                f"does not match its leaf digest")
        print(f"  all {data_blocks} data blocks verify against the tree")

    print("  RESULT: OK")
    return 0


def main():
    args = sys.argv[1:]
    anchor = None
    emit_c = None
    out = []
    i = 0
    while i < len(args):
        if args[i] == "--anchor":
            if i + 1 >= len(args):
                raise SystemExit("--anchor requires a path")
            with open(args[i + 1]) as fh:
                anchor = json.load(fh)
            i += 2
        elif args[i] == "--emit-anchor-c":
            if i + 1 >= len(args):
                raise SystemExit("--emit-anchor-c requires a path")
            emit_c = args[i + 1]
            i += 2
        else:
            out.append(args[i])
            i += 1
    if len(out) < 1:
        raise SystemExit("usage: verify-root-anchor.py [--anchor a.json] "
                         "[--emit-anchor-c out.c] "
                         "<payload> [label]")
    if emit_c is not None and anchor is None:
        raise SystemExit("--emit-anchor-c requires --anchor")
    label = out[1] if len(out) > 1 else "payload"
    print(f"=== verify {label}: {out[0]} ===")
    try:
        result = verify(out[0], anchor)
        if emit_c is not None:
            emit_anchor_c(anchor, emit_c)
        return result
    except Reject as r:
        print(f"  REJECT[{r.code}]: {r}")
        return r.code


if __name__ == "__main__":
    sys.exit(main())
