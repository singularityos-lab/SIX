#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

import argparse
import fcntl
import hashlib
import json
import os
import pathlib
import re
import stat
import struct
import subprocess
import sys
import tempfile


MANIFEST_KEYS = {
    "algorithm",
    "data_block_size",
    "data_blocks",
    "hash_block_size",
    "merkle_root",
    "minimum_sequence",
    "payload_sha256",
    "payload_size",
    "release_id",
    "salt",
    "sequence",
    "system_id",
    "version",
}
RECORD_KEYS = {
    "active",
    "boot_attempts",
    "candidate",
    "generation",
    "highest_sequence",
    "minimum_sequence",
    "phase",
    "previous",
    "schema",
    "signer_sha256",
    "system_id",
}
REF_KEYS = {
    "manifest_sha256",
    "merkle_root",
    "payload_sha256",
    "release_id",
    "sequence",
    "slot",
}
RECEIPT_KEYS = {
    "file_device",
    "file_gid",
    "file_inode",
    "file_mode",
    "file_mtime_ns",
    "file_uid",
    "generation",
    "payload_sha256",
    "payload_size",
    "release_id",
    "sequence",
    "system_id",
    "version",
}
SYSTEM_RE = re.compile(r"[a-z0-9](?:[a-z0-9.-]{0,62}[a-z0-9])?\Z")
RELEASE_RE = re.compile(r"[A-Za-z0-9](?:[A-Za-z0-9._+-]{0,62}[A-Za-z0-9])?\Z")
SHA256_RE = re.compile(r"[0-9a-f]{64}\Z")
ED25519_SPKI_PREFIX = bytes.fromhex("302a300506032b6570032100")
MAX_JSON_BYTES = 4096
MAX_KEY_BYTES = 16384
MAX_SEQUENCE = (1 << 63) - 1
CRASH_EXIT = 97

# Schema v2 (Atom Loops on the SIX authenticated root): the manifest now carries
# the verity merkle_root and the anchor geometry, and the state record carries a
# boot budget.  Bumping both versions makes an old-schema store or manifest fail
# closed rather than be silently misread.
MANIFEST_VERSION = 2
STATE_SCHEMA = 2

# The boot budget refilled at activate and drained once per boot, BEFORE Atom
# runs, by the pre-userspace agent (R7): a candidate that hangs early still
# drains it, so rollback is reached without a userspace decision.
BOOT_BUDGET = 3

# The 512-byte anchor footer that make-root-anchor.sh appends to a payload
# ([UFS][merkle tree][footer]).  It is the same structure the kernel provider
# (g_verity) and the independent verifier parse; the merkle_root and geometry
# recorded in a manifest are read from here so an operator cannot desync the
# signed metadata from the image it describes.  Little-endian:
#   magic[8] version:u32 data_block_size:u32 hash_block_size:u32 salt_len:u32
#   data_blocks:u64 salt[32] root_hash[32]
ANCHOR_MAGIC = b"SIXROOT\x00"
ANCHOR_VERSION = 1
ANCHOR_SALT_LEN = 32
ANCHOR_FOOTER_FMT = "<8sIIIIQ32s32s"
ANCHOR_FOOTER_LEN = struct.calcsize(ANCHOR_FOOTER_FMT)
ANCHOR_FOOTER_SECTOR = 512
ANCHOR_BLOCK_MIN = 512
ANCHOR_BLOCK_MAX = 1 << 20


class SlotError(Exception):
    pass


def canonical(value):
    return (
        json.dumps(value, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
        .encode("ascii")
        + b"\n"
    )


def reject_constant(value):
    raise SlotError(f"invalid JSON constant: {value}")


def unique_object(pairs):
    value = {}
    for key, item in pairs:
        if key in value:
            raise SlotError(f"duplicate JSON key: {key}")
        value[key] = item
    return value


def decode_canonical(data, label):
    try:
        text = data.decode("ascii")
        value = json.loads(
            text,
            object_pairs_hook=unique_object,
            parse_constant=reject_constant,
        )
        if not isinstance(value, dict) or canonical(value) != data:
            raise SlotError(f"non-canonical {label}")
    except (UnicodeDecodeError, json.JSONDecodeError) as error:
        raise SlotError(f"invalid {label}: {error}") from error
    except RecursionError as error:
        raise SlotError(f"excessive nesting in {label}") from error
    return value


def require_keys(value, expected, label):
    if set(value) != expected:
        raise SlotError(f"invalid {label} field set")


def require_sequence(value, label, allow_zero=False):
    lower = 0 if allow_zero else 1
    if isinstance(value, bool) or not isinstance(value, int):
        raise SlotError(f"invalid {label}")
    if value < lower or value > MAX_SEQUENCE:
        raise SlotError(f"invalid {label}")


def require_sha256(value, label):
    if not isinstance(value, str) or SHA256_RE.fullmatch(value) is None:
        raise SlotError(f"invalid {label}")


def require_identifier(value, pattern, label):
    if not isinstance(value, str) or pattern.fullmatch(value) is None:
        raise SlotError(f"invalid {label}")


def require_integer(value, label, minimum=0):
    if isinstance(value, bool) or not isinstance(value, int) or value < minimum:
        raise SlotError(f"invalid {label}")


def require_block_size(value, label):
    if isinstance(value, bool) or not isinstance(value, int):
        raise SlotError(f"invalid {label}")
    if (
        value < ANCHOR_BLOCK_MIN
        or value > ANCHOR_BLOCK_MAX
        or (value & (value - 1)) != 0
    ):
        raise SlotError(f"invalid {label}")


def read_regular(path, limit=None, expected_mode=None, single_link=False):
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise SlotError(f"cannot open regular file {path}: {error.strerror}") from error
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise SlotError(f"not a regular file: {path}")
        if expected_mode is not None and stat.S_IMODE(info.st_mode) != expected_mode:
            raise SlotError(f"invalid file mode: {path}")
        if single_link and info.st_nlink != 1:
            raise SlotError(f"hard-linked file is forbidden: {path}")
        if limit is not None and info.st_size > limit:
            raise SlotError(f"file exceeds size limit: {path}")
        chunks = []
        total = 0
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            total += len(chunk)
            if limit is not None and total > limit:
                raise SlotError(f"file exceeds size limit: {path}")
            chunks.append(chunk)
        return b"".join(chunks)
    finally:
        os.close(descriptor)


def hash_payload(path):
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise SlotError(f"cannot open payload {path}: {error.strerror}") from error
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise SlotError(f"not a regular payload: {path}")
        digest = hashlib.sha256()
        size = 0
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            digest.update(chunk)
        os.lseek(descriptor, 0, os.SEEK_SET)
        return descriptor, size, digest.hexdigest()
    except Exception:
        os.close(descriptor)
        raise


def hash_stored_payload(path):
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise SlotError(
            f"cannot open stored payload {path}: {error.strerror}"
        ) from error
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise SlotError(f"not a regular file: {path}")
        if stat.S_IMODE(info.st_mode) != 0o444 or info.st_nlink != 1:
            raise SlotError(f"invalid stored payload metadata: {path}")
        digest = hashlib.sha256()
        size = 0
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            size += len(chunk)
            digest.update(chunk)
        return size, digest.hexdigest()
    finally:
        os.close(descriptor)


def read_anchor_footer(path):
    """Read the 512-byte SIX anchor footer from the end of a payload.

    The manifest's merkle_root and geometry come from here, not from operator
    flags, so the signed metadata always matches the image it describes.  This
    is verify-before-install: the footer is untrusted (the kernel re-checks it
    field-for-field against the compiled anchor), but recording exactly what the
    payload claims lets Atom write a correct /.mount.conf and lets the record
    bind a candidate to its verity root.
    """
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    try:
        descriptor = os.open(path, flags)
    except OSError as error:
        raise SlotError(f"cannot open payload {path}: {error.strerror}") from error
    try:
        info = os.fstat(descriptor)
        if not stat.S_ISREG(info.st_mode):
            raise SlotError(f"not a regular payload: {path}")
        if info.st_size <= ANCHOR_FOOTER_SECTOR:
            raise SlotError("payload is too small to carry an anchor footer")
        os.lseek(descriptor, info.st_size - ANCHOR_FOOTER_SECTOR, os.SEEK_SET)
        sector = b""
        while len(sector) < ANCHOR_FOOTER_SECTOR:
            chunk = os.read(descriptor, ANCHOR_FOOTER_SECTOR - len(sector))
            if not chunk:
                raise SlotError("short read on the anchor footer")
            sector += chunk
    finally:
        os.close(descriptor)
    (
        magic,
        version,
        data_block_size,
        hash_block_size,
        salt_len,
        data_blocks,
        salt,
        root_hash,
    ) = struct.unpack(ANCHOR_FOOTER_FMT, sector[:ANCHOR_FOOTER_LEN])
    if magic != ANCHOR_MAGIC:
        raise SlotError("payload is not a SIX root image (bad anchor magic)")
    if version != ANCHOR_VERSION:
        raise SlotError("unsupported anchor footer version")
    if salt_len != ANCHOR_SALT_LEN:
        raise SlotError("unsupported anchor salt length")
    if data_blocks <= 0 or data_blocks > MAX_SEQUENCE:
        raise SlotError("invalid anchor data block count")
    for size in (data_block_size, hash_block_size):
        if (
            size < ANCHOR_BLOCK_MIN
            or size > ANCHOR_BLOCK_MAX
            or (size & (size - 1)) != 0
        ):
            raise SlotError("unsupported anchor block geometry")
    return {
        "data_block_size": data_block_size,
        "data_blocks": data_blocks,
        "hash_block_size": hash_block_size,
        "merkle_root": root_hash.hex(),
        "salt": salt.hex(),
    }


def hash_descriptor(descriptor):
    digest = hashlib.sha256()
    size = 0
    while True:
        chunk = os.pread(descriptor, 1024 * 1024, size)
        if not chunk:
            break
        size += len(chunk)
        digest.update(chunk)
    return size, digest.hexdigest()


def parse_receipt(data):
    value = decode_canonical(data, "consumption receipt")
    require_keys(value, RECEIPT_KEYS, "consumption receipt")
    if type(value["version"]) is not int or value["version"] != 1:
        raise SlotError("unsupported consumption receipt")
    require_identifier(value["system_id"], SYSTEM_RE, "system ID")
    require_identifier(value["release_id"], RELEASE_RE, "release ID")
    require_sequence(value["generation"], "state generation", allow_zero=True)
    require_sequence(value["sequence"], "release sequence")
    require_sequence(value["payload_size"], "payload size", allow_zero=True)
    require_sha256(value["payload_sha256"], "payload digest")
    for field in (
        "file_device",
        "file_gid",
        "file_inode",
        "file_mode",
        "file_mtime_ns",
        "file_uid",
    ):
        require_integer(value[field], field.replace("_", " "))
    return value


def validate_lease(descriptor, receipt_data, record=None, reference=None,
                   require_link=False):
    receipt = parse_receipt(receipt_data)
    flags = fcntl.fcntl(descriptor, fcntl.F_GETFL)
    if flags & os.O_ACCMODE != os.O_RDONLY:
        raise SlotError("consumption descriptor is not read-only")
    info = os.fstat(descriptor)
    if not stat.S_ISREG(info.st_mode):
        raise SlotError("consumption descriptor is not a regular file")
    if stat.S_IMODE(info.st_mode) != 0o444:
        raise SlotError("invalid consumption descriptor mode")
    if require_link and info.st_nlink != 1:
        raise SlotError("invalid consumption descriptor link count")
    metadata = {
        "file_device": info.st_dev,
        "file_gid": info.st_gid,
        "file_inode": info.st_ino,
        "file_mode": stat.S_IMODE(info.st_mode),
        "file_mtime_ns": info.st_mtime_ns,
        "file_uid": info.st_uid,
        "payload_size": info.st_size,
    }
    for field, value in metadata.items():
        if receipt[field] != value:
            raise SlotError("consumption receipt metadata mismatch")
    size, digest = hash_descriptor(descriptor)
    if size != receipt["payload_size"] or digest != receipt["payload_sha256"]:
        raise SlotError("consumption receipt payload mismatch")
    if record is not None:
        if (
            receipt["generation"] != record["generation"]
            or receipt["system_id"] != record["system_id"]
        ):
            raise SlotError("consumption receipt state mismatch")
    if reference is not None:
        if (
            receipt["release_id"] != reference["release_id"]
            or receipt["sequence"] != reference["sequence"]
            or receipt["payload_sha256"] != reference["payload_sha256"]
        ):
            raise SlotError("consumption receipt release mismatch")
    return receipt


def require_directory(path, mode=0o700):
    try:
        info = path.lstat()
    except OSError as error:
        raise SlotError(f"cannot inspect directory {path}: {error.strerror}") from error
    if not stat.S_ISDIR(info.st_mode) or stat.S_IMODE(info.st_mode) != mode:
        raise SlotError(f"invalid directory: {path}")


def fsync_directory(path):
    descriptor = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        os.fsync(descriptor)
    finally:
        os.close(descriptor)


def crash(point):
    if os.environ.get("SIX_ATOM_LOOPS_TEST_CRASH") == point:
        os._exit(CRASH_EXIT)


def atomic_write(path, data, mode, crash_prefix=None):
    descriptor, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    temporary = pathlib.Path(temporary)
    try:
        os.fchmod(descriptor, mode)
        offset = 0
        while offset != len(data):
            offset += os.write(descriptor, data[offset:])
        os.fsync(descriptor)
        os.close(descriptor)
        descriptor = -1
        if crash_prefix is not None:
            crash(f"before-{crash_prefix}-rename")
        os.replace(temporary, path)
        if crash_prefix is not None:
            crash(f"after-{crash_prefix}-rename")
        fsync_directory(path.parent)
        if crash_prefix is not None:
            crash(f"after-{crash_prefix}-sync")
    finally:
        if descriptor >= 0:
            os.close(descriptor)
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def copy_payload(descriptor, path, expected_size, expected_digest):
    output, temporary = tempfile.mkstemp(
        prefix=f".{path.name}.", suffix=".tmp", dir=path.parent
    )
    temporary = pathlib.Path(temporary)
    digest = hashlib.sha256()
    size = 0
    try:
        os.fchmod(output, 0o444)
        while True:
            chunk = os.read(descriptor, 1024 * 1024)
            if not chunk:
                break
            digest.update(chunk)
            size += len(chunk)
            offset = 0
            while offset != len(chunk):
                offset += os.write(output, chunk[offset:])
        if size != expected_size or digest.hexdigest() != expected_digest:
            raise SlotError("payload changed during staging")
        os.fsync(output)
        os.close(output)
        output = -1
        crash("before-payload-rename")
        os.replace(temporary, path)
        crash("after-payload-rename")
        fsync_directory(path.parent)
        crash("after-payload-sync")
    finally:
        if output >= 0:
            os.close(output)
        try:
            temporary.unlink()
        except FileNotFoundError:
            pass


def public_key_der(data):
    try:
        result = subprocess.run(
            ["openssl", "pkey", "-pubin", "-outform", "DER"],
            input=data,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            check=False,
        )
    except FileNotFoundError as error:
        raise SlotError("openssl is required") from error
    if result.returncode != 0:
        raise SlotError("invalid public signing key")
    if len(result.stdout) != 44 or not result.stdout.startswith(ED25519_SPKI_PREFIX):
        raise SlotError("signing key is not Ed25519")
    return result.stdout


def verify_signature(root, manifest, signature):
    if len(signature) != 64:
        raise SlotError("invalid Ed25519 signature length")
    manifest_fd, manifest_name = tempfile.mkstemp(
        prefix=".verify-manifest.", dir=root
    )
    signature_fd, signature_name = tempfile.mkstemp(
        prefix=".verify-signature.", dir=root
    )
    try:
        for descriptor, data in (
            (manifest_fd, manifest),
            (signature_fd, signature),
        ):
            offset = 0
            while offset != len(data):
                offset += os.write(descriptor, data[offset:])
        os.close(manifest_fd)
        os.close(signature_fd)
        manifest_fd = -1
        signature_fd = -1
        result = subprocess.run(
            [
                "openssl",
                "pkeyutl",
                "-verify",
                "-pubin",
                "-inkey",
                str(root / "trust.pem"),
                "-rawin",
                "-in",
                manifest_name,
                "-sigfile",
                signature_name,
            ],
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            check=False,
        )
        if result.returncode != 0:
            raise SlotError("release signature verification failed")
    finally:
        if manifest_fd >= 0:
            os.close(manifest_fd)
        if signature_fd >= 0:
            os.close(signature_fd)
        pathlib.Path(manifest_name).unlink(missing_ok=True)
        pathlib.Path(signature_name).unlink(missing_ok=True)


def parse_manifest(data, system_id=None):
    value = decode_canonical(data, "release manifest")
    require_keys(value, MANIFEST_KEYS, "release manifest")
    if type(value["version"]) is not int or value["version"] != MANIFEST_VERSION:
        raise SlotError("unsupported release manifest")
    if value["algorithm"] != "ed25519":
        raise SlotError("unsupported release manifest")
    require_identifier(value["system_id"], SYSTEM_RE, "system ID")
    require_identifier(value["release_id"], RELEASE_RE, "release ID")
    require_sequence(value["sequence"], "release sequence")
    require_sequence(value["minimum_sequence"], "minimum sequence")
    if value["minimum_sequence"] > value["sequence"]:
        raise SlotError("minimum sequence exceeds release sequence")
    require_sequence(value["payload_size"], "payload size", allow_zero=True)
    require_sha256(value["payload_sha256"], "payload digest")
    require_sha256(value["merkle_root"], "merkle root")
    require_sha256(value["salt"], "anchor salt")
    require_sequence(value["data_blocks"], "data block count")
    require_block_size(value["data_block_size"], "data block size")
    require_block_size(value["hash_block_size"], "hash block size")
    if system_id is not None and value["system_id"] != system_id:
        raise SlotError("release targets a different system")
    return value


def make_ref(slot, manifest, manifest_data):
    return {
        "manifest_sha256": hashlib.sha256(manifest_data).hexdigest(),
        "merkle_root": manifest["merkle_root"],
        "payload_sha256": manifest["payload_sha256"],
        "release_id": manifest["release_id"],
        "sequence": manifest["sequence"],
        "slot": slot,
    }


def state_bytes(record):
    body = canonical(record)
    return canonical(
        {"checksum": hashlib.sha256(body).hexdigest(), "record": record}
    )


def write_state(root, record, crash_prefix):
    atomic_write(
        root / "state.json", state_bytes(record), 0o600, crash_prefix=crash_prefix
    )


def slot_path(root, name):
    return root / "slots" / name


def validate_slot(root, reference, system_id):
    require_keys(reference, REF_KEYS, "slot reference")
    if reference["slot"] not in ("a", "b"):
        raise SlotError("invalid slot name")
    require_identifier(reference["release_id"], RELEASE_RE, "release ID")
    require_sequence(reference["sequence"], "release sequence")
    require_sha256(reference["manifest_sha256"], "manifest digest")
    require_sha256(reference["payload_sha256"], "payload digest")
    require_sha256(reference["merkle_root"], "merkle root")
    directory = slot_path(root, reference["slot"])
    require_directory(directory)
    names = {entry.name for entry in directory.iterdir()}
    if names != {"manifest.json", "payload", "signature.bin"}:
        raise SlotError(f"invalid slot file set: {reference['slot']}")
    manifest_data = read_regular(
        directory / "manifest.json", MAX_JSON_BYTES, 0o444, single_link=True
    )
    signature = read_regular(
        directory / "signature.bin", 64, 0o444, single_link=True
    )
    payload_size, payload_digest = hash_stored_payload(directory / "payload")
    manifest = parse_manifest(manifest_data, system_id)
    verify_signature(root, manifest_data, signature)
    if hashlib.sha256(manifest_data).hexdigest() != reference["manifest_sha256"]:
        raise SlotError("slot manifest digest mismatch")
    if manifest["release_id"] != reference["release_id"]:
        raise SlotError("slot release ID mismatch")
    if manifest["sequence"] != reference["sequence"]:
        raise SlotError("slot release sequence mismatch")
    if manifest["merkle_root"] != reference["merkle_root"]:
        raise SlotError("slot merkle root mismatch")
    if payload_size != manifest["payload_size"]:
        raise SlotError("slot payload size mismatch")
    if payload_digest != manifest["payload_sha256"]:
        raise SlotError("slot payload digest mismatch")
    if payload_digest != reference["payload_sha256"]:
        raise SlotError("slot reference payload mismatch")
    return manifest


def validate_state(root, record, signer_digest):
    require_keys(record, RECORD_KEYS, "state record")
    if type(record["schema"]) is not int or record["schema"] != STATE_SCHEMA:
        raise SlotError("unsupported state schema")
    require_identifier(record["system_id"], SYSTEM_RE, "system ID")
    require_sha256(record["signer_sha256"], "signer digest")
    if record["signer_sha256"] != signer_digest:
        raise SlotError("trust key changed")
    require_sequence(record["generation"], "state generation", allow_zero=True)
    require_sequence(
        record["highest_sequence"], "highest sequence", allow_zero=True
    )
    require_sequence(
        record["minimum_sequence"], "minimum sequence", allow_zero=True
    )
    if record["minimum_sequence"] > record["highest_sequence"]:
        raise SlotError("minimum sequence exceeds accepted sequence")
    if record["phase"] not in ("empty", "ready", "trial", "steady"):
        raise SlotError("invalid state phase")
    require_sequence(record["boot_attempts"], "boot attempts", allow_zero=True)
    if record["boot_attempts"] > BOOT_BUDGET:
        raise SlotError("boot budget exceeds the maximum")
    if record["phase"] != "trial" and record["boot_attempts"] != 0:
        raise SlotError("boot budget set outside a trial")

    references = {}
    manifests = {}
    for field in ("active", "candidate", "previous"):
        reference = record[field]
        if reference is None:
            continue
        if not isinstance(reference, dict):
            raise SlotError(f"invalid {field} slot reference")
        slot = reference.get("slot")
        if not isinstance(slot, str) or slot not in ("a", "b"):
            raise SlotError(f"invalid {field} slot reference")
        if slot in references:
            raise SlotError("slot referenced more than once")
        references[slot] = field
        manifests[field] = validate_slot(root, reference, record["system_id"])
        if reference["sequence"] > record["highest_sequence"]:
            raise SlotError("slot sequence exceeds accepted sequence")

    active = record["active"]
    candidate = record["candidate"]
    previous = record["previous"]
    phase = record["phase"]
    if phase == "empty" and any((active, candidate, previous)):
        raise SlotError("invalid empty state")
    if phase == "ready" and (candidate is None or previous is not None):
        raise SlotError("invalid ready state")
    if phase == "trial" and (active is None or candidate is not None):
        raise SlotError("invalid trial state")
    if phase == "steady" and (active is None or candidate is not None):
        raise SlotError("invalid steady state")
    if active is not None and active["sequence"] < record["minimum_sequence"]:
        raise SlotError("active slot is below the release floor")
    return manifests


def load_state(root):
    require_directory(root)
    require_directory(root / "slots")
    require_directory(root / "slots" / "a")
    require_directory(root / "slots" / "b")
    state_data = read_regular(
        root / "state.json", MAX_JSON_BYTES, 0o600, single_link=True
    )
    envelope = decode_canonical(state_data, "state envelope")
    require_keys(envelope, {"checksum", "record"}, "state envelope")
    require_sha256(envelope["checksum"], "state checksum")
    if not isinstance(envelope["record"], dict):
        raise SlotError("invalid state record")
    record_data = canonical(envelope["record"])
    if hashlib.sha256(record_data).hexdigest() != envelope["checksum"]:
        raise SlotError("state checksum mismatch")
    trust_data = read_regular(
        root / "trust.pem", MAX_KEY_BYTES, 0o444, single_link=True
    )
    signer_digest = hashlib.sha256(public_key_der(trust_data)).hexdigest()
    manifests = validate_state(root, envelope["record"], signer_digest)
    return envelope["record"], manifests


def open_active_lease(root, record, manifests):
    reference = record["active"]
    if reference is None:
        raise SlotError("no active release is available")
    manifest = manifests["active"]
    path = slot_path(root, reference["slot"]) / "payload"
    flags = os.O_RDONLY | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
    descriptor = -1
    try:
        descriptor = os.open(path, flags)
        info = os.fstat(descriptor)
        path_info = path.lstat()
        if (
            not stat.S_ISREG(info.st_mode)
            or stat.S_IMODE(info.st_mode) != 0o444
            or info.st_nlink != 1
            or not stat.S_ISREG(path_info.st_mode)
            or (info.st_dev, info.st_ino) != (path_info.st_dev, path_info.st_ino)
        ):
            raise SlotError("active payload changed during lease acquisition")
        receipt = canonical(
            {
                "file_device": info.st_dev,
                "file_gid": info.st_gid,
                "file_inode": info.st_ino,
                "file_mode": stat.S_IMODE(info.st_mode),
                "file_mtime_ns": info.st_mtime_ns,
                "file_uid": info.st_uid,
                "generation": record["generation"],
                "payload_sha256": reference["payload_sha256"],
                "payload_size": manifest["payload_size"],
                "release_id": reference["release_id"],
                "sequence": reference["sequence"],
                "system_id": record["system_id"],
                "version": 1,
            }
        )
        validate_lease(
            descriptor,
            receipt,
            record=record,
            reference=reference,
            require_link=True,
        )
        return descriptor, receipt
    except Exception:
        if descriptor >= 0:
            os.close(descriptor)
        raise


class StoreLock:
    def __init__(self, root):
        self.root = pathlib.Path(root)
        self.descriptor = -1

    def __enter__(self):
        require_directory(self.root)
        flags = os.O_RDWR | os.O_CLOEXEC | getattr(os, "O_NOFOLLOW", 0)
        self.descriptor = os.open(self.root / "lock", flags, 0o600)
        lock_info = os.fstat(self.descriptor)
        if (
            not stat.S_ISREG(lock_info.st_mode)
            or stat.S_IMODE(lock_info.st_mode) != 0o600
            or lock_info.st_nlink != 1
        ):
            raise SlotError("invalid store lock")
        fcntl.flock(self.descriptor, fcntl.LOCK_EX)
        return self.root

    def __exit__(self, exception_type, exception, traceback):
        os.close(self.descriptor)


def clean_slot(directory):
    for entry in directory.iterdir():
        info = entry.lstat()
        if stat.S_ISDIR(info.st_mode):
            raise SlotError(f"unexpected directory in slot: {entry.name}")
        entry.unlink()
    fsync_directory(directory)


def command_manifest(arguments):
    require_identifier(arguments.system_id, SYSTEM_RE, "system ID")
    require_identifier(arguments.release_id, RELEASE_RE, "release ID")
    require_sequence(arguments.sequence, "release sequence")
    minimum = arguments.minimum_sequence
    require_sequence(minimum, "minimum sequence")
    if minimum > arguments.sequence:
        raise SlotError("minimum sequence exceeds release sequence")
    descriptor, size, digest = hash_payload(arguments.payload)
    os.close(descriptor)
    anchor = read_anchor_footer(arguments.payload)
    value = {
        "algorithm": "ed25519",
        "data_block_size": anchor["data_block_size"],
        "data_blocks": anchor["data_blocks"],
        "hash_block_size": anchor["hash_block_size"],
        "merkle_root": anchor["merkle_root"],
        "minimum_sequence": minimum,
        "payload_sha256": digest,
        "payload_size": size,
        "release_id": arguments.release_id,
        "salt": anchor["salt"],
        "sequence": arguments.sequence,
        "system_id": arguments.system_id,
        "version": MANIFEST_VERSION,
    }
    atomic_write(pathlib.Path(arguments.output), canonical(value), 0o444)


def command_init(arguments):
    root = pathlib.Path(arguments.root)
    require_identifier(arguments.system_id, SYSTEM_RE, "system ID")
    trust_data = read_regular(arguments.trust_key, MAX_KEY_BYTES)
    signer_digest = hashlib.sha256(public_key_der(trust_data)).hexdigest()
    try:
        root.mkdir(mode=0o700)
    except FileExistsError as error:
        raise SlotError("Atom Loops store already exists") from error
    try:
        (root / "slots").mkdir(mode=0o700)
        (root / "slots" / "a").mkdir(mode=0o700)
        (root / "slots" / "b").mkdir(mode=0o700)
        lock = os.open(
            root / "lock", os.O_RDWR | os.O_CREAT | os.O_EXCL | os.O_CLOEXEC, 0o600
        )
        os.fchmod(lock, 0o600)
        os.fsync(lock)
        os.close(lock)
        atomic_write(root / "trust.pem", trust_data, 0o444)
        record = {
            "active": None,
            "boot_attempts": 0,
            "candidate": None,
            "generation": 0,
            "highest_sequence": 0,
            "minimum_sequence": 0,
            "phase": "empty",
            "previous": None,
            "schema": STATE_SCHEMA,
            "signer_sha256": signer_digest,
            "system_id": arguments.system_id,
        }
        write_state(root, record, "init-state")
        fsync_directory(root / "slots" / "a")
        fsync_directory(root / "slots" / "b")
        fsync_directory(root / "slots")
        fsync_directory(root)
        fsync_directory(root.parent)
    except Exception:
        raise


def command_stage(arguments):
    with StoreLock(arguments.root) as root:
        record, _ = load_state(root)
        if record["phase"] not in ("empty", "steady"):
            raise SlotError("stage requires an empty or steady state")
        manifest_data = read_regular(arguments.manifest, MAX_JSON_BYTES)
        signature = read_regular(arguments.signature, 64)
        manifest = parse_manifest(manifest_data, record["system_id"])
        verify_signature(root, manifest_data, signature)
        if manifest["sequence"] <= record["highest_sequence"]:
            raise SlotError("release sequence is not increasing")
        if manifest["sequence"] < record["minimum_sequence"]:
            raise SlotError("release is below the release floor")
        payload, size, digest = hash_payload(arguments.payload)
        try:
            if size != manifest["payload_size"] or digest != manifest["payload_sha256"]:
                raise SlotError("payload does not match release manifest")
            if record["previous"] is not None:
                record = dict(record)
                record["previous"] = None
                record["generation"] += 1
                write_state(root, record, "previous-clear")
            target = (
                "b"
                if record["active"] and record["active"]["slot"] == "a"
                else "a"
            )
            directory = slot_path(root, target)
            clean_slot(directory)
            copy_payload(
                payload,
                directory / "payload",
                manifest["payload_size"],
                manifest["payload_sha256"],
            )
            atomic_write(
                directory / "manifest.json",
                manifest_data,
                0o444,
                crash_prefix="manifest",
            )
            atomic_write(
                directory / "signature.bin",
                signature,
                0o444,
                crash_prefix="signature",
            )
            fsync_directory(directory)
            crash("after-slot-sync")
            candidate = make_ref(target, manifest, manifest_data)
            record = dict(record)
            record["candidate"] = candidate
            record["highest_sequence"] = manifest["sequence"]
            record["phase"] = "ready"
            record["generation"] += 1
            write_state(root, record, "candidate-publish")
        finally:
            os.close(payload)


def command_activate(arguments):
    with StoreLock(arguments.root) as root:
        record, _ = load_state(root)
        if record["phase"] != "ready":
            raise SlotError("activate requires a ready candidate")
        record = dict(record)
        record["previous"] = record["active"]
        record["active"] = record["candidate"]
        record["candidate"] = None
        record["phase"] = "trial"
        record["boot_attempts"] = BOOT_BUDGET
        record["generation"] += 1
        write_state(root, record, "activate-state")


def command_commit(arguments):
    with StoreLock(arguments.root) as root:
        record, manifests = load_state(root)
        if record["phase"] != "trial":
            raise SlotError("commit requires a trial activation")
        active_manifest = manifests["active"]
        record = dict(record)
        record["minimum_sequence"] = max(
            record["minimum_sequence"], active_manifest["minimum_sequence"]
        )
        record["phase"] = "steady"
        record["boot_attempts"] = 0
        record["generation"] += 1
        write_state(root, record, "commit-state")


def command_rollback(arguments):
    with StoreLock(arguments.root) as root:
        record, _ = load_state(root)
        if record["phase"] not in ("trial", "steady"):
            raise SlotError("rollback requires an active release")
        previous = record["previous"]
        if previous is None:
            raise SlotError("no previous release is available")
        if previous["sequence"] < record["minimum_sequence"]:
            raise SlotError("previous release is below the release floor")
        record = dict(record)
        record["active"] = previous
        record["candidate"] = None
        record["previous"] = None
        record["phase"] = "steady"
        record["boot_attempts"] = 0
        record["generation"] += 1
        write_state(root, record, "rollback-state")


def command_boot_attempt(arguments):
    with StoreLock(arguments.root) as root:
        record, _ = load_state(root)
        if record["phase"] != "trial":
            raise SlotError("boot attempt requires a trial activation")
        if record["boot_attempts"] <= 0:
            raise SlotError("boot budget exhausted")
        record = dict(record)
        record["boot_attempts"] -= 1
        record["generation"] += 1
        write_state(root, record, "boot-attempt-state")


def command_recover(arguments):
    with StoreLock(arguments.root) as root:
        record, _ = load_state(root)
        referenced = {
            reference["slot"]
            for reference in (
                record["active"], record["candidate"], record["previous"]
            )
            if reference is not None
        }
        for entry in root.iterdir():
            if entry.name.startswith((".state.json.", ".verify-")):
                entry.unlink()
        for name in ("a", "b"):
            directory = slot_path(root, name)
            for entry in list(directory.iterdir()):
                if entry.name.startswith("."):
                    entry.unlink()
            if name not in referenced:
                clean_slot(directory)
        fsync_directory(root)


def command_status(arguments):
    with StoreLock(arguments.root) as root:
        record, _ = load_state(root)
        sys.stdout.buffer.write(canonical(record))


def command_consume(arguments):
    if not arguments.consumer:
        raise SlotError("consume requires a controlled consumer")
    descriptor = -1
    try:
        with StoreLock(arguments.root) as root:
            record, manifests = load_state(root)
            descriptor, receipt = open_active_lease(root, record, manifests)
    except (OSError, SlotError) as error:
        if descriptor >= 0:
            os.close(descriptor)
        raise SlotError("active consumption lease rejected") from error

    receipt_read = -1
    receipt_write = -1
    try:
        try:
            receipt_write = os.memfd_create(
                "six-atom-receipt",
                os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING,
            )
            receipt_seals = (
                fcntl.F_SEAL_WRITE
                | fcntl.F_SEAL_GROW
                | fcntl.F_SEAL_SHRINK
                | fcntl.F_SEAL_SEAL
            )
        except AttributeError as error:
            raise SlotError("sealed anonymous receipt unavailable") from error
        os.fchmod(receipt_write, 0o400)
        offset = 0
        while offset != len(receipt):
            written = os.write(receipt_write, receipt[offset:])
            if written <= 0:
                raise SlotError("consumption receipt staging stopped")
            offset += written
        os.fsync(receipt_write)
        fcntl.fcntl(receipt_write, fcntl.F_ADD_SEALS, receipt_seals)
        if fcntl.fcntl(receipt_write, fcntl.F_GET_SEALS) != receipt_seals:
            raise SlotError("consumption receipt sealing changed")
        receipt_status = os.fstat(receipt_write)
        receipt_read = os.open(
            f"/proc/self/fd/{receipt_write}",
            os.O_RDONLY | os.O_CLOEXEC,
        )
        readable_status = os.fstat(receipt_read)
        if (
            receipt_status.st_dev != readable_status.st_dev
            or receipt_status.st_ino != readable_status.st_ino
            or not stat.S_ISREG(readable_status.st_mode)
            or stat.S_IMODE(readable_status.st_mode) != 0o400
            or readable_status.st_nlink != 0
            or readable_status.st_size != len(receipt)
            or fcntl.fcntl(receipt_read, fcntl.F_GET_SEALS) != receipt_seals
            or os.pread(receipt_read, len(receipt) + 1, 0) != receipt
        ):
            raise SlotError("consumption receipt staging changed")
        os.close(receipt_write)
        receipt_write = -1
        environment = os.environ.copy()
        environment["SIX_ATOM_PAYLOAD_FD"] = str(descriptor)
        environment["SIX_ATOM_RECEIPT_FD"] = str(receipt_read)
        try:
            result = subprocess.run(
                arguments.consumer,
                check=False,
                env=environment,
                pass_fds=(descriptor, receipt_read),
            )
        except OSError as error:
            raise SlotError("cannot start controlled consumer") from error
        if result.returncode != 0:
            raise SlotError("controlled consumer rejected the lease")
    finally:
        os.close(descriptor)
        if receipt_read >= 0:
            os.close(receipt_read)
        if receipt_write >= 0:
            os.close(receipt_write)


def parser():
    root = argparse.ArgumentParser(description="SIX Atom Loops file-slot model")
    commands = root.add_subparsers(dest="command", required=True)

    command = commands.add_parser("manifest")
    command.add_argument("--system-id", required=True)
    command.add_argument("--release-id", required=True)
    command.add_argument("--sequence", required=True, type=int)
    command.add_argument("--minimum-sequence", type=int, default=1)
    command.add_argument("payload")
    command.add_argument("output")
    command.set_defaults(handler=command_manifest)

    command = commands.add_parser("init")
    command.add_argument("--system-id", required=True)
    command.add_argument("root")
    command.add_argument("trust_key")
    command.set_defaults(handler=command_init)

    command = commands.add_parser("stage")
    command.add_argument("root")
    command.add_argument("payload")
    command.add_argument("manifest")
    command.add_argument("signature")
    command.set_defaults(handler=command_stage)

    command = commands.add_parser("consume")
    command.add_argument("root")
    command.add_argument("consumer", nargs=argparse.REMAINDER)
    command.set_defaults(handler=command_consume)

    for name, handler in (
        ("activate", command_activate),
        ("commit", command_commit),
        ("rollback", command_rollback),
        ("boot-attempt", command_boot_attempt),
        ("recover", command_recover),
        ("status", command_status),
    ):
        command = commands.add_parser(name)
        command.add_argument("root")
        command.set_defaults(handler=handler)
    return root


def main():
    arguments = parser().parse_args()
    try:
        arguments.handler(arguments)
    except SlotError as error:
        print(f"atom-loops: {error}", file=sys.stderr)
        return 1
    except OSError as error:
        print(f"atom-loops: {error.strerror or error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
