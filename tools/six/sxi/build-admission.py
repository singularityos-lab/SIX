#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

import hashlib
import os
import pathlib
import re
import struct
import sys


ADMISSION_SIZE = 3552
APPLICATION_ID_SIZE = 256
PATH_SIZE = 1024
CONTROL_SIZE_MAX = 262144
ABI_EPOCH = 1
PERSONALITY_NATIVE = 1
PERSONALITIES = {
    "native": (PERSONALITY_NATIVE, ABI_EPOCH),
    "bsd": (2, 0),
    "linux": (3, 0),
}
ARCHITECTURES = {"amd64": 1, "arm64": 2}


def fail(message):
    raise ValueError(message)


def parse_uint64(value, name):
    try:
        number = int(value, 10)
    except ValueError:
        fail(f"invalid {name}")
    if number <= 0 or number > 0xFFFFFFFFFFFFFFFF:
        fail(f"invalid {name}")
    return number


def fixed_string(value, size, name):
    try:
        encoded = value.encode("ascii")
    except UnicodeEncodeError:
        fail(f"{name} must be ASCII")
    if not encoded or len(encoded) >= size or b"\0" in encoded:
        fail(f"invalid {name}")
    return encoded + bytes(size - len(encoded))


def file_digest(path, name, size_limit=None):
    source = pathlib.Path(path)
    if not source.is_file():
        fail(f"missing {name}")
    size = source.stat().st_size
    if size <= 0 or (size_limit is not None and size > size_limit):
        fail(f"invalid {name} size")
    digest = hashlib.sha256()
    with source.open("rb") as stream:
        for chunk in iter(lambda: stream.read(131072), b""):
            digest.update(chunk)
    return digest.digest()


def main():
    if len(sys.argv) not in (14, 15):
        print(
            "usage: build-admission.py output application-id "
            "release-sequence policy-epoch trust-epoch architecture "
            "entry-path manifest-path publisher-path entry-file "
            "manifest-file publisher-file release-id [publisher-identity]",
            file=sys.stderr,
        )
        return 2
    (
        output,
        application_id,
        release_sequence,
        policy_epoch,
        trust_epoch,
        architecture,
        entry_path,
        manifest_path,
        publisher_path,
        entry_file,
        manifest_file,
        publisher_file,
        release_id,
    ) = sys.argv[1:14]
    if re.fullmatch(r"[a-z0-9]+(?:[.-][a-z0-9]+)*", application_id) is None:
        fail("invalid application ID")
    if architecture not in ARCHITECTURES:
        fail("invalid architecture")
    for path, name in (
        (entry_path, "entry path"),
        (manifest_path, "manifest path"),
        (publisher_path, "publisher path"),
    ):
        if not path.startswith("/"):
            fail(f"{name} must be absolute")
    try:
        release_digest = bytes.fromhex(release_id)
    except ValueError:
        fail("invalid release ID")
    if len(release_digest) != 32 or release_digest == bytes(32):
        fail("invalid release ID")
    publisher_identity = bytes(32)
    flags = 0
    if len(sys.argv) == 15:
        try:
            publisher_identity = bytes.fromhex(sys.argv[14])
        except ValueError:
            fail("invalid publisher identity")
        if len(publisher_identity) != 32 or publisher_identity == bytes(32):
            fail("invalid publisher identity")
        flags = 1
    personality_name = os.environ.get("SIX_SXI_PERSONALITY", "native")
    if personality_name not in PERSONALITIES:
        fail("invalid personality")
    personality, abi_epoch = PERSONALITIES[personality_name]
    header = struct.pack(
        "<IIQQQIIII",
        ADMISSION_SIZE,
        flags,
        parse_uint64(release_sequence, "release sequence"),
        parse_uint64(policy_epoch, "policy epoch"),
        parse_uint64(trust_epoch, "trust epoch"),
        ARCHITECTURES[architecture],
        personality,
        abi_epoch,
        0,
    )
    admission = b"".join(
        (
            header,
            fixed_string(application_id, APPLICATION_ID_SIZE, "application ID"),
            fixed_string(entry_path, PATH_SIZE, "entry path"),
            fixed_string(manifest_path, PATH_SIZE, "manifest path"),
            fixed_string(publisher_path, PATH_SIZE, "publisher path"),
            file_digest(entry_file, "entry"),
            file_digest(manifest_file, "manifest", CONTROL_SIZE_MAX),
            file_digest(publisher_file, "publisher", CONTROL_SIZE_MAX),
            release_digest,
            publisher_identity,
            bytes(16),
        )
    )
    if len(admission) != ADMISSION_SIZE:
        fail("internal admission record size mismatch")
    descriptor = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o444)
    try:
        with os.fdopen(descriptor, "wb") as target:
            target.write(admission)
            target.flush()
            os.fsync(target.fileno())
    except BaseException:
        pathlib.Path(output).unlink(missing_ok=True)
        raise
    print(f"SXI admission built: {output}")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError) as error:
        print(f"build-admission.py: {error}", file=sys.stderr)
        raise SystemExit(1)
