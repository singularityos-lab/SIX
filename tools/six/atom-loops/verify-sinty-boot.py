#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

import argparse
from hashlib import file_digest, sha256
import os
from pathlib import Path, PurePosixPath
import re
import subprocess
import sys


BOOT_MODULES = "/boot/SIX"
RUNTIME_MODULES = "/usr/lib/six/kmod"
LAUNCH_FILES = ("six.manifest", "six.manifest.sig", "six.manifest.certs")
DIGEST = re.compile(r"[0-9a-f]{64}")
MODULE = re.compile(r"[A-Za-z0-9_.+-]+\.ko|linker\.hints")


def module_name(path):
    parts = PurePosixPath(path).parts
    if len(parts) == 1 or parts[:-1] == ("boot", "SIX"):
        name = parts[-1]
        if MODULE.fullmatch(name):
            return name
    raise ValueError(f"invalid module path: {path}")


def read_module_inventory(checksums, links):
    hashes = {}
    for line in checksums.read_text().splitlines():
        digest, path = line.split(maxsplit=1)
        name = module_name(path.removeprefix("*"))
        if not DIGEST.fullmatch(digest) or name in hashes:
            raise ValueError(f"invalid or repeated module checksum: {name}")
        hashes[name] = digest

    aliases = {}
    for line in links.read_text().splitlines():
        source, target = line.split("\t")
        name = module_name(source)
        if name in hashes or name in aliases or target not in hashes:
            raise ValueError(f"invalid module link: {source}")
        aliases[name] = target

    if not any(name.endswith(".ko") for name in hashes):
        raise ValueError("empty kernel module inventory")
    return hashes, aliases


def erofs(image, option, path):
    return subprocess.check_output(["dump.erofs", option, f"--path={path}",
                                    image])


def check_linux_mountpoints(image):
    # /dev/fd and /dev/shm come from devfs at boot.
    paths = (
        "/compat", "/compat/linux", "/compat/linux/dev",
        "/compat/linux/proc", "/compat/linux/sys", "/compat/linux/dev/fd",
        "/compat/linux/dev/shm", "/compat/linux/run", "/compat/linux/var",
        "/dev", "/tmp",
    )
    for path in paths:
        metadata = subprocess.check_output(
            ["dump.erofs", f"--path={path}", image], text=True
        )
        if (not re.search(r"^Size: .* directory$", metadata, re.M) or
                not re.search(r"^Uid: 0\s+Gid:", metadata, re.M)):
            raise ValueError(f"Linux boot mount path must be a root-owned directory: {path}")


def check_module_directory(image, path, hashes, aliases):
    listing = erofs(image, "--ls", path).decode()
    _, sep, entries = listing.partition("NID TYPE  FILENAME\n")
    if not sep:
        raise ValueError(f"cannot read EROFS directory: {path}")
    actual = {}
    inodes = {}
    for line in entries.splitlines():
        inode, kind, name = line.split(maxsplit=2)
        if name.endswith(".ko") or name == "linker.hints":
            actual[name] = kind
            inodes[name] = inode
    expected = dict.fromkeys(hashes.keys() | aliases.keys(), "1")
    if actual != expected:
        missing = sorted(expected.keys() - actual.keys())
        extra = sorted(actual.keys() - expected.keys())
        wrong = sorted(name for name in actual.keys() & expected.keys()
                       if actual[name] != expected[name])
        raise ValueError(f"{path}: missing={missing} extra={extra} wrong_type={wrong}")

    for name, digest in hashes.items():
        if sha256(erofs(image, "--cat", f"{path}/{name}")).hexdigest() != digest:
            raise ValueError(f"kernel build checksum mismatch: {path}/{name}")
    for name, target in aliases.items():
        if inodes[name] != inodes[target]:
            raise ValueError(f"kernel module alias is not a hard link: {path}/{name}")


def check_runtime_manifest(manifest, hashes, aliases):
    expected = {name: digest for name, digest in hashes.items()
                if name.endswith(".ko")}
    expected.update({name: hashes[target] for name, target in aliases.items()})
    entries = {}
    for line in manifest.decode().splitlines():
        fields = line.split()
        if not fields or not fields[0].startswith(RUNTIME_MODULES + "/"):
            continue
        name = fields[0].removeprefix(RUNTIME_MODULES + "/")
        if (name not in expected or name in entries or len(fields) < 3 or
                not fields[1].startswith("sha256=") or
                "six_developer_image" not in fields[2:]):
            raise ValueError(f"invalid runtime manifest module: {name}")
        entries[name] = fields[1].removeprefix("sha256=")
    for name, digest in expected.items():
        if entries.get(name) != digest:
            raise ValueError(f"runtime manifest module checksum mismatch: {name}")


def check_boot_modules(boot, hashes, aliases):
    directory = boot / "SIX"
    if directory.is_symlink():
        raise ValueError(f"boot module directory is a symlink: {directory}")
    modules = sorted(entry for entry in directory.iterdir()
                     if entry.name.endswith(".ko") or entry.name == "linker.hints")
    if not any(entry.suffix == ".ko" for entry in modules):
        raise ValueError("boot tree contains no kernel modules")
    for entry in modules:
        name = entry.name
        source = aliases.get(name, name)
        if source not in hashes or entry.is_symlink() or not entry.is_file():
            raise ValueError(f"unexpected boot module: {name}")
        with entry.open("rb") as stream:
            if file_digest(stream, "sha256").hexdigest() != hashes[source]:
                raise ValueError(f"boot module checksum mismatch: {name}")
    return len(modules)


def main():
    parser = argparse.ArgumentParser()
    for name in ("boot", "root", "module_checksums", "module_links"):
        parser.add_argument(name, type=Path)
    args = parser.parse_args()
    os.environ["LC_ALL"] = "C"
    try:
        for name in LAUNCH_FILES:
            path = args.boot / name
            data = erofs(args.root, "--cat", "/boot/" + name)
            if path.is_symlink() or not data or path.read_bytes() != data:
                raise ValueError(f"boot and root launch files differ: {name}")
        check_linux_mountpoints(args.root)
        hashes, aliases = read_module_inventory(args.module_checksums,
                                                args.module_links)
        boot_module_count = check_boot_modules(args.boot, hashes, aliases)
        check_runtime_manifest((args.boot / "six.manifest").read_bytes(),
                               hashes, aliases)
        for path in (BOOT_MODULES, RUNTIME_MODULES):
            check_module_directory(args.root, path, hashes, aliases)
    except (OSError, ValueError, subprocess.CalledProcessError) as error:
        parser.exit(1, f"SIX Sinty boot verification failed: {error}\n")
    print(f"SIX Sinty boot verified: {boot_module_count} boot modules, "
          f"{len(hashes) + len(aliases)} root entries per module directory")


if __name__ == "__main__":
    main()
