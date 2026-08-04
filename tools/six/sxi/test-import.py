#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

import copy
import fcntl
import importlib.util
import os
import pathlib
import select
import socket
import stat
import struct
import subprocess
import sys
import tempfile


ROOT = pathlib.Path(__file__).resolve().parents[3]
FIXTURE_PATH = ROOT / "tools/six/sxi/v1-fixtures.py"
FIXTURE_SPEC = importlib.util.spec_from_file_location("sxi_v1_fixtures", FIXTURE_PATH)
FIXTURES = importlib.util.module_from_spec(FIXTURE_SPEC)
FIXTURE_SPEC.loader.exec_module(FIXTURES)
MAIN_CONTENT = b"SIX-NATIVE-AMD64-v1\n"


def chmod(path, mode):
    path.chmod(mode, follow_symlinks=False)


def create_bundle(parent, name="Fixture.sxi", manifest=None, payload=True):
    bundle = parent / name
    control = bundle / "SXI"
    signatures = control / "Signatures"
    signatures.mkdir(parents=True)
    manifest = copy.deepcopy(FIXTURES.make_manifest() if manifest is None else manifest)
    (control / "Manifest.cbor").write_bytes(FIXTURES.cbor(manifest))
    (signatures / "Manifest.cose").write_bytes(b"SXI-COSE-SIGN1-v1\n")
    (signatures / "Publisher.certs").write_bytes(b"SXI-PUBLISHER-CERTS-v1\n")
    if payload:
        for entry in manifest[9]:
            path = bundle / entry[1]
            if entry[2] == 1:
                path.mkdir(parents=True, exist_ok=True)
            else:
                path.parent.mkdir(parents=True, exist_ok=True)
                path.write_bytes(MAIN_CONTENT)
                chmod(path, entry[3])
        directories = sorted(
            (path for path in bundle.rglob("*") if path.is_dir()),
            key=lambda path: len(path.parts),
            reverse=True,
        )
        for path in directories:
            chmod(path, 0o555)
    else:
        chmod(signatures, 0o555)
        chmod(control, 0o555)
    for path in (
        control / "Manifest.cbor",
        signatures / "Manifest.cose",
        signatures / "Publisher.certs",
    ):
        chmod(path, 0o444)
    chmod(bundle, 0o555)
    return bundle


def run(importer, root, bundle, crash=None, variables=None):
    environment = os.environ.copy()
    for name in (
        "SIX_SXI_CRASH_POINT",
        "SIX_SXI_TEST_CLEANUP_FAIL",
        "SIX_SXI_TEST_MOUNT_MISMATCH",
        "SIX_SXI_TEST_PARENT_SYNC_FAIL",
        "SIX_SXI_TEST_TRANSACTION_ID",
        "SIX_SXI_TEST_LOCK_FD",
    ):
        environment.pop(name, None)
    if crash is not None:
        environment["SIX_SXI_CRASH_POINT"] = crash
    if variables is not None:
        environment.update(variables)
    return subprocess.run(
        [str(importer), "--test-root", str(root), str(bundle)],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        env=environment,
    )


def application_path(root):
    return root / "Applications/org.sinty.fixture.sxi"


def stale_paths(root):
    applications = root / "Applications"
    if not applications.exists():
        return []
    return list(applications.glob(".six-import-*"))


def expect_success(result, label):
    expected = (
        "SXI_IMPORT_PLACED application_id=org.sinty.fixture "
        "destination=Applications/org.sinty.fixture.sxi\n"
    )
    if result.returncode != 0 or result.stdout != expected or result.stderr:
        raise AssertionError(
            f"{label}: rc={result.returncode} stdout={result.stdout!r} "
            f"stderr={result.stderr!r}"
        )


def expect_reject(result, code, label):
    expected = f"SXI_IMPORT_REJECT code={code}\n"
    if result.returncode != 2 or result.stdout or result.stderr != expected:
        raise AssertionError(
            f"{label}: rc={result.returncode} stdout={result.stdout!r} "
            f"stderr={result.stderr!r}"
        )


def expect_recovered(result, label):
    expected = (
        "SXI_IMPORT_RECOVERED application_id=org.sinty.fixture "
        "destination=Applications/org.sinty.fixture.sxi\n"
    )
    if result.returncode != 0 or result.stdout != expected or result.stderr:
        raise AssertionError(
            f"{label}: rc={result.returncode} stdout={result.stdout!r} "
            f"stderr={result.stderr!r}"
        )


def expect_uncertain(result, label):
    expected = (
        "SXI_IMPORT_COMMITTED_SYNC_UNCERTAIN "
        "application_id=org.sinty.fixture "
        "destination=Applications/org.sinty.fixture.sxi\n"
    )
    if result.returncode != 3 or result.stdout or result.stderr != expected:
        raise AssertionError(
            f"{label}: rc={result.returncode} stdout={result.stdout!r} "
            f"stderr={result.stderr!r}"
        )


def verify_placement(root, allow_transaction=False):
    placed = application_path(root)
    expected = {
        "SXI": (stat.S_IFDIR, 0o555),
        "SXI/Manifest.cbor": (stat.S_IFREG, 0o444),
        "SXI/Signatures": (stat.S_IFDIR, 0o555),
        "SXI/Signatures/Manifest.cose": (stat.S_IFREG, 0o444),
        "SXI/Signatures/Publisher.certs": (stat.S_IFREG, 0o444),
        "Images": (stat.S_IFDIR, 0o555),
        "Images/amd64": (stat.S_IFDIR, 0o555),
        "Images/amd64/main": (stat.S_IFREG, 0o555),
    }
    if stat.S_IMODE(placed.lstat().st_mode) != 0o555:
        raise AssertionError("placed root mode mismatch")
    actual = {}
    for path in placed.rglob("*"):
        relative = path.relative_to(placed).as_posix()
        status = path.lstat()
        actual[relative] = (stat.S_IFMT(status.st_mode), stat.S_IMODE(status.st_mode))
        if path.is_symlink():
            raise AssertionError(f"placed link: {relative}")
    if actual != expected:
        raise AssertionError(f"placed inventory mismatch: {actual!r}")
    if (placed / "Images/amd64/main").read_bytes() != MAIN_CONTENT:
        raise AssertionError("placed payload mismatch")
    if not allow_transaction and stale_paths(root):
        raise AssertionError("stale transaction after placement")


def rejection_case(importer, workspace, label, mutation, code, variables=None):
    case = workspace / label
    source = case / "source"
    target = case / "target"
    source.mkdir(parents=True)
    target.mkdir()
    bundle = create_bundle(source)
    mutation(bundle)
    result = run(importer, target, bundle, variables=variables)
    expect_reject(result, code, label)
    if application_path(target).exists():
        raise AssertionError(f"{label}: rejected bundle became visible")
    if stale_paths(target):
        raise AssertionError(f"{label}: rejected bundle left transaction")


def test_rejections(importer, workspace):
    def remove_main(bundle):
        parent = bundle / "Images/amd64"
        chmod(parent, 0o755)
        (parent / "main").unlink()
        chmod(parent, 0o555)

    rejection_case(
        importer,
        workspace,
        "missing",
        remove_main,
        "SXI_IMPORT_MISSING_ENTRY",
    )

    def add_extra(bundle):
        chmod(bundle, 0o755)
        extra = bundle / "Resources"
        extra.mkdir()
        chmod(extra, 0o555)
        chmod(bundle, 0o555)

    rejection_case(
        importer, workspace, "extra", add_extra, "SXI_IMPORT_EXTRA_ENTRY"
    )

    def add_collision(bundle):
        chmod(bundle, 0o755)
        collision = bundle / "images"
        collision.mkdir()
        chmod(collision, 0o555)
        chmod(bundle, 0o555)

    rejection_case(
        importer,
        workspace,
        "case-collision",
        add_collision,
        "SXI_IMPORT_CASE_COLLISION",
    )
    rejection_case(
        importer,
        workspace,
        "mode",
        lambda bundle: chmod(bundle / "Images/amd64/main", 0o444),
        "SXI_IMPORT_MODE_MISMATCH",
    )

    def wrong_size(bundle):
        path = bundle / "Images/amd64/main"
        chmod(path, 0o755)
        path.write_bytes(b"short\n")
        chmod(path, 0o555)

    rejection_case(
        importer, workspace, "size", wrong_size, "SXI_IMPORT_SIZE_MISMATCH"
    )

    def wrong_digest(bundle):
        path = bundle / "Images/amd64/main"
        chmod(path, 0o755)
        path.write_bytes(b"X" * len(MAIN_CONTENT))
        chmod(path, 0o555)

    rejection_case(
        importer,
        workspace,
        "digest",
        wrong_digest,
        "SXI_IMPORT_DIGEST_MISMATCH",
    )

    def payload_symlink(bundle):
        path = bundle / "Images/amd64/main"
        chmod(path.parent, 0o755)
        path.unlink()
        path.symlink_to("../../../SXI/Manifest.cbor")
        chmod(path.parent, 0o555)

    rejection_case(
        importer, workspace, "symlink", payload_symlink, "SXI_IMPORT_LINK"
    )

    def payload_hardlink(bundle):
        path = bundle / "Images/amd64/main"
        os.link(path, bundle.parent / "main.link")

    rejection_case(
        importer, workspace, "hardlink", payload_hardlink, "SXI_IMPORT_LINK"
    )

    def payload_fifo(bundle):
        path = bundle / "Images/amd64/main"
        chmod(path.parent, 0o755)
        path.unlink()
        os.mkfifo(path, 0o555)
        chmod(path.parent, 0o555)

    rejection_case(
        importer,
        workspace,
        "fifo",
        payload_fifo,
        "SXI_IMPORT_OBJECT_TYPE",
    )

    socket_case = workspace / "socket"
    source = socket_case / "source"
    target = socket_case / "target"
    source.mkdir(parents=True)
    target.mkdir()
    bundle = create_bundle(source)
    socket_path = bundle / "Images/amd64/main"
    chmod(socket_path.parent, 0o755)
    socket_path.unlink()
    endpoint = socket.socket(socket.AF_UNIX)
    try:
        endpoint.bind(str(socket_path))
        chmod(socket_path.parent, 0o555)
        expect_reject(
            run(importer, target, bundle), "SXI_IMPORT_OBJECT_TYPE", "socket"
        )
    finally:
        endpoint.close()

    rejection_case(
        importer,
        workspace,
        "mutable-control",
        lambda bundle: chmod(bundle / "SXI/Manifest.cbor", 0o644),
        "SXI_IMPORT_CONTROL_MUTABLE",
    )

    traversal = workspace / "traversal"
    source = traversal / "source"
    target = traversal / "target"
    source.mkdir(parents=True)
    target.mkdir()
    manifest = FIXTURES.make_manifest()
    manifest[9][-1][1] = "Images/../main"
    manifest[8][0][2] = "Images/../main"
    FIXTURES.refresh_payload(manifest)
    bundle = create_bundle(source, manifest=manifest, payload=False)
    expect_reject(run(importer, target, bundle), "SXI_V1_PATH", "traversal")

    def add_xattr(bundle):
        path = bundle / "Images/amd64/main"
        chmod(path, 0o755)
        os.setxattr(path, "user.sxi", b"forbidden")
        chmod(path, 0o555)

    rejection_case(
        importer,
        workspace,
        "xattr",
        add_xattr,
        "SXI_IMPORT_FORBIDDEN_METADATA",
    )

    def add_file_flag(bundle):
        path = bundle / "Images/amd64/main"
        get_flags = 0x80086601
        set_flags = 0x40086602
        value = bytearray(struct.pack("L", 0))
        with path.open("rb") as descriptor:
            fcntl.ioctl(descriptor, get_flags, value, True)
            flags = struct.unpack("L", value)[0] | 0x40
        with path.open("rb") as descriptor:
            fcntl.ioctl(descriptor, set_flags, struct.pack("L", flags))

    rejection_case(
        importer,
        workspace,
        "file-flags",
        add_file_flag,
        "SXI_IMPORT_FORBIDDEN_METADATA",
    )

    rejection_case(
        importer,
        workspace,
        "mount-id",
        lambda bundle: None,
        "SXI_IMPORT_MOUNT_CROSSING",
        {"SIX_SXI_TEST_MOUNT_MISMATCH": "1"},
    )


def test_bounds(importer, workspace):
    case = workspace / "depth"
    source = case / "source"
    target = case / "target"
    source.mkdir(parents=True)
    target.mkdir()
    components = ["d"] * 256
    entries = [
        FIXTURES.inventory_entry("/".join(components[:index]), 1)
        for index in range(1, len(components) + 1)
    ]
    entrypoint = "/".join(components + ["main"])
    entries.append(FIXTURES.inventory_entry(entrypoint, 3, MAIN_CONTENT))
    entries.sort(key=lambda entry: entry[1].encode("ascii"))
    manifest = FIXTURES.make_manifest()
    manifest[8][0][2] = entrypoint
    manifest[9] = entries
    FIXTURES.refresh_payload(manifest)
    bundle = create_bundle(source, manifest=manifest)
    expect_reject(run(importer, target, bundle), "SXI_IMPORT_DEPTH", "depth")
    if stale_paths(target):
        raise AssertionError("depth: cleanup could not remove writer depth")

    case = workspace / "placement-name"
    source = case / "source"
    target = case / "target"
    source.mkdir(parents=True)
    target.mkdir()
    manifest = FIXTURES.make_manifest()
    manifest[2] = "a" * 252
    bundle = create_bundle(source, manifest=manifest)
    expect_reject(
        run(importer, target, bundle),
        "SXI_IMPORT_PLACEMENT_NAME",
        "placement-name",
    )

    case = workspace / "world-writable-target"
    source = case / "source"
    target = case / "target"
    source.mkdir(parents=True)
    target.mkdir()
    bundle = create_bundle(source)
    chmod(target, 0o777)
    expect_reject(
        run(importer, target, bundle),
        "SXI_IMPORT_TEST_ROOT",
        "world-writable-target",
    )
    if (target / "Applications").exists():
        raise AssertionError("world-writable target crossed the import boundary")


def test_crash_recovery(importer, workspace):
    for point in ("after-temp", "after-control", "after-payload", "before-rename"):
        case = workspace / f"crash-{point}"
        source = case / "source"
        target = case / "target"
        source.mkdir(parents=True)
        target.mkdir()
        bundle = create_bundle(source)
        crashed = run(importer, target, bundle, point)
        if crashed.returncode != 86 or crashed.stdout or crashed.stderr:
            raise AssertionError(f"{point}: crash injection mismatch: {crashed}")
        if application_path(target).exists() or not stale_paths(target):
            raise AssertionError(f"{point}: partial placement visibility mismatch")
        expect_success(run(importer, target, bundle), f"recover-{point}")
        verify_placement(target)

    case = workspace / "crash-after-rename"
    source = case / "source"
    target = case / "target"
    source.mkdir(parents=True)
    target.mkdir()
    bundle = create_bundle(source)
    crashed = run(importer, target, bundle, "after-rename")
    if crashed.returncode != 86 or crashed.stdout or crashed.stderr:
        raise AssertionError(f"after-rename: crash injection mismatch: {crashed}")
    verify_placement(target, allow_transaction=True)
    expect_recovered(run(importer, target, bundle), "recover-after-rename")
    verify_placement(target)

    case = workspace / "stale-link"
    source = case / "source"
    target = case / "target"
    source.mkdir(parents=True)
    target.mkdir()
    bundle = create_bundle(source)
    applications = target / "Applications"
    stale = applications / (".six-import-" + "a" * 32)
    stale.mkdir(parents=True)
    malformed_name = ".six-import-" + "b" * 32
    malformed = applications / malformed_name
    malformed.mkdir()
    malformed_marker = applications / f"{malformed_name}.marker"
    malformed_marker.write_text("foreign\n", encoding="ascii")
    chmod(malformed_marker, 0o444)
    outside = case / "outside"
    outside.write_text("keep\n", encoding="ascii")
    (stale / "escape").symlink_to(outside)
    expect_success(run(importer, target, bundle), "stale-link-recovery")
    if outside.read_text(encoding="ascii") != "keep\n":
        raise AssertionError("stale recovery followed a link")
    if not stale.exists():
        raise AssertionError("unmarked transaction was treated as owned")
    if not malformed.exists() or not malformed_marker.exists():
        raise AssertionError("malformed marker was treated as owned")
    (stale / "escape").unlink()
    stale.rmdir()
    malformed.rmdir()
    chmod(malformed_marker, 0o644)
    malformed_marker.unlink()
    verify_placement(target)


def test_commit_state(importer, workspace):
    case = workspace / "sync-uncertain"
    source = case / "source"
    target = case / "target"
    source.mkdir(parents=True)
    target.mkdir()
    bundle = create_bundle(source)
    result = run(
        importer,
        target,
        bundle,
        variables={"SIX_SXI_TEST_PARENT_SYNC_FAIL": "1"},
    )
    expect_uncertain(result, "sync-uncertain")
    verify_placement(target, allow_transaction=True)
    expect_recovered(run(importer, target, bundle), "sync-uncertain-recovery")
    verify_placement(target)


def test_cleanup_failure(importer, workspace):
    case = workspace / "cleanup-failure"
    source = case / "source"
    target = case / "target"
    source.mkdir(parents=True)
    target.mkdir()
    bundle = create_bundle(source)
    path = bundle / "Images/amd64/main"
    chmod(path, 0o755)
    path.write_bytes(b"X" * len(MAIN_CONTENT))
    chmod(path, 0o555)
    result = run(
        importer,
        target,
        bundle,
        variables={"SIX_SXI_TEST_CLEANUP_FAIL": "1"},
    )
    expect_reject(result, "SXI_IMPORT_CLEANUP", "cleanup-failure")
    if not stale_paths(target):
        raise AssertionError("cleanup failure lost recovery marker")
    expect_reject(
        run(importer, target, bundle),
        "SXI_IMPORT_DIGEST_MISMATCH",
        "cleanup-retry",
    )
    if stale_paths(target):
        raise AssertionError("cleanup retry left owned transaction")


def test_transaction_collisions(importer, workspace):
    transaction_id = "c" * 32
    transaction_name = f".six-import-{transaction_id}"
    variables = {"SIX_SXI_TEST_TRANSACTION_ID": transaction_id}

    case = workspace / "marker-collision"
    source = case / "source"
    target = case / "target"
    source.mkdir(parents=True)
    applications = target / "Applications"
    applications.mkdir(parents=True)
    bundle = create_bundle(source)
    marker = applications / f"{transaction_name}.marker"
    marker.write_bytes(b"unrelated marker\n")
    chmod(marker, 0o444)
    expect_success(
        run(importer, target, bundle, variables=variables),
        "marker-collision",
    )
    if marker.read_bytes() != b"unrelated marker\n":
        raise AssertionError("marker collision changed unrelated content")
    chmod(marker, 0o644)
    marker.unlink()
    verify_placement(target)

    case = workspace / "directory-collision"
    source = case / "source"
    target = case / "target"
    source.mkdir(parents=True)
    applications = target / "Applications"
    collision = applications / transaction_name
    collision.mkdir(parents=True)
    unrelated = collision / "unrelated"
    unrelated.write_bytes(b"keep\n")
    bundle = create_bundle(source)
    expect_success(
        run(importer, target, bundle, variables=variables),
        "directory-collision",
    )
    if unrelated.read_bytes() != b"keep\n":
        raise AssertionError("directory collision changed unrelated content")
    if (applications / f"{transaction_name}.marker").exists():
        raise AssertionError("directory collision left an owned marker")
    unrelated.unlink()
    collision.rmdir()
    verify_placement(target)


def test_recovery_binding(importer, workspace):
    case = workspace / "recovery-foreign-binding"
    source_a = case / "source-a"
    source_b = case / "source-b"
    target = case / "target"
    source_a.mkdir(parents=True)
    source_b.mkdir()
    target.mkdir()
    bundle_a = create_bundle(source_a, "A.sxi")
    manifest_b = FIXTURES.make_manifest()
    manifest_b[4] = "2.0.0"
    manifest_b[5] = 2
    bundle_b = create_bundle(source_b, "B.sxi", manifest=manifest_b)
    crashed = run(importer, target, bundle_a, "after-temp")
    if crashed.returncode != 86 or crashed.stdout or crashed.stderr:
        raise AssertionError(f"foreign-binding crash mismatch: {crashed}")
    applications = target / "Applications"
    foreign_marker = next(applications.glob(".six-import-*.marker"))
    foreign_transaction = applications / foreign_marker.name.removesuffix(
        ".marker"
    )
    foreign_file = foreign_transaction / "unrelated"
    foreign_file.write_bytes(b"keep\n")
    expect_success(run(importer, target, bundle_b), "foreign-binding-import")
    if foreign_file.read_bytes() != b"keep\n" or not foreign_marker.exists():
        raise AssertionError("foreign candidate transaction was treated as owned")
    foreign_file.unlink()
    foreign_transaction.rmdir()
    chmod(foreign_marker, 0o644)
    foreign_marker.unlink()
    verify_placement(target)

    case = workspace / "recovery-ambiguous-state"
    source = case / "source"
    target = case / "target"
    source.mkdir(parents=True)
    target.mkdir()
    bundle = create_bundle(source)
    crashed = run(importer, target, bundle, "after-temp")
    if crashed.returncode != 86 or crashed.stdout or crashed.stderr:
        raise AssertionError(f"ambiguous-state crash mismatch: {crashed}")
    applications = target / "Applications"
    marker = next(applications.glob(".six-import-*.marker"))
    transaction = applications / marker.name.removesuffix(".marker")
    create_bundle(applications, "org.sinty.fixture.sxi")
    expect_reject(
        run(importer, target, bundle),
        "SXI_IMPORT_RECOVERY",
        "ambiguous-state",
    )
    if not transaction.exists() or not marker.exists():
        raise AssertionError("ambiguous recovery state was modified")

    case = workspace / "recovery-replaced-transaction"
    source = case / "source"
    target = case / "target"
    source.mkdir(parents=True)
    target.mkdir()
    bundle = create_bundle(source)
    crashed = run(importer, target, bundle, "after-temp")
    if crashed.returncode != 86 or crashed.stdout or crashed.stderr:
        raise AssertionError(f"replaced-transaction crash mismatch: {crashed}")
    applications = target / "Applications"
    marker = next(applications.glob(".six-import-*.marker"))
    transaction = applications / marker.name.removesuffix(".marker")
    transaction.rmdir()
    outside = case / "outside"
    outside.mkdir()
    outside_file = outside / "keep"
    outside_file.write_bytes(b"keep\n")
    transaction.symlink_to(outside, target_is_directory=True)
    expect_reject(
        run(importer, target, bundle),
        "SXI_IMPORT_RECOVERY",
        "replaced-transaction",
    )
    if not transaction.is_symlink() or outside_file.read_bytes() != b"keep\n":
        raise AssertionError("replaced transaction was treated as owned")

    case = workspace / "recovery-release-binding"
    source_a = case / "source-a"
    source_b = case / "source-b"
    target = case / "target"
    source_a.mkdir(parents=True)
    source_b.mkdir()
    target.mkdir()
    bundle_a = create_bundle(source_a, "A.sxi")
    manifest_b = FIXTURES.make_manifest()
    manifest_b[4] = "2.0.0"
    manifest_b[5] = 2
    bundle_b = create_bundle(source_b, "B.sxi", manifest=manifest_b)
    crashed = run(importer, target, bundle_a, "after-rename")
    if crashed.returncode != 86 or crashed.stdout or crashed.stderr:
        raise AssertionError(f"release-binding crash mismatch: {crashed}")
    expect_reject(
        run(importer, target, bundle_b),
        "SXI_IMPORT_DESTINATION_EXISTS",
        "release-binding-mismatch",
    )
    verify_placement(target, allow_transaction=True)
    expect_recovered(run(importer, target, bundle_a), "release-binding-match")
    verify_placement(target)

    case = workspace / "recovery-placement-binding"
    source = case / "source"
    target = case / "target"
    source.mkdir(parents=True)
    target.mkdir()
    bundle = create_bundle(source)
    crashed = run(importer, target, bundle, "after-rename")
    if crashed.returncode != 86 or crashed.stdout or crashed.stderr:
        raise AssertionError(f"placement-binding crash mismatch: {crashed}")
    placed_main = application_path(target) / "Images/amd64/main"
    chmod(placed_main, 0o755)
    placed_main.write_bytes(b"X" * len(MAIN_CONTENT))
    chmod(placed_main, 0o555)
    expect_reject(
        run(importer, target, bundle),
        "SXI_IMPORT_RECOVERY",
        "placement-binding-mismatch",
    )
    chmod(placed_main, 0o755)
    placed_main.write_bytes(MAIN_CONTENT)
    chmod(placed_main, 0o555)
    expect_recovered(run(importer, target, bundle), "placement-binding-match")
    verify_placement(target)


def read_checkpoint(descriptor, expected, timeout):
    readable, _, _ = select.select([descriptor], [], [], timeout)
    if not readable:
        raise AssertionError(f"missing lock checkpoint: {expected}")
    received = os.read(descriptor, 4096).decode("ascii")
    if received != f"SXI_IMPORT_LOCK_CHECKPOINT {expected}\n":
        raise AssertionError(
            f"lock checkpoint mismatch: expected={expected!r} got={received!r}"
        )


def test_serialization(importer, workspace):
    case = workspace / "serialization"
    source = case / "source"
    target = case / "target"
    source.mkdir(parents=True)
    target.mkdir()
    bundle = create_bundle(source)
    lock_path = target / ".six-sxi-import.lock"
    with lock_path.open("w+b") as lock:
        chmod(lock_path, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX)
        read_descriptor, write_descriptor = os.pipe()
        environment = os.environ.copy()
        for name in (
            "SIX_SXI_CRASH_POINT",
            "SIX_SXI_TEST_CLEANUP_FAIL",
            "SIX_SXI_TEST_MOUNT_MISMATCH",
            "SIX_SXI_TEST_PARENT_SYNC_FAIL",
            "SIX_SXI_TEST_TRANSACTION_ID",
            "SIX_SXI_TEST_LOCK_FD",
        ):
            environment.pop(name, None)
        environment["SIX_SXI_TEST_LOCK_FD"] = str(write_descriptor)
        process = subprocess.Popen(
            [str(importer), "--test-root", str(target), str(bundle)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=environment,
            pass_fds=(write_descriptor,),
        )
        os.close(write_descriptor)
        read_checkpoint(read_descriptor, "before-flock", 5)
        readable, _, _ = select.select([read_descriptor], [], [], 0.2)
        if readable:
            checkpoint = os.read(read_descriptor, 4096).decode("ascii")
            raise AssertionError(
                f"importer crossed held lock before release: {checkpoint!r}"
            )
        fcntl.flock(lock, fcntl.LOCK_UN)
        read_checkpoint(read_descriptor, "after-flock", 5)
        os.close(read_descriptor)
        stdout, stderr = process.communicate(timeout=5)
    expect_success(
        subprocess.CompletedProcess(process.args, process.returncode, stdout, stderr),
        "serialization",
    )
    verify_placement(target)

    case = workspace / "lock-replacement"
    source = case / "source"
    target = case / "target"
    source.mkdir(parents=True)
    target.mkdir()
    bundle = create_bundle(source)
    lock_path = target / ".six-sxi-import.lock"
    with lock_path.open("w+b") as lock:
        chmod(lock_path, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX)
        read_descriptor, write_descriptor = os.pipe()
        environment = os.environ.copy()
        for name in (
            "SIX_SXI_CRASH_POINT",
            "SIX_SXI_TEST_CLEANUP_FAIL",
            "SIX_SXI_TEST_MOUNT_MISMATCH",
            "SIX_SXI_TEST_PARENT_SYNC_FAIL",
            "SIX_SXI_TEST_TRANSACTION_ID",
            "SIX_SXI_TEST_LOCK_FD",
        ):
            environment.pop(name, None)
        environment["SIX_SXI_TEST_LOCK_FD"] = str(write_descriptor)
        process = subprocess.Popen(
            [str(importer), "--test-root", str(target), str(bundle)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=environment,
            pass_fds=(write_descriptor,),
        )
        os.close(write_descriptor)
        read_checkpoint(read_descriptor, "before-flock", 5)
        lock_path.unlink()
        with lock_path.open("w+b") as replacement:
            chmod(lock_path, 0o600)
            fcntl.flock(replacement, fcntl.LOCK_EX)
            fcntl.flock(lock, fcntl.LOCK_UN)
            stdout, stderr = process.communicate(timeout=5)
        os.close(read_descriptor)
    expect_reject(
        subprocess.CompletedProcess(process.args, process.returncode, stdout, stderr),
        "SXI_IMPORT_LOCK",
        "lock-replacement",
    )
    if application_path(target).exists() or stale_paths(target):
        raise AssertionError("lock replacement crossed the import boundary")

    case = workspace / "control-race"
    source = case / "source"
    target = case / "target"
    source.mkdir(parents=True)
    target.mkdir()
    bundle = create_bundle(source)
    lock_path = target / ".six-sxi-import.lock"
    with lock_path.open("w+b") as lock:
        chmod(lock_path, 0o600)
        fcntl.flock(lock, fcntl.LOCK_EX)
        read_descriptor, write_descriptor = os.pipe()
        environment = os.environ.copy()
        for name in (
            "SIX_SXI_CRASH_POINT",
            "SIX_SXI_TEST_CLEANUP_FAIL",
            "SIX_SXI_TEST_MOUNT_MISMATCH",
            "SIX_SXI_TEST_PARENT_SYNC_FAIL",
            "SIX_SXI_TEST_TRANSACTION_ID",
            "SIX_SXI_TEST_LOCK_FD",
        ):
            environment.pop(name, None)
        environment["SIX_SXI_TEST_LOCK_FD"] = str(write_descriptor)
        process = subprocess.Popen(
            [str(importer), "--test-root", str(target), str(bundle)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            env=environment,
            pass_fds=(write_descriptor,),
        )
        os.close(write_descriptor)
        read_checkpoint(read_descriptor, "before-flock", 5)
        signature = bundle / "SXI/Signatures/Manifest.cose"
        chmod(signature, 0o644)
        signature.write_bytes(b"SXI-COSE-SIGN1-v2\n")
        chmod(signature, 0o444)
        fcntl.flock(lock, fcntl.LOCK_UN)
        read_checkpoint(read_descriptor, "after-flock", 5)
        os.close(read_descriptor)
        stdout, stderr = process.communicate(timeout=5)
    expect_reject(
        subprocess.CompletedProcess(process.args, process.returncode, stdout, stderr),
        "SXI_IMPORT_SOURCE_CHANGED",
        "control-race",
    )
    if application_path(target).exists() or stale_paths(target):
        raise AssertionError("changed control data crossed the import boundary")


def main():
    if len(sys.argv) != 2:
        raise SystemExit(f"usage: {sys.argv[0]} importer")
    importer = pathlib.Path(sys.argv[1]).resolve()
    with tempfile.TemporaryDirectory(prefix="six-sxi-import-test.") as temporary:
        workspace = pathlib.Path(temporary)
        source = workspace / "positive/source"
        target = workspace / "positive/target"
        source.mkdir(parents=True)
        target.mkdir()
        bundle = create_bundle(source)
        expect_success(run(importer, target, bundle), "positive")
        verify_placement(target)
        expect_reject(
            run(importer, target, bundle),
            "SXI_IMPORT_DESTINATION_EXISTS",
            "destination-collision",
        )
        expect_reject(
            run(importer, pathlib.Path("/"), bundle),
            "SXI_IMPORT_TEST_ROOT",
            "real-applications-guard",
        )
        test_rejections(importer, workspace)
        test_bounds(importer, workspace)
        test_crash_recovery(importer, workspace)
        test_commit_state(importer, workspace)
        test_cleanup_failure(importer, workspace)
        test_transaction_collisions(importer, workspace)
        test_recovery_binding(importer, workspace)
        test_serialization(importer, workspace)
    print("SXI_IMPORT_INVENTORY_OK cases=17")
    print(
        "SXI_IMPORT_TRANSACTION_OK crash_points=5 recovery=5 "
        "collisions=2 candidate_bindings=5"
    )
    print(
        "SXI_IMPORT_PLACEMENT_OK destinations=1 real_applications=0 "
        "locks=2 races=1 target_permissions=1"
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
