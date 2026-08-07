#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

import fcntl
import hashlib
import importlib.util
import json
import os
import pathlib
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock


HERE = pathlib.Path(__file__).resolve().parent
TOOL = HERE / "slot-state.py"
SYSTEM_ID = "sinty-os"
CRASH_EXIT = 97
BOOT_BUDGET = 3

# The kernel-source tree that carries the two headers under test. It is added to
# the compiler search path with -idirafter (never -I) so <six/...> resolves
# there while the host's own <sys/...>, <stdio.h>, etc. keep winning.
KERNEL_ROOT = HERE.parent.parent.parent
# The real host compiler. cc/clang default to zig-cc in this environment, which
# is not wanted here, so default to the genuine clang.
HOST_CC = os.environ.get("SIX_HOST_CC", "/usr/bin/clang")

# The 512-byte SIX anchor footer that make-root-anchor.sh appends to a real
# payload; slot-state reads merkle_root and geometry from it.  The test payloads
# are not real verity images, so a synthetic-but-well-formed footer is enough to
# exercise the schema-2 fields end to end.
ANCHOR_MAGIC = b"SIXROOT\x00"
ANCHOR_FOOTER_FMT = "<8sIIIIQ32s32s"
FOOTER_SECTOR = 512


def anchor_footer(data_blocks, salt, root_hash):
    body = struct.pack(
        ANCHOR_FOOTER_FMT, ANCHOR_MAGIC, 1, 4096, 4096, 32,
        data_blocks, salt, root_hash,
    )
    return body + b"\x00" * (FOOTER_SECTOR - len(body))


MODULE_SPEC = importlib.util.spec_from_file_location("six_slot_state", TOOL)
SLOT_STATE = importlib.util.module_from_spec(MODULE_SPEC)
MODULE_SPEC.loader.exec_module(SLOT_STATE)

CONSUMER_SOURCE = r'''#!/usr/bin/env python3
import fcntl
import hashlib
import json
import os
import pathlib
import stat
import sys
import time


def stop(message):
    print(message, file=sys.stderr)
    raise SystemExit(1)


payload_fd = int(os.environ["SIX_ATOM_PAYLOAD_FD"])
receipt_fd = int(os.environ["SIX_ATOM_RECEIPT_FD"])
receipt_data = b""
while True:
    chunk = os.read(receipt_fd, 4096)
    if not chunk:
        break
    receipt_data += chunk
try:
    receipt = json.loads(receipt_data.decode("ascii"))
except (UnicodeDecodeError, json.JSONDecodeError):
    stop("invalid receipt")
canonical = (
    json.dumps(receipt, ensure_ascii=True, sort_keys=True, separators=(",", ":"))
    .encode("ascii")
    + b"\n"
)
if canonical != receipt_data:
    stop("non-canonical receipt")
expected_keys = {
    "file_device", "file_gid", "file_inode", "file_mode", "file_mtime_ns",
    "file_uid", "generation", "payload_sha256", "payload_size", "release_id",
    "sequence", "system_id", "version",
}
if set(receipt) != expected_keys or receipt["version"] != 1:
    stop("invalid receipt schema")
if fcntl.fcntl(payload_fd, fcntl.F_GETFL) & os.O_ACCMODE != os.O_RDONLY:
    stop("payload descriptor is not read-only")
info = os.fstat(payload_fd)
metadata = {
    "file_device": info.st_dev,
    "file_gid": info.st_gid,
    "file_inode": info.st_ino,
    "file_mode": stat.S_IMODE(info.st_mode),
    "file_mtime_ns": info.st_mtime_ns,
    "file_uid": info.st_uid,
    "payload_size": info.st_size,
}
if not stat.S_ISREG(info.st_mode):
    stop("payload descriptor is not regular")
if any(receipt[field] != value for field, value in metadata.items()):
    stop("receipt metadata mismatch")

ready, proceed, output = map(pathlib.Path, sys.argv[1:4])
ready.write_text("ready\n", encoding="ascii")
deadline = time.monotonic() + 10
while not proceed.exists():
    if time.monotonic() >= deadline:
        stop("consumer timed out")
    time.sleep(0.01)

payload = b""
while True:
    chunk = os.pread(payload_fd, 1024 * 1024, len(payload))
    if not chunk:
        break
    payload += chunk
if len(payload) != receipt["payload_size"]:
    stop("payload size mismatch")
if hashlib.sha256(payload).hexdigest() != receipt["payload_sha256"]:
    stop("payload digest mismatch")
output.write_text(
    json.dumps(
        {
            "payload_hex": payload.hex(),
            "receipt": receipt,
        },
        sort_keys=True,
        separators=(",", ":"),
    )
    + "\n",
    encoding="ascii",
)
'''


class AtomLoopsTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix="six-atom-loops-")
        self.root = pathlib.Path(self.temporary.name)
        self.private = self.root / "private.pem"
        self.public = self.root / "public.pem"
        self.openssl(
            "genpkey", "-algorithm", "Ed25519", "-out", str(self.private)
        )
        self.openssl(
            "pkey",
            "-in",
            str(self.private),
            "-pubout",
            "-out",
            str(self.public),
        )
        self.consumer = self.root / "consumer.py"
        self.consumer.write_text(CONSUMER_SOURCE, encoding="ascii")

    def tearDown(self):
        self.temporary.cleanup()

    def openssl(self, *arguments):
        return subprocess.run(
            ["openssl", *arguments],
            check=True,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )

    def run_tool(self, *arguments, check=True, env=None):
        environment = os.environ.copy()
        if env:
            environment.update(env)
        return subprocess.run(
            self.tool_command(*arguments),
            check=check,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=environment,
        )

    def tool_command(self, *arguments):
        return [sys.executable, str(TOOL), *map(str, arguments)]

    def initialize(self, name="store"):
        store = self.root / name
        self.run_tool("init", "--system-id", SYSTEM_ID, store, self.public)
        return store

    def release(self, name, sequence, content=None, minimum=1, key=None):
        directory = self.root / f"release-{name}-{sequence}"
        directory.mkdir()
        payload = directory / "payload"
        data = content or f"SIX release {name}\n".encode("ascii")
        root_hash = hashlib.sha256(f"{name}:{sequence}:root".encode("ascii")).digest()
        salt = hashlib.sha256(f"{name}:{sequence}:salt".encode("ascii")).digest()
        payload.write_bytes(data + anchor_footer(1, salt, root_hash))
        manifest = directory / "manifest.json"
        signature = directory / "signature.bin"
        self.run_tool(
            "manifest",
            "--system-id",
            SYSTEM_ID,
            "--release-id",
            name,
            "--sequence",
            str(sequence),
            "--minimum-sequence",
            str(minimum),
            payload,
            manifest,
        )
        self.openssl(
            "pkeyutl",
            "-sign",
            "-inkey",
            str(key or self.private),
            "-rawin",
            "-in",
            str(manifest),
            "-out",
            str(signature),
        )
        return payload, manifest, signature

    def stage(self, store, release):
        self.run_tool("stage", store, *release)

    def status(self, store):
        result = self.run_tool("status", store)
        return json.loads(result.stdout)

    def commit_first(self, store, release):
        self.stage(store, release)
        self.run_tool("activate", store)
        self.run_tool("commit", store)

    def assert_failure(self, *arguments):
        result = self.run_tool(*arguments, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(result.stderr.startswith(b"atom-loops:"), result.stderr)
        return result

    def consume_once(self, store, check=True):
        control = self.root / f"consume-{store.name}"
        control.mkdir()
        ready = control / "ready"
        proceed = control / "proceed"
        output = control / "output.json"
        proceed.write_text("go\n", encoding="ascii")
        result = self.run_tool(
            "consume",
            store,
            sys.executable,
            self.consumer,
            ready,
            proceed,
            output,
            check=check,
        )
        return result, output

    def test_activate_commit_and_rollback(self):
        store = self.initialize()
        first = self.release("r1", 1)
        second = self.release("r2", 2)
        self.commit_first(store, first)
        active = self.status(store)["active"]
        active_path = store / "slots" / active["slot"] / "payload"
        self.assertEqual(active_path.read_bytes(), first[0].read_bytes())
        removed_api = self.run_tool("active-path", store, check=False)
        self.assertEqual(removed_api.returncode, 2)
        self.assertNotIn(b"/slots/", removed_api.stdout)

        self.stage(store, second)
        ready = self.status(store)
        self.assertEqual(ready["phase"], "ready")
        self.assertEqual(ready["active"]["release_id"], "r1")
        self.assertEqual(ready["candidate"]["release_id"], "r2")
        self.run_tool("activate", store)
        trial = self.status(store)
        self.assertEqual(trial["phase"], "trial")
        self.assertEqual(trial["active"]["release_id"], "r2")
        self.assertEqual(trial["previous"]["release_id"], "r1")

        self.run_tool("rollback", store)
        rolled_back = self.status(store)
        self.assertEqual(rolled_back["phase"], "steady")
        self.assertEqual(rolled_back["active"]["release_id"], "r1")
        self.assertIsNone(rolled_back["previous"])
        self.assertEqual(rolled_back["highest_sequence"], 2)

    def test_signature_and_payload_fail_closed(self):
        store = self.initialize()
        release = self.release("r1", 1)
        bad_signature = release[2].with_name("bad-signature.bin")
        bad_signature.write_bytes(b"x" * 64)
        before = (store / "state.json").read_bytes()
        self.assert_failure("stage", store, release[0], release[1], bad_signature)
        self.assertEqual((store / "state.json").read_bytes(), before)

        tampered_payload = release[0].with_name("tampered-payload")
        tampered_payload.write_bytes(release[0].read_bytes() + b"tampered\n")
        self.assert_failure(
            "stage", store, tampered_payload, release[1], release[2]
        )
        self.assertEqual((store / "state.json").read_bytes(), before)

        other_private = self.root / "other-private.pem"
        self.openssl(
            "genpkey", "-algorithm", "Ed25519", "-out", str(other_private)
        )
        substituted = self.release("r1-other", 1, key=other_private)
        self.assert_failure("stage", store, *substituted)
        self.assertEqual((store / "state.json").read_bytes(), before)

        noncanonical = release[1].with_name("noncanonical.json")
        value = json.loads(release[1].read_text(encoding="ascii"))
        noncanonical.write_text(json.dumps(value, indent=2) + "\n", encoding="ascii")
        noncanonical_signature = release[2].with_name("noncanonical-signature.bin")
        self.openssl(
            "pkeyutl",
            "-sign",
            "-inkey",
            str(self.private),
            "-rawin",
            "-in",
            str(noncanonical),
            "-out",
            str(noncanonical_signature),
        )
        self.assert_failure(
            "stage", store, release[0], noncanonical, noncanonical_signature
        )

        boolean_version = release[1].with_name("boolean-version.json")
        value["version"] = True
        boolean_version.write_text(
            json.dumps(value, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="ascii",
        )
        boolean_signature = release[2].with_name("boolean-signature.bin")
        self.openssl(
            "pkeyutl",
            "-sign",
            "-inkey",
            str(self.private),
            "-rawin",
            "-in",
            str(boolean_version),
            "-out",
            str(boolean_signature),
        )
        self.assert_failure(
            "stage", store, release[0], boolean_version, boolean_signature
        )

        nested = release[1].with_name("nested.json")
        nested.write_bytes(b'{"value":' + b"[" * 1200 + b"0" + b"]" * 1200 + b"}\n")
        nested_result = self.assert_failure(
            "stage", store, release[0], nested, bad_signature
        )
        self.assertNotIn(b"Traceback", nested_result.stderr)

    def test_stored_tamper_and_state_corruption_fail_closed(self):
        store = self.initialize()
        release = self.release("r1", 1)
        self.stage(store, release)
        state_before = (store / "state.json").read_bytes()
        candidate = self.status(store)["candidate"]["slot"]
        stored_payload = store / "slots" / candidate / "payload"
        stored_payload.chmod(0o644)
        stored_payload.write_bytes(stored_payload.read_bytes() + b"tampered\n")
        self.assert_failure("status", store)
        self.assert_failure("activate", store)
        self.assertEqual((store / "state.json").read_bytes(), state_before)

        clean_store = self.initialize("corrupt-store")
        envelope = json.loads((clean_store / "state.json").read_text(encoding="ascii"))
        envelope["checksum"] = "0" * 64
        (clean_store / "state.json").write_text(
            json.dumps(envelope, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="ascii",
        )
        self.assert_failure("status", clean_store)
        self.assert_failure("recover", clean_store)

        for index, invalid_slot in enumerate(([], {})):
            with self.subTest(invalid_slot=type(invalid_slot).__name__):
                malformed_store = self.initialize(f"malformed-store-{index}")
                malformed_release = self.release(f"malformed-r{index}", 1)
                self.stage(malformed_store, malformed_release)
                malformed_path = malformed_store / "state.json"
                malformed = json.loads(malformed_path.read_text(encoding="ascii"))
                malformed["record"]["candidate"]["slot"] = invalid_slot
                record_data = (
                    json.dumps(
                        malformed["record"],
                        sort_keys=True,
                        separators=(",", ":"),
                    ).encode("ascii")
                    + b"\n"
                )
                malformed["checksum"] = hashlib.sha256(record_data).hexdigest()
                malformed_path.write_text(
                    json.dumps(malformed, sort_keys=True, separators=(",", ":"))
                    + "\n",
                    encoding="ascii",
                )
                malformed_result = self.assert_failure("status", malformed_store)
                self.assertNotIn(b"Traceback", malformed_result.stderr)

    def test_monotonic_sequence_and_committed_floor(self):
        store = self.initialize()
        first = self.release("r1", 1)
        second = self.release("r2", 2, minimum=2)
        self.commit_first(store, first)
        self.stage(store, second)
        self.run_tool("activate", store)
        self.run_tool("commit", store)
        committed = self.status(store)
        self.assertEqual(committed["minimum_sequence"], 2)
        self.assertEqual(committed["previous"]["release_id"], "r1")
        state_before = (store / "state.json").read_bytes()
        self.assert_failure("rollback", store)
        self.assertEqual((store / "state.json").read_bytes(), state_before)

        replay = self.release("r1-replay", 1)
        self.assert_failure("stage", store, *replay)
        self.assertEqual((store / "state.json").read_bytes(), state_before)

    def test_power_loss_recovery_preserves_valid_selection(self):
        base = self.initialize("crash-base")
        first = self.release("crash-r1", 1)
        second = self.release("crash-r2", 2)
        third = self.release("crash-r3", 3)
        self.commit_first(base, first)
        self.stage(base, second)
        self.run_tool("activate", base)
        self.run_tool("commit", base)
        points = (
            "before-previous-clear-rename",
            "after-previous-clear-rename",
            "after-previous-clear-sync",
            "before-payload-rename",
            "after-payload-rename",
            "after-payload-sync",
            "before-manifest-rename",
            "after-manifest-rename",
            "after-manifest-sync",
            "before-signature-rename",
            "after-signature-rename",
            "after-signature-sync",
            "after-slot-sync",
            "before-candidate-publish-rename",
            "after-candidate-publish-rename",
            "after-candidate-publish-sync",
        )
        for index, point in enumerate(points):
            with self.subTest(point=point):
                store = self.root / f"crash-store-{index}"
                shutil.copytree(base, store)
                result = self.run_tool(
                    "stage",
                    store,
                    *third,
                    check=False,
                    env={"SIX_ATOM_LOOPS_TEST_CRASH": point},
                )
                self.assertEqual(result.returncode, CRASH_EXIT)
                before_recovery = self.status(store)
                self.assertEqual(before_recovery["active"]["sequence"], 2)
                if point.startswith("after-candidate-publish-"):
                    self.assertEqual(before_recovery["phase"], "ready")
                    self.assertEqual(before_recovery["candidate"]["sequence"], 3)
                else:
                    self.assertEqual(before_recovery["phase"], "steady")
                    self.assertIsNone(before_recovery["candidate"])
                if point == "before-previous-clear-rename":
                    self.assertEqual(before_recovery["previous"]["sequence"], 1)
                else:
                    self.assertIsNone(before_recovery["previous"])
                self.run_tool("recover", store)
                recovered = self.status(store)
                self.assertEqual(recovered, before_recovery)
                temporary = [
                    path
                    for path in store.rglob("*")
                    if path.name.startswith(".")
                ]
                self.assertEqual(temporary, [])

    def test_transition_state_replacements_are_atomic(self):
        transitions = {
            "activate": ("ready", "trial"),
            "commit": ("trial", "steady"),
            "rollback": ("trial", "steady"),
        }
        for command, phases in transitions.items():
            for point, expected_phase in (
                (f"before-{command}-state-rename", phases[0]),
                (f"after-{command}-state-rename", phases[1]),
            ):
                with self.subTest(command=command, point=point):
                    name = f"{command}-{point}"
                    store = self.initialize(f"store-{name}")
                    first = self.release(f"{name}-r1", 1)
                    second = self.release(f"{name}-r2", 2)
                    self.commit_first(store, first)
                    self.stage(store, second)
                    if command in ("commit", "rollback"):
                        self.run_tool("activate", store)
                    result = self.run_tool(
                        command,
                        store,
                        check=False,
                        env={"SIX_ATOM_LOOPS_TEST_CRASH": point},
                    )
                    self.assertEqual(result.returncode, CRASH_EXIT)
                    current = self.status(store)
                    self.assertEqual(current["phase"], expected_phase)
                    if command == "rollback" and point.startswith(
                        "after-rollback-state-"
                    ):
                        self.assertEqual(current["active"]["sequence"], 1)
                        self.assertIsNone(current["previous"])
                    else:
                        expected_sequence = 1 if expected_phase == "ready" else 2
                        self.assertEqual(
                            current["active"]["sequence"], expected_sequence
                        )
                    self.run_tool("recover", store)
                    self.assertEqual(self.status(store), current)

    def test_symlinks_and_orphan_slots_never_select_a_release(self):
        store = self.initialize()
        release = self.release("r1", 1)
        linked = self.root / "linked-payload"
        linked.symlink_to(release[0])
        state_before = (store / "state.json").read_bytes()
        self.assert_failure("stage", store, linked, release[1], release[2])
        self.assertEqual((store / "state.json").read_bytes(), state_before)

        orphan = store / "slots" / "a"
        (orphan / "payload").write_bytes(release[0].read_bytes())
        (orphan / "manifest.json").write_bytes(release[1].read_bytes())
        (orphan / "signature.bin").write_bytes(release[2].read_bytes())
        empty = self.status(store)
        self.assertEqual(empty["phase"], "empty")
        self.assertIsNone(empty["active"])
        self.run_tool("recover", store)
        self.assertEqual(list(orphan.iterdir()), [])

        outside = self.root / "outside"
        outside.mkdir()
        sentinel = outside / "sentinel"
        sentinel.write_text("keep\n", encoding="ascii")
        slot_b = store / "slots" / "b"
        slot_b.rmdir()
        slot_b.symlink_to(outside, target_is_directory=True)
        self.assert_failure("recover", store)
        self.assertEqual(sentinel.read_text(encoding="ascii"), "keep\n")

    def test_boot_budget_drains_and_merkle_root_is_bound(self):
        store = self.initialize()
        first = self.release("r1", 1)
        second = self.release("r2", 2)
        self.commit_first(store, first)
        steady = self.status(store)
        self.assertEqual(steady["phase"], "steady")
        self.assertEqual(steady["boot_attempts"], 0)
        self.assertEqual(len(steady["active"]["merkle_root"]), 64)

        # boot-attempt is only meaningful during a trial.
        self.assert_failure("boot-attempt", store)

        self.stage(store, second)
        ready = self.status(store)
        self.assertEqual(ready["phase"], "ready")
        self.assertEqual(ready["boot_attempts"], 0)
        self.assertEqual(len(ready["candidate"]["merkle_root"]), 64)
        self.assertNotEqual(
            ready["candidate"]["merkle_root"], steady["active"]["merkle_root"]
        )

        # activate refills the budget (R7); the pre-userspace agent drains it.
        self.run_tool("activate", store)
        trial = self.status(store)
        self.assertEqual(trial["phase"], "trial")
        self.assertEqual(trial["boot_attempts"], BOOT_BUDGET)
        candidate_root = trial["active"]["merkle_root"]

        for expected in range(BOOT_BUDGET - 1, -1, -1):
            self.run_tool("boot-attempt", store)
            self.assertEqual(self.status(store)["boot_attempts"], expected)

        # Budget exhausted: further attempts refuse and never mutate state
        # (the caller must roll back), proving the drain is bounded.
        state_before = (store / "state.json").read_bytes()
        self.assert_failure("boot-attempt", store)
        self.assertEqual((store / "state.json").read_bytes(), state_before)

        # A confirmed boot commits: the budget clears and the merkle_root the
        # kernel will enforce survives into steady, bound to the same slot.
        self.run_tool("commit", store)
        done = self.status(store)
        self.assertEqual(done["phase"], "steady")
        self.assertEqual(done["boot_attempts"], 0)
        self.assertEqual(done["active"]["merkle_root"], candidate_root)

    # ---- kernel-side tail: the sysctl source and the anti-rollback setter ----
    #
    # These two build and run the real kernel inline functions as host C. The
    # kernel's own boot-time behaviour still needs a boot to prove and is marked
    # NOT VERIFIED in the report; what is proven here is the logic those two
    # pieces stand on: the root_hash sysctl reflects the compiled anchor and not
    # state.json, and the anti-rollback floor setter never lowers the floor.

    def compile_kernel_test(self, source, output, defines=()):
        command = [
            HOST_CC,
            "-std=gnu11",
            "-Wall",
            "-Wextra",
            "-Werror",
        ]
        command += [f"-D{name}" for name in defines]
        command += [
            "-idirafter",
            str(KERNEL_ROOT / "sys"),
            str(HERE / source),
            "-o",
            str(output),
        ]
        return subprocess.run(
            command, stdout=subprocess.PIPE, stderr=subprocess.PIPE
        )

    def run_kernel_test(self, source, marker, mutant_define):
        """Build+run the real test (must pass) and a mutant (must fail).

        The mutant is the discrimination control: it breaks exactly the property
        under test, so a green mutant would mean the test proves nothing.
        """
        with tempfile.TemporaryDirectory(prefix="six-ktest-") as directory:
            work = pathlib.Path(directory)
            binary = work / "real"
            build = self.compile_kernel_test(source, binary)
            self.assertEqual(build.returncode, 0, build.stderr.decode())
            run = subprocess.run(
                [str(binary)],
                cwd=work,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            self.assertEqual(
                run.returncode, 0, run.stdout + b"\n" + run.stderr
            )
            self.assertIn(marker.encode("ascii"), run.stdout)

            mutant = work / "mutant"
            mutant_build = self.compile_kernel_test(
                source, mutant, defines=[mutant_define]
            )
            self.assertEqual(
                mutant_build.returncode, 0, mutant_build.stderr.decode()
            )
            mutant_run = subprocess.run(
                [str(mutant)],
                cwd=work,
                stdout=subprocess.PIPE,
                stderr=subprocess.PIPE,
            )
            self.assertNotEqual(
                mutant_run.returncode,
                0,
                f"mutant ({mutant_define}) was not caught: {mutant_run.stdout}",
            )

    def test_root_hash_sysctl_reflects_anchor_not_state_json(self):
        self.run_kernel_test(
            "six_root_hash_test.c",
            "SIX_ROOT_HASH_SOURCE_OK",
            "MUTANT_IGNORE_ANCHOR",
        )

    def test_antirollback_floor_setter_is_monotone(self):
        self.run_kernel_test(
            "six_antirollback_test.c",
            "SIX_ANTIROLLBACK_MONOTONE_OK",
            "MUTANT_ALLOW_LOWER",
        )

    def test_descriptor_lease_survives_slot_reuse(self):
        store = self.initialize("lease-store")
        first = self.release("lease-r1", 1)
        second = self.release("lease-r2", 2)
        third = self.release("lease-r3", 3)
        fourth = self.release("lease-r4", 4)
        self.commit_first(store, first)
        self.stage(store, second)
        self.run_tool("activate", store)
        self.run_tool("commit", store)
        leased = self.status(store)["active"]

        control = self.root / "lease-control"
        control.mkdir()
        ready = control / "ready"
        proceed = control / "proceed"
        output = control / "output.json"
        process = subprocess.Popen(
            self.tool_command(
                "consume",
                store,
                sys.executable,
                self.consumer,
                ready,
                proceed,
                output,
            ),
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
        )
        deadline = time.monotonic() + 10
        while not ready.exists() and process.poll() is None:
            if time.monotonic() >= deadline:
                process.kill()
                self.fail("controlled consumer did not acquire the lease")
            time.sleep(0.01)
        self.assertIsNone(process.poll())

        self.stage(store, third)
        self.run_tool("activate", store)
        self.run_tool("commit", store)
        self.stage(store, fourth)
        reused = store / "slots" / leased["slot"] / "payload"
        self.assertEqual(reused.read_bytes(), fourth[0].read_bytes())
        proceed.write_text("go\n", encoding="ascii")
        stdout, stderr = process.communicate(timeout=10)
        self.assertEqual(process.returncode, 0, stderr)
        self.assertNotIn(b"/slots/", stdout + stderr)
        observed = json.loads(output.read_text(encoding="ascii"))
        self.assertEqual(
            bytes.fromhex(observed["payload_hex"]), second[0].read_bytes()
        )
        self.assertEqual(observed["receipt"]["generation"], 6)
        self.assertEqual(observed["receipt"]["system_id"], SYSTEM_ID)
        self.assertEqual(observed["receipt"]["release_id"], "lease-r2")
        self.assertEqual(observed["receipt"]["sequence"], 2)
        self.assertEqual(
            observed["receipt"]["payload_sha256"],
            hashlib.sha256(second[0].read_bytes()).hexdigest(),
        )

    def test_lease_rejects_path_metadata_and_state_tampering(self):
        def prepare(name):
            store = self.initialize(name)
            release = self.release(f"{name}-r1", 1)
            self.commit_first(store, release)
            active = self.status(store)["active"]
            return store, release, store / "slots" / active["slot"] / "payload"

        cases = []
        store, _, payload = prepare("lease-hardlink")
        os.link(payload, self.root / "lease-hardlink-alias")
        cases.append((store, payload))

        store, release, payload = prepare("lease-symlink")
        payload.unlink()
        payload.symlink_to(release[0])
        cases.append((store, payload))

        store, _, payload = prepare("lease-mode")
        payload.chmod(0o400)
        cases.append((store, payload))

        store, _, payload = prepare("lease-state")
        state_path = store / "state.json"
        envelope = json.loads(state_path.read_text(encoding="ascii"))
        envelope["checksum"] = "0" * 64
        state_path.write_text(
            json.dumps(envelope, sort_keys=True, separators=(",", ":")) + "\n",
            encoding="ascii",
        )
        cases.append((store, payload))

        store, _, payload = prepare("lease-state-reference")
        state_path = store / "state.json"
        envelope = json.loads(state_path.read_text(encoding="ascii"))
        envelope["record"]["active"]["release_id"] = "substituted-release"
        record_data = SLOT_STATE.canonical(envelope["record"])
        envelope["checksum"] = hashlib.sha256(record_data).hexdigest()
        state_path.write_bytes(SLOT_STATE.canonical(envelope))
        cases.append((store, payload))

        for store, payload in cases:
            with self.subTest(store=store.name):
                result, _ = self.consume_once(store, check=False)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(
                    result.stderr,
                    b"atom-loops: active consumption lease rejected\n",
                )
                self.assertNotIn(str(payload).encode("ascii"), result.stderr)
                self.assertNotIn(b"/slots/", result.stderr)

    def test_receipt_mismatch_fails_before_handoff(self):
        store = self.initialize("receipt-store")
        release = self.release("receipt-r1", 1)
        self.commit_first(store, release)
        with SLOT_STATE.StoreLock(store) as locked:
            record, manifests = SLOT_STATE.load_state(locked)
            descriptor, receipt_data = SLOT_STATE.open_active_lease(
                locked, record, manifests
            )
            try:
                receipt = json.loads(receipt_data)
                changes = {
                    "file_inode": receipt["file_inode"] + 1,
                    "file_mode": 0o400,
                    "generation": receipt["generation"] + 1,
                    "payload_sha256": "0" * 64,
                    "payload_size": receipt["payload_size"] + 1,
                    "release_id": "receipt-other",
                    "sequence": receipt["sequence"] + 1,
                    "system_id": "other-os",
                }
                for field, value in changes.items():
                    with self.subTest(field=field):
                        changed = dict(receipt)
                        changed[field] = value
                        with self.assertRaises(SLOT_STATE.SlotError):
                            SLOT_STATE.validate_lease(
                                descriptor,
                                SLOT_STATE.canonical(changed),
                                record=record,
                                reference=record["active"],
                                require_link=True,
                            )
                with self.assertRaises(SLOT_STATE.SlotError):
                    SLOT_STATE.validate_lease(
                        descriptor,
                        json.dumps(receipt, indent=2).encode("ascii") + b"\n",
                        record=record,
                        reference=record["active"],
                        require_link=True,
                    )
            finally:
                os.close(descriptor)

    def test_sealed_receipt_bytes_checked_before_handoff(self):
        store = self.initialize("receipt-seal-store")
        release = self.release("receipt-seal-r1", 1)
        self.commit_first(store, release)
        attacker = {"descriptor": -1}
        real_memfd_create = SLOT_STATE.os.memfd_create
        real_fcntl = SLOT_STATE.fcntl.fcntl

        def duplicate_memfd(*arguments):
            descriptor = real_memfd_create(*arguments)
            attacker["descriptor"] = os.dup(descriptor)
            return descriptor

        def tamper_before_seal(descriptor, command, argument=0):
            if command == fcntl.F_ADD_SEALS:
                staged = os.pread(attacker["descriptor"], 1024 * 1024, 0)
                changed = bytes([staged[0] ^ 1]) + staged[1:]
                self.assertEqual(
                    os.pwrite(attacker["descriptor"], changed, 0),
                    len(changed),
                )
                os.close(attacker["descriptor"])
                attacker["descriptor"] = -1
            return real_fcntl(descriptor, command, argument)

        arguments = SLOT_STATE.argparse.Namespace(
            root=store,
            consumer=["/usr/bin/touch", str(self.root / "receipt-consumer")],
        )
        try:
            with mock.patch.object(
                SLOT_STATE.os, "memfd_create", side_effect=duplicate_memfd
            ), mock.patch.object(
                SLOT_STATE.fcntl, "fcntl", side_effect=tamper_before_seal
            ):
                with self.assertRaises(SLOT_STATE.SlotError):
                    SLOT_STATE.command_consume(arguments)
                self.assertFalse((self.root / "receipt-consumer").exists())
        finally:
            if attacker["descriptor"] >= 0:
                os.close(attacker["descriptor"])


def main():
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(AtomLoopsTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if result.wasSuccessful():
        print(
            "SIX_ATOM_LOOPS_TESTS_OK "
            f"tests={result.testsRun} errors=0 failures=0"
        )
        return 0
    return 1


if __name__ == "__main__":
    raise SystemExit(main())
