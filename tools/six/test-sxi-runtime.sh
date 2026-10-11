#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/six-sxi-runtime.XXXXXX")
cleanup()
{
	rm -r "$work"
}
trap cleanup EXIT HUP INT TERM

for command_name in python3; do
	command -v "$command_name" >/dev/null 2>&1 || {
		echo "missing command: $command_name" >&2
		exit 1
	}
done

python3 -B "$root/tools/six/sxi/v1-fixtures.py"
"$root/tools/six/build-sxi-runtime.sh" "$work/sxi-inspect"

ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=1:halt_on_error=1}
UBSAN_OPTIONS=${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1}
export ASAN_OPTIONS UBSAN_OPTIONS
python3 -B - "$root" "$work/sxi-inspect" "$work" <<'PY'
import csv
import importlib.util
import os
import pathlib
import subprocess
import sys


root = pathlib.Path(sys.argv[1])
inspector = pathlib.Path(sys.argv[2])
work = pathlib.Path(sys.argv[3])
corpus = root / "six/specs/sxi-v1"
bundle = work / "Fixture.sxi"
control = bundle / "SXI"
control.mkdir(parents=True)
manifest = control / "Manifest.cbor"
fixture_spec = importlib.util.spec_from_file_location(
    "sxi_v1_fixtures", root / "tools/six/sxi/v1-fixtures.py"
)
fixtures = importlib.util.module_from_spec(fixture_spec)
fixture_spec.loader.exec_module(fixtures)


def run():
    return subprocess.run(
        [str(inspector), str(bundle)],
        check=False,
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )


def expect_wire_reject(data, code, label):
    manifest.write_bytes(data)
    result = run()
    expected = f"SXI_V1_REJECT code={code}\n"
    if result.returncode != 2 or result.stdout or result.stderr != expected:
        raise SystemExit(
            f"{label} mismatch: rc={result.returncode} "
            f"stdout={result.stdout!r} stderr={result.stderr!r}"
        )


accepted = 0
rejected = 0
minimal_output = None
with (corpus / "cases.tsv").open(newline="", encoding="ascii") as source:
    for case in csv.DictReader(source, delimiter="\t"):
        fixture = corpus / case["path"]
        manifest.write_bytes(bytes.fromhex(fixture.read_text(encoding="ascii")))
        result = run()
        if case["outcome"] == "accept":
            if result.returncode != 0 or not result.stdout.startswith(
                "SXI_V1_UNTRUSTED_OK "
            ) or result.stderr:
                raise SystemExit(
                    f"accept mismatch {case['path']}: rc={result.returncode} "
                    f"stdout={result.stdout!r} stderr={result.stderr!r}"
                )
            accepted += 1
            if case["path"].endswith("minimal-native-amd64.hex"):
                minimal_output = result.stdout.strip()
        else:
            expected = f"SXI_V1_REJECT code={case['failure']}\n"
            if (
                result.returncode != 2
                or result.stdout
                or result.stderr != expected
            ):
                raise SystemExit(
                    f"reject mismatch {case['path']}: rc={result.returncode} "
                    f"stdout={result.stdout!r} stderr={result.stderr!r}"
                )
            rejected += 1

vectors = {}
with (corpus / "vectors.tsv").open(newline="", encoding="ascii") as source:
    for row in csv.DictReader(source, delimiter="\t"):
        vectors[row["name"]] = row["sha256"]
for name in (
    "publisher_identity",
    "application_identity",
    "payload_digest",
    "release_id",
):
    marker = f"{name}={vectors[name]}"
    if minimal_output is None or marker not in minimal_output:
        raise SystemExit(f"missing identity vector: {marker}")

minimal = bytes.fromhex(
    (corpus / "fixtures/accept/minimal-native-amd64.hex").read_text(
        encoding="ascii"
    )
)
for text in ("Caf\u00e9", "\ud55c\uae00", "\u65e5\u672c\u8a9e", "\U0001f680"):
    value = fixtures.make_manifest()
    value[3] = text
    manifest.write_bytes(fixtures.cbor(value))
    result = run()
    if result.returncode or result.stderr or not result.stdout.startswith(
        "SXI_V1_UNTRUSTED_OK "
    ):
        raise SystemExit(f"NFC display rejected: {text!r} {result}")
    if f"release_id={vectors['release_id']}" in result.stdout:
        raise SystemExit("Unicode display bytes lost from release hash")
for text in ("Cafe\u0301", "\u1e0a\u0323", "\u1100\u1161", "\u0300\u0323"):
    value = fixtures.make_manifest()
    value[3] = text
    expect_wire_reject(fixtures.cbor(value), "SXI_V1_TEXT_NFC", "non-NFC display")
value = fixtures.make_manifest()
value[2] = "org.caf\u00e9"
expect_wire_reject(fixtures.cbor(value), "SXI_V1_APPLICATION_ID", "Unicode identity")
value = fixtures.make_manifest()
value[8][0][2] = "Images/amd64/Caf\u00e9"
expect_wire_reject(fixtures.cbor(value), "SXI_V1_PATH", "Unicode payload path")
manifest.write_bytes(b"\xb1" + minimal[1:] + b"\x11\x18\x17")
result = run()
if result.returncode != 2 or result.stderr != (
    "SXI_V1_REJECT code=SXI_V1_CBOR_SHORTEST\n"
):
    raise SystemExit(f"syntax precedence mismatch: {result}")

compound = fixtures.make_manifest()
compound[9] = [
    entry for entry in compound[9] if entry[1] != "Images/amd64"
]
fixtures.refresh_payload(compound)
compound[14][1] = 0x100000000
expect_wire_reject(
    fixtures.cbor(compound),
    "SXI_V1_INTEGER_RANGE",
    "local-before-reference priority",
)

truncated = fixtures.make_manifest()
truncated[9] = [
    entry for entry in truncated[9] if entry[1] != "Images/amd64"
]
fixtures.refresh_payload(truncated)
partial_pairs = [
    pair
    for pair in fixtures.encoded_pairs(truncated)
    if pair[0] <= fixtures.cbor(9)
]
expect_wire_reject(
    fixtures.cbor_head(5, 16)
    + b"".join(key + value for key, value in partial_pairs),
    "SXI_V1_CBOR_TYPE",
    "truncated-before-reference priority",
)

tagged_key_pairs = fixtures.encoded_pairs(fixtures.make_manifest())
tagged_key_pairs[0] = (
    b"\xc0" + tagged_key_pairs[0][0],
    tagged_key_pairs[0][1],
)
expect_wire_reject(
    fixtures.raw_map(tagged_key_pairs),
    "SXI_V1_CBOR_TAG",
    "tagged map key",
)
expect_wire_reject(
    fixtures.top_value(fixtures.make_manifest(), 5, b"\xf9\x00\x00"),
    "SXI_V1_CBOR_TYPE",
    "half-float zero",
)

manifest.write_bytes(b"\xa0" + b"\0" * 262144)
result = run()
if result.returncode != 2 or result.stderr != (
    "SXI_V1_REJECT code=SXI_V1_RESOURCE_LIMIT\n"
):
    raise SystemExit(f"oversize probe mismatch: {result}")

manifest.write_bytes(minimal)
linked = control / "Manifest.link"
os.link(manifest, linked)
result = run()
if result.returncode != 2 or result.stderr != (
    "SXI_BUNDLE_REJECT code=SXI_MANIFEST_TYPE\n"
):
    raise SystemExit(f"hard-link gate mismatch: {result}")
linked.unlink()
manifest.unlink()
manifest.symlink_to(corpus / "fixtures/accept/minimal-native-amd64.hex")
result = run()
if result.returncode != 2 or result.stderr != (
    "SXI_BUNDLE_REJECT code=SXI_MANIFEST_OPEN\n"
):
    raise SystemExit(f"symlink gate mismatch: {result}")

print(f"SXI_V1_RUNTIME_CASES_OK accepted={accepted} rejected={rejected}")
print("SXI_V1_RUNTIME_IDENTITIES_OK vectors=4")
print("SXI_V1_RUNTIME_PRECEDENCE_OK syntax=1")
print("SXI_V1_RUNTIME_COMPOUND_OK cases=4")
print("SXI_V1_RUNTIME_UNICODE_OK accepted=4 non_nfc=4 ascii_namespace=2")
print("SXI_V1_RUNTIME_PROBE_OK bytes=262145")
print("SXI_V1_RUNTIME_BUNDLE_GATES_OK hardlink=1 symlink=1")
PY
