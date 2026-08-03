#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

import copy
import hashlib
import pathlib
import struct
import sys


ROOT = pathlib.Path(__file__).resolve().parents[3]
CORPUS = ROOT / "six/specs/sxi-v1"
EMPTY_SHA256 = hashlib.sha256(b"").digest()
PAYLOAD_DOMAIN = b"SIX-SXI-PAYLOAD-v1\0"
PUBLISHER_DOMAIN = b"SIX-SXI-PUBLISHER-v1\0"
APP_DOMAIN = b"SIX-SXI-APP-v1\0"
RELEASE_DOMAIN = b"SIX-SXI-RELEASE-v1\0"
SLOT_DOMAIN = b"SIX-SXI-SLOT-v1\0"
MAX_MANIFEST_BYTES = 262144
MAX_DEPTH = 8
MAX_ENTRY_POINTS = 16
MAX_INVENTORY_ENTRIES = 4096
MAX_RESOURCES = 256
MAX_ICONS = 64
MAX_GRANTS = 128
MAX_PORTALS = 64
MAX_EXTENSIONS = 32
MAX_EXTENSION_BYTES = 4096
MAX_DECODED_STRING_BYTES = 1048576
FIXTURE_EXTENSION_ID = 0xffffffff


class Raw:
    def __init__(self, data):
        self.data = data


def cbor_head(major, value):
    if value < 0 or value > 0xffffffffffffffff:
        raise ValueError("CBOR argument out of range")
    if value < 24:
        return bytes([(major << 5) | value])
    if value <= 0xff:
        return bytes([(major << 5) | 24, value])
    if value <= 0xffff:
        return bytes([(major << 5) | 25]) + struct.pack(">H", value)
    if value <= 0xffffffff:
        return bytes([(major << 5) | 26]) + struct.pack(">I", value)
    return bytes([(major << 5) | 27]) + struct.pack(">Q", value)


def cbor(value):
    if isinstance(value, Raw):
        return value.data
    if value is False:
        return b"\xf4"
    if value is True:
        return b"\xf5"
    if isinstance(value, int):
        return cbor_head(0, value)
    if isinstance(value, bytes):
        return cbor_head(2, len(value)) + value
    if isinstance(value, str):
        encoded = value.encode("utf-8")
        return cbor_head(3, len(encoded)) + encoded
    if isinstance(value, (list, tuple)):
        return cbor_head(4, len(value)) + b"".join(cbor(item) for item in value)
    if isinstance(value, dict):
        pairs = [(cbor(key), cbor(item)) for key, item in value.items()]
        pairs.sort(key=lambda pair: pair[0])
        return cbor_head(5, len(pairs)) + b"".join(
            key + item for key, item in pairs
        )
    raise TypeError(type(value).__name__)


def encoded_pairs(manifest):
    pairs = [(cbor(key), cbor(value)) for key, value in manifest.items()]
    return sorted(pairs, key=lambda pair: pair[0])


def raw_map(pairs, definite=True):
    head = cbor_head(5, len(pairs)) if definite else b"\xbf"
    tail = b"" if definite else b"\xff"
    return head + b"".join(key + value for key, value in pairs) + tail


def inventory_entry(path, kind, content=b""):
    if kind == 1:
        return {1: path, 2: kind, 3: 0o555, 4: 0, 5: EMPTY_SHA256}
    mode = 0o555 if kind == 3 else 0o444
    return {
        1: path,
        2: kind,
        3: mode,
        4: len(content),
        5: hashlib.sha256(content).digest(),
    }


def record(entry):
    path = entry[1].encode("ascii")
    return (
        struct.pack(">H", len(path))
        + path
        + struct.pack(">BHQ", entry[2], entry[3], entry[4])
        + entry[5]
    )


def inventory_stream(domain, entries):
    ordered = sorted(entries, key=lambda entry: entry[1].encode("ascii"))
    return domain + struct.pack(">I", len(ordered)) + b"".join(
        record(entry) for entry in ordered
    )


def payload_digest(entries):
    return hashlib.sha256(inventory_stream(PAYLOAD_DOMAIN, entries)).digest()


def make_manifest(expanded=False):
    amd64_main = b"SIX-NATIVE-AMD64-v1\n"
    entries = [
        inventory_entry("Images", 1),
        inventory_entry("Images/amd64", 1),
        inventory_entry("Images/amd64/main", 3, amd64_main),
    ]
    entry_points = [{1: 1, 2: "Images/amd64/main", 3: 1, 4: {1: 1, 2: 0x1f, 3: 6}}]
    resources = []
    icons = []
    grants = []
    portals = []
    health = {1: 0}
    extensions = {}

    if expanded:
        arm64_main = b"SIX-NATIVE-ARM64-v1\n"
        health_image = b"SIX-HEALTH-AMD64-v1\n"
        readme = b"SXI fixture resource\n"
        icon = b"SXI-FIXTURE-ICON\n"
        entries.extend(
            [
                inventory_entry("Icons", 1),
                inventory_entry("Icons/App.png", 2, icon),
                inventory_entry("Images/amd64/health", 3, health_image),
                inventory_entry("Images/arm64", 1),
                inventory_entry("Images/arm64/main", 3, arm64_main),
                inventory_entry("Resources", 1),
                inventory_entry("Resources/Readme.txt", 2, readme),
            ]
        )
        entry_points.append(
            {1: 2, 2: "Images/arm64/main", 3: 1, 4: {1: 1, 2: 0x1f, 3: 6}}
        )
        resources = ["Resources", "Resources/Readme.txt"]
        icons = ["Icons/App.png"]
        grants = ["device.audio", "network.egress"]
        portals = ["file.open", "screen.capture"]
        health = {1: 1, 2: "Images/amd64/health", 3: 30000}
        extensions = {FIXTURE_EXTENSION_ID: [False, b"fixture"]}

    entries.sort(key=lambda entry: entry[1].encode("ascii"))
    return {
        1: 1,
        2: "org.sinty.fixture",
        3: "SXI Fixture",
        4: "1.0.0",
        5: 1,
        6: payload_digest(entries),
        7: {
            1: hashlib.sha256(b"SXI fixture root SPKI").digest(),
            2: hashlib.sha256(b"SXI fixture leaf SPKI").digest(),
            3: 1,
            4: 0,
        },
        8: entry_points,
        9: entries,
        10: resources,
        11: icons,
        12: grants,
        13: portals,
        14: {1: 1, 2: 1, 3: 1},
        15: health,
        16: extensions,
    }


def refresh_payload(manifest):
    manifest[6] = payload_digest(manifest[9])


def top_value(manifest, key, encoded_value):
    encoded_key = cbor(key)
    return raw_map(
        [
            (item_key, encoded_value if item_key == encoded_key else item_value)
            for item_key, item_value in encoded_pairs(manifest)
        ]
    )


def image_manifest(path, parents=False):
    content = b"SIX-NATIVE-IMAGE-v1\n"
    entries = []
    if parents:
        components = path.split("/")
        entries.extend(
            inventory_entry("/".join(components[:index]), 1)
            for index in range(1, len(components))
        )
    entries.append(inventory_entry(path, 3, content))
    entries.sort(key=lambda entry: entry[1].encode("ascii"))
    manifest = make_manifest()
    manifest[8] = [{1: 1, 2: path, 3: 1, 4: {1: 1, 2: 0x1f, 3: 6}}]
    manifest[9] = entries
    refresh_payload(manifest)
    return manifest


def compat_manifest(architecture, personality):
    architecture_name = "amd64" if architecture == 1 else "arm64"
    path = f"Images/{architecture_name}/main"
    manifest = image_manifest(path, True)
    manifest[8] = [{1: architecture, 2: path, 3: personality, 4: {}}]
    return manifest


def fixture_cases():
    minimal = make_manifest()
    expanded = make_manifest(True)
    cases = [
        ("accept", "OK", "minimal-native-amd64", cbor(minimal)),
        ("accept", "OK", "expanded-native-dual", cbor(expanded)),
        ("accept", "OK", "compat-bsd-amd64", cbor(compat_manifest(1, 2))),
        ("accept", "OK", "compat-linux-arm64", cbor(compat_manifest(2, 3))),
    ]

    def reject(failure, name, value=None, data=None):
        cases.append(("reject", failure, name, cbor(value) if data is None else data))

    value = copy.deepcopy(minimal)
    value.pop(6)
    reject("SXI_V1_REQUIRED_FIELD", "missing-payload-digest", value)

    value = copy.deepcopy(minimal)
    value[17] = 0
    reject("SXI_V1_UNKNOWN_FIELD", "unknown-top-level-key", value)

    value = copy.deepcopy(minimal)
    value[2] = "Org.Sinty.Fixture"
    reject("SXI_V1_APPLICATION_ID", "invalid-application-id", value)

    value = copy.deepcopy(minimal)
    value[3] = "Cafe\u0301"
    reject("SXI_V1_TEXT_NFC", "non-nfc-display-name", value)

    value = copy.deepcopy(minimal)
    value[2] = "a" * 256
    reject("SXI_V1_STRING_SIZE", "oversized-application-id", value)

    value = copy.deepcopy(minimal)
    value[3] = "D" * 256
    reject("SXI_V1_STRING_SIZE", "oversized-display-name", value)

    value = copy.deepcopy(minimal)
    value[4] = "1" * 129
    reject("SXI_V1_STRING_SIZE", "oversized-release-version", value)

    value = copy.deepcopy(minimal)
    value[5] = 0
    reject("SXI_V1_INTEGER_RANGE", "zero-release-sequence", value)

    value = copy.deepcopy(minimal)
    value[6] = b"\0" * 31
    reject("SXI_V1_DIGEST_SIZE", "short-payload-digest", value)

    value = copy.deepcopy(minimal)
    value[9][0], value[9][1] = value[9][1], value[9][0]
    reject("SXI_V1_INVENTORY_ORDER", "unsorted-inventory", value)

    value = copy.deepcopy(minimal)
    value[9].append(copy.deepcopy(value[9][-1]))
    refresh_payload(value)
    duplicate_paths = [entry[1].encode("ascii") for entry in value[9]]
    if len(duplicate_paths) - len(set(duplicate_paths)) != 1:
        raise AssertionError("exact duplicate path fixture")
    reject("SXI_V1_DUPLICATE_PATH", "duplicate-inventory-path", value)

    value = copy.deepcopy(minimal)
    value[9][-1][1] = "Images/amd64/."
    value[8][0][2] = "Images/amd64/."
    refresh_payload(value)
    paths = [entry[1].encode("ascii") for entry in value[9]]
    if paths != sorted(paths) or value[6] != payload_digest(value[9]):
        raise AssertionError("dot path fixture order or digest")
    reject("SXI_V1_PATH", "dot-component-path", value)

    value = copy.deepcopy(minimal)
    value[9][-1][2] = 2
    value[9][-1][3] = 0o444
    refresh_payload(value)
    reject("SXI_V1_ENTRY_KIND", "entry-point-data-kind", value)

    value = copy.deepcopy(minimal)
    value[14][1] = 0x100000000
    reject("SXI_V1_INTEGER_RANGE", "state-schema-overflow", value)

    value = copy.deepcopy(minimal)
    value[14] = {1: 1, 2: 2, 3: 2}
    reject("SXI_V1_STATE_POLICY", "state-minimum-above-current", value)

    value = copy.deepcopy(minimal)
    value[14] = {1: 2, 2: 1, 3: 1}
    reject("SXI_V1_STATE_POLICY", "state-current-above-maximum", value)

    value = copy.deepcopy(minimal)
    value[16] = {FIXTURE_EXTENSION_ID: [True, b""]}
    reject("SXI_V1_CRITICAL_EXTENSION", "unknown-critical-extension", value)

    value = copy.deepcopy(minimal)
    value[16] = {FIXTURE_EXTENSION_ID: [False, b"\0" * 4097]}
    reject("SXI_V1_RESOURCE_LIMIT", "oversized-extension", value)

    value = copy.deepcopy(minimal)
    value[16] = {0: [False, b""]}
    reject("SXI_V1_EXTENSION_ID", "zero-extension-id", value)

    value = copy.deepcopy(minimal)
    value[16] = {0x100000000: [False, b""]}
    reject("SXI_V1_EXTENSION_ID", "overflow-extension-id", value)

    value = copy.deepcopy(minimal)
    value[16] = {1: 0}
    reject("SXI_V1_EXTENSION_RECORD", "non-array-extension-record", value)

    value = copy.deepcopy(minimal)
    value[16] = {1: [False]}
    reject("SXI_V1_EXTENSION_RECORD", "short-extension-record", value)

    value = copy.deepcopy(minimal)
    value[16] = {1: [0, b""]}
    reject("SXI_V1_EXTENSION_RECORD", "non-boolean-extension-critical", value)

    value = copy.deepcopy(minimal)
    value[16] = {1: [False, ""]}
    reject("SXI_V1_EXTENSION_RECORD", "non-bytes-extension-value", value)

    reject(
        "SXI_V1_RESOURCE_LIMIT",
        "too-many-extensions",
        data=top_value(minimal, 16, cbor_head(5, MAX_EXTENSIONS + 1)),
    )

    value = copy.deepcopy(minimal)
    value[16] = {FIXTURE_EXTENSION_ID: [False, b"\0" * MAX_EXTENSION_BYTES]}
    cases.append(("accept", "OK", "maximum-extension-value", cbor(value)))

    reject(
        "SXI_V1_RESOURCE_LIMIT",
        "too-many-entry-points",
        data=top_value(minimal, 8, cbor_head(4, MAX_ENTRY_POINTS + 1)),
    )
    reject(
        "SXI_V1_RESOURCE_LIMIT",
        "too-many-inventory-entries",
        data=top_value(minimal, 9, cbor_head(4, MAX_INVENTORY_ENTRIES + 1)),
    )

    for key, limit, name in (
        (10, MAX_RESOURCES, "too-many-resource-paths"),
        (11, MAX_ICONS, "too-many-icon-paths"),
        (12, MAX_GRANTS, "too-many-requested-grants"),
        (13, MAX_PORTALS, "too-many-portal-classes"),
    ):
        reject(
            "SXI_V1_RESOURCE_LIMIT",
            name,
            data=top_value(minimal, key, cbor_head(4, limit + 1)),
        )
    reject(
        "SXI_V1_RESOURCE_LIMIT",
        "excessive-cbor-depth",
        data=b"\x81" * (MAX_DEPTH + 1) + b"\0",
    )

    value = copy.deepcopy(expanded)
    value[8][1][1] = 1
    reject("SXI_V1_ENTRY_ARCHITECTURE", "duplicate-entry-architecture", value)

    value = copy.deepcopy(expanded)
    value[8][0], value[8][1] = value[8][1], value[8][0]
    reject("SXI_V1_ENTRY_ORDER", "unsorted-entry-architectures", value)

    value = compat_manifest(1, 2)
    value[8][0][4] = {1: 1, 2: 0, 3: 1}
    reject("SXI_V1_ENTRY_ABI", "nonempty-compat-abi", value)

    value = copy.deepcopy(minimal)
    value[8][0][4].pop(3)
    reject("SXI_V1_ENTRY_ABI", "incomplete-native-abi", value)

    value = copy.deepcopy(minimal)
    value[9][-1][3] = 0o444
    refresh_payload(value)
    reject("SXI_V1_INVENTORY_MODE", "wrong-image-mode", value)

    value = copy.deepcopy(minimal)
    value[9][0][4] = 1
    refresh_payload(value)
    reject("SXI_V1_INVENTORY_SIZE", "nonzero-directory-size", value)

    value = copy.deepcopy(minimal)
    value[9][0][5] = b"\0" * 32
    refresh_payload(value)
    reject("SXI_V1_INVENTORY_DIGEST", "wrong-directory-digest", value)

    value = copy.deepcopy(minimal)
    value[9][-1][5] = b"\0" * 31
    refresh_payload(value)
    reject("SXI_V1_INVENTORY_DIGEST", "short-inventory-digest", value)

    value = copy.deepcopy(minimal)
    value[9] = [entry for entry in value[9] if entry[1] != "Images/amd64"]
    refresh_payload(value)
    reject("SXI_V1_INVENTORY_PARENT", "missing-inventory-parent", value)

    value = copy.deepcopy(minimal)
    value[9].append(inventory_entry("SXI", 1))
    value[9].sort(key=lambda entry: entry[1].encode("ascii"))
    refresh_payload(value)
    reject("SXI_V1_CONTROL_SUBTREE", "control-subtree-in-inventory", value)

    value = copy.deepcopy(minimal)
    value[9].append(inventory_entry("Images/AMD64", 1))
    value[9].sort(key=lambda entry: entry[1].encode("ascii"))
    refresh_payload(value)
    collision_paths = [entry[1].encode("ascii") for entry in value[9]]
    if len(collision_paths) != len(set(collision_paths)):
        raise AssertionError("case collision fixture has exact duplicate")
    if b"Images/AMD64".lower() != b"Images/amd64".lower():
        raise AssertionError("case collision fixture does not collide")
    reject("SXI_V1_CASE_COLLISION", "case-colliding-inventory-path", value)

    value = copy.deepcopy(minimal)
    value[15] = {1: 0, 2: "Images/amd64/main"}
    reject("SXI_V1_HEALTH_POLICY", "disabled-health-with-path", value)

    value = copy.deepcopy(minimal)
    value[15] = {1: 0, 3: 1}
    reject("SXI_V1_HEALTH_POLICY", "disabled-health-with-timeout", value)

    value = copy.deepcopy(minimal)
    value[15] = {1: 1, 3: 1}
    reject("SXI_V1_HEALTH_POLICY", "entry-health-without-path", value)

    value = copy.deepcopy(minimal)
    value[15] = {1: 1, 2: "Images/amd64/main"}
    reject("SXI_V1_HEALTH_POLICY", "entry-health-without-timeout", value)

    value = copy.deepcopy(minimal)
    value[15] = {1: 2}
    reject("SXI_V1_HEALTH_POLICY", "unknown-health-mode", value)

    for timeout, name in ((0, "zero-health-timeout"), (300001, "large-health-timeout")):
        value = copy.deepcopy(minimal)
        value[15] = {1: 1, 2: "Images/amd64/main", 3: timeout}
        reject("SXI_V1_HEALTH_POLICY", name, value)

    value = copy.deepcopy(expanded)
    value[15][2] = "Resources/Readme.txt"
    reject("SXI_V1_HEALTH_POLICY", "health-path-not-image", value)

    maximum_path = "/".join(("a" * 255,) * 3 + ("a" * 254, "a"))
    value = image_manifest(maximum_path, True)
    cases.append(("accept", "OK", "maximum-path-boundaries", cbor(value)))

    value = copy.deepcopy(minimal)
    value[2] = "a" * 255
    value[3] = "D" * 255
    value[4] = "1" * 128
    cases.append(("accept", "OK", "maximum-string-fields", cbor(value)))

    oversized_path = "/".join(("a" * 255,) * 4 + ("a",))
    reject("SXI_V1_PATH", "oversized-path", image_manifest(oversized_path, True))
    reject("SXI_V1_PATH", "oversized-path-component", image_manifest("a" * 256))
    for path, name in (
        ("", "empty-path"),
        ("/main", "leading-slash-path"),
        ("main/", "trailing-slash-path"),
        ("main//run", "empty-path-component"),
        (".", "single-dot-path"),
        ("..", "double-dot-path"),
        (".six-private", "reserved-path-component"),
        ("main@run", "invalid-path-character"),
    ):
        reject("SXI_V1_PATH", name, image_manifest(path))

    pairs = encoded_pairs(minimal)
    reject(
        "SXI_V1_CBOR_DUPLICATE_KEY",
        "duplicate-top-level-key",
        data=raw_map([pairs[0], pairs[0]] + pairs[1:]),
    )
    reject(
        "SXI_V1_CBOR_INDEFINITE",
        "indefinite-top-level-map",
        data=raw_map(pairs, False),
    )
    reject(
        "SXI_V1_CBOR_ORDER",
        "non-canonical-map-order",
        data=raw_map(list(reversed(pairs))),
    )

    pairs = encoded_pairs(minimal)
    pairs[0] = (pairs[0][0], b"\x18\x01")
    reject(
        "SXI_V1_CBOR_SHORTEST",
        "non-shortest-schema",
        data=raw_map(pairs),
    )

    reject(
        "SXI_V1_CBOR_SHORTEST",
        "non-shortest-text-length",
        data=top_value(minimal, 3, b"\x78\x0bSXI Fixture"),
    )

    reject(
        "SXI_V1_CBOR_TYPE",
        "negative-release-sequence",
        data=top_value(minimal, 5, b"\x20"),
    )
    reject(
        "SXI_V1_CBOR_TYPE",
        "null-release-sequence",
        data=top_value(minimal, 5, b"\xf6"),
    )
    reject(
        "SXI_V1_CBOR_TYPE",
        "boolean-release-sequence",
        data=top_value(minimal, 5, b"\xf5"),
    )

    publisher_pairs = encoded_pairs(minimal[7])
    reject(
        "SXI_V1_CBOR_DUPLICATE_KEY",
        "duplicate-nested-publisher-key",
        data=top_value(
            minimal,
            7,
            raw_map([publisher_pairs[0], publisher_pairs[0]] + publisher_pairs[1:]),
        ),
    )
    reject(
        "SXI_V1_UNKNOWN_FIELD",
        "unknown-nested-publisher-key",
        data=top_value(
            minimal,
            7,
            raw_map(publisher_pairs + [(cbor(5), cbor(0))]),
        ),
    )
    reject(
        "SXI_V1_CBOR_ORDER",
        "non-canonical-nested-map-order",
        data=top_value(minimal, 7, raw_map(list(reversed(publisher_pairs)))),
    )

    pairs = encoded_pairs(minimal)
    pairs[4] = (pairs[4][0], b"\xf9\x3c\x00")
    reject(
        "SXI_V1_CBOR_TYPE",
        "floating-release-sequence",
        data=raw_map(pairs),
    )
    reject(
        "SXI_V1_CBOR_TAG",
        "tagged-manifest",
        data=b"\xc0" + cbor(minimal),
    )

    pairs = encoded_pairs(minimal)
    pairs[2] = (pairs[2][0], b"\x61\xff")
    reject(
        "SXI_V1_UTF8",
        "invalid-utf8-display-name",
        data=raw_map(pairs),
    )
    reject(
        "SXI_V1_CBOR_TRAILING",
        "trailing-byte",
        data=cbor(minimal) + b"\0",
    )
    return cases


def generated_probe_cases():
    return [
        (
            "SXI_V1_RESOURCE_LIMIT",
            "oversized-manifest-bytes",
            "a0 + 00 * 262144",
            b"\xa0" + b"\0" * MAX_MANIFEST_BYTES,
        )
    ]


def coverage_file(cases, probes):
    names = {case[2] for case in cases} | {probe[1] for probe in probes}
    groups = {
        "baseline": (
            "minimal-native-amd64",
            "expanded-native-dual",
        ),
        "manifest-fields": (
            "missing-payload-digest",
            "unknown-top-level-key",
            "invalid-application-id",
            "non-nfc-display-name",
            "zero-release-sequence",
            "short-payload-digest",
        ),
        "cbor-ceilings": (
            "oversized-manifest-bytes",
            "excessive-cbor-depth",
            "too-many-entry-points",
            "too-many-inventory-entries",
            "too-many-resource-paths",
            "too-many-icon-paths",
            "too-many-requested-grants",
            "too-many-portal-classes",
            "too-many-extensions",
        ),
        "cbor-types": (
            "negative-release-sequence",
            "null-release-sequence",
            "boolean-release-sequence",
            "non-shortest-text-length",
            "floating-release-sequence",
            "tagged-manifest",
            "invalid-utf8-display-name",
        ),
        "cbor-structure": (
            "duplicate-top-level-key",
            "indefinite-top-level-map",
            "non-canonical-map-order",
            "non-shortest-schema",
            "trailing-byte",
        ),
        "nested-maps": (
            "duplicate-nested-publisher-key",
            "unknown-nested-publisher-key",
            "non-canonical-nested-map-order",
        ),
        "entry-points": (
            "compat-bsd-amd64",
            "compat-linux-arm64",
            "duplicate-entry-architecture",
            "unsorted-entry-architectures",
            "nonempty-compat-abi",
            "incomplete-native-abi",
            "entry-point-data-kind",
        ),
        "inventory": (
            "unsorted-inventory",
            "duplicate-inventory-path",
            "dot-component-path",
            "wrong-image-mode",
            "nonzero-directory-size",
            "wrong-directory-digest",
            "short-inventory-digest",
            "missing-inventory-parent",
            "control-subtree-in-inventory",
            "case-colliding-inventory-path",
        ),
        "state-health": (
            "state-schema-overflow",
            "state-minimum-above-current",
            "state-current-above-maximum",
            "disabled-health-with-path",
            "disabled-health-with-timeout",
            "entry-health-without-path",
            "entry-health-without-timeout",
            "unknown-health-mode",
            "zero-health-timeout",
            "large-health-timeout",
            "health-path-not-image",
        ),
        "extensions": (
            "maximum-extension-value",
            "oversized-extension",
            "zero-extension-id",
            "overflow-extension-id",
            "non-array-extension-record",
            "short-extension-record",
            "non-boolean-extension-critical",
            "non-bytes-extension-value",
            "unknown-critical-extension",
        ),
        "paths-and-strings": (
            "maximum-path-boundaries",
            "maximum-string-fields",
            "oversized-application-id",
            "oversized-display-name",
            "oversized-release-version",
            "oversized-path",
            "oversized-path-component",
            "empty-path",
            "leading-slash-path",
            "trailing-slash-path",
            "empty-path-component",
            "single-dot-path",
            "double-dot-path",
            "reserved-path-component",
            "invalid-path-character",
        ),
    }
    rows = ["area\tcase\n"]
    covered = []
    for area, cases_in_group in groups.items():
        for name in cases_in_group:
            if name not in names:
                raise AssertionError(f"coverage references missing case: {name}")
            rows.append(f"{area}\t{name}\n")
            covered.append(name)
    if len(covered) != len(set(covered)):
        raise AssertionError("duplicate coverage case")
    if set(covered) != names:
        missing = ", ".join(sorted(names - set(covered)))
        raise AssertionError(f"coverage omits cases: {missing}")
    return "".join(rows).encode("ascii")


def check_direct_assertions(cases, probes):
    by_name = {case[2]: case for case in cases}
    if len(by_name) != len(cases):
        raise AssertionError("duplicate fixture name")
    probe_by_name = {probe[1]: probe for probe in probes}
    if len(probe_by_name) != len(probes) or set(by_name) & set(probe_by_name):
        raise AssertionError("duplicate probe name")
    if len(probe_by_name["oversized-manifest-bytes"][3]) != MAX_MANIFEST_BYTES + 1:
        raise AssertionError("manifest size boundary fixture")
    if len(by_name["excessive-cbor-depth"][3]) != MAX_DEPTH + 2:
        raise AssertionError("depth boundary fixture")
    if MAX_DECODED_STRING_BYTES <= MAX_MANIFEST_BYTES:
        raise AssertionError("decoded string ceiling dominance")
    if FIXTURE_EXTENSION_ID != 0xffffffff:
        raise AssertionError("fixture extension registry ID")
    maximum_path = "/".join(("a" * 255,) * 3 + ("a" * 254, "a"))
    oversized_path = "/".join(("a" * 255,) * 4 + ("a",))
    if len(maximum_path) != 1024 or max(map(len, maximum_path.split("/"))) != 255:
        raise AssertionError("maximum path boundary fixture")
    if len(oversized_path) != 1025 or max(map(len, oversized_path.split("/"))) != 255:
        raise AssertionError("oversized path boundary fixture")


def vector_files():
    manifest = make_manifest()
    manifest_bytes = cbor(manifest)
    payload_preimage = inventory_stream(PAYLOAD_DOMAIN, manifest[9])
    root_spki = manifest[7][1]
    publisher_identity = hashlib.sha256(PUBLISHER_DOMAIN + root_spki).digest()
    application_id = manifest[2].encode("ascii")
    application_identity = hashlib.sha256(
        APP_DOMAIN
        + publisher_identity
        + struct.pack(">H", len(application_id))
        + application_id
    ).digest()
    release_preimage = (
        RELEASE_DOMAIN + struct.pack(">I", len(manifest_bytes)) + manifest_bytes
    )

    control = [
        inventory_entry("SXI", 1),
        inventory_entry("SXI/Manifest.cbor", 2, manifest_bytes),
        inventory_entry("SXI/Signatures", 1),
        inventory_entry("SXI/Signatures/Manifest.cose", 2, b"SXI-COSE-SIGN1-v1\n"),
        inventory_entry(
            "SXI/Signatures/Publisher.certs", 2, b"SXI-PUBLISHER-CERTS-v1\n"
        ),
    ]
    slot_preimage = inventory_stream(SLOT_DOMAIN, manifest[9] + control)
    values = [
        ("publisher_identity", publisher_identity),
        ("application_identity", application_identity),
        ("payload_digest", hashlib.sha256(payload_preimage).digest()),
        ("release_id", hashlib.sha256(release_preimage).digest()),
        ("slot_id", hashlib.sha256(slot_preimage).digest()),
    ]
    table = "name\tsha256\n" + "".join(
        f"{name}\t{value.hex()}\n" for name, value in values
    )
    return {
        "vectors.tsv": table.encode("ascii"),
        "vectors/payload-records.hex": (payload_preimage.hex() + "\n").encode(
            "ascii"
        ),
        "vectors/release-preimage.hex": (release_preimage.hex() + "\n").encode("ascii"),
        "vectors/slot-records.hex": (slot_preimage.hex() + "\n").encode("ascii"),
    }


def corpus_files():
    files = vector_files()
    rows = ["outcome\tfailure\tpath\tsha256\n"]
    cases = fixture_cases()
    probes = generated_probe_cases()
    check_direct_assertions(cases, probes)
    for outcome, failure, name, data in cases:
        relative = f"fixtures/{outcome}/{name}.hex"
        files[relative] = (data.hex() + "\n").encode("ascii")
        rows.append(
            f"{outcome}\t{failure}\t{relative}\t{hashlib.sha256(data).hexdigest()}\n"
        )
    files["cases.tsv"] = "".join(rows).encode("ascii")
    files["coverage.tsv"] = coverage_file(cases, probes)
    probe_rows = ["failure\tname\trecipe\tbytes\tsha256\n"]
    probe_rows.extend(
        f"{failure}\t{name}\t{recipe}\t{len(data)}\t{hashlib.sha256(data).hexdigest()}\n"
        for failure, name, recipe, data in probes
    )
    files["probes.tsv"] = "".join(probe_rows).encode("ascii")
    return files


def check_corpus():
    expected = corpus_files()
    actual = {
        path.relative_to(CORPUS).as_posix(): path.read_bytes()
        for path in CORPUS.rglob("*")
        if path.is_file() and path.name != "README.md"
    }
    if actual.keys() != expected.keys():
        print("SXI v1 fixture file set mismatch", file=sys.stderr)
        return 1
    for name in sorted(expected):
        if actual[name] != expected[name]:
            print(f"SXI v1 fixture mismatch: {name}", file=sys.stderr)
            return 1
    for row in actual["cases.tsv"].decode("ascii").splitlines()[1:]:
        _, _, name, digest = row.split("\t")
        encoded = actual[name].decode("ascii")
        if (
            encoded != encoded.strip() + "\n"
            or encoded.strip().lower() != encoded.strip()
        ):
            print(f"SXI v1 fixture hex format mismatch: {name}", file=sys.stderr)
            return 1
        try:
            data = bytes.fromhex(encoded)
        except ValueError:
            print(f"SXI v1 fixture invalid hex: {name}", file=sys.stderr)
            return 1
        if hashlib.sha256(data).hexdigest() != digest:
            print(f"SXI v1 fixture digest mismatch: {name}", file=sys.stderr)
            return 1
    cases = fixture_cases()
    probes = generated_probe_cases()
    accepted = sum(case[0] == "accept" for case in cases)
    rejected = sum(case[0] == "reject" for case in cases)
    covered = len(coverage_file(cases, probes).decode("ascii").splitlines()) - 1
    print(
        "SIX_SXI_V1_FIXTURES_OK "
        f"accepted={accepted} rejected={rejected} probes={len(probes)} "
        f"vectors=5 coverage={covered}"
    )
    return 0


def main():
    return check_corpus()


if __name__ == "__main__":
    raise SystemExit(main())
