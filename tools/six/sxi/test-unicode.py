#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

import hashlib
import pathlib
import random
import struct
import subprocess
import sys
import unicodedata


if len(sys.argv) != 3:
    raise SystemExit("usage: test-unicode.py test-binary NormalizationTest-16.0.0.txt")
if unicodedata.unidata_version != "16.0.0":
    raise SystemExit("Unicode reference requires Unicode 16.0.0")
source = pathlib.Path(sys.argv[2]).read_bytes()
if hashlib.sha256(source).hexdigest() != (
    "d811971453e7075e1ad56fb1b301eece5aa80757b81f6156e74a1bfb3ae5ceb1"
):
    raise SystemExit("Unicode conformance input hash mismatch")

wire = bytearray()
expected = []


def case(raw, result, fail=0):
    wire.extend(struct.pack("<II", len(raw), fail))
    wire.extend(raw)
    expected.append(result)


rows = 0
for line in source.decode("utf-8").splitlines():
    line = line.split("#", 1)[0].strip()
    if not line or line.startswith("@"):
        continue
    columns = ["".join(chr(int(point, 16)) for point in field.split())
               for field in line.split(";")[:5]]
    for index, text in enumerate(columns):
        normal = columns[1 if index < 3 else 3]
        case(text.encode("utf-8"), int(text == normal))
    rows += 1

scalars = 0
for point in range(0x110000):
    if 0xd800 <= point <= 0xdfff:
        continue
    text = chr(point)
    case(text.encode("utf-8"), int(unicodedata.normalize("NFC", text) == text))
    scalars += 1

random_source = random.Random(16)
marks = [chr(point) for point in range(0x110000)
         if unicodedata.combining(chr(point))]
for _ in range(20000):
    text = chr(random_source.choice([0x1e0a, 0xc5, 0x1100, 0xac00, 0x1161]))
    text += "".join(random_source.choices(marks, k=random_source.randrange(16)))
    case(text.encode("utf-8"), int(unicodedata.normalize("NFC", text) == text))

for text in ["\u0300" * 10000, "\u0300\u0323" * 10000,
             "\u0323" * 10000 + "\u0300" * 10000]:
    case(text.encode("utf-8"), int(unicodedata.normalize("NFC", text) == text))
case(b"x" * 1048574 + "\u0300".encode(), 1)
case(b"x" * 1048575 + "\u0300".encode(), -1)
for failure in (1, 2):
    case("\u00e9".encode(), -1, failure)
    case(b"ASCII", 1, failure)
for invalid in (b"\x80", b"\xc0\x80", b"\xc2", b"\xe0\x80\x80",
                b"\xed\xa0\x80", b"\xf0\x80\x80\x80", b"\xf4\x90\x80\x80",
                b"\xf5\x80\x80\x80", b"\xe2A\x80", b"\xf0\x90A\x80"):
    case(invalid, -2)
case(b"", 1)
result = subprocess.run([sys.argv[1]], input=wire, capture_output=True, timeout=180)
if result.returncode:
    raise SystemExit(f"Unicode probe failed: {result.returncode}\n{result.stderr.decode()}")
answers = result.stdout.splitlines()
if len(answers) != len(expected):
    raise SystemExit(f"Unicode probe omitted results: {len(answers)}/{len(expected)}")
for index, (answer, wanted) in enumerate(zip(answers, expected)):
    if answer != f"{wanted} {wanted}".encode():
        raise SystemExit(f"Unicode NFC mismatch case={index} expected={wanted} got={answer!r}")
if result.stderr:
    raise SystemExit(f"Unicode probe diagnostics: {result.stderr.decode()}")
print(f"SIX_SXI_UNICODE_OK version=16.0.0 rows={rows} scalars={scalars} "
      f"random=20000 readers=2 cases={len(expected)} utf8=10 allocation=4")
