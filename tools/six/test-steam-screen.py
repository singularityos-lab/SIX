#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

import base64
import gzip
import importlib.util
from pathlib import Path
import struct
import zlib


root = Path(__file__).resolve().parent
spec = importlib.util.spec_from_file_location("screen", root / "extract-steam-screen.py")
screen = importlib.util.module_from_spec(spec)
spec.loader.exec_module(screen)


def image(order=0, black=False):
    fields = [100, 7, 2, 24, 320, 200, 0, order, 32, 0, 32, 32, 1280,
              4, 0xff0000, 0xff00, 0xff, 8, 256, 0, 320, 200, 0, 0, 0]
    pixels = struct.pack("<2I" if order == 0 else ">2I",
                         0 if black else 0xff0000, 0 if black else 0xff) * 32000
    return struct.pack("!25I", *fields) + pixels


def log(xwd, title="Steam"):
    encoded = base64.b64encode(gzip.compress(xwd)).decode("ascii")
    return ("SIX_STEAM_SUPERVISOR_START uid=1002 gid=68\n"
            "SIX_STEAM_WINDOW_TREE_BEGIN\n"
            f'   0x123 "{title}": ("steam" "Steam") 320x200+0+0\n'
            "SIX_STEAM_WINDOW_TREE_END\n"
            "SIX_STEAM_SCREEN_BEGIN\n"
            f"begin-base64 600 screen.xwd.gz\n{encoded}\n====\n"
            "SIX_STEAM_SCREEN_END\n")


def rejected(value):
    try:
        screen.extract(value)
    except (ValueError, zlib.error):
        return
    raise AssertionError("invalid screen accepted")


for order in (0, 1):
    png = screen.extract(log(image(order)).replace("\n", "\r\n"))
    assert png.startswith(b"\x89PNG\r\n\x1a\n")
    offset = 8
    found = []
    while offset < len(png):
        size = struct.unpack("!I", png[offset:offset + 4])[0]
        kind = png[offset + 4:offset + 8]
        data = png[offset + 8:offset + 8 + size]
        crc = struct.unpack("!I", png[offset + 8 + size:offset + 12 + size])[0]
        assert crc == zlib.crc32(kind + data)
        if kind == b"IDAT":
            assert zlib.decompress(data) == (b"\0" + b"\xff\0\0\0\0\xff" * 160) * 200
        found.append(kind)
        offset += 12 + size
    assert found == [b"IHDR", b"IDAT", b"IEND"]
    assert offset == len(png)

valid = log(image())
cases = [log(image(), "xclock"), log(b""), log(image()[:-1]),
         log(image() + b"extra"), valid + valid,
         valid.replace("SCREEN_BEGIN", "SCREEN_MISSING"),
         valid.replace("WINDOW_TREE_BEGIN", "WINDOW_TREE_MISSING"),
         valid.replace("uid=1002", "uid=0"),
         valid.replace("begin-base64 600 screen.xwd.gz", "begin-base64 600 ../screen"),
         valid.replace("====", "===?"),
         log(b"x" * (screen.LIMIT + 1))]
cases.extend(log(image(order, black=True)) for order in (0, 1))
cases.extend(valid.replace("320x200+0+0", geometry)
             for geometry in ("10x10+10+10", "319x200+0+0", "320x199+0+0"))
cases.append(valid.replace('0x123 "Steam": ("steam" "Steam") 320x200+0+0',
                          '0x800005 (has no name): ("Steam" "Steam") 64x24+0+0\n'
                          '   0xa00001 "steam": ("steam" "Steam") 10x10+10+10\n'
                          '      0xa00002 (has no name): () 1x1+-1+-1'))
for index, value in ((0, 99), (1, 6), (2, 1), (3, 32), (4, 0),
                     (4, 0xffffffff), (5, 0), (6, 1), (7, 3),
                     (11, 24), (12, 1), (14, 0xff), (19, 0xffffffff)):
    damaged = bytearray(image())
    struct.pack_into("!I", damaged, index * 4, value)
    cases.append(log(bytes(damaged)))
for value in cases:
    rejected(value)
print(f"SIX_STEAM_SCREEN_TEST_OK positives=2 negatives={len(cases)} "
      "scope=synthetic-decoder runtime=not-tested")
