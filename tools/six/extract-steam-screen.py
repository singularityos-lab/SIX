#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

import base64
from pathlib import Path
import re
import struct
import sys
import zlib


LIMIT = 8 * 1024 * 1024


def section(log, name):
    begin = f"SIX_STEAM_{name}_BEGIN\n"
    end = f"SIX_STEAM_{name}_END\n"
    if log.count(begin) != 1 or log.count(end) != 1:
        raise ValueError(f"missing or ambiguous {name} section")
    start = log.index(begin) + len(begin)
    finish = log.index(end)
    if finish < start:
        raise ValueError(f"reversed {name} section")
    return log[start:finish]


def chunk(kind, payload):
    return (struct.pack("!I", len(payload)) + kind + payload +
            struct.pack("!I", zlib.crc32(kind + payload)))


def extract(log):
    log = log.replace("\r", "")
    if "SIX_STEAM_SUPERVISOR_START uid=1002 gid=68\n" not in log:
        raise ValueError("missing nonroot issuer marker")
    tree = section(log, "WINDOW_TREE")
    windows = re.findall(
        r'^\s*0x[0-9a-fA-F]+ "[^"\n]*steam[^"\n]*":[^\n]*? '
        r'(\d+)x(\d+)[+-]\d+[+-]\d+', tree, re.MULTILINE | re.IGNORECASE)
    if not any(int(w) >= 320 and int(h) >= 200 for w, h in windows):
        raise ValueError("no Steam window of at least 320x200 in the captured tree")
    lines = section(log, "SCREEN").splitlines()
    if (len(lines) < 3 or
            not re.fullmatch(r"begin-base64 [0-7]{3} screen.xwd.gz", lines[0]) or
            lines[-1] != "===="):
        raise ValueError("invalid base64 screen envelope")
    packed = base64.b64decode("".join(lines[1:-1]), validate=True)
    if len(packed) > LIMIT:
        raise ValueError("compressed screen exceeds limit")
    decoder = zlib.decompressobj(16 + zlib.MAX_WBITS)
    xwd = decoder.decompress(packed, LIMIT + 1)
    if (len(xwd) > LIMIT or not decoder.eof or decoder.unused_data or
            decoder.unconsumed_tail or len(xwd) < 100):
        raise ValueError("invalid or oversized gzip screen")
    fields = struct.unpack("!25I", xwd[:100])
    header, version, fmt, depth, width, height, offset = fields[:7]
    order, bpp, stride = fields[7], fields[11], fields[12]
    colors = fields[19]
    if (version != 7 or fmt != 2 or depth != 24 or bpp != 32 or
            order not in (0, 1) or offset != 0 or
            not 0 < width <= 4096 or not 0 < height <= 4096 or
            stride < width * 4 or header < 100 or header > len(xwd) or
            fields[14:17] != (0xff0000, 0xff00, 0xff)):
        raise ValueError("unsupported XWD screen layout")
    start = header + colors * 12
    if start + stride * height != len(xwd):
        raise ValueError("truncated or trailing XWD data")
    rows = bytearray()
    pixels = memoryview(xwd)
    visible = False
    for y in range(height):
        rows.append(0)
        row = start + y * stride
        for x in range(width):
            pixel = pixels[row + x * 4:row + x * 4 + 4]
            rgb = (pixel[2], pixel[1], pixel[0]) if order == 0 else (
                pixel[1], pixel[2], pixel[3])
            visible |= any(rgb)
            rows.extend(rgb)
    if not visible:
        raise ValueError("entirely black screen")
    png = b"\x89PNG\r\n\x1a\n"
    png += chunk(b"IHDR", struct.pack("!2I5B", width, height, 8, 2, 0, 0, 0))
    png += chunk(b"IDAT", zlib.compress(rows))
    png += chunk(b"IEND", b"")
    return png


def main():
    if len(sys.argv) != 3:
        raise SystemExit("usage: extract-steam-screen.py serial-log output.png")
    source, output = map(Path, sys.argv[1:])
    if source.is_symlink() or not source.is_file() or source.stat().st_size > 2 * LIMIT:
        raise SystemExit("invalid or oversized serial log")
    try:
        png = extract(source.read_text(encoding="utf-8", errors="replace"))
    except (ValueError, zlib.error) as error:
        raise SystemExit(str(error)) from error
    with output.open("xb") as stream:
        stream.write(png)
    print("SIX_STEAM_SCREEN_EXTRACTED visual-review=required certification=none")


if __name__ == "__main__":
    main()
