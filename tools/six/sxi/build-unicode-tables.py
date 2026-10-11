#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

import unicodedata


if unicodedata.unidata_version != "16.0.0":
    raise SystemExit("Unicode table generation requires Unicode 16.0.0")

decompositions = []
points = []
classes = []
compositions = []
for point in range(0x110000):
    text = chr(point)
    combining = unicodedata.combining(text)
    if combining:
        classes.append((point, combining))
    if 0xac00 <= point <= 0xd7a3:
        continue
    normalized = [ord(value) for value in unicodedata.normalize("NFD", text)]
    if normalized != [point]:
        if not 1 <= len(normalized) <= 4:
            raise SystemExit("canonical decomposition exceeds the runtime bound")
        decompositions.append((point, len(points), len(normalized)))
        points.extend(normalized)
    raw = unicodedata.decomposition(text)
    if raw and not raw.startswith("<"):
        pair = [int(value, 16) for value in raw.split()]
        if len(pair) == 2 and unicodedata.normalize("NFC", "".join(map(chr, pair))) == text:
            compositions.append(((pair[0] << 21) | pair[1], point))
compositions.sort()

print("/* SPDX-License-Identifier: Unicode-3.0 */")
print("/* Unicode 16.0.0 normalization data. See UNICODE-LICENSE.txt. */\n")
print("static const struct sxi_unicode_decomposition sxi_unicode_decompositions[] = {")
for point, offset, count in decompositions:
    print(f"\t{{ 0x{point:x}, {offset}, {count} }},")
print("};\n\nstatic const uint32_t sxi_unicode_points[] = {")
for offset in range(0, len(points), 8):
    print("\t" + ", ".join(f"0x{point:x}" for point in points[offset:offset + 8]) + ",")
print("};\n\nstatic const struct sxi_unicode_class sxi_unicode_classes[] = {")
for point, combining in classes:
    print(f"\t{{ 0x{point:x}, {combining} }},")
print("};\n\nstatic const struct sxi_unicode_composition sxi_unicode_compositions[] = {")
for pair, point in compositions:
    print(f"\t{{ UINT64_C(0x{pair:x}), 0x{point:x} }},")
print("};")
