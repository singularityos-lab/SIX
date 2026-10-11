#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

from pathlib import Path
import json
import os
import re
import struct
import subprocess
import sys
import tempfile


ROOT = Path(__file__).resolve().parents[2]
verifier = ROOT / "tools/six/verify-kernel-anchor.py"
anchor = dict(magic="SIXROOT", version=1, data_block_size=4096,
              hash_block_size=4096, salt_len=32, data_blocks=131072,
              salt="12" * 32, root_hash="34" * 32, sequence=2)
blob = struct.pack("<8sIIIIQ32s32sQ", b"SIXROOT\x00", 1, 4096, 4096,
                   32, 131072, bytes.fromhex(anchor["salt"]),
                   bytes.fromhex(anchor["root_hash"]), 2)
positive = negative = 0

with tempfile.TemporaryDirectory(prefix="six-kernel-anchor-") as temporary:
    work = Path(temporary)
    expected = work / "anchor.json"
    expected.write_text(json.dumps(anchor), encoding="ascii")

    def verify(kernel, supplied, success):
        global positive, negative
        result = subprocess.run([sys.executable, str(verifier), str(kernel),
                                 str(supplied)], capture_output=True, text=True)
        token = "SIX_KERNEL_ANCHOR_OK" if success else "SIX_KERNEL_ANCHOR_REJECTED"
        if (result.returncode == 0) != success or token not in (
                result.stdout + result.stderr):
            raise SystemExit(f"anchor gate result differs: {result}")
        if success:
            positive += 1
        else:
            negative += 1

    for target in ("x86_64-unknown-freebsd15.1", "aarch64-unknown-freebsd15.1"):
        linked = {}
        for name, data, qualifier, symbol in (
                ("good", blob, "const ", "six_root_anchor"),
                ("zero", bytes(104), "const ", "six_root_anchor"),
                ("writable", blob, "", "six_root_anchor"),
                ("missing", blob, "const ", "other_anchor")):
            source = work / f"{target}-{name}.c"
            obj = source.with_suffix(".o")
            kernel = source.with_suffix(".elf")
            values = ",".join(str(value) for value in data)
            source.write_text(f"{qualifier}unsigned char {symbol}[104] = "
                              f"{{{values}}};\n"
                              "void _start(void) { for (;;) {} }\n",
                              encoding="ascii")
            subprocess.run(["clang-21", f"--target={target}", "-ffreestanding",
                            "-fno-stack-protector", "-c", str(source),
                            "-o", str(obj)], check=True)
            subprocess.run(["ld.lld-21", "-e", "_start", str(obj),
                            "-o", str(kernel)], check=True)
            linked[name] = kernel
        verify(linked["good"], expected, True)
        verify(linked["zero"], "none", True)
        verify(linked["zero"], expected, False)
        verify(linked["good"], "none", False)
        verify(linked["writable"], expected, False)
        verify(linked["missing"], expected, False)
        truncated = work / f"{target}-truncated.elf"
        truncated.write_bytes(linked["good"].read_bytes()[:32])
        verify(truncated, expected, False)
        for key, value in (("sequence", 3), ("root_hash", "56" * 32),
                           ("salt", "78" * 32), ("data_blocks", 131073)):
            wrong = work / f"{target}-{key}.json"
            wrong.write_text(json.dumps(dict(anchor, **{key: value})),
                             encoding="ascii")
            verify(linked["good"], wrong, False)

    make_source = (ROOT / "sys/conf/kern.post.mk").read_text()
    directive = next(line for line in make_source.splitlines()
                     if line == ".PHONY: six_root_anchor.o")
    makefile = work / "Makefile"
    rule = ("all: six_root_anchor.o\n"
            "six_root_anchor.o:\n\t@printf 'build\\n' >> journal\n")
    makefile.write_text(directive + "\n" + rule, encoding="ascii")
    (work / "six_root_anchor.o").touch()
    bmake = os.environ.get("SIX_TEST_BMAKE", "bmake")
    for _ in range(2):
        subprocess.run([bmake, "-f", str(makefile), "all"], cwd=work, check=True)
    if (work / "journal").read_text().splitlines() != ["build", "build"]:
        raise SystemExit("incremental root anchor was not rebuilt")
    (work / "journal").unlink()
    makefile.write_text(rule, encoding="ascii")
    subprocess.run([bmake, "-f", str(makefile), "all"], cwd=work, check=True)
    if (work / "journal").exists():
        raise SystemExit("phony negative control rebuilt the cached object")

    files = (ROOT / "sys/conf/files").read_text()
    compile_anchor = re.search(
        r'six/six_root_anchor\.c\s+optional geom_verity \\\n'
        r'\s*compile-with "([^"]+)"', files)
    if compile_anchor is None:
        raise SystemExit("forced anchor has no explicit compiler input")
    source_tree = work / "sys"
    (source_tree / "six").mkdir(parents=True)
    (source_tree / "six/six_root_anchor.c").write_text(
        "const unsigned char six_root_anchor[104] = {0};\n", encoding="ascii")
    prefix = (f"CC=clang-21\nS={source_tree}\n"
              "CFLAGS=--target=x86_64-unknown-freebsd15.1 -ffreestanding\n"
              "WERROR=-Werror\nNORMAL_C=${CC} -c ${CFLAGS} ${WERROR} ${.IMPSRC}\n")
    rule = "all: six_root_anchor.o\nsix_root_anchor.o: $S/six/six_root_anchor.c\n\t"
    makefile.write_text(prefix + directive + "\n" + rule +
                        "${NORMAL_C}\n", encoding="ascii")
    result = subprocess.run([bmake, "-f", str(makefile), "all"], cwd=work,
                            capture_output=True, text=True)
    if result.returncode == 0 or "no input files" not in result.stderr:
        raise SystemExit("phony implicit source negative control did not fail")
    makefile.write_text(prefix + directive + "\n" + rule +
                        compile_anchor.group(1) + "\n", encoding="ascii")
    for _ in range(2):
        subprocess.run([bmake, "-f", str(makefile), "all"], cwd=work, check=True)
        subprocess.run(["readelf", "-W", "-s", str(work / "six_root_anchor.o")],
                       capture_output=True, check=True)

print(f"SIX_KERNEL_ANCHOR_TEST_OK architectures=2 positive={positive} "
      f"negative={negative} rebuilds=2 compiler_input=explicit "
      "scope=linked-fixtures-and-make-rule")
