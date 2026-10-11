#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

import ast
from pathlib import Path
import re
import subprocess


root = Path(__file__).resolve().parents[2]
header = (root / "tools/six/native-abi/developer-steam.h").read_text()
initializer = header.split("steam_strings[] =", 1)[1]
strings = re.findall(r'"(?:[^"\\]|\\.)*"', initializer)
packed = "".join(ast.literal_eval(value) for value in strings)
assert packed.endswith("\0")
argv = packed[:-1].split("\0")
assert len(argv) == 3 and argv[:2] == ["sh", "-c"]
assert len(packed.encode("ascii")) <= 16384
script = argv[2]
subprocess.run(["sh", "-n"], input=script.encode("ascii"), check=True)

for command in (
    "exec </dev/null >/dev/cuau1 2>&1",
    'test "$(/usr/bin/id -u)" = 1002',
    'test "$(/usr/bin/id -g)" = 68',
    "-nolisten tcp -displayfd 3",
    'read display <"$state/display"',
    "export DISPLAY=:$display",
    'kill -0 "$steam"',
    "/usr/local/bin/xwininfo -root -tree",
    '/usr/local/bin/xwd -root -silent -out "$state/screen.xwd"',
    '/usr/bin/b64encode "$state/screen.xwd" screen.xwd',
):
    assert command in script, command

for forbidden in ("--no-sandbox", "-noverifyfiles", "chmod", "mount ",
                  "sudo", "su ", "http://", "https://"):
    assert forbidden not in script, forbidden

source = (root / "tools/six/native-abi/developer-spawn.c").read_text()
assert "#define DEVELOPER_ARGC 3" in source
assert ".sds_strings_size = sizeof(steam_strings) - 1" in source
assert ".sdd_gid = 68" in source
assert "domain.sdi_used[SIX_DOMAIN_RESOURCE_TASK] != 0" in source
assert "domain.sdi_used[SIX_DOMAIN_RESOURCE_MEMORY] != 0" in source
assert source.count("SIX_DEVELOPER_STEAM") == 5

print("SIX_STEAM_SUPERVISOR_SOURCE_OK scope=packed-argv-and-shell-syntax "
      "runtime=not-tested")
