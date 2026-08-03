#!/bin/sh
# SPDX-License-Identifier: MPL-2.0

set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
cache=$(mktemp -d "${TMPDIR:-/tmp}/six-atom-loops.XXXXXX")
trap 'rm -rf -- "$cache"' EXIT HUP INT TERM

PYTHONPYCACHEPREFIX=$cache python3 -m py_compile \
    "$root/tools/six/atom-loops/slot-state.py" \
    "$root/tools/six/atom-loops/test-slot-state.py"
PYTHONDONTWRITEBYTECODE=1 python3 "$root/tools/six/atom-loops/test-slot-state.py"
PYTHONDONTWRITEBYTECODE=1 python3 "$root/tools/six/sxi/v1-fixtures.py"
