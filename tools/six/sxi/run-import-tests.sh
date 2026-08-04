#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../../.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/six-sxi-import.XXXXXX")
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

"$root/tools/six/sxi/build-importer.sh" "$work/sxi-import"
python3 -B "$root/tools/six/sxi/test-import.py" "$work/sxi-import"
