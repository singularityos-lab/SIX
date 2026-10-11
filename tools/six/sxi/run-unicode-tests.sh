#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

if [ "$#" -ne 1 ]; then
	echo "usage: $0 NormalizationTest-16.0.0.txt" >&2
	exit 2
fi
input=$1
root=$(CDPATH= cd -- "$(dirname "$0")/../../.." && pwd)
work=$(mktemp -d "${TMPDIR:?set TMPDIR to a disk-backed session directory}/six-sxi-unicode.XXXXXX")
cleanup()
{
	rm -r "$work"
}
trap cleanup EXIT HUP INT TERM
python3 -B "$root/tools/six/sxi/build-unicode-tables.py" > "$work/tables.h"
cmp "$work/tables.h" "$root/tools/six/sxi/sxi-unicode16.h"
cc=${SIX_HOST_CC:-cc}
for mode in plain sanitized; do
	set -- -O2
	if [ "$mode" = sanitized ]; then
		set -- -O1 -g -fno-omit-frame-pointer -fsanitize=address,undefined
	fi
	"$cc" -std=c11 -Wall -Wextra -Werror -Wpedantic "$@" \
	    "$root/tools/six/sxi/test-unicode.c" -lcrypto -o "$work/unicode"
	for repeat in 1 2 3; do
		printf 'SXI Unicode mode=%s repeat=%s\n' "$mode" "$repeat"
		python3 -B "$root/tools/six/sxi/test-unicode.py" "$work/unicode" "$input"
	done
done
