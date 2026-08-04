#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

if [ "$#" -ne 1 ]; then
	echo "usage: $0 output-binary" >&2
	exit 2
fi
if [ "$(uname -s)" != Linux ]; then
	echo "SXI test-root importer requires Linux" >&2
	exit 1
fi

root=$(CDPATH= cd -- "$(dirname "$0")/../../.." && pwd)
output=$1
output_parent=$(dirname "$output")
cc=${SIX_HOST_CC:-cc}
testing=${SIX_SXI_TESTING:-0}
testing_define=
source=$root/tools/six/sxi/sxi-v1.c
importer=$root/tools/six/sxi/sxi-import.c
staging=

for input in "$source" "$importer" "$root/tools/six/sxi/sxi-v1.h"; do
	if [ ! -f "$input" ]; then
		echo "missing SXI importer input: $input" >&2
		exit 1
	fi
done
if [ ! -d "$output_parent" ]; then
	echo "SXI importer output parent does not exist: $output_parent" >&2
	exit 1
fi
if [ -e "$output" ]; then
	echo "SXI importer output already exists: $output" >&2
	exit 1
fi
command -v "$cc" >/dev/null 2>&1 || {
	echo "missing C compiler: $cc" >&2
	exit 1
}
case "$testing" in
0)
	;;
1)
	testing_define=-DSIX_SXI_TESTING=1
	;;
*)
	echo "SIX_SXI_TESTING must be 0 or 1" >&2
	exit 2
	;;
esac

staging=$(mktemp "$output_parent/.sxi-import.XXXXXX")
cleanup()
{
	if [ -n "$staging" ] && [ -e "$staging" ]; then
		rm -f "$staging"
	fi
}
trap cleanup EXIT HUP INT TERM

if [ "${SIX_SXI_SANITIZE:-0}" = 1 ]; then
	"$cc" -std=c11 -O1 -g -Wall -Wextra -Werror -Wpedantic \
	    -fno-omit-frame-pointer -fsanitize=address,undefined \
	    ${testing_define:+"$testing_define"} \
	    "$source" "$importer" -lcrypto -o "$staging"
else
	"$cc" -std=c11 -O2 -g -Wall -Wextra -Werror -Wpedantic \
	    ${testing_define:+"$testing_define"} \
	    "$source" "$importer" -lcrypto -o "$staging"
fi
chmod 0555 "$staging"
mv "$staging" "$output"
staging=
printf 'SXI importer built: %s\n' "$output"
