#!/bin/sh
# SPDX-License-Identifier: MPL-2.0

set -eu

root=$(CDPATH= cd -- "$(dirname -- "$0")/../../.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/six-ush-mts-s1.XXXXXX")
trap 'rm -rf -- "$work"' EXIT HUP INT TERM
cc=${SIX_HOST_CC:-/usr/bin/clang}
readelf=${SIX_READELF:-/usr/bin/readelf}
source=$root/tools/six/ush-mts-s1/process-control-model.c

for input in "$cc" "$readelf" "$source"; do
	if [ ! -e "$input" ]; then
		echo "missing S1 test input: $input" >&2
		exit 1
	fi
done

python3 -B "$root/tools/six/ush-mts-s1/check-source.py" "$root"
python3 -B "$root/tools/six/ush-mts-s1/test-check-source.py" "$root"

"$cc" -DSIX_S1_TEST_MAIN -O2 -g0 -fno-ident -Wall -Wextra -Werror \
	-fsanitize=address,undefined "$source" -o "$work/process-control-model"
ASAN_OPTIONS=detect_leaks=1:halt_on_error=1 \
	UBSAN_OPTIONS=halt_on_error=1:print_stacktrace=1 \
	"$work/process-control-model"

build_object()
{
	arch=$1
	target=$2
	run=$3
	output=$work/process-control-$arch-$run.o
	"$cc" --target="$target" -O2 -g0 -ffreestanding -fno-ident \
		-fno-asynchronous-unwind-tables -fno-stack-protector \
		-ffile-prefix-map="$root"=/usr/src -Wall -Wextra -Werror \
		-c "$source" -o "$output"
}

for entry in \
	"amd64 x86_64-unknown-freebsd15.1 Advanced Micro Devices X86-64" \
	"arm64 aarch64-unknown-freebsd15.1 AArch64"
do
	set -- $entry
	arch=$1
	target=$2
	shift 2
	machine=$*
	build_object "$arch" "$target" first
	build_object "$arch" "$target" second
	cmp "$work/process-control-$arch-first.o" \
		"$work/process-control-$arch-second.o"
	"$readelf" -h "$work/process-control-$arch-first.o" |
		grep -F "Machine:" | grep -Fq "$machine"
	digest=$(sha256sum "$work/process-control-$arch-first.o" |
		awk '{ print $1 }')
	printf 'SIX_S1_PROCESS_OBJECT_OK arch=%s reproducible=1 sha256=%s\n' \
		"$arch" "$digest"
done
