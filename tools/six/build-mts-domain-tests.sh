#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

if [ "$#" -ne 1 ]; then
	echo "usage: $0 output-binary" >&2
	exit 2
fi

root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
output=$1
output_parent=$(dirname "$output")
cc=${SIX_HOST_CC:-cc}
harness=$root/tools/six/mts
source=${SIX_MTS_DOMAIN_SOURCE:-$root/sys/security/mac_six/six_domain.c}
staging=

for input in "$harness/six-domain-harness.c" "$harness/six-domain-harness.h" \
    "$harness/six-domain-test.c" "$source" \
    "$root/sys/security/mac_six/six_domain.h"; do
	if [ ! -f "$input" ]; then
		echo "missing MTS domain test input: $input" >&2
		exit 1
	fi
done
if [ ! -d "$output_parent" ]; then
	echo "MTS domain test output parent does not exist: $output_parent" >&2
	exit 1
fi
if [ -e "$output" ]; then
	echo "MTS domain test output already exists: $output" >&2
	exit 1
fi
command -v "$cc" >/dev/null 2>&1 || {
	echo "missing C compiler: $cc" >&2
	exit 1
}

staging=$(mktemp "$output_parent/.six-domain-test.XXXXXX")
include=$(mktemp -d "$output_parent/.six-domain-include.XXXXXX")
cleanup()
{
	if [ -n "$staging" ] && [ -e "$staging" ]; then
		rm -f "$staging"
	fi
	if [ -n "$include" ] && [ -d "$include" ]; then
		rm -rf "$include"
	fi
}
trap cleanup EXIT HUP INT TERM

# Expose only security/, so that the host libc keeps its own <sys/*.h>.
ln -s "$root/sys/security" "$include/security"

sanitize=
if [ "${SIX_MTS_SANITIZE:-0}" = 1 ]; then
	sanitize='-fsanitize=address,undefined -fno-omit-frame-pointer'
elif [ "${SIX_MTS_SANITIZE:-0}" = 2 ]; then
	sanitize='-fsanitize=thread -fno-omit-frame-pointer'
fi

# shellcheck disable=SC2086
"$cc" -std=gnu11 -O1 -g -Wall -Wextra -Werror -D_GNU_SOURCE \
    -DSIX_DOMAIN_HOST_HARNESS=1 -I"$harness" -I"$include" $sanitize \
    "$source" \
    "$harness/six-domain-harness.c" "$harness/six-domain-test.c" \
    -lpthread -o "$staging"
chmod 0555 "$staging"
mv "$staging" "$output"
staging=
printf 'MTS domain tests built: %s\n' "$output"
