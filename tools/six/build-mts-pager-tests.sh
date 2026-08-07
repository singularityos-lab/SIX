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
pager=${SIX_MTS_PAGER_SOURCE:-$root/sys/vm/six_mts_pager.c}
tier=${SIX_MTS_TIER_SOURCE:-$root/sys/vm/six_mts_tier.c}
migrate=${SIX_MTS_MIGRATE_SOURCE:-$root/sys/vm/six_mts_migrate.c}
staging=

for input in "$harness/six-mts-pager-harness.c" \
    "$harness/six-mts-pager-harness.h" "$harness/six-mts-pager-test.c" \
    "$pager" "$tier" "$migrate" "$root/sys/vm/six_mts_pager.h" \
    "$root/sys/security/mac_six/six_domain.h"; do
	if [ ! -f "$input" ]; then
		echo "missing MTS pager test input: $input" >&2
		exit 1
	fi
done
if [ ! -d "$output_parent" ]; then
	echo "MTS pager test output parent does not exist: $output_parent" >&2
	exit 1
fi
if [ -e "$output" ]; then
	echo "MTS pager test output already exists: $output" >&2
	exit 1
fi
command -v "$cc" >/dev/null 2>&1 || {
	echo "missing C compiler: $cc" >&2
	exit 1
}

staging=$(mktemp "$output_parent/.six-mts-pager-test.XXXXXX")
include=$(mktemp -d "$output_parent/.six-mts-pager-include.XXXXXX")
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

# Expose only vm/ and security/, so the host libc keeps its own <sys/*.h>.
ln -s "$root/sys/vm" "$include/vm"
ln -s "$root/sys/security" "$include/security"

sanitize=
if [ "${SIX_MTS_SANITIZE:-0}" = 1 ]; then
	sanitize='-fsanitize=address,undefined -fno-omit-frame-pointer'
elif [ "${SIX_MTS_SANITIZE:-0}" = 2 ]; then
	sanitize='-fsanitize=thread -fno-omit-frame-pointer'
fi

# shellcheck disable=SC2086
"$cc" -std=gnu11 -O1 -g -Wall -Wextra -Werror -Wno-unused-parameter \
    -D_GNU_SOURCE -DSIX_MTS_HOST_HARNESS=1 -I"$harness" -I"$include" $sanitize \
    "$pager" "$tier" "$migrate" \
    "$harness/six-mts-pager-harness.c" "$harness/six-mts-pager-test.c" \
    -lpthread -o "$staging"
chmod 0555 "$staging"
mv "$staging" "$output"
staging=
printf 'MTS pager tests built: %s\n' "$output"
