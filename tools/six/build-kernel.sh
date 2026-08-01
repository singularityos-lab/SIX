#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
machine=${1:-amd64}
run_id=${2:-run1}

case "$machine" in
	amd64)
		target=amd64
		target_arch=amd64
		;;
	arm64)
		target=arm64
		target_arch=aarch64
		;;
	*)
		echo "usage: $0 [amd64|arm64] [run-id]" >&2
		exit 2
		;;
esac

case "$run_id" in
	''|.|..|*[!A-Za-z0-9._-]*)
		echo "invalid run ID: $run_id" >&2
		exit 2
		;;
esac

obj_base=${SIX_OBJROOT:-$root/../six-obj}
obj_dir=$obj_base/$machine/$run_id
mkdir -p "$obj_dir"

available_kb=$(df -Pk "$obj_dir" | awk 'NR == 2 { print $4 }')
minimum_kb=$((20 * 1024 * 1024))
if [ "$available_kb" -lt "$minimum_kb" ]; then
	echo "less than 20 GiB is available for the SIX build" >&2
	exit 1
fi

source_epoch=$(git -C "$root" show -s --format=%ct HEAD)
jobs=${SIX_JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || printf '4\n')}
case "$jobs" in
	''|*[!0-9]*|0)
		echo "invalid job count: $jobs" >&2
		exit 2
		;;
esac

export MAKEOBJDIRPREFIX="$obj_dir"
export SOURCE_DATE_EPOCH="$source_epoch"

"$root/tools/build/make.py" --bootstrap-toolchain --no-clean \
	-j"$jobs" kernel-toolchain TARGET="$target" TARGET_ARCH="$target_arch" \
	-DWITH_REPRODUCIBLE_BUILD

exec "$root/tools/build/make.py" --bootstrap-toolchain --no-clean \
	-j"$jobs" buildkernel TARGET="$target" TARGET_ARCH="$target_arch" \
	KERNCONF=SIX -DWITH_REPRODUCIBLE_BUILD
