#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
machine=${1:-}
left_run=${2:-}
right_run=${3:-}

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
		echo "usage: $0 <amd64|arm64> <left-run> <right-run>" >&2
		exit 2
		;;
esac

for run_id in "$left_run" "$right_run"; do
	case "$run_id" in
	''|.|..|*[!A-Za-z0-9._-]*)
		echo "invalid run ID: $run_id" >&2
		exit 2
		;;
	esac
done

if [ "$left_run" = "$right_run" ]; then
	echo "independent run IDs are required" >&2
	exit 2
fi

obj_base=${SIX_OBJROOT:-$root/../six-obj}
source_path=${root#/}
left=$obj_base/$machine/$left_run/$source_path/$target.$target_arch/sys/SIX
right=$obj_base/$machine/$right_run/$source_path/$target.$target_arch/sys/SIX

for build in "$left" "$right"; do
	for artifact in kernel kernel.full kernel.debug vers.c; do
		if [ ! -f "$build/$artifact" ]; then
			echo "missing build artifact: $build/$artifact" >&2
			exit 1
		fi
	done
	if [ ! -d "$build/modules" ]; then
		echo "missing module directory: $build/modules" >&2
		exit 1
	fi
done

if [ "$left" -ef "$right" ]; then
	echo "build directories resolve to the same object tree" >&2
	exit 2
fi

compare_file()
{
	relative=$1
	if ! cmp -s "$left/$relative" "$right/$relative"; then
		echo "build mismatch: $relative" >&2
		sha256sum "$left/$relative" "$right/$relative" >&2
		exit 1
	fi
}

for artifact in kernel kernel.full kernel.debug vers.c; do
	compare_file "$artifact"
done

left_modules=$(cd "$left/modules" &&
	find . -type f \( -name '*.ko' -o -name '*.ko.full' -o \
	    -name '*.ko.debug' \) -printf '%P\n' | LC_ALL=C sort)
right_modules=$(cd "$right/modules" &&
	find . -type f \( -name '*.ko' -o -name '*.ko.full' -o \
	    -name '*.ko.debug' \) -printf '%P\n' | LC_ALL=C sort)

if [ -z "$left_modules" ] || [ "$left_modules" != "$right_modules" ]; then
	echo "kernel module inventories differ or are empty" >&2
	exit 1
fi

printf '%s\n' "$left_modules" | while IFS= read -r module; do
	compare_file "modules/$module"
done

module_count=$(printf '%s\n' "$left_modules" |
	awk '/[.]ko$/ { count++ } END { print count + 0 }')
module_full_count=$(printf '%s\n' "$left_modules" |
	awk '/[.]ko[.]full$/ { count++ } END { print count + 0 }')
module_debug_count=$(printf '%s\n' "$left_modules" |
	awk '/[.]ko[.]debug$/ { count++ } END { print count + 0 }')
if [ "$module_count" -eq 0 ] || [ "$module_full_count" -ne "$module_count" ] ||
    [ "$module_debug_count" -ne "$module_count" ]; then
	echo "kernel module artifact inventory is incomplete" >&2
	exit 1
fi
module_digest=$(
	cd "$left/modules"
	printf '%s\n' "$left_modules" | while IFS= read -r module; do
		sha256sum "$module"
	done | sha256sum | awk '{ print $1 }'
)

sha256sum "$left/kernel" "$left/kernel.full" "$left/kernel.debug"
printf 'modules\t%s\tfull=%s\tdebug=%s\t%s\n' "$module_count" \
	"$module_full_count" "$module_debug_count" "$module_digest"
printf 'reproducible\t%s\t%s\n' "$left_run" "$right_run"
