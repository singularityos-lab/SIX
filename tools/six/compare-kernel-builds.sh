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
left_root=$obj_base/$machine/$left_run
right_root=$obj_base/$machine/$right_run
left_manifest=$left_root/six-kernel-build.manifest
right_manifest=$right_root/six-kernel-build.manifest

manifest_value()
{
	manifest_file=$1
	manifest_key=$2
	manifest_count=$(awk -F= -v key="$manifest_key" \
	    '$1 == key { count++ } END { print count + 0 }' "$manifest_file")
	if [ "$manifest_count" -ne 1 ]; then
		echo "expected one $manifest_key in $manifest_file" >&2
		exit 1
	fi
	sed -n "s/^${manifest_key}=//p" "$manifest_file"
}

for manifest in "$left_manifest" "$right_manifest"; do
	if [ ! -f "$manifest" ]; then
		echo "missing kernel build manifest: $manifest" >&2
		exit 1
	fi
	test "$(manifest_value "$manifest" machine)" = "$machine"
	test "$(manifest_value "$manifest" target)" = "$target"
	test "$(manifest_value "$manifest" target_arch)" = "$target_arch"
	test "$(manifest_value "$manifest" source_dirty)" = 0
	test "$(manifest_value "$manifest" incremental)" = 0
done

for field in source_commit source_tree source_epoch kernconf \
    root_anchor_enabled root_anchor_sha256 root_anchor_json_sha256 \
    root_payload_sha256 cc_sha256 cxx_sha256 cpp_sha256 ar_sha256 \
    ranlib_sha256; do
	left_value=$(manifest_value "$left_manifest" "$field")
	right_value=$(manifest_value "$right_manifest" "$field")
	if [ "$left_value" != "$right_value" ]; then
		echo "kernel manifest mismatch: $field" >&2
		exit 1
	fi
done

kernconf=$(manifest_value "$left_manifest" kernconf)
case "$kernconf" in
	''|.|..|*[!A-Za-z0-9._-]*)
		echo "invalid kernel configuration in build manifest" >&2
		exit 1
		;;
esac
left=$left_root/$source_path/$target.$target_arch/sys/$kernconf
right=$right_root/$source_path/$target.$target_arch/sys/$kernconf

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

for pair in "$left_manifest:$left" "$right_manifest:$right"; do
	manifest=${pair%%:*}
	build=${pair#*:}
	for field_artifact in kernel_sha256:kernel \
	    kernel_full_sha256:kernel.full kernel_debug_sha256:kernel.debug; do
		field=${field_artifact%%:*}
		artifact=${field_artifact#*:}
		recorded=$(manifest_value "$manifest" "$field")
		actual=$(sha256sum "$build/$artifact" | awk '{ print $1 }')
		if [ "$recorded" != "$actual" ]; then
			echo "kernel manifest hash mismatch: $build/$artifact" >&2
			exit 1
		fi
	done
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
test "$(manifest_value "$left_manifest" module_count)" = "$module_count"
test "$(manifest_value "$right_manifest" module_count)" = "$module_count"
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
printf 'source_commit\t%s\n' \
    "$(manifest_value "$left_manifest" source_commit)"
printf 'kernconf\t%s\n' "$kernconf"
