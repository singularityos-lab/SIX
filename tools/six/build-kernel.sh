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
incremental=${SIX_INCREMENTAL:-0}
stage=${SIX_STAGE:-0}
allow_dirty=${SIX_ALLOW_DIRTY:-0}
case "$incremental" in
	0|1)
		;;
	*)
		echo "SIX_INCREMENTAL must be 0 or 1" >&2
		exit 2
		;;
esac
for setting in "$stage" "$allow_dirty"; do
	case "$setting" in
		0|1)
			;;
		*)
			echo "SIX_STAGE and SIX_ALLOW_DIRTY must be 0 or 1" >&2
			exit 2
			;;
	esac
done

source_dirty=0
if [ -n "$(git -C "$root" status --porcelain --untracked-files=normal)" ]; then
	source_dirty=1
	if [ "$allow_dirty" -eq 0 ]; then
		echo "the SIX source tree is not clean" >&2
		echo "commit the source or set SIX_ALLOW_DIRTY=1 for a diagnostic run" >&2
		exit 1
	fi
fi

mkdir -p "$obj_dir"
if [ "$incremental" -eq 0 ] &&
    find "$obj_dir" -mindepth 1 -maxdepth 1 -print -quit | grep -q .; then
	echo "object directory is not empty: $obj_dir" >&2
	echo "use a new run ID or set SIX_INCREMENTAL=1 to resume" >&2
	exit 1
fi
stage_dir=$obj_dir/stage
if [ "$stage" -eq 1 ] && [ -d "$stage_dir" ] &&
    find "$stage_dir" -mindepth 1 -maxdepth 1 -print -quit | grep -q .; then
	echo "stage directory is not empty: $stage_dir" >&2
	exit 1
fi

minimum_kb=$((20 * 1024 * 1024))
build_budget_gib=${SIX_BUILD_BUDGET_GIB:-8}
case "$build_budget_gib" in
	''|*[!0-9]*)
		echo "invalid build budget: $build_budget_gib" >&2
		exit 2
		;;
esac
if [ "$build_budget_gib" -lt 8 ]; then
	echo "the SIX build budget must be at least 8 GiB" >&2
	exit 2
fi
build_budget_kb=$((build_budget_gib * 1024 * 1024))

require_build_capacity()
{
	available_kb=$(df -Pk "$obj_dir" | awk 'NR == 2 { print $4 }')
	used_kb=$(du -sk "$obj_dir" | awk '{ print $1 }')
	if [ "$used_kb" -gt "$build_budget_kb" ]; then
		echo "object directory exceeds the ${build_budget_gib} GiB build budget" >&2
		exit 1
	fi
	required_kb=$((minimum_kb + build_budget_kb - used_kb))
	if [ "$available_kb" -lt "$required_kb" ]; then
		echo "insufficient space to preserve the 20 GiB SIX reserve" >&2
		exit 1
	fi
}

require_free_floor()
{
	available_kb=$(df -Pk "$obj_dir" | awk 'NR == 2 { print $4 }')
	if [ "$available_kb" -lt "$minimum_kb" ]; then
		echo "the SIX build crossed the 20 GiB free-space floor" >&2
		exit 1
	fi
}

require_build_capacity

source_epoch=$(git -C "$root" show -s --format=%ct HEAD)
source_commit=$(git -C "$root" rev-parse HEAD)
source_tree=$(git -C "$root" rev-parse HEAD^{tree})
USER=six
HOSTNAME=six-builder
jobs=${SIX_JOBS:-$(getconf _NPROCESSORS_ONLN 2>/dev/null || printf '4\n')}
case "$jobs" in
	''|*[!0-9]*|0)
		echo "invalid job count: $jobs" >&2
		exit 2
		;;
esac

host_bindir=${SIX_HOST_BINDIR:-/usr/bin}
CC=${SIX_HOST_CC:-$host_bindir/clang}
CXX=${SIX_HOST_CXX:-$host_bindir/clang++}
CPP=${SIX_HOST_CPP:-$host_bindir/clang-cpp}
host_llvm_bindir=${SIX_HOST_LLVM_BINDIR:-$(dirname "$(readlink -f "$CC")")}
XAR=${SIX_HOST_AR:-$host_llvm_bindir/llvm-ar}
XRANLIB=${SIX_HOST_RANLIB:-$host_llvm_bindir/llvm-ranlib}
for host_tool in "$CC" "$CXX" "$CPP" "$XAR" "$XRANLIB"; do
	if [ ! -x "$host_tool" ]; then
		echo "host build tool is not executable: $host_tool" >&2
		exit 1
	fi
done

manifest=$obj_dir/six-kernel-build.manifest
{
	printf 'source_commit=%s\n' "$source_commit"
	printf 'source_tree=%s\n' "$source_tree"
	printf 'source_epoch=%s\n' "$source_epoch"
	printf 'source_dirty=%s\n' "$source_dirty"
	printf 'machine=%s\n' "$machine"
	printf 'target=%s\n' "$target"
	printf 'target_arch=%s\n' "$target_arch"
	printf 'jobs=%s\n' "$jobs"
	printf 'stage=%s\n' "$stage"
	printf 'incremental=%s\n' "$incremental"
	printf 'build_budget_gib=%s\n' "$build_budget_gib"
	printf 'cc=%s\n' "$(LC_ALL=C "$CC" --version | sed -n '1p')"
	printf 'cc_sha256=%s\n' \
	    "$(sha256sum "$(readlink -f "$CC")" | awk '{ print $1 }')"
	printf 'cxx_sha256=%s\n' \
	    "$(sha256sum "$(readlink -f "$CXX")" | awk '{ print $1 }')"
	printf 'cpp_sha256=%s\n' \
	    "$(sha256sum "$(readlink -f "$CPP")" | awk '{ print $1 }')"
	printf 'ar=%s\n' "$(LC_ALL=C "$XAR" --version | sed -n '1p')"
	printf 'ar_sha256=%s\n' \
	    "$(sha256sum "$(readlink -f "$XAR")" | awk '{ print $1 }')"
	printf 'ranlib_sha256=%s\n' \
	    "$(sha256sum "$(readlink -f "$XRANLIB")" | awk '{ print $1 }')"
} > "$manifest.tmp"

export MAKEOBJDIRPREFIX="$obj_dir"
export SOURCE_DATE_EPOCH="$source_epoch"
export USER HOSTNAME CC CXX CPP XAR XRANLIB

"$root/tools/build/make.py" --bootstrap-toolchain --no-clean \
	-j"$jobs" kernel-toolchain \
	TARGET="$target" TARGET_ARCH="$target_arch" \
	-DWITH_REPRODUCIBLE_BUILD

require_build_capacity

"$root/tools/build/make.py" --bootstrap-toolchain --no-clean \
	-j"$jobs" buildkernel TARGET="$target" TARGET_ARCH="$target_arch" \
	KERNCONF=SIX -DWITH_REPRODUCIBLE_BUILD

source_path=${root#/}
kernel_obj=$obj_dir/$source_path/$target.$target_arch/sys/SIX
for artifact in kernel kernel.full kernel.debug vers.c; do
	if [ ! -f "$kernel_obj/$artifact" ]; then
		echo "missing kernel build artifact: $kernel_obj/$artifact" >&2
		exit 1
	fi
done
if [ ! -d "$kernel_obj/modules" ]; then
	echo "missing kernel module directory: $kernel_obj/modules" >&2
	exit 1
fi
module_count=$(find "$kernel_obj/modules" -type f -name '*.ko' | \
	wc -l | tr -d ' ')
if [ "$module_count" -eq 0 ]; then
	echo "the SIX kernel build produced no modules" >&2
	exit 1
fi

if [ "$stage" -eq 1 ]; then
	mkdir -p "$stage_dir"
	"$root/tools/build/make.py" --bootstrap-toolchain --no-clean \
		-j"$jobs" installkernel TARGET="$target" \
		TARGET_ARCH="$target_arch" KERNCONF=SIX \
		DESTDIR="$stage_dir" KODIR=/boot/SIX -DNO_ROOT \
		-DWITH_REPRODUCIBLE_BUILD
	stage_kernel=$stage_dir/boot/SIX/kernel
	if [ ! -f "$stage_kernel" ]; then
		echo "missing staged SIX kernel: $stage_kernel" >&2
		exit 1
	fi
	stage_module_count=$(find "$stage_dir/boot/SIX" -type f \
	    -name '*.ko' | wc -l | tr -d ' ')
	if [ "$stage_module_count" -ne "$module_count" ]; then
		echo "staged SIX module inventory is incomplete" >&2
		exit 1
	fi
	stage_files=$obj_dir/six-kernel-stage.sha256
	(
		cd "$stage_dir/boot/SIX"
		find . -type f -printf '%P\n' | LC_ALL=C sort |
		while IFS= read -r relative; do
			sha256sum "$relative"
		done
	) > "$stage_files"
	stage_links=$obj_dir/six-kernel-stage.links
	(
		cd "$stage_dir/boot/SIX"
		find . -type l -printf '%P\t%l\n' | LC_ALL=C sort
	) > "$stage_links"
	require_build_capacity
fi

require_free_floor
final_commit=$(git -C "$root" rev-parse HEAD)
final_tree=$(git -C "$root" rev-parse HEAD^{tree})
final_status=$(git -C "$root" status --porcelain --untracked-files=normal)
if [ "$final_commit" != "$source_commit" ] ||
    [ "$final_tree" != "$source_tree" ] ||
    { [ "$source_dirty" -eq 0 ] && [ -n "$final_status" ]; }; then
	echo "the SIX source tree changed during the kernel build" >&2
	exit 1
fi
{
	printf 'kernel_sha256=%s\n' \
	    "$(sha256sum "$kernel_obj/kernel" | awk '{ print $1 }')"
	printf 'kernel_full_sha256=%s\n' \
	    "$(sha256sum "$kernel_obj/kernel.full" | awk '{ print $1 }')"
	printf 'kernel_debug_sha256=%s\n' \
	    "$(sha256sum "$kernel_obj/kernel.debug" | awk '{ print $1 }')"
	printf 'module_count=%s\n' "$module_count"
	if [ "$stage" -eq 1 ]; then
		printf 'stage_kernel_sha256=%s\n' \
		    "$(sha256sum "$stage_kernel" | awk '{ print $1 }')"
		printf 'stage_module_count=%s\n' "$stage_module_count"
		printf 'stage_files_sha256=%s\n' \
		    "$(sha256sum "$stage_files" | awk '{ print $1 }')"
		printf 'stage_links_sha256=%s\n' \
		    "$(sha256sum "$stage_links" | awk '{ print $1 }')"
	fi
} >> "$manifest.tmp"
mv "$manifest.tmp" "$manifest"
