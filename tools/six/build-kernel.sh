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
reuse_kernel_toolchain=${SIX_REUSE_KERNEL_TOOLCHAIN:-0}
kernconf=${SIX_KERNCONF:-SIX}
root_anchor_json=${SIX_ROOT_ANCHOR_JSON:-}
root_payload=${SIX_ROOT_PAYLOAD:-}
obsolete_root_anchor_c=${SIX_ROOT_ANCHOR_C:-}
case "$kernconf" in
	''|.|..|*[!A-Za-z0-9._-]*)
		echo "invalid kernel configuration: $kernconf" >&2
		exit 2
		;;
esac
if [ ! -f "$root/sys/$target/conf/$kernconf" ]; then
	echo "missing kernel configuration: sys/$target/conf/$kernconf" >&2
	exit 1
fi
case "$incremental" in
	0|1)
		;;
	*)
		echo "SIX_INCREMENTAL must be 0 or 1" >&2
		exit 2
		;;
esac
for setting in "$stage" "$allow_dirty" "$reuse_kernel_toolchain"; do
	case "$setting" in
		0|1)
			;;
		*)
			echo "SIX_STAGE, SIX_ALLOW_DIRTY, and SIX_REUSE_KERNEL_TOOLCHAIN must be 0 or 1" >&2
			exit 2
			;;
	esac
done
if [ "$reuse_kernel_toolchain" -eq 1 ] && [ "$incremental" -ne 1 ]; then
	echo "SIX_REUSE_KERNEL_TOOLCHAIN requires SIX_INCREMENTAL=1" >&2
	exit 2
fi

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
refresh_stage=0
if [ -L "$stage_dir" ]; then
	echo "stage directory must not be a symbolic link: $stage_dir" >&2
	exit 1
fi
if [ "$stage" -eq 1 ] && [ -d "$stage_dir" ] &&
    find "$stage_dir" -mindepth 1 -maxdepth 1 -print -quit | grep -q .; then
	if [ "$incremental" -eq 0 ]; then
		echo "stage directory is not empty: $stage_dir" >&2
		exit 1
	fi
	refresh_stage=1
fi

root_anchor_enabled=0
staged_root_anchor_json=none
root_anchor_sha256=none
root_anchor_json_sha256=none
root_payload_sha256=none
root_anchor_sequence=none
kernel_conf_cflags=
anchor_input_count=0
for anchor_input in "$root_anchor_json" "$root_payload"; do
	if [ -n "$anchor_input" ]; then
		anchor_input_count=$((anchor_input_count + 1))
	fi
done
if [ -n "$obsolete_root_anchor_c" ]; then
	echo "SIX_ROOT_ANCHOR_C is obsolete; the build generates it from verified JSON" >&2
	exit 2
fi
if [ "$anchor_input_count" -ne 0 ] && [ "$anchor_input_count" -ne 2 ]; then
	echo "SIX_ROOT_ANCHOR_JSON and SIX_ROOT_PAYLOAD must be supplied together" >&2
	exit 2
fi
if [ "$anchor_input_count" -eq 2 ]; then
	if [ "$kernconf" != SIX ]; then
		echo "a production root anchor requires KERNCONF=SIX" >&2
		exit 2
	fi
	for anchor_input in "$root_anchor_json" "$root_payload"; do
		case "$anchor_input" in
			*[![:graph:]]*)
				echo "root trust input paths must not contain whitespace" >&2
				exit 2
				;;
		esac
		if [ ! -f "$anchor_input" ] || [ -L "$anchor_input" ]; then
			echo "root trust inputs must be regular non-symlink files" >&2
			exit 1
		fi
	done
	root_anchor_json=$(realpath "$root_anchor_json")
	root_payload=$(realpath "$root_payload")
	input_dir=$obj_dir/inputs
	staged_root_anchor=$input_dir/six_root_anchor_generated.h
	staged_root_anchor_json=$input_dir/six_root_anchor.json
	mkdir -p "$input_dir"
	if [ ! -f "$staged_root_anchor_json" ] ||
	    ! cmp -s "$root_anchor_json" "$staged_root_anchor_json"; then
		staged_root_anchor_json_tmp=$input_dir/.six_root_anchor.json.$$
		cp "$root_anchor_json" "$staged_root_anchor_json_tmp"
		chmod 0444 "$staged_root_anchor_json_tmp"
		mv -f "$staged_root_anchor_json_tmp" "$staged_root_anchor_json"
	fi
	staged_root_anchor_tmp=$input_dir/.six_root_anchor_generated.h.$$
	python3 "$root/tools/six/atom-loops/verify-root-anchor.py" \
	    --anchor "$staged_root_anchor_json" \
	    --emit-anchor-c "$staged_root_anchor_tmp" \
	    "$root_payload" build-input >/dev/null
	chmod 0444 "$staged_root_anchor_tmp"
	mv -f "$staged_root_anchor_tmp" "$staged_root_anchor"
	root_anchor_enabled=1
	root_anchor_sha256=$(sha256sum "$staged_root_anchor" | awk '{ print $1 }')
	root_anchor_json_sha256=$(sha256sum "$staged_root_anchor_json" |
	    awk '{ print $1 }')
	root_payload_sha256=$(sha256sum "$root_payload" | awk '{ print $1 }')
	root_anchor_sequence=$(python3 - "$staged_root_anchor_json" <<'PY'
import json
import sys

with open(sys.argv[1], encoding="ascii") as stream:
    value = json.load(stream)["sequence"]
if (isinstance(value, bool) or not isinstance(value, int) or value <= 0 or
        value > (1 << 64) - 1):
    raise SystemExit("production root anchor sequence is outside the positive uint64 range")
print(value)
PY
)
	root_anchor_identity=$(stat -Lc '%d:%i:%s:%Y' "$staged_root_anchor")
	root_anchor_json_identity=$(stat -Lc '%d:%i:%s:%Y' \
	    "$staged_root_anchor_json")
	root_payload_identity=$(stat -Lc '%d:%i:%s:%Y' "$root_payload")
	kernel_conf_cflags="-DSIX_PRODUCTION_ROOT_ANCHOR -I$input_dir"
fi

free_floor_gib=${SIX_FREE_FLOOR_GIB:-20}
case "$free_floor_gib" in
	''|*[!0-9]*)
		echo "invalid free-space floor: $free_floor_gib" >&2
		exit 2
		;;
esac
minimum_kb=$((free_floor_gib * 1024 * 1024))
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
		echo "insufficient space to preserve the ${free_floor_gib} GiB SIX reserve" >&2
		exit 1
	fi
}

require_free_floor()
{
	available_kb=$(df -Pk "$obj_dir" | awk 'NR == 2 { print $4 }')
	if [ "$available_kb" -lt "$minimum_kb" ]; then
		echo "the SIX build crossed the ${free_floor_gib} GiB free-space floor" >&2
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
XCC=${XCC:-$CC}
XCXX=${XCXX:-$CXX}
XCPP=${XCPP:-$CPP}
XLD=${SIX_HOST_LD:-$host_llvm_bindir/ld.lld}
XAR=${SIX_HOST_AR:-$host_llvm_bindir/llvm-ar}
XRANLIB=${SIX_HOST_RANLIB:-$host_llvm_bindir/llvm-ranlib}
for host_tool in "$CC" "$CXX" "$CPP" "$XCC" "$XCXX" "$XCPP" "$XLD" \
    "$XAR" "$XRANLIB"; do
	if [ ! -x "$host_tool" ]; then
		echo "host build tool is not executable: $host_tool" >&2
		exit 1
	fi
done

compiler_major=$(LC_ALL=C "$XCC" --version |
	sed -n '1s/.*version \([0-9][0-9]*\)\..*/\1/p')
linker_major=$(LC_ALL=C "$XLD" --version |
	sed -n '1s/.*LLD \([0-9][0-9]*\)\..*/\1/p')
if [ -z "$compiler_major" ] || [ "$compiler_major" != "$linker_major" ]; then
	echo "cross Clang and LLD major versions do not match" >&2
	exit 1
fi

manifest=$obj_dir/six-kernel-build.manifest
parent_manifest_sha256=none
parent_source_commit=none
parent_candidate=
if [ "$incremental" -eq 1 ]; then
	if [ -f "$manifest" ]; then
		parent_candidate=$manifest
	elif [ -f "$manifest.tmp" ]; then
		parent_candidate=$manifest.tmp
	fi
fi
if [ -n "$parent_candidate" ]; then
	parent_manifest_sha256=$(sha256sum "$parent_candidate" | awk '{ print $1 }')
	parent_source_commit=$(sed -n 's/^source_commit=//p' "$parent_candidate")
	test -n "$parent_source_commit" || {
		echo "missing source_commit in incremental parent manifest" >&2
		exit 1
	}
	parent_dir=$obj_dir/manifests
	parent_copy=$parent_dir/$parent_manifest_sha256.manifest
	mkdir -p "$parent_dir"
	if [ -f "$parent_copy" ]; then
		if [ "$(sha256sum "$parent_copy" | awk '{ print $1 }')" != \
		    "$parent_manifest_sha256" ]; then
			echo "incremental parent manifest archive is corrupt" >&2
			exit 1
		fi
	else
		cp "$parent_candidate" "$parent_copy"
		chmod 0444 "$parent_copy"
	fi
elif [ "$incremental" -eq 1 ] &&
    find "$obj_dir" -mindepth 1 -maxdepth 1 ! -name stage -print -quit |
    grep -q .; then
	echo "incremental object tree has no build manifest: $obj_dir" >&2
	exit 1
fi
{
	printf 'source_commit=%s\n' "$source_commit"
	printf 'source_tree=%s\n' "$source_tree"
	printf 'source_epoch=%s\n' "$source_epoch"
	printf 'source_dirty=%s\n' "$source_dirty"
	printf 'machine=%s\n' "$machine"
	printf 'target=%s\n' "$target"
	printf 'target_arch=%s\n' "$target_arch"
	printf 'kernconf=%s\n' "$kernconf"
	printf 'root_anchor_enabled=%s\n' "$root_anchor_enabled"
	printf 'root_anchor_sha256=%s\n' "$root_anchor_sha256"
	printf 'root_anchor_json_sha256=%s\n' "$root_anchor_json_sha256"
	printf 'root_payload_sha256=%s\n' "$root_payload_sha256"
	printf 'root_anchor_sequence=%s\n' "$root_anchor_sequence"
	printf 'jobs=%s\n' "$jobs"
	printf 'stage=%s\n' "$stage"
	printf 'incremental=%s\n' "$incremental"
	printf 'reuse_kernel_toolchain=%s\n' "$reuse_kernel_toolchain"
	printf 'incremental_parent_manifest_sha256=%s\n' \
	    "$parent_manifest_sha256"
	printf 'incremental_parent_source_commit=%s\n' \
	    "$parent_source_commit"
	if [ "$parent_candidate" = "$manifest.tmp" ]; then
		printf '%s\n' 'incremental_parent_incomplete=1'
	else
		printf '%s\n' 'incremental_parent_incomplete=0'
	fi
	printf 'stage_refreshed=%s\n' "$refresh_stage"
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
	printf 'cross_cc_sha256=%s\n' \
	    "$(sha256sum "$(readlink -f "$XCC")" | awk '{ print $1 }')"
	printf 'ld=%s\n' "$(LC_ALL=C "$XLD" --version | sed -n '1p')"
	printf 'ld_sha256=%s\n' \
	    "$(sha256sum "$(readlink -f "$XLD")" | awk '{ print $1 }')"
} > "$manifest.tmp"

# A failed incremental build must not leave an old manifest beside mutated
# objects. Its archived parent remains available for provenance inspection.
rm -f "$manifest"

export MAKEOBJDIRPREFIX="$obj_dir"
export SOURCE_DATE_EPOCH="$source_epoch"
export USER HOSTNAME CC CXX CPP XCC XCXX XCPP XLD XAR XRANLIB

run_kernel_make()
{
	if [ "$root_anchor_enabled" -eq 1 ]; then
		"$root/tools/build/make.py" --bootstrap-toolchain --no-clean \
		    -j"$jobs" "$@" TARGET="$target" TARGET_ARCH="$target_arch" \
		    KERNCONF="$kernconf" CONF_CFLAGS="$kernel_conf_cflags" \
		    -DWITH_REPRODUCIBLE_BUILD
	else
		"$root/tools/build/make.py" --bootstrap-toolchain --no-clean \
		    -j"$jobs" "$@" TARGET="$target" TARGET_ARCH="$target_arch" \
		    KERNCONF="$kernconf" -DWITH_REPRODUCIBLE_BUILD
	fi
}

if [ "$reuse_kernel_toolchain" -eq 1 ]; then
	for tool in "$obj_dir/bmake-install/bin/bmake" "$XLD"; do
		if [ ! -x "$tool" ]; then
			echo "missing reusable kernel toolchain input: $tool" >&2
			exit 1
		fi
	done
else
	run_kernel_make kernel-toolchain
fi

require_build_capacity

run_kernel_make buildkernel

source_path=${root#/}
kernel_obj=$obj_dir/$source_path/$target.$target_arch/sys/$kernconf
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
python3 "$root/tools/six/verify-kernel-anchor.py" "$kernel_obj/kernel" \
    "${staged_root_anchor_json:-none}"
module_count=$(find "$kernel_obj/modules" -type f -name '*.ko' | \
	wc -l | tr -d ' ')
if [ "$module_count" -eq 0 ]; then
	echo "the SIX kernel build produced no modules" >&2
	exit 1
fi

if [ "$stage" -eq 1 ]; then
	if [ "$refresh_stage" -eq 1 ]; then
		find "$stage_dir" -mindepth 1 -delete
	fi
	mkdir -p "$stage_dir"
	run_kernel_make installkernel DESTDIR="$stage_dir" \
	    KODIR="/boot/$kernconf" -DNO_ROOT
	stage_kernel=$stage_dir/boot/$kernconf/kernel
	if [ ! -f "$stage_kernel" ]; then
		echo "missing staged SIX kernel: $stage_kernel" >&2
		exit 1
	fi
	python3 "$root/tools/six/verify-kernel-anchor.py" "$stage_kernel" \
	    "$staged_root_anchor_json"
	stage_module_count=$(find "$stage_dir/boot/$kernconf" -type f \
	    -name '*.ko' | wc -l | tr -d ' ')
	if [ "$stage_module_count" -ne "$module_count" ]; then
		echo "staged SIX module inventory is incomplete" >&2
		exit 1
	fi
	stage_files=$obj_dir/six-kernel-stage.sha256
	(
		cd "$stage_dir/boot/$kernconf"
		find . -type f -printf '%P\n' | LC_ALL=C sort |
		while IFS= read -r relative; do
			sha256sum "$relative"
		done
	) > "$stage_files"
	stage_links=$obj_dir/six-kernel-stage.links
	(
		cd "$stage_dir/boot/$kernconf"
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
if [ "$root_anchor_enabled" -eq 1 ]; then
	if [ "$(stat -Lc '%d:%i:%s:%Y' "$staged_root_anchor")" != \
	    "$root_anchor_identity" ] ||
	    [ "$(sha256sum "$staged_root_anchor" | awk '{ print $1 }')" != \
	    "$root_anchor_sha256" ]; then
		echo "the generated SIX root anchor changed during the kernel build" >&2
		exit 1
	fi
	if [ "$(stat -Lc '%d:%i:%s:%Y' "$staged_root_anchor_json")" != \
	    "$root_anchor_json_identity" ] ||
	    [ "$(sha256sum "$staged_root_anchor_json" | awk '{ print $1 }')" != \
	    "$root_anchor_json_sha256" ]; then
		echo "the SIX root anchor JSON changed during the kernel build" >&2
		exit 1
	fi
	if [ "$(stat -Lc '%d:%i:%s:%Y' "$root_payload")" != \
	    "$root_payload_identity" ] ||
	    [ "$(sha256sum "$root_payload" | awk '{ print $1 }')" != \
	    "$root_payload_sha256" ]; then
		echo "the SIX root payload changed during the kernel build" >&2
		exit 1
	fi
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
