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

obj_base=${SIX_OBJROOT:-$root/../six-obj/world}
obj_dir=${SIX_OBJDIR:-$obj_base/$machine/$run_id}
incremental=${SIX_INCREMENTAL:-0}
stage=${SIX_STAGE:-0}
allow_dirty=${SIX_ALLOW_DIRTY:-0}
veriexec=${SIX_VERIEXEC:-0}
profile=${SIX_WORLD_PROFILE:-full}
case "$profile" in
	full|kernel)
		;;
	*)
		echo "SIX_WORLD_PROFILE must be full or kernel" >&2
		exit 2
		;;
esac
case "$incremental" in
	0|1)
		;;
	*)
		echo "SIX_INCREMENTAL must be 0 or 1" >&2
		exit 2
		;;
esac
for setting in "$stage" "$allow_dirty" "$veriexec"; do
	case "$setting" in
		0|1)
			;;
		*)
			echo "SIX_STAGE, SIX_ALLOW_DIRTY, and SIX_VERIEXEC must be 0 or 1" >&2
			exit 2
			;;
	esac
done

trust_anchor=
trust_anchor_sha256=
anchor_members=
anchor_count=0
anchor_generation=
if [ "$veriexec" -eq 1 ]; then
	command -v openssl >/dev/null 2>&1 || {
		echo "missing command: openssl" >&2
		exit 1
	}
	anchor_set=${SIX_LOADER_TRUST_ANCHOR_SET:-}
	if [ -n "$anchor_set" ]; then
		# An ordered anchor set produced by tools/six/anchor-set.sh.
		# The set embeds several roots at once so a new anchor can be
		# introduced (and an old one later retired) without invalidating
		# any artifact already signed under a still-present root.
		anchor_set=$(realpath "$anchor_set")
		[ -d "$anchor_set" ] || {
			echo "SIX_LOADER_TRUST_ANCHOR_SET must be an anchor-set directory" >&2
			exit 1
		}
		"$root/tools/six/anchor-set.sh" verify "$anchor_set" >/dev/null || {
			echo "the SIX loader trust-anchor set failed verification" >&2
			exit 1
		}
		anchor_generation=$("$root/tools/six/anchor-set.sh" generation "$anchor_set")
		anchor_count=$(awk -F= '$1 == "anchor_count" { print $2 }' \
		    "$anchor_set/anchor-set.descriptor")
		idx=0
		while [ "$idx" -lt "$anchor_count" ]; do
			name=$(awk -F= -v k="anchor_${idx}_name" \
			    '$1 == k { print $2 }' "$anchor_set/anchor-set.descriptor")
			anchor_members="$anchor_members $anchor_set/$name"
			idx=$((idx + 1))
		done
	else
		# Backward-compatible single anchor.
		trust_anchor=${SIX_LOADER_TRUST_ANCHOR:-}
		if [ -z "$trust_anchor" ] || [ ! -f "$trust_anchor" ]; then
			echo "SIX_LOADER_TRUST_ANCHOR must name a PEM certificate" >&2
			exit 1
		fi
		trust_anchor=$(realpath "$trust_anchor")
		if [ "$(basename "$trust_anchor")" != ta_sig.pem ]; then
			echo "the SIX loader trust anchor must be named ta_sig.pem" >&2
			exit 1
		fi
		anchor_members=$trust_anchor
		anchor_count=1
		anchor_generation=${SIX_ANCHOR_SET_GENERATION:-1}
	fi
	case "$anchor_generation" in
		''|*[!0-9]*)
			echo "anchor-set generation must be a non-negative integer" >&2
			exit 1
			;;
	esac
	# Validate every member; the primary is always staged as ta_sig.pem.
	for member in $anchor_members; do
		[ -f "$member" ] || {
			echo "missing loader trust anchor: $member" >&2
			exit 1
		}
		openssl x509 -in "$member" -noout >/dev/null 2>&1 || {
			echo "loader trust anchor is not an X.509 certificate: $member" >&2
			exit 1
		}
		if [ "$(basename "$member")" = ta_sig.pem ]; then
			trust_anchor=$member
			trust_anchor_sha256=$(sha256sum "$member" | awk '{ print $1 }')
		fi
	done
	if [ -z "$trust_anchor" ]; then
		echo "the loader trust-anchor set has no primary ta_sig.pem" >&2
		exit 1
	fi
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

staged_members=
if [ "$veriexec" -eq 1 ]; then
	input_dir=$obj_dir/inputs
	staged_trust_anchor=$input_dir/ta_sig.pem
	mkdir -p "$input_dir"
	for member in $anchor_members; do
		staged=$input_dir/$(basename "$member")
		member_sha=$(sha256sum "$member" | awk '{ print $1 }')
		if [ -e "$staged" ]; then
			if [ "$(sha256sum "$staged" | awk '{ print $1 }')" != \
			    "$member_sha" ]; then
				echo "the staged SIX loader trust anchor does not match: $staged" >&2
				exit 1
			fi
		else
			cp "$member" "$staged"
			chmod 0444 "$staged"
		fi
		staged_members="$staged_members $staged"
	done
	staged_members=${staged_members# }
fi

free_floor_gib=${SIX_FREE_FLOOR_GIB:-20}
case "$free_floor_gib" in
	''|*[!0-9]*)
		echo "invalid free-space floor: $free_floor_gib" >&2
		exit 2
		;;
esac
minimum_kb=$((free_floor_gib * 1024 * 1024))
build_budget_gib=${SIX_BUILD_BUDGET_GIB:-16}
case "$build_budget_gib" in
	''|*[!0-9]*)
		echo "invalid build budget: $build_budget_gib" >&2
		exit 2
		;;
esac
if [ "$build_budget_gib" -lt 12 ]; then
	echo "the SIX world build budget must be at least 12 GiB" >&2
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
XLD=${SIX_HOST_LD:-$host_llvm_bindir/ld.lld}
XAR=${SIX_HOST_AR:-$host_llvm_bindir/llvm-ar}
XRANLIB=${SIX_HOST_RANLIB:-$host_llvm_bindir/llvm-ranlib}
for host_tool in "$CC" "$CXX" "$CPP" "$XLD" "$XAR" "$XRANLIB"; do
	if [ ! -x "$host_tool" ]; then
		echo "host build tool is not executable: $host_tool" >&2
		exit 1
	fi
done

compiler_major=$(LC_ALL=C "$CC" --version |
	sed -n '1s/.*version \([0-9][0-9]*\)\..*/\1/p')
linker_major=$(LC_ALL=C "$XLD" --version |
	sed -n '1s/.*LLD \([0-9][0-9]*\)\..*/\1/p')
if [ -z "$compiler_major" ] || [ -z "$linker_major" ]; then
	echo "unable to identify the host LLVM tool versions" >&2
	exit 1
fi
if [ "$compiler_major" != "$linker_major" ]; then
	echo "host Clang and LLD major versions do not match" >&2
	exit 1
fi

manifest=$obj_dir/six-world-build.manifest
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
	printf 'jobs=%s\n' "$jobs"
	printf 'world_profile=%s\n' "$profile"
	printf 'stage=%s\n' "$stage"
	printf 'incremental=%s\n' "$incremental"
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
	printf 'loader_veriexec=%s\n' "$veriexec"
	if [ "$veriexec" -eq 1 ]; then
		printf 'loader_trust_anchor=%s\n' \
		    "$(basename "$staged_trust_anchor")"
		printf 'loader_trust_anchor_sha256=%s\n' \
		    "$trust_anchor_sha256"
		printf 'loader_trust_anchor_count=%s\n' "$anchor_count"
		printf 'loader_anchor_set_generation=%s\n' "$anchor_generation"
		member_index=0
		for member in $staged_members; do
			printf 'loader_trust_anchor_sha256_%s=%s\n' \
			    "$member_index" \
			    "$(sha256sum "$member" | awk '{ print $1 }')"
			member_index=$((member_index + 1))
		done
		printf '%s\n' 'loader_efi_secureboot=1'
		printf '%s\n' 'loader_veriexec_vectx=1'
		printf '%s\n' 'loader_veriexec_pass_manifest=1'
		printf '%s\n' 'loader_veriexec_self_tests=1'
		printf '%s\n' 'loader_zfs=0'
	fi
	printf 'build_budget_gib=%s\n' "$build_budget_gib"
	printf 'cc=%s\n' "$(LC_ALL=C "$CC" --version | sed -n '1p')"
	printf 'cc_sha256=%s\n' \
		"$(sha256sum "$(readlink -f "$CC")" | awk '{ print $1 }')"
	printf 'cxx_sha256=%s\n' \
		"$(sha256sum "$(readlink -f "$CXX")" | awk '{ print $1 }')"
	printf 'cpp_sha256=%s\n' \
		"$(sha256sum "$(readlink -f "$CPP")" | awk '{ print $1 }')"
	printf 'ld=%s\n' "$(LC_ALL=C "$XLD" --version | sed -n '1p')"
	printf 'ld_sha256=%s\n' \
		"$(sha256sum "$(readlink -f "$XLD")" | awk '{ print $1 }')"
	printf 'ar=%s\n' "$(LC_ALL=C "$XAR" --version | sed -n '1p')"
	printf 'ar_sha256=%s\n' \
		"$(sha256sum "$(readlink -f "$XAR")" | awk '{ print $1 }')"
	printf 'ranlib_sha256=%s\n' \
		"$(sha256sum "$(readlink -f "$XRANLIB")" | awk '{ print $1 }')"
} > "$manifest.tmp"

# A failed incremental build must not leave an old manifest beside mutated
# objects. Its archived parent remains available for provenance inspection.
rm -f "$manifest"

export MAKEOBJDIRPREFIX="$obj_dir"
export SOURCE_DATE_EPOCH="$source_epoch"
export USER HOSTNAME CC CXX CPP XLD XAR XRANLIB

run_world_make()
{
	if [ "$profile" = kernel ]; then
		set -- "$@" -DWITHOUT_CLANG -DWITHOUT_LLD -DWITHOUT_LLDB \
		    -DWITHOUT_LLVM_BINUTILS \
		    -DWITHOUT_LIB32 -DWITHOUT_TESTS -DWITHOUT_MAN \
		    -DWITHOUT_PROFILE
	fi
	if [ "$veriexec" -eq 1 ]; then
		"$root/tools/build/make.py" --bootstrap-toolchain --no-clean \
		    -j"$jobs" "$@" TARGET="$target" TARGET_ARCH="$target_arch" \
		    -DWITH_REPRODUCIBLE_BUILD -DWITH_DISK_IMAGE_TOOLS_BOOTSTRAP \
		    -DWITH_BEARSSL \
		    -DWITH_LOADER_VERIEXEC \
		    -DWITH_LOADER_VERIEXEC_PASS_MANIFEST \
		    -DWITH_LOADER_EFI_SECUREBOOT \
		    -DWITH_LOADER_VERIEXEC_VECTX \
		    -DWITHOUT_LOADER_ZFS \
		    TRUST_ANCHORS="$staged_members" \
		    TA_PEM_LIST="$staged_members" \
		    VC_PEM_LIST="$staged_members" VE_SELF_TESTS=yes
	else
		"$root/tools/build/make.py" --bootstrap-toolchain --no-clean \
		    -j"$jobs" "$@" TARGET="$target" TARGET_ARCH="$target_arch" \
		    -DWITH_REPRODUCIBLE_BUILD -DWITH_DISK_IMAGE_TOOLS_BOOTSTRAP
	fi
}

run_world_make buildworld

require_build_capacity

if [ "$veriexec" -eq 1 ]; then
	source_path=${root#/}
	world_obj=$obj_dir/$source_path/$target.$target_arch
	file2c=$world_obj/tmp/legacy/bin/file2c
	ta_header=$world_obj/lib/libsecureboot/ta.h
	for artifact in "$file2c" "$ta_header"; do
		if [ ! -f "$artifact" ]; then
			echo "missing embedded trust-anchor artifact: $artifact" >&2
			exit 1
		fi
	done
	expected_ta=$obj_dir/expected-ta.h
	actual_ta=$obj_dir/actual-ta.h
	# The loader embeds cat ${TA_PEM_LIST:O:u}: the sorted-unique
	# concatenation of every anchor.  Reproduce that ordering exactly so
	# the comparison holds for a multi-anchor set, not just one anchor.
	sorted_members=$(printf '%s\n' $staged_members | LC_ALL=C sort -u)
	cat $sorted_members /dev/null | \
	    "$file2c" -sx 'static const char ta_PEM[] = {' '};' > "$expected_ta"
	awk '/^static const char ta_PEM\[\] = \{$/ { copy = 1 } \
	    copy { print } copy && /^};$/ { exit }' "$ta_header" > "$actual_ta"
	if ! cmp -s "$expected_ta" "$actual_ta"; then
		echo "the SIX loader trust anchors were not embedded exactly" >&2
		exit 1
	fi
	printf 'loader_generated_trust_anchor_sha256=%s\n' \
	    "$trust_anchor_sha256" >> "$manifest.tmp"
fi

if [ "$stage" -eq 1 ]; then
	if [ "$refresh_stage" -eq 1 ]; then
		find "$stage_dir" -mindepth 1 -delete
	fi
	mkdir -p "$stage_dir"
	run_world_make installworld distribution DESTDIR="$stage_dir" -DNO_ROOT
	stage_artifacts='METALOG bin/sh'
	if [ "$profile" = full ]; then
		stage_artifacts="$stage_artifacts usr/bin/clang"
	else
		stage_artifacts="$stage_artifacts usr/lib/libc.a"
	fi
	for artifact in $stage_artifacts; do
		if [ ! -f "$stage_dir/$artifact" ]; then
			echo "missing staged world artifact: $stage_dir/$artifact" >&2
			exit 1
		fi
	done
	if [ ! -f "$stage_dir/boot/loader.efi" ]; then
		echo "missing staged EFI loader: $stage_dir/boot/loader.efi" >&2
		exit 1
	fi
	if [ "$veriexec" -eq 1 ]; then
		loader_hex=$(od -An -tx1 -v "$stage_dir/boot/loader.efi" | \
		    tr -d ' \n')
		# Every anchor's raw bytes must be physically present in the
		# linked loader.  For a retirement build (an anchor dropped from
		# the set) this same loop, run against the dropped anchor, is the
		# inverse check that proves the old root is gone.
		for member in $staged_members; do
			member_hex=$(od -An -tx1 -v "$member" | tr -d ' \n')
			case "$loader_hex" in
			*"$member_hex"*)
				;;
			*)
				echo "the staged EFI loader does not contain anchor $(basename "$member")" >&2
				exit 1
				;;
			esac
		done
		printf 'loader_embedded_trust_anchor_sha256=%s\n' \
		    "$trust_anchor_sha256" >> "$manifest.tmp"
	fi
	printf 'stage_loader_sha256=%s\n' \
	    "$(sha256sum "$stage_dir/boot/loader.efi" | awk '{ print $1 }')" \
	    >> "$manifest.tmp"
	require_build_capacity
fi

require_free_floor
final_commit=$(git -C "$root" rev-parse HEAD)
final_tree=$(git -C "$root" rev-parse HEAD^{tree})
final_status=$(git -C "$root" status --porcelain --untracked-files=normal)
if [ "$final_commit" != "$source_commit" ] ||
    [ "$final_tree" != "$source_tree" ] ||
    { [ "$source_dirty" -eq 0 ] && [ -n "$final_status" ]; }; then
	echo "the SIX source tree changed during the world build" >&2
	exit 1
fi
mv "$manifest.tmp" "$manifest"
