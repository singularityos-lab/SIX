#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
obj_root=${SIX_OBJROOT:-$root/../six-obj}
machine=${1:-all}
run_id=${2:-}
world_run=${SIX_WORLD_RUN:-repro1}
cc=${SIX_HOST_CC:-/usr/bin/clang}
readelf=${SIX_READELF:-/usr/bin/readelf}
mutator_source=$root/tools/six/native-abi/elf-note-mutate.c
mutator=$(mktemp "${TMPDIR:-/tmp}/six-elf-note-mutate.XXXXXX")
trap 'rm -f "$mutator"' EXIT HUP INT TERM

case "$machine" in
	all|amd64|arm64)
		;;
	*)
		echo "usage: $0 [all|amd64|arm64] [run-id]" >&2
		exit 2
		;;
esac
case "$run_id" in
	''|*[!A-Za-z0-9._-]*)
		if [ -n "$run_id" ]; then
			echo "invalid run ID: $run_id" >&2
			exit 2
		fi
		;;
esac

source_commit=$(git -C "$root" rev-parse HEAD)
source_tree=$(git -C "$root" rev-parse HEAD^{tree})

verify_source()
{
	if ! git -C "$root" diff --quiet ||
	    ! git -C "$root" diff --cached --quiet ||
	    [ -n "$(git -C "$root" ls-files --others --exclude-standard)" ] ||
	    [ "$(git -C "$root" rev-parse HEAD)" != "$source_commit" ] ||
	    [ "$(git -C "$root" rev-parse HEAD^{tree})" != "$source_tree" ]; then
		echo "native ABI source changed during the build" >&2
		exit 1
	fi
}

verify_source

for artifact in "$cc" "$readelf" "$mutator_source"; do
	if [ ! -e "$artifact" ]; then
		echo "missing native ABI input: $artifact" >&2
		exit 1
	fi
done
"$cc" -O2 -Wall -Wextra -Werror "$mutator_source" -o "$mutator"

build_machine()
{
	arch=$1
	case "$arch" in
		amd64)
			target=x86_64-unknown-freebsd15.1
			target_arch=amd64
			kernel_run=${SIX_AMD64_KERNEL_RUN:-nativeabi1}
			source=$root/tools/six/native-abi/amd64.S
			;;
		arm64)
			target=aarch64-unknown-freebsd15.1
			target_arch=aarch64
			kernel_run=${SIX_ARM64_KERNEL_RUN:-repro1}
			source=$root/tools/six/native-abi/arm64.S
			;;
	esac
	out=$obj_root/native-abi/$arch
	if [ -n "$run_id" ]; then
		out=$out/$run_id
	fi
	toolbin=$obj_root/$arch/$kernel_run$root/$arch.$target_arch/tmp/usr/bin
	toolsysroot=${toolbin%/usr/bin}
	kernel_obj=$obj_root/$arch/$kernel_run$root/$arch.$target_arch/sys/SIX
	authority_source=$root/tools/six/native-abi/authority.c
	context_fault_source=$root/tools/six/native-abi/context-fault.c
	task_source=$root/tools/six/native-abi/task-replace.c
	atom_source=$root/tools/six/native-abi/native-atom.c

	for artifact in "$source" "$authority_source" "$context_fault_source" \
	    "$task_source" \
	    "$atom_source" \
	    "$toolbin/ld"; do
		if [ ! -e "$artifact" ]; then
			echo "missing $arch native ABI input: $artifact" >&2
			exit 1
		fi
	done
	mkdir -p "$out"
	if find "$out" -mindepth 1 -maxdepth 1 -print -quit | grep -q .; then
		echo "native ABI output directory is not empty: $out" >&2
		exit 1
	fi

	build_native()
	{
		name=$1
		shift
		"$cc" --target="$target" --sysroot="$toolsysroot" \
		    -B"$toolbin" -I"$root/sys" -I"$kernel_obj" \
		    -nostdlib -static -Wl,--build-id=none -Wl,-e,_start \
		    "$@" "$source" -o "$out/$name"
	}

	build_native native-valid
	build_native native-authority -DSIX_AUTHORITY_START -ffreestanding \
	    -fno-stack-protector -Wall -Wextra -Werror "$authority_source"
	build_native native-task-replace -DSIX_AUTHORITY_START -ffreestanding \
	    -fno-stack-protector -Wall -Wextra -Werror "$task_source"
	build_native native-atom -DSIX_AUTHORITY_START -ffreestanding \
	    -fno-stack-protector -Wall -Wextra -Werror "$atom_source"
	build_native native-context-fault -DSIX_AUTHORITY_START -ffreestanding \
	    -fno-stack-protector -Wall -Wextra -Werror \
	    "$context_fault_source"
	build_native native-root -DSIX_AUTHORITY_START \
	    -DSIX_AUTHORITY_LIBRARY -DSIX_NATIVE_ROOT_TEST -ffreestanding \
	    -fno-stack-protector -Wall -Wextra -Werror "$task_source" \
	    "$authority_source"
	build_native native-root-power-restricted -DSIX_AUTHORITY_START \
	    -DSIX_AUTHORITY_LIBRARY -DSIX_NATIVE_ROOT_TEST \
	    -DSIX_NATIVE_ROOT_POWER_RESTRICT -ffreestanding \
	    -fno-stack-protector -Wall -Wextra -Werror "$task_source" \
	    "$authority_source"
	build_native native-root-power-revoked -DSIX_AUTHORITY_START \
	    -DSIX_AUTHORITY_LIBRARY -DSIX_NATIVE_ROOT_TEST \
	    -DSIX_NATIVE_ROOT_POWER_REVOKE -ffreestanding \
	    -fno-stack-protector -Wall -Wextra -Werror "$task_source" \
	    "$authority_source"
	build_native native-root-power-closed -DSIX_AUTHORITY_START \
	    -DSIX_AUTHORITY_LIBRARY -DSIX_NATIVE_ROOT_TEST \
	    -DSIX_NATIVE_ROOT_POWER_CLOSE -ffreestanding \
	    -fno-stack-protector -Wall -Wextra -Werror "$task_source" \
	    "$authority_source"
	build_native native-valid-osabi-six
	printf '\123' | dd of="$out/native-valid-osabi-six" bs=1 seek=7 \
	    conv=notrunc status=none
	build_native native-bad-epoch -DSIX_NOTE_EPOCH=0
	build_native native-bad-struct-size -DSIX_NOTE_STRUCT_SIZE=39
	build_native native-bad-desc-size -DSIX_NOTE_HEADER_DESCSZ=32
	build_native native-unsupported-feature -DSIX_NOTE_FEATURES=32
	build_native native-newer-kernel -DSIX_NOTE_MIN_BUILD_ID=7
	build_native native-reserved-set -DSIX_NOTE_RESERVED0=1
	build_native native-duplicate-note -DSIX_NOTE_DUPLICATE
	build_native native-malformed-note -DSIX_NOTE_HEADER_DESCSZ=4294967295
	build_native native-osabi-only -DSIX_OMIT_NOTE
	printf '\123' | dd of="$out/native-osabi-only" bs=1 seek=7 \
	    conv=notrunc status=none
	cp "$out/native-valid" "$out/native-unaligned-note"
	"$mutator" unalign "$out/native-unaligned-note"
	cp "$out/native-valid" "$out/native-truncated-note"
	"$mutator" truncate "$out/native-truncated-note"
	cp "$out/native-valid" "$out/native-oversized-note"
	"$mutator" oversize "$out/native-oversized-note"

	"$cc" --target="$target" -B"$toolbin" -I"$root/sys" -nostdlib \
	    -Wl,--build-id=none -Wl,-e,_start \
	    -Wl,--dynamic-linker,/libexec/ld-elf.so.1 "$source" \
	    -o "$out/native-with-interp"

	if [ "$arch" = amd64 ]; then
		stage=$obj_root/world/amd64/$world_run/stage
		checker_source=$root/tools/six/native-abi/exec-check.c
		for artifact in "$checker_source" "$stage/usr/lib/libc.a"; do
			if [ ! -e "$artifact" ]; then
				echo "missing amd64 checker input: $artifact" >&2
				exit 1
			fi
		done
		"$cc" --target="$target" -B"$toolbin" --sysroot="$stage" \
		    -static -O2 -pipe -Wall -Wextra -Werror \
		    -Wl,--build-id=none "$checker_source" -lrt \
		    -o "$out/exec-check"
	fi

	chmod 0755 "$out"/native-*
	[ ! -e "$out/exec-check" ] || chmod 0755 "$out/exec-check"
	"$readelf" -l "$out/native-valid" | grep -q ' NOTE '
	"$readelf" -l "$out/native-root" | grep -q ' NOTE '
	"$readelf" -l "$out/native-atom" | grep -q ' NOTE '
	"$readelf" -l "$out/native-context-fault" | grep -q ' NOTE '
	if "$readelf" -l "$out/native-root" | grep -q ' INTERP '; then
		echo "$arch native launch root contains an ELF interpreter" >&2
		exit 1
	fi
	if "$readelf" -l "$out/native-atom" | grep -q ' INTERP '; then
		echo "$arch native Atom contains an ELF interpreter" >&2
		exit 1
	fi
	if "$readelf" -l "$out/native-context-fault" | grep -q ' INTERP '; then
		echo "$arch context-fault launch root contains an ELF interpreter" >&2
		exit 1
	fi
	"$readelf" -l "$out/native-with-interp" | grep -q ' INTERP '
	"$readelf" -h "$out/native-valid" | grep -q 'FreeBSD'
	"$readelf" -h "$out/native-valid-osabi-six" | grep -q '<unknown: 53>'
	"$readelf" -h "$out/native-osabi-only" | grep -q '<unknown: 53>'
	verify_source

	(
		cd "$out"
		sha256sum native-* > artifacts.sha256
		[ ! -e exec-check ] || sha256sum exec-check >> artifacts.sha256
	)
	artifact_count=$(wc -l < "$out/artifacts.sha256" | tr -d ' ')
	{
		printf 'source_commit=%s\n' "$source_commit"
		printf 'source_tree=%s\n' "$source_tree"
		printf 'machine=%s\n' "$arch"
		printf 'run_id=%s\n' "$run_id"
		printf 'kernel_run=%s\n' "$kernel_run"
		printf 'world_run=%s\n' "$world_run"
		printf 'artifact_count=%s\n' "$artifact_count"
		printf 'native_root_sha256=%s\n' \
		    "$(sha256sum "$out/native-root" | awk '{ print $1 }')"
		printf 'native_atom_sha256=%s\n' \
		    "$(sha256sum "$out/native-atom" | awk '{ print $1 }')"
		printf 'native_context_fault_sha256=%s\n' \
		    "$(sha256sum "$out/native-context-fault" | awk '{ print $1 }')"
		printf 'native_root_power_restricted_sha256=%s\n' \
		    "$(sha256sum "$out/native-root-power-restricted" | awk '{ print $1 }')"
		printf 'native_root_power_revoked_sha256=%s\n' \
		    "$(sha256sum "$out/native-root-power-revoked" | awk '{ print $1 }')"
		printf 'native_root_power_closed_sha256=%s\n' \
		    "$(sha256sum "$out/native-root-power-closed" | awk '{ print $1 }')"
		if [ "$arch" = amd64 ]; then
			printf 'compat_root_sha256=%s\n' \
			    "$(sha256sum "$out/exec-check" | awk '{ print $1 }')"
		fi
		printf 'compiler=%s\n' "$($cc --version | sed -n '1p')"
		printf 'linker=%s\n' "$($toolbin/ld --version | sed -n '1p')"
	} > "$out/build.manifest"

	printf 'SIX native ABI tests built: %s\n' "$out"
}

case "$machine" in
	all)
		build_machine amd64
		build_machine arm64
		;;
	*)
		build_machine "$machine"
		;;
esac

verify_source
