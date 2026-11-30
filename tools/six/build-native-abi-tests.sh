#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
obj_root=${SIX_OBJROOT:-$root/../six-obj}
object_source_root=${SIX_OBJECT_SOURCE_ROOT:-$root}
machine=${1:-all}
run_id=${2:-}
world_run=${SIX_WORLD_RUN:-repro1}
kernconf=${SIX_KERNCONF:-SIX}
cc=${SIX_HOST_CC:-/usr/bin/clang}
readelf=${SIX_READELF:-/usr/bin/readelf}
llvm_bindir=$(dirname "$(readlink -f "$cc")")
ar=${SIX_AR:-$llvm_bindir/llvm-ar}
nm=${SIX_NM:-$llvm_bindir/llvm-nm}
objdump=${SIX_OBJDUMP:-$llvm_bindir/llvm-objdump}
allow_dirty=${SIX_ALLOW_DIRTY:-0}
rollback_auth=${SIX_ROLLBACK_AUTH:-}
if [ -n "$rollback_auth" ]; then
	case "$rollback_auth" in
	/*) ;;
	*) echo "SIX_ROLLBACK_AUTH must be an absolute directory" >&2; exit 2 ;;
	esac
	for input in rollback-auth.h valid.auth damaged.auth inputs; do
		if [ ! -f "$rollback_auth/$input" ] || [ -L "$rollback_auth/$input" ]; then
			echo "missing or linked rollback authentication input: $input" >&2
			exit 2
		fi
	done
	python3 -B "$root/tools/six/tpm/check-rollback-auth.py" "$rollback_auth"
	rollback_inputs=$(cd "$rollback_auth" &&
	    sha256sum rollback-auth.h valid.auth damaged.auth inputs)
fi
mac_six_source_gate=$root/tools/six/test-mac-six-enforcement.py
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
case "$allow_dirty" in
	0|1)
		;;
	*)
		echo "SIX_ALLOW_DIRTY must be 0 or 1" >&2
		exit 2
		;;
esac
case "$kernconf" in
	''|*[!A-Za-z0-9_-]*)
		echo "invalid SIX_KERNCONF: $kernconf" >&2
		exit 2
		;;
esac
case "$object_source_root" in
/*)
	;;
*)
	echo "SIX_OBJECT_SOURCE_ROOT must be an absolute path" >&2
	exit 2
	;;
esac

source_commit=$(git -C "$root" rev-parse HEAD)
source_tree=$(git -C "$root" rev-parse HEAD^{tree})
source_dirty=0
if [ -n "$(git -C "$root" status --porcelain --untracked-files=normal)" ]; then
	source_dirty=1
	if [ "$allow_dirty" -eq 0 ]; then
		echo "the SIX source tree is not clean" >&2
		echo "commit the source or set SIX_ALLOW_DIRTY=1 for a diagnostic run" >&2
		exit 1
	fi
fi

source_state()
{
	(
		git -C "$root" diff --binary HEAD
		git -C "$root" ls-files --others --exclude-standard |
		LC_ALL=C sort |
		while IFS= read -r path; do
			printf '%s\0' "$path"
			git -C "$root" hash-object -- "$path"
		done
	) | sha256sum | awk '{ print $1 }'
}

source_diff_sha256=$(source_state)

verify_source()
{
	if [ -n "$rollback_auth" ] && [ "$rollback_inputs" != \
	    "$(cd "$rollback_auth" && sha256sum rollback-auth.h valid.auth damaged.auth inputs)" ]; then
		echo "rollback authentication inputs changed during the build" >&2
		exit 1
	fi
	if [ "$(git -C "$root" rev-parse HEAD)" != "$source_commit" ] ||
	    [ "$(git -C "$root" rev-parse HEAD^{tree})" != "$source_tree" ]; then
		echo "native ABI source changed during the build" >&2
		exit 1
	fi
	if [ "$(source_state)" != "$source_diff_sha256" ]; then
		echo "native ABI source changed during the build" >&2
		exit 1
	fi
}

verify_source

for artifact in "$cc" "$readelf" "$ar" "$nm" "$objdump" \
    "$mac_six_source_gate" "$mutator_source"; do
	if [ ! -e "$artifact" ]; then
		echo "missing native ABI input: $artifact" >&2
		exit 1
	fi
done
PYTHONDONTWRITEBYTECODE=1 python3 "$mac_six_source_gate"
PYTHONDONTWRITEBYTECODE=1 CC="$cc" python3 "$root/tools/six/test-developer-setid.py"
PYTHONDONTWRITEBYTECODE=1 python3 "$root/tools/six/test-development-options.py"
PYTHONDONTWRITEBYTECODE=1 python3 "$root/tools/six/test-developer-spawn.py"
PYTHONDONTWRITEBYTECODE=1 python3 "$root/tools/six/test-boot-linux.py"
PYTHONDONTWRITEBYTECODE=1 python3 "$root/tools/six/test-steam-supervisor.py"
"$cc" -O2 -Wall -Wextra -Werror "$mutator_source" -o "$mutator"

build_machine()
{
	arch=$1
	case "$arch" in
		amd64)
			target=x86_64-unknown-freebsd15.1
			target_arch=amd64
			elf_machine='Advanced Micro Devices X86-64'
			kernel_run=${SIX_AMD64_KERNEL_RUN:-nativeabi1}
			source=$root/tools/six/native-abi/amd64.S
			;;
		arm64)
			target=aarch64-unknown-freebsd15.1
			target_arch=aarch64
			elf_machine=AArch64
			kernel_run=${SIX_ARM64_KERNEL_RUN:-repro1}
			source=$root/tools/six/native-abi/arm64.S
			;;
	esac
	out=$obj_root/native-abi/$arch
	if [ -n "$run_id" ]; then
		out=$out/$run_id
	fi
	object_run_root=$obj_root/$arch/$kernel_run$object_source_root
	toolbin=$object_run_root/$arch.$target_arch/tmp/usr/bin
	linker=${SIX_HOST_LD:-$toolbin/ld}
	toolsysroot=${toolbin%/usr/bin}
	kernel_obj=$object_run_root/$arch.$target_arch/sys/$kernconf
	authority_source=$root/tools/six/native-abi/authority.c
	context_fault_source=$root/tools/six/native-abi/context-fault.c
	resources_source=$root/tools/six/native-abi/resources.c
	developer_source=$root/tools/six/native-abi/developer-spawn.c
	developer_target=$root/tools/six/native-abi/developer-target.c
	memory_source=$root/tools/six/native-abi/memory.c
	linux_source=$root/tools/six/native-abi/linux-$arch.S
	linux_manifest=$root/tools/six/linux-abi/probe-manifest
	task_source=$root/tools/six/native-abi/task-replace.c
	atom_source=$root/tools/six/native-abi/native-atom.c
	state_source=$root/tools/six/native-abi/state-lifecycle.c
	state_header=$root/tools/six/native-abi/state-lifecycle.h
	sdk_dir=$root/tools/six/native-sdk
	sdk_include=$sdk_dir/include
	sdk_source=$sdk_dir/libsix.c
	sdk_internal=$sdk_dir/libsix_internal.h
	sdk_syscall_source=$sdk_dir/syscall.S
	compat_launch_source=$root/tools/six/native-abi/compat-launch.c
	compat_target_source=$root/tools/six/native-abi/compat-freebsd.S
	sxi_entry_source=$root/tools/six/native-abi/sxi-entry.c
	sxi_update_source=$root/tools/six/native-abi/sxi-update.c

	for artifact in "$source" "$authority_source" "$context_fault_source" \
	    "$resources_source" "$developer_source" "$developer_target" \
	    "$memory_source" "$linux_source" \
	    "$linux_manifest" \
	    "$task_source" "$atom_source" "$state_source" "$state_header" \
	    "$compat_launch_source" \
	    "$compat_target_source" "$sxi_entry_source" "$sxi_update_source" \
	    "$sdk_source" \
	    "$sdk_internal" \
	    "$sdk_syscall_source" "$sdk_include/six/six.h" \
	    "$linker"; do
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

	sdk_object=$out/libsix.o
	sdk_syscall_object=$out/libsix-syscall.o
	sdk_archive=$out/libsix.a
	"$cc" --target="$target" --sysroot="$toolsysroot" -B"$toolbin" \
	    -I"$root/sys" -I"$kernel_obj" -I"$sdk_include" \
	    -std=c11 -ffreestanding -fno-stack-protector -Wall -Wextra \
	    -Werror -c "$sdk_source" -o "$sdk_object"
	"$cc" --target="$target" --sysroot="$toolsysroot" -B"$toolbin" \
	    -I"$root/sys" -I"$kernel_obj" -I"$sdk_include" \
	    -ffreestanding -Wall -Wextra -Werror -c "$sdk_syscall_source" \
	    -o "$sdk_syscall_object"
	"$ar" crsD "$sdk_archive" "$sdk_object" "$sdk_syscall_object"
	for sdk_syscall in __six_syscall4 __six_syscall5; do
		if [ "$arch" = amd64 ]; then
			sdk_syscall_text=$("$objdump" --x86-asm-syntax=att \
			    --no-show-raw-insn --disassemble-symbols="$sdk_syscall" \
			    "$sdk_syscall_object")
			sdk_syscall_return=$(printf '%s\n' "$sdk_syscall_text" |
			    sed -n '/[[:space:]]syscall$/,$p')
			for instruction in 'testq[[:space:]]+%r12, %r12' \
			    'movq[[:space:]]+%rax, \(%r12\)' \
			    'popq[[:space:]]+%r12'; do
				printf '%s\n' "$sdk_syscall_return" |
				    grep -E "$instruction" >/dev/null || {
					echo "amd64 libsix loses the syscall result" \
					    "pointer" >&2
					exit 1
				}
			done
			if printf '%s\n' "$sdk_syscall_return" |
			    grep -F '%r9' >/dev/null
			then
				echo "amd64 libsix reuses a volatile syscall" \
				    "register" >&2
				exit 1
			fi
		else
			sdk_syscall_text=$("$objdump" --no-show-raw-insn \
			    --disassemble-symbols="$sdk_syscall" "$sdk_syscall_object")
			sdk_syscall_return=$(printf '%s\n' "$sdk_syscall_text" |
			    sed -n '/[[:space:]]svc[[:space:]]/,$p')
			result_register=x5
			if [ "$sdk_syscall" = __six_syscall5 ]; then
				result_register=x6
			fi
			printf '%s\n' "$sdk_syscall_return" |
			    grep -E "str[[:space:]]+x0, \\[${result_register}\\]" >/dev/null || {
				echo "arm64 libsix loses the syscall result pointer" >&2
				exit 1
			}
		fi
	done

	sdk_symbol_expression='s/^[[:space:]]*(int|void)'
	sdk_symbol_expression=$sdk_symbol_expression'[[:space:]]+(six_'
	sdk_symbol_expression=$sdk_symbol_expression'[A-Za-z0-9_]+)\(.*/\2/p'
	sdk_expected_symbols=$(
		{
			printf '%s\n' __six_syscall4 __six_syscall5
			sed -n -E "$sdk_symbol_expression" \
			    "$root/sys/six/syscalls.master"
		} | LC_ALL=C sort
	)
	sdk_symbols=$("$nm" -g --defined-only "$sdk_archive" |
	    awk 'NF == 3 { print $3 }' | LC_ALL=C sort)
	if [ "$sdk_symbols" != "$sdk_expected_symbols" ]; then
		echo "$arch libsix symbol set mismatch" >&2
		exit 1
	fi
	"$readelf" -h "$sdk_object" | grep -Fq "Machine:                           $elf_machine"
	if printf '%s\n' '#include <six/six.h>' |
	    "$cc" --target=i386-unknown-freebsd15.1 -I"$sdk_include" \
	    -ffreestanding -Werror -fsyntax-only -x c - \
	    >"$out/libsix-unsupported.log" 2>&1; then
		echo "unsupported libsix architecture compiled" >&2
		exit 1
	fi
	grep -q 'unsupported SIX native SDK architecture' \
	    "$out/libsix-unsupported.log"
	rm -f "$out/libsix-unsupported.log"

	build_native()
	{
		name=$1
		shift
		"$cc" --target="$target" --sysroot="$toolsysroot" \
		    -B"$toolbin" --ld-path="$linker" -I"$root/sys" -I"$kernel_obj" \
		    -I"$sdk_include" \
		    -nostdlib -static -Wl,--build-id=none -Wl,-e,_start \
		    -ffreestanding -fno-stack-protector \
		    "$@" "$source" "$memory_source" "$sdk_archive" -o "$out/$name"
	}

	build_native native-valid
	build_native native-authority -DSIX_AUTHORITY_START -ffreestanding \
	    -fno-stack-protector -Wall -Wextra -Werror "$authority_source"
	build_native native-resources -DSIX_AUTHORITY_START -ffreestanding \
	    -fno-stack-protector -Wall -Wextra -Werror "$resources_source"
	if [ -n "$rollback_auth" ]; then
		build_native native-rollback -DSIX_AUTHORITY_START -ffreestanding \
		    -fno-stack-protector -Wall -Wextra -Werror -I"$rollback_auth" \
		    "$root/tools/six/native-abi/native-rollback.c"
		"$readelf" -l "$out/native-rollback" | grep -q ' NOTE '
		if "$readelf" -l "$out/native-rollback" | grep -q ' INTERP ' ||
		    [ -n "$("$nm" -u "$out/native-rollback")" ]; then
			echo "$arch rollback launch root is not freestanding" >&2
			exit 1
		fi
	fi
	build_native native-developer-spawn -DSIX_AUTHORITY_START -ffreestanding \
	    -fno-stack-protector -Wall -Wextra -Werror "$developer_source"
	build_native native-developer-boot-linux -DSIX_AUTHORITY_START \
	    -DSIX_DEVELOPER_BOOT_LINUX -ffreestanding -fno-stack-protector \
	    -Wall -Wextra -Werror "$developer_source"
	build_native native-developer-steam -DSIX_AUTHORITY_START \
	    -DSIX_DEVELOPER_STEAM -DSIX_DEVELOPER_BOOT_LINUX \
	    -ffreestanding -fno-stack-protector -Wall -Wextra -Werror \
	    "$developer_source"
	build_native native-developer-sinty -DSIX_AUTHORITY_START \
	    -DSIX_DEVELOPER_SINTY -DSIX_DEVELOPER_BOOT_LINUX \
	    -ffreestanding -fno-stack-protector -Wall -Wextra -Werror \
	    "$developer_source"
	build_native native-developer-sinty-system -DSIX_AUTHORITY_START \
	    -DSIX_DEVELOPER_SINTY -DSIX_DEVELOPER_SYSTEM_IDENTITY \
	    -DSIX_DEVELOPER_BOOT_LINUX \
	    -ffreestanding -fno-stack-protector -Wall -Wextra -Werror \
	    "$developer_source"
	build_native native-developer-linux-spawn -DSIX_AUTHORITY_START \
	    -DSIX_DEVELOPER_LINUX -DSIX_DEVELOPER_BOOT_LINUX \
	    -ffreestanding -fno-stack-protector -Wall -Wextra -Werror \
	    "$developer_source"
	build_native native-developer-dynamic-linux -DSIX_AUTHORITY_START \
	    -DSIX_DEVELOPER_LINUX -DSIX_DEVELOPER_DYNAMIC \
	    -DSIX_DEVELOPER_BOOT_LINUX -ffreestanding -fno-stack-protector \
	    -Wall -Wextra -Werror "$developer_source"
	"$cc" --target="$target" --sysroot="$toolsysroot" --ld-path="$linker" \
	    -B"$toolbin" -I"$root/sys" -I"$kernel_obj" \
	    -nostdlib -static -Wl,--build-id=none -Wl,-e,_start \
	    -ffreestanding -fno-stack-protector -Wall -Wextra -Werror \
	    "$developer_target" -o "$out/developer-target"
	"$cc" --target="$target" --sysroot="$toolsysroot" --ld-path="$linker" \
	    -B"$toolbin" -I"$root/sys" -I"$kernel_obj" \
	    -DSIX_DEVELOPER_BOOT_LINUX -nostdlib -static \
	    -Wl,--build-id=none -Wl,-e,_start -ffreestanding \
	    -fno-stack-protector -Wall -Wextra -Werror \
	    "$developer_target" "$memory_source" -o "$out/developer-boot-target"
	"$readelf" -h "$out/developer-target" |
	    grep -Fq "Machine:                           $elf_machine"
	if "$readelf" -l "$out/developer-target" | grep -q ' INTERP ' ||
	    [ -n "$("$nm" -u "$out/developer-target")" ]; then
		echo "$arch developer probe is not freestanding" >&2
		exit 1
	fi
	build_native native-task-replace -DSIX_AUTHORITY_START -ffreestanding \
	    -fno-stack-protector -Wall -Wextra -Werror "$task_source"
	build_native native-atom -DSIX_AUTHORITY_START -ffreestanding \
	    -fno-stack-protector -Wall -Wextra -Werror "$atom_source"
	build_native native-sxi-launch -DSIX_AUTHORITY_START \
	    -DSIX_SXI_RUNTIME_TEST -ffreestanding -fno-stack-protector \
	    -Wall -Wextra -Werror "$atom_source"
	build_native native-state-launch -DSIX_AUTHORITY_START \
	    -DSIX_SXI_RUNTIME_TEST -DSIX_STATE_RUNTIME_TEST \
	    -ffreestanding -fno-stack-protector \
	    -Wall -Wextra -Werror "$atom_source" "$state_source"
	build_native native-compat-launch -DSIX_AUTHORITY_START -ffreestanding \
	    -fno-stack-protector -Wall -Wextra -Werror \
	    "$compat_launch_source"
	build_native native-linux-launch -DSIX_AUTHORITY_START \
	    -DSIX_LINUX_COMPAT_TEST -Wall -Wextra -Werror \
	    "$compat_launch_source"
	awk '
	/^#/ || NF == 0 { next }
	NF != 8 { exit 1 }
	{
		name = $1
		if (name == "prctl_seccomp") name = "prctl"
		if (name == "ioctl_offlist" || name == "ioctl_tcgets")
			name = "ioctl"
		if (name == "socket_inet" || name == "socket_unix")
			name = "socket"
		printf "\t.quad\tLINUX_SYS_linux_%s, %s, %s, %s, %s, %s\n", \
		    name, $3, $4, $5, $7, $8
		count++
	}
	END { if (count != 19) exit 1 }
	' "$linux_manifest" > "$out/linux-matrix.inc"
	"$cc" --target="$target" --sysroot="$toolsysroot" -B"$toolbin" \
	    --ld-path="$linker" -I"$root/sys" -I"$kernel_obj" -I"$out" \
	    -nostdlib -static -Wl,--build-id=none -Wl,-e,_start \
	    "$linux_source" -o "$out/compat-linux-target"
	printf '\003' | dd of="$out/compat-linux-target" bs=1 seek=7 \
	    conv=notrunc status=none
	"$cc" --target="$target" --sysroot="$toolsysroot" -B"$toolbin" \
	    --ld-path="$linker" -I"$root/sys" -I"$kernel_obj" -I"$out" \
	    -DSIX_DEVELOPER_LINUX -nostdlib -static -Wl,--build-id=none \
	    -ffreestanding -fno-stack-protector -Wall -Wextra -Werror \
	    -Wl,-e,_start "$linux_source" \
	    "$root/tools/six/native-abi/linux-pipe.c" \
	    "$root/tools/six/native-abi/linux-memory.c" \
	    -o "$out/developer-linux-target"
	printf '\003' | dd of="$out/developer-linux-target" bs=1 seek=7 \
	    conv=notrunc status=none
	"$readelf" -h "$out/compat-linux-target" | grep -Fq 'UNIX - GNU'
	if "$readelf" -l -d "$out/compat-linux-target" |
	    grep -Eq 'INTERP|NEEDED'; then
		echo "$arch Linux matrix is not freestanding" >&2
		exit 1
	fi
	if [ "$arch" = amd64 ]; then
		sed 's/\.quad/\.long/' "$out/linux-matrix.inc" > \
		    "$out/linux32-matrix.inc"
		"$cc" --target=i386-unknown-linux-gnu --ld-path="$linker" \
		    -I"$root/sys" -I"$out" -nostdlib -static \
		    -Wl,--build-id=none -Wl,-e,_start \
		    "$root/tools/six/native-abi/linux-i386.S" \
		    -o "$out/compat-linux32-target"
		printf '\003' | dd of="$out/compat-linux32-target" bs=1 seek=7 \
		    conv=notrunc status=none
		"$cc" --target=i386-unknown-linux-gnu --ld-path="$linker" \
		    -I"$root/sys" -I"$out" -DSIX_DEVELOPER_LINUX -nostdlib -static \
		    -ffreestanding -fno-stack-protector -Wall -Wextra -Werror \
		    -Wl,--build-id=none -Wl,-e,_start \
		    "$root/tools/six/native-abi/linux-i386.S" \
		    "$root/tools/six/native-abi/linux-pipe.c" \
		    "$root/tools/six/native-abi/linux-memory.c" \
		    -o "$out/developer-linux32-target"
		printf '\003' | dd of="$out/developer-linux32-target" bs=1 seek=7 \
		    conv=notrunc status=none
		"$readelf" -h "$out/compat-linux32-target" |
		    grep -Fq 'Intel 80386'
		if "$readelf" -l -d "$out/compat-linux32-target" |
		    grep -Eq 'INTERP|NEEDED' ||
		    [ -n "$("$nm" --undefined-only "$out/compat-linux32-target")" ]; then
			echo "Linux32 matrix is not freestanding" >&2
			exit 1
		fi
	fi
	for linux_binary in developer-linux-target developer-linux32-target; do
		[ -e "$out/$linux_binary" ] || continue
		"$readelf" -h "$out/$linux_binary" | grep -Fq 'UNIX - GNU'
		if "$readelf" -l -d "$out/$linux_binary" |
		    grep -Eq 'INTERP|NEEDED' ||
		    [ -n "$("$nm" --undefined-only "$out/$linux_binary")" ]; then
			echo "$arch $linux_binary is not freestanding" >&2
			exit 1
		fi
	done
	build_native native-sxi-entry -DSIX_AUTHORITY_START -ffreestanding \
	    -fno-stack-protector -Wall -Wextra -Werror "$sxi_entry_source" \
	    "$state_source"
	for release in 1 2; do
		build_native native-sxi-entry-$release -DSIX_AUTHORITY_START \
		    -DSIX_SXI_RELEASE=$release -ffreestanding \
		    -fno-stack-protector -Wall -Wextra -Werror \
		    "$sxi_entry_source" "$state_source"
	done
	build_native native-sxi-update -DSIX_AUTHORITY_START -ffreestanding \
	    -fno-stack-protector -Wall -Wextra -Werror "$sxi_update_source"
	"$cc" --target="$target" --sysroot="$toolsysroot" -B"$toolbin" \
	    --ld-path="$linker" -nostdlib -static -Wl,--build-id=none -Wl,-e,_start \
	    "$compat_target_source" -o "$out/compat-freebsd-target"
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
	build_native native-unsupported-feature \
	    -DSIX_NOTE_FEATURES=0x8000000000000000
	build_native native-newer-kernel \
	    -DSIX_NOTE_MIN_BUILD_ID=0xffffffffffffffff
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

	"$cc" --target="$target" -B"$toolbin" --ld-path="$linker" \
	    -I"$root/sys" -nostdlib \
	    -Wl,--build-id=none -Wl,-e,_start \
	    -Wl,--dynamic-linker,/libexec/ld-elf.so.1 "$source" \
	    -o "$out/native-with-interp"

	if [ "$arch" = amd64 ]; then
		stage=$obj_root/world/amd64/$world_run/stage
		checker_source=$root/tools/six/native-abi/exec-check.c
		inventory_source=$root/tools/six/native-root/runtime-code-inventory.c
		for artifact in "$checker_source" "$inventory_source" \
		    "$stage/usr/lib/libc.a" "$stage/usr/lib/libmd.a"; do
			if [ ! -e "$artifact" ]; then
				echo "missing amd64 checker input: $artifact" >&2
				exit 1
			fi
		done
		"$cc" --target="$target" -B"$toolbin" --sysroot="$stage" \
		    --ld-path="$linker" -static -O2 -pipe -Wall -Wextra -Werror \
		    -Wl,--build-id=none "$checker_source" -lrt \
		    -o "$out/exec-check"
		"$cc" --target="$target" -B"$toolbin" --sysroot="$stage" \
		    --ld-path="$linker" -static -O2 -pipe -Wall -Wextra -Werror \
		    -Wl,--build-id=none "$inventory_source" -lmd \
		    -o "$out/runtime-code-inventory"
	fi

	chmod 0755 "$out"/native-*
	chmod 0755 "$out/compat-freebsd-target"
	chmod 0755 "$out/compat-linux-target"
	[ ! -e "$out/exec-check" ] || chmod 0755 "$out/exec-check"
	[ ! -e "$out/runtime-code-inventory" ] || \
	    chmod 0755 "$out/runtime-code-inventory"
	"$readelf" -l "$out/native-valid" | grep -q ' NOTE '
	"$readelf" -l "$out/native-root" | grep -q ' NOTE '
	"$readelf" -l "$out/native-authority" | grep -q ' NOTE '
	"$readelf" -l "$out/native-resources" | grep -q ' NOTE '
	"$readelf" -l "$out/native-atom" | grep -q ' NOTE '
	"$readelf" -l "$out/native-sxi-launch" | grep -q ' NOTE '
	"$readelf" -l "$out/native-state-launch" | grep -q ' NOTE '
	"$readelf" -l "$out/native-compat-launch" | grep -q ' NOTE '
	"$readelf" -l "$out/native-linux-launch" | grep -q ' NOTE '
	"$readelf" -l "$out/native-sxi-entry" | grep -q ' NOTE '
	"$readelf" -l "$out/native-context-fault" | grep -q ' NOTE '
	if "$readelf" -l "$out/native-authority" | grep -q ' INTERP '; then
		echo "$arch native authority test contains an ELF interpreter" >&2
		exit 1
	fi
	if "$readelf" -l "$out/native-root" | grep -q ' INTERP '; then
		echo "$arch native launch root contains an ELF interpreter" >&2
		exit 1
	fi
	if "$readelf" -l "$out/native-atom" | grep -q ' INTERP '; then
		echo "$arch native Atom contains an ELF interpreter" >&2
		exit 1
	fi
	if "$readelf" -l "$out/native-sxi-launch" | grep -q ' INTERP '; then
		echo "$arch native SXI launcher contains an ELF interpreter" >&2
		exit 1
	fi
	if "$readelf" -l -d "$out/native-state-launch" |
	    grep -Eq 'INTERP|NEEDED' ||
	    [ -n "$("$nm" --undefined-only "$out/native-state-launch")" ]; then
		echo "$arch native state launcher is not freestanding" >&2
		exit 1
	fi
	if "$readelf" -l "$out/native-compat-launch" | grep -q ' INTERP '; then
		echo "$arch compatibility launch root contains an ELF interpreter" >&2
		exit 1
	fi
	if "$readelf" -l -d "$out/native-linux-launch" |
	    grep -Eq 'INTERP|NEEDED' ||
	    [ -n "$("$nm" --undefined-only "$out/native-linux-launch")" ]; then
		echo "$arch Linux launch root is not freestanding" >&2
		exit 1
	fi
	if "$readelf" -l "$out/native-sxi-entry" | grep -q ' INTERP '; then
		echo "$arch SXI entry contains an ELF interpreter" >&2
		exit 1
	fi
	if "$readelf" -l "$out/compat-freebsd-target" | grep -q ' INTERP '; then
		echo "$arch compatibility target contains an ELF interpreter" >&2
		exit 1
	fi
	if "$readelf" -l "$out/native-context-fault" | grep -q ' INTERP '; then
		echo "$arch context-fault launch root contains an ELF interpreter" >&2
		exit 1
	fi
	for sdk_binary in native-authority native-resources native-context-fault \
	    native-developer-spawn native-developer-linux-spawn \
	    native-developer-boot-linux native-developer-dynamic-linux \
	    native-developer-steam native-developer-sinty \
	    developer-boot-target native-sxi-entry native-sxi-entry-1 \
	    native-sxi-entry-2 native-sxi-update; do
		if "$readelf" -l "$out/$sdk_binary" | grep -q ' INTERP '; then
			echo "$arch $sdk_binary contains an ELF interpreter" >&2
			exit 1
		fi
		if "$readelf" -d "$out/$sdk_binary" | grep -q '(NEEDED)'; then
			echo "$arch $sdk_binary has a dynamic dependency" >&2
			exit 1
		fi
		undefined_symbols=$("$nm" -u "$out/$sdk_binary")
		if [ -n "$undefined_symbols" ]; then
			echo "$arch $sdk_binary has an undefined symbol" >&2
			exit 1
		fi
	done
	"$readelf" -Ws "$out/native-authority" |
	    grep -q ' six_event_signal$'
	"$readelf" -Ws "$out/native-context-fault" |
	    grep -q ' six_task_clone$'
	"$readelf" -l "$out/native-with-interp" | grep -q ' INTERP '
	"$readelf" -h "$out/native-valid" | grep -q 'FreeBSD'
	"$readelf" -h "$out/compat-freebsd-target" | grep -q 'FreeBSD'
	"$readelf" -h "$out/native-valid-osabi-six" | grep -q '<unknown: 53>'
	"$readelf" -h "$out/native-osabi-only" | grep -q '<unknown: 53>'
	verify_source

	(
		cd "$out"
		sha256sum native-* > artifacts.sha256
		sha256sum compat-freebsd-target >> artifacts.sha256
		sha256sum developer-target >> artifacts.sha256
		sha256sum developer-boot-target >> artifacts.sha256
		sha256sum developer-linux-target >> artifacts.sha256
		[ ! -e developer-linux32-target ] || \
		    sha256sum developer-linux32-target >> artifacts.sha256
		sha256sum compat-linux-target >> artifacts.sha256
		[ ! -e compat-linux32-target ] || \
		    sha256sum compat-linux32-target >> artifacts.sha256
		[ ! -e exec-check ] || sha256sum exec-check >> artifacts.sha256
		[ ! -e runtime-code-inventory ] || \
		    sha256sum runtime-code-inventory >> artifacts.sha256
	)
	artifact_count=$(wc -l < "$out/artifacts.sha256" | tr -d ' ')
	{
		printf 'source_commit=%s\n' "$source_commit"
		printf 'source_tree=%s\n' "$source_tree"
		printf 'source_dirty=%s\n' "$source_dirty"
		printf 'source_diff_sha256=%s\n' "$source_diff_sha256"
		printf 'machine=%s\n' "$arch"
		printf 'run_id=%s\n' "$run_id"
		printf 'kernel_run=%s\n' "$kernel_run"
		printf 'kernel_config=%s\n' "$kernconf"
		printf 'world_run=%s\n' "$world_run"
		printf 'artifact_count=%s\n' "$artifact_count"
		printf 'libsix_sha256=%s\n' \
		    "$(sha256sum "$sdk_archive" | awk '{ print $1 }')"
		printf 'native_root_sha256=%s\n' \
		    "$(sha256sum "$out/native-root" | awk '{ print $1 }')"
		printf 'native_resources_sha256=%s\n' \
		    "$(sha256sum "$out/native-resources" | awk '{ print $1 }')"
		if [ -n "$rollback_auth" ]; then
			printf 'native_rollback_sha256=%s\n' \
			    "$(sha256sum "$out/native-rollback" | awk '{ print $1 }')"
			printf 'rollback_auth_header_sha256=%s\n' \
			    "$(sha256sum "$rollback_auth/rollback-auth.h" | awk '{ print $1 }')"
			printf 'rollback_auth_inputs_sha256=%s\n' \
			    "$(sha256sum "$rollback_auth/inputs" | awk '{ print $1 }')"
		fi
		printf 'native_developer_spawn_sha256=%s\n' \
		    "$(sha256sum "$out/native-developer-spawn" | awk '{ print $1 }')"
		printf 'native_developer_boot_linux_sha256=%s\n' \
		    "$(sha256sum "$out/native-developer-boot-linux" | awk '{ print $1 }')"
		printf 'native_developer_steam_sha256=%s\n' \
		    "$(sha256sum "$out/native-developer-steam" | awk '{ print $1 }')"
		printf 'native_developer_sinty_sha256=%s\n' \
		    "$(sha256sum "$out/native-developer-sinty" | awk '{ print $1 }')"
		printf 'native_developer_dynamic_linux_sha256=%s\n' \
		    "$(sha256sum "$out/native-developer-dynamic-linux" | awk '{ print $1 }')"
		printf 'developer_boot_target_sha256=%s\n' \
		    "$(sha256sum "$out/developer-boot-target" | awk '{ print $1 }')"
		printf 'native_developer_linux_spawn_sha256=%s\n' \
		    "$(sha256sum "$out/native-developer-linux-spawn" | awk '{ print $1 }')"
		printf 'developer_target_sha256=%s\n' \
		    "$(sha256sum "$out/developer-target" | awk '{ print $1 }')"
		printf 'developer_linux_target_sha256=%s\n' \
		    "$(sha256sum "$out/developer-linux-target" | awk '{ print $1 }')"
		if [ "$arch" = amd64 ]; then
			printf 'developer_linux32_target_sha256=%s\n' \
			    "$(sha256sum "$out/developer-linux32-target" | awk '{ print $1 }')"
		fi
		printf 'native_atom_sha256=%s\n' \
		    "$(sha256sum "$out/native-atom" | awk '{ print $1 }')"
		printf 'native_sxi_launch_sha256=%s\n' \
		    "$(sha256sum "$out/native-sxi-launch" | awk '{ print $1 }')"
		printf 'native_state_launch_sha256=%s\n' \
		    "$(sha256sum "$out/native-state-launch" | awk '{ print $1 }')"
		printf 'native_compat_launch_sha256=%s\n' \
		    "$(sha256sum "$out/native-compat-launch" | awk '{ print $1 }')"
		printf 'native_linux_launch_sha256=%s\n' \
		    "$(sha256sum "$out/native-linux-launch" | awk '{ print $1 }')"
		printf 'compat_linux_target_sha256=%s\n' \
		    "$(sha256sum "$out/compat-linux-target" | awk '{ print $1 }')"
		printf '%s\n' 'linux_matrix_cases=17'
		if [ "$arch" = amd64 ]; then
			printf 'compat_linux32_target_sha256=%s\n' \
			    "$(sha256sum "$out/compat-linux32-target" | awk '{ print $1 }')"
			printf '%s\n' 'linux32_matrix_cases=17'
		fi
		printf 'native_sxi_entry_sha256=%s\n' \
		    "$(sha256sum "$out/native-sxi-entry" | awk '{ print $1 }')"
		for sxi_binary in native-sxi-entry-1 native-sxi-entry-2 \
		    native-sxi-update; do
			printf '%s_sha256=%s\n' "$(printf '%s' "$sxi_binary" | tr '-' '_')" \
			    "$(sha256sum "$out/$sxi_binary" | awk '{ print $1 }')"
		done
		printf 'compat_freebsd_target_sha256=%s\n' \
		    "$(sha256sum "$out/compat-freebsd-target" | awk '{ print $1 }')"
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
			printf 'runtime_code_inventory_sha256=%s\n' \
			    "$(sha256sum "$out/runtime-code-inventory" | awk '{ print $1 }')"
		fi
		printf 'compiler=%s\n' "$($cc --version | sed -n '1p')"
		printf 'linker=%s\n' "$("$linker" --version | sed -n '1p')"
		printf 'linker_sha256=%s\n' \
		    "$(sha256sum "$(readlink -f "$linker")" | awk '{ print $1 }')"
		printf 'archiver=%s\n' "$($ar --version | sed -n '1p')"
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
