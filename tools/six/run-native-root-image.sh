#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

root=$(CDPATH='' cd -- "$(dirname "$0")/../.." && pwd)
run_id=${1:-native-root1}

case "$run_id" in
	''|.|..|*[!A-Za-z0-9._-]*)
		echo "invalid run ID: $run_id" >&2
		exit 2
		;;
esac

lab_root=${SIX_LAB_ROOT:-$root/..}
obj_root=$lab_root/six-obj
kernel_run=${SIX_KERNEL_RUN:-native-root1}
world_run=${SIX_WORLD_RUN:-native-root1}
native_run=${SIX_NATIVE_RUN:-native-root1}
kernel_root=$obj_root/amd64/$kernel_run
kernel_stage=${SIX_KERNEL_STAGE:-$kernel_root/stage/boot/SIX}
kernel_build=${SIX_KERNEL_BUILD:-$kernel_root/six-kernel-build.manifest}
world_root=$obj_root/world/amd64/$world_run
world_stage=${SIX_WORLD_STAGE:-$world_root/stage}
world_build=${SIX_WORLD_BUILD:-$world_root/six-world-build.manifest}
native_artifacts=${SIX_NATIVE_ARTIFACTS:-$obj_root/native-abi/amd64/$native_run}
target_base=${SIX_TARGET_BASE:-$obj_root/images/amd64/run7/six-atom.qcow2}
target_inputs=${SIX_TARGET_INPUTS:-$obj_root/images/amd64/run7/image-inputs}
prepared_base=${SIX_PREPARED_BASE:-$lab_root/freebsd-boot/artifacts/prepared-base.qcow2}
builder_base=${SIX_BUILDER_BASE:-$lab_root/freebsd-boot/artifacts/FreeBSD-15.1-RELEASE-amd64-BASIC-CLOUDINIT-ufs.qcow2}
trust_anchor=${SIX_LOADER_TRUST_ANCHOR:-}
signing_key=${SIX_SIGNING_KEY:-}
signer_certs=${SIX_SIGNER_CERTS:-$trust_anchor}
efi_signing_key=${SIX_EFI_SIGNING_KEY:-}
efi_signing_cert=${SIX_EFI_SIGNING_CERT:-}
secure_ovmf_code=${SIX_SECURE_OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.snakeoil.fd}
secure_ovmf_vars=${SIX_SECURE_OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.snakeoil.fd}
native_dir=$root/tools/six/native-root
run_root=${SIX_IMAGE_ROOT:-$obj_root/images/amd64}
run_dir=$run_root/$run_id
free_floor_gib=${SIX_FREE_FLOOR_GIB:-20}
case "$free_floor_gib" in
	''|*[!0-9]*)
		echo "invalid free-space floor: $free_floor_gib" >&2
		exit 2
		;;
esac
minimum_kb=$((free_floor_gib * 1024 * 1024))
run_budget_gib=${SIX_RUN_BUDGET_GIB:-6}
case "$run_budget_gib" in
	''|0|*[!0-9]*)
		echo "SIX_RUN_BUDGET_GIB must be a positive integer" >&2
		exit 2
		;;
esac
run_budget_kb=$((run_budget_gib * 1024 * 1024))
overlay_limit_bytes=2684354560
log_limit_bytes=67108864
allow_tcg=${SIX_ALLOW_TCG:-0}
compact_evidence=${SIX_EVIDENCE_COMPACT:-0}
diagnostic=${SIX_GATE_DIAGNOSTIC:-0}
gate_scope=${SIX_GATE_SCOPE:-full}
gate_parallel=${SIX_GATE_PARALLEL:-1}
developer_target=${SIX_DEVELOPER_TARGET:-bsd}
developer_runtime=${SIX_DEVELOPER_RUNTIME:-}
developer_dynamic=0
developer_complete=0
case "$developer_target" in
	steam)
		developer_complete=1
		;;
	linuxdynamic32)
		developer_dynamic=1
		linux_runtime_bits=32
		linux_elf_class=ELF32
		linux_elf_machine='Intel 80386'
		linux_interpreter_path=/lib/ld-linux.so.2
		linux_guest_libc=/compat/linux/lib/libc.so.6
		;;
	linuxdynamic64)
		developer_dynamic=1
		linux_runtime_bits=64
		linux_elf_class=ELF64
		linux_elf_machine='Advanced Micro Devices X86-64'
		linux_interpreter_path=/lib64/ld-linux-x86-64.so.2
		linux_guest_libc=/compat/linux/lib64/libc.so.6
		;;
esac
boot_linux_default=0
case "$developer_target" in
	linux32|linux64)
		boot_linux_default=1
		;;
esac
boot_linux=${SIX_DEVELOPER_BOOT_LINUX:-$boot_linux_default}
case "$boot_linux" in
	0|1) ;;
	*)
		echo "SIX_DEVELOPER_BOOT_LINUX must be 0 or 1" >&2
		exit 2
		;;
esac
if [ "$boot_linux" -eq 1 ] &&
    { [ "$gate_scope" != developer ] ||
    { [ "$developer_target" != bsd ] && [ "$developer_target" != linux32 ] &&
    [ "$developer_target" != linux64 ] && [ "$developer_dynamic" -ne 1 ] &&
    [ "$developer_complete" -ne 1 ]; }; }; then
	echo "the boot Linux probe requires a developer gate" >&2
	exit 2
fi
if [ "$boot_linux_default" -eq 1 ] && [ "$boot_linux" -ne 1 ]; then
	echo "the Linux memory probe requires the boot Linux service" >&2
	exit 2
fi
case "$developer_target" in
	bsd|linux32|linux64|linuxdynamic32|linuxdynamic64|steam)
		;;
	*)
		echo "invalid SIX_DEVELOPER_TARGET" >&2
		exit 2
		;;
esac
if [ "$gate_scope" != developer ] && [ "$developer_target" != bsd ]; then
	echo "a developer target requires the developer gate scope" >&2
	exit 2
fi
if [ "$developer_dynamic" -eq 1 ] || [ "$developer_complete" -eq 1 ]; then
	test "$boot_linux" = 1
	case "$developer_runtime" in
	/*)
		;;
	*)
		echo "external runtime requires an absolute runtime directory" >&2
		exit 2
		;;
	esac
elif [ -n "$developer_runtime" ]; then
	echo "runtime inputs require a dynamic Linux or Steam target" >&2
	exit 2
fi
measured_boot=$root/tools/six/tpm/measured-boot-positive.sh
swtpm_env=$root/tools/six/tpm/swtpm-env.sh
seal_blob=$root/tools/six/tpm/seal-blob.sh

for setting in "$allow_tcg" "$compact_evidence" "$diagnostic"; do
	case "$setting" in
		0|1)
			;;
		*)
			echo "SIX_ALLOW_TCG, SIX_EVIDENCE_COMPACT, and SIX_GATE_DIAGNOSTIC must be 0 or 1" >&2
			exit 2
			;;
	esac
done

case "$gate_scope" in
	full|s4|s5s6|sxi|sxi-demo|sxi-update|mts|resources|linux|developer)
		;;
	*)
		echo "SIX_GATE_SCOPE must be full, s4, s5s6, sxi, sxi-demo, sxi-update, mts, resources, linux, or developer" >&2
		exit 2
		;;
esac

provenance=${SIX_PROVENANCE_MODE:-main}

case "$provenance" in
	main)
		;;
	candidate)
		case "$run_id" in
			candidate-*)
				;;
			*)
				echo "candidate provenance requires a run ID that begins with candidate-" >&2
				exit 2
				;;
		esac
		;;
	*)
		echo "SIX_PROVENANCE_MODE must be main or candidate" >&2
		exit 2
		;;
esac
if [ "$diagnostic" -eq 1 ] && [ "$provenance" != candidate ]; then
	echo "diagnostic mode requires candidate provenance" >&2
	exit 2
fi
case "$gate_scope" in
s4|s5s6|sxi|sxi-demo|sxi-update|mts|resources|linux|developer)
	if [ "$provenance" != candidate ]; then
		echo "the focused $gate_scope gate requires candidate provenance" >&2
		exit 2
	fi
	if [ "$diagnostic" -eq 1 ]; then
		echo "SIX_GATE_SCOPE=$gate_scope is already a focused candidate gate" >&2
		exit 2
	fi
	;;
esac

for command_name in awk chmod cloud-localds cmp cp df du find genisoimage git \
    grep mkdir openssl prlimit python3 qemu-img qemu-system-x86_64 readelf \
    realpath rm sbsign sbverify sed sha256sum sort stat tail tee timeout tr wc; do
	command -v "$command_name" >/dev/null 2>&1 || {
		echo "missing command: $command_name" >&2
		exit 1
	}
done
case "$gate_scope" in
s4|s5s6|mts|sxi|sxi-update|resources|linux|developer)
	test -x "$measured_boot" || {
		echo "missing measured-boot harness: $measured_boot" >&2
		exit 1
	}
	;;
esac

lab_root=$(realpath "$lab_root")
obj_root=$lab_root/six-obj
run_root=${SIX_IMAGE_ROOT:-$obj_root/images/amd64}
run_dir=$run_root/$run_id
kernel_stage=$(realpath "$kernel_stage")
kernel_build=$(realpath "$kernel_build")
world_stage=$(realpath "$world_stage")
world_build=$(realpath "$world_build")
native_artifacts=$(realpath "$native_artifacts")
sxi_entry_source=${SIX_SXI_ENTRY_SOURCE:-$native_artifacts/native-sxi-entry}
sxi_entry_guest_path=${SIX_SXI_ENTRY_GUEST_PATH:-/usr/local/libexec/six-sxi-entry}
sxi_personality=${SIX_SXI_PERSONALITY:-native}
sxi_visible_console=${SIX_SXI_VISIBLE_CONSOLE:-0}
sxi_state_lifecycle=${SIX_SXI_STATE_LIFECYCLE:-0}
sxi_launcher_name=native-sxi-launch
sxi_launcher_key=native_sxi_launch_sha256
sxi_entry_source=$(realpath "$sxi_entry_source")
case "$sxi_state_lifecycle" in
0) ;;
1)
	if [ "$gate_scope" != sxi ] || [ "$sxi_personality" != native ] ||
	    [ "$sxi_entry_source" != "$native_artifacts/native-sxi-entry" ]; then
		echo "state lifecycle requires the stock native SXI entry and sxi scope" >&2
		exit 2
	fi
	sxi_launcher_name=native-state-launch
	sxi_launcher_key=native_state_launch_sha256
	;;
*)
	echo "invalid SIX_SXI_STATE_LIFECYCLE value" >&2
	exit 2
	;;
esac
case "$sxi_entry_guest_path" in
/usr/local/libexec/*)
	sxi_entry_name=${sxi_entry_guest_path#/usr/local/libexec/}
	case "$sxi_entry_name" in
	''|*/*|*[!A-Za-z0-9._-]*)
		echo "invalid SIX SXI entry guest path" >&2
		exit 2
		;;
	esac
	;;
*)
	echo "SIX_SXI_ENTRY_GUEST_PATH must name one file under /usr/local/libexec" >&2
	exit 2
	;;
esac
case "$sxi_personality" in
native|bsd|linux)
	;;
*)
	echo "SIX_SXI_PERSONALITY must be native, bsd, or linux" >&2
	exit 2
	;;
esac
case "$sxi_visible_console" in
0|1)
	;;
*)
	echo "SIX_SXI_VISIBLE_CONSOLE must be 0 or 1" >&2
	exit 2
	;;
esac
target_base=$(realpath "$target_base")
target_inputs=$(realpath "$target_inputs")
prepared_base=$(realpath "$prepared_base")
builder_base=$(realpath "$builder_base")
secure_ovmf_code=$(realpath "$secure_ovmf_code")
secure_ovmf_vars=$(realpath "$secure_ovmf_vars")

for input in "$trust_anchor" "$signing_key" "$signer_certs" \
    "$efi_signing_key" "$efi_signing_cert"; do
	if [ -z "$input" ] || [ ! -f "$input" ]; then
		echo "missing SIX signing input" >&2
		exit 1
	fi
done
trust_anchor=$(realpath "$trust_anchor")
signing_key=$(realpath "$signing_key")
signer_certs=$(realpath "$signer_certs")
efi_signing_key=$(realpath "$efi_signing_key")
efi_signing_cert=$(realpath "$efi_signing_cert")
case "$(stat -c '%a' "$signing_key")" in
	400|600)
		;;
	*)
		echo "the SIX signing key must have mode 0400 or 0600" >&2
		exit 1
		;;
esac
case "$(stat -c '%a' "$efi_signing_key")" in
	400|600)
		;;
	*)
		echo "the SIX EFI signing key must have mode 0400 or 0600" >&2
		exit 1
		;;
esac

for artifact in "$kernel_stage/kernel" "$kernel_build" \
	"$world_stage/boot/loader.efi" "$world_build" \
	"$native_artifacts/native-root" \
	"$native_artifacts/native-resources" \
	"$native_artifacts/native-developer-spawn" \
	"$native_artifacts/native-developer-linux-spawn" \
	"$native_artifacts/developer-target" \
	"$native_artifacts/native-atom" \
	"$native_artifacts/$sxi_launcher_name" \
	"$native_artifacts/native-sxi-entry" \
	"$native_artifacts/native-compat-launch" \
	"$native_artifacts/compat-freebsd-target" \
	"$native_artifacts/native-linux-launch" \
	"$native_artifacts/compat-linux-target" \
	"$native_artifacts/compat-linux32-target" \
	"$native_artifacts/native-context-fault" \
	"$native_artifacts/native-root-power-restricted" \
	"$native_artifacts/native-root-power-revoked" \
	"$native_artifacts/native-root-power-closed" \
	"$native_artifacts/exec-check" \
    "$native_artifacts/artifacts.sha256" \
    "$native_artifacts/build.manifest" "$target_base" "$target_inputs" \
    "$prepared_base" "$builder_base" \
	/usr/share/OVMF/OVMF_CODE_4M.fd \
	/usr/share/OVMF/OVMF_VARS_4M.fd \
	"$secure_ovmf_code" "$secure_ovmf_vars" \
	"$native_dir/image-user-data" "$native_dir/image-meta-data" \
	"$native_dir/image-provision.local" \
	"$native_dir/provision-image.sh" "$native_dir/loader.conf" \
	"$native_dir/loader.conf.local" "$native_dir/loader.ve.strict" \
	"$root/tools/six/sign-launch-manifest.sh" \
	"$root/tools/six/sxi/build-admission.py" \
	"$root/tools/six/sign-boot-manifest.sh" \
	"$root/tools/six/sign-efi-loader.sh"; do
	test -e "$artifact" || {
		echo "missing native-root gate input: $artifact" >&2
		exit 1
	}
done

source_status=$(git -C "$root" status --porcelain --untracked-files=normal)
source_status_sha256=$(printf '%s' "$source_status" | sha256sum | awk '{ print $1 }')
if [ -z "$source_status" ]; then
	source_state=clean
else
	source_state=dirty
fi
if [ "$diagnostic" -eq 0 ] &&
    { [ "$gate_scope" = full ] || [ "$gate_scope" = resources ] ||
    [ "$gate_scope" = developer ] || [ "$gate_scope" = linux ]; } &&
    [ -n "$source_status" ]; then
	echo "the SIX source tree is not clean" >&2
	exit 1
fi
source_commit=$(git -C "$root" rev-parse HEAD)
source_tree=$(git -C "$root" rev-parse 'HEAD^{tree}')
source_branch=$(git -C "$root" rev-parse --abbrev-ref HEAD)
if [ "$source_branch" = HEAD ]; then
	source_branch=detached
fi
origin_commit=$(git -C "$root" rev-parse origin/main)
if [ "$provenance" = main ]; then
	test "$source_commit" = "$origin_commit" || {
		echo "local main does not match origin/main" >&2
		exit 1
	}
else
	test "$source_commit" != "$origin_commit" || {
		echo "candidate provenance requires a commit that is not origin/main" >&2
		exit 1
	}
	echo "SIX provenance is CANDIDATE: branch $source_branch commit $source_commit is not origin/main; this run is NOT a main-line certification" >&2
fi

manifest_value()
{
	manifest_file=$1
	manifest_key=$2
	manifest_count=$(awk -F= -v key="$manifest_key" \
	    '$1 == key { count++ } END { print count + 0 }' "$manifest_file")
	test "$manifest_count" -eq 1 || {
		echo "expected one $manifest_key in $manifest_file" >&2
		exit 1
	}
	manifest_result=$(sed -n "s/^${manifest_key}=//p" "$manifest_file")
	test -n "$manifest_result" || {
		echo "missing $manifest_key in $manifest_file" >&2
		exit 1
	}
	printf '%s\n' "$manifest_result"
}

kernel_source_commit=$(manifest_value "$kernel_build" source_commit)
kernel_source_tree=$(manifest_value "$kernel_build" source_tree)
kernel_source_dirty=$(manifest_value "$kernel_build" source_dirty)
case "$kernel_source_dirty" in
	0|1)
		;;
	*)
		echo "invalid kernel source provenance" >&2
		exit 1
		;;
esac
if [ "$diagnostic" -eq 0 ] &&
    { [ "$gate_scope" = full ] || [ "$gate_scope" = resources ] ||
    [ "$gate_scope" = developer ] || [ "$gate_scope" = linux ]; }; then
	test "$kernel_source_commit" = "$source_commit"
	test "$kernel_source_tree" = "$source_tree"
	test "$kernel_source_dirty" = 0
fi
test "$(manifest_value "$kernel_build" machine)" = amd64
test "$(manifest_value "$kernel_build" stage)" = 1
kernel_kernconf=$(manifest_value "$kernel_build" kernconf)
if [ "$diagnostic" -eq 1 ] || [ "$gate_scope" = s4 ] ||
    [ "$gate_scope" = s5s6 ] ||
    [ "$gate_scope" = mts ] ||
    [ "$gate_scope" = resources ] || [ "$gate_scope" = developer ] ||
    [ "$gate_scope" = linux ] ||
    [ "$gate_scope" = sxi ] || [ "$gate_scope" = sxi-demo ]; then
	test "$kernel_kernconf" = SIX-DEV
elif [ "$gate_scope" = sxi-update ]; then
	case "$kernel_kernconf" in
	SIX|SIX-DEV) ;;
	*) exit 1 ;;
	esac
else
	test "$kernel_kernconf" = SIX
fi
test "$(manifest_value "$kernel_build" root_anchor_enabled)" = 0
test "$(manifest_value "$kernel_build" root_anchor_sha256)" = none
test "$(manifest_value "$kernel_build" root_anchor_json_sha256)" = none
test "$(manifest_value "$kernel_build" root_payload_sha256)" = none
expected_kernel_stage=$(realpath "$(dirname "$kernel_build")/stage/boot/$kernel_kernconf")
test "$kernel_stage" = "$expected_kernel_stage" || {
	echo "kernel stage does not belong to its build manifest" >&2
	exit 1
}
kernel_incremental=$(manifest_value "$kernel_build" incremental)
case "$kernel_incremental" in
	0|1)
		;;
	*)
		echo "invalid kernel incremental provenance" >&2
		exit 1
		;;
esac
world_source_commit=$(manifest_value "$world_build" source_commit)
world_source_tree=$(manifest_value "$world_build" source_tree)
world_source_dirty=$(manifest_value "$world_build" source_dirty)
case "$world_source_dirty" in
	0|1)
		;;
	*)
		echo "invalid world source provenance" >&2
		exit 1
		;;
esac
if [ "$diagnostic" -eq 0 ] &&
    { [ "$gate_scope" = full ] || [ "$gate_scope" = resources ] ||
    [ "$gate_scope" = developer ] || [ "$gate_scope" = linux ]; }; then
	test "$world_source_commit" = "$source_commit"
	test "$world_source_tree" = "$source_tree"
	test "$world_source_dirty" = 0
fi
test "$(manifest_value "$world_build" machine)" = amd64
test "$(manifest_value "$world_build" stage)" = 1
world_incremental=$(manifest_value "$world_build" incremental)
case "$world_incremental" in
	0|1)
		;;
	*)
		echo "invalid world incremental provenance" >&2
		exit 1
		;;
esac
test "$(manifest_value "$world_build" loader_veriexec)" = 1
test "$(manifest_value "$world_build" loader_efi_secureboot)" = 1
test "$(manifest_value "$world_build" loader_veriexec_vectx)" = 1
test "$(manifest_value "$world_build" loader_veriexec_pass_manifest)" = 1
test "$(manifest_value "$world_build" loader_veriexec_self_tests)" = 1
test "$(manifest_value "$world_build" loader_zfs)" = 0
trust_anchor_sha256=$(sha256sum "$trust_anchor" | awk '{ print $1 }')
test "$(manifest_value "$world_build" loader_trust_anchor_sha256)" = \
    "$trust_anchor_sha256"
test "$(manifest_value "$world_build" loader_generated_trust_anchor_sha256)" = \
    "$trust_anchor_sha256"
test "$(manifest_value "$world_build" loader_embedded_trust_anchor_sha256)" = \
    "$trust_anchor_sha256"
native_source_commit=$(manifest_value "$native_artifacts/build.manifest" source_commit)
native_source_tree=$(manifest_value "$native_artifacts/build.manifest" source_tree)
native_source_dirty=$(manifest_value "$native_artifacts/build.manifest" source_dirty)
case "$native_source_dirty" in
	0|1)
		;;
	*)
		echo "invalid native ABI source provenance" >&2
		exit 1
		;;
esac
if [ "$diagnostic" -eq 0 ] &&
    { [ "$gate_scope" = full ] || [ "$gate_scope" = resources ] ||
    [ "$gate_scope" = developer ] || [ "$gate_scope" = linux ]; }; then
	test "$native_source_commit" = "$source_commit"
	test "$native_source_tree" = "$source_tree"
	test "$native_source_dirty" = 0
fi
grep -Fx 'machine=amd64' "$native_artifacts/build.manifest" >/dev/null
(cd "$native_artifacts" && sha256sum -c artifacts.sha256)

openssl verify -CAfile "$trust_anchor" "$signer_certs" >/dev/null
if readelf -l "$native_artifacts/native-root" | grep -q ' INTERP '; then
	echo "the native launch root contains an ELF interpreter" >&2
	exit 1
fi
readelf -n "$native_artifacts/native-root" | grep -q 'SIX'
if readelf -l "$native_artifacts/native-atom" | grep -q ' INTERP '; then
	echo "native Atom contains an ELF interpreter" >&2
	exit 1
fi
readelf -n "$native_artifacts/native-atom" | grep -q 'SIX'
for sxi_binary in "$sxi_launcher_name" native-sxi-entry; do
	if readelf -l "$native_artifacts/$sxi_binary" | grep -q ' INTERP '; then
		echo "$sxi_binary contains an ELF interpreter" >&2
		exit 1
	fi
	readelf -n "$native_artifacts/$sxi_binary" | grep -q 'SIX'
done
if readelf -l "$native_artifacts/native-compat-launch" | \
    grep -q ' INTERP '; then
	echo "the compatibility launch root contains an ELF interpreter" >&2
	exit 1
fi
readelf -n "$native_artifacts/native-compat-launch" | grep -q 'SIX'
if readelf -l "$native_artifacts/compat-freebsd-target" | \
    grep -q ' INTERP '; then
	echo "the compatibility target contains an ELF interpreter" >&2
	exit 1
fi
if readelf -l "$native_artifacts/native-context-fault" | \
    grep -q ' INTERP '; then
	echo "the context-fault launch root contains an ELF interpreter" >&2
	exit 1
fi
readelf -n "$native_artifacts/native-context-fault" | grep -q 'SIX'

require_initial_capacity()
{
	available_kb=$(df -Pk "$run_root" | awk 'NR == 2 { print $4 }')
	required_kb=$((minimum_kb + run_budget_kb))
	if [ "$available_kb" -lt "$required_kb" ]; then
		echo "insufficient space to preserve the ${free_floor_gib} GiB SIX reserve" >&2
		exit 1
	fi
}

require_free_floor()
{
	available_kb=$(df -Pk "$run_root" | awk 'NR == 2 { print $4 }')
	if [ "$available_kb" -lt "$minimum_kb" ]; then
		echo "the native-root gate crossed the ${free_floor_gib} GiB free-space floor" >&2
		exit 1
	fi
	if [ -d "$run_dir" ]; then
		used_kb=$(du -sk "$run_dir" | awk '{ print $1 }')
		if [ "$used_kb" -gt "$run_budget_kb" ]; then
			echo "native-root gate exceeds the $run_budget_gib GiB capacity budget" >&2
			exit 1
		fi
	fi
}

require_overlay_limits()
{
	for overlay in "$@"; do
		overlay_size=$(stat -c '%s' "$overlay")
		if [ "$overlay_size" -gt "$overlay_limit_bytes" ]; then
			echo "overlay exceeds the 2.5 GiB file limit: $overlay" >&2
			exit 1
		fi
	done
}

mkdir -p "$run_root"
require_initial_capacity
if [ -e "$run_dir" ]; then
	echo "run directory already exists: $run_dir" >&2
	exit 1
fi
for private_key in "$signing_key" "$efi_signing_key"; do
	case "$private_key" in
	"$root"/*)
		echo "a private signing key cannot be stored in the source tree" >&2
		exit 1
		;;
	"$run_dir"/*)
		echo "a private signing key cannot be stored in gate evidence" >&2
		exit 1
		;;
	esac
done
mkdir "$run_dir"

inputs=$run_dir/inputs
mkdir "$inputs"
cp "$kernel_build" "$inputs/six-kernel-build.manifest"
cp "$world_build" "$inputs/six-world-build.manifest"
cp "$native_artifacts/native-root" "$inputs/native-root"
native_root_manifest_key=native_root_sha256
if [ "$gate_scope" = resources ]; then
	cp "$native_artifacts/native-resources" "$inputs/native-root"
	native_root_manifest_key=native_resources_sha256
	readelf -n "$inputs/native-root" | grep -q 'SIX'
	if readelf -l "$inputs/native-root" | grep -q ' INTERP '; then
		echo "the native resource test contains an ELF interpreter" >&2
		exit 1
	fi
fi
if [ "$gate_scope" = developer ]; then
	developer_personality=3
	native_root_manifest_key=native_developer_linux_spawn_sha256
	developer_manifest_key=developer_linux_target_sha256
	developer_binary=developer-linux-target
	case "$developer_target" in
	steam)
		developer_personality=2
		native_root_manifest_key=native_developer_steam_sha256
		cp "$native_artifacts/native-developer-steam" "$inputs/native-root"
		;;
	bsd)
		developer_personality=2
		native_root_manifest_key=native_developer_spawn_sha256
		developer_manifest_key=developer_target_sha256
		developer_binary=developer-target
		cp "$native_artifacts/native-developer-spawn" "$inputs/native-root"
		;;
	linux32)
		developer_manifest_key=developer_linux32_target_sha256
		developer_binary=developer-linux32-target
		cp "$native_artifacts/native-developer-linux-spawn" "$inputs/native-root"
		;;
	linux64)
		cp "$native_artifacts/native-developer-linux-spawn" "$inputs/native-root"
		;;
	linuxdynamic32|linuxdynamic64)
		native_root_manifest_key=native_developer_dynamic_linux_sha256
		cp "$native_artifacts/native-developer-dynamic-linux" "$inputs/native-root"
		;;
	esac
	if [ "$boot_linux" -eq 1 ] && [ "$developer_target" = bsd ]; then
		native_root_manifest_key=native_developer_boot_linux_sha256
		developer_manifest_key=developer_boot_target_sha256
		developer_binary=developer-boot-target
		cp "$native_artifacts/native-developer-boot-linux" "$inputs/native-root"
	fi
	if [ "$developer_complete" -eq 1 ]; then
		test -f "$developer_runtime/runtime.manifest"
		test ! -L "$developer_runtime/runtime.manifest"
		runtime_inventory=$developer_runtime/runtime-code.inventory
		if [ -e "$runtime_inventory" ] || [ -L "$runtime_inventory" ]; then
			test ! -e "$developer_runtime/runtime-elf.inventory"
			test ! -L "$developer_runtime/runtime-elf.inventory"
		else
			runtime_inventory=$developer_runtime/runtime-elf.inventory
		fi
		test -f "$runtime_inventory"
		test ! -L "$runtime_inventory"
		cp "$developer_runtime/runtime.manifest" "$inputs/runtime.manifest"
		cp "$runtime_inventory" "$inputs/runtime-code.inventory"
		runtime_inventory_sha256=$(manifest_value "$inputs/runtime.manifest" inventory_sha256)
		test "$(sha256sum "$inputs/runtime-code.inventory" | awk '{ print $1 }')" = "$runtime_inventory_sha256"
		test "$(manifest_value "$inputs/runtime.manifest" target_base_sha256)" = \
		    "$(sha256sum "$target_base" | awk '{ print $1 }')"
		test "$(manifest_value "$inputs/runtime.manifest" target_size_bytes)" = \
		    "$(manifest_value "$target_inputs" target_size_bytes)"
		test "$(manifest_value "$inputs/runtime.manifest" target_layout)" = cloud-ufs-p5-efi-p2
		test -f "$world_stage/bin/sh"
		test ! -L "$world_stage/bin/sh"
		cp "$world_stage/bin/sh" "$inputs/developer-target"
		readelf -h "$inputs/developer-target" | grep -Fq 'Advanced Micro Devices X86-64'
		readelf -h "$inputs/developer-target" | grep -Fq 'FreeBSD'
		readelf -l "$inputs/developer-target" | grep -Fq \
		    '[Requesting program interpreter: /libexec/ld-elf.so.1]'
	elif [ "$developer_dynamic" -eq 1 ]; then
		for name in entry interpreter libc; do
			test -f "$developer_runtime/$name"
			test ! -L "$developer_runtime/$name"
			expected=$(manifest_value "$developer_runtime/runtime.manifest" "${name}_sha256")
			test "${#expected}" = 64
			test "$(sha256sum "$developer_runtime/$name" | awk '{ print $1 }')" = "$expected"
			cp "$developer_runtime/$name" "$inputs/linux-$name"
			test "$(sha256sum "$inputs/linux-$name" | awk '{ print $1 }')" = "$expected"
			readelf -h "$inputs/linux-$name" | grep -Fq "$linux_elf_machine"
			readelf -h "$inputs/linux-$name" | grep -Fq "$linux_elf_class"
		done
		readelf -l "$inputs/linux-entry" | grep -Fq "[Requesting program interpreter: $linux_interpreter_path]"
		readelf -d "$inputs/linux-entry" > "$inputs/linux-entry.dynamic"
		test "$(grep -Fc '(NEEDED)' "$inputs/linux-entry.dynamic")" = 1
		grep -Fq 'Shared library: [libc.so.6]' "$inputs/linux-entry.dynamic"
		cp "$developer_runtime/runtime.manifest" "$inputs/linux-runtime.manifest"
		cp "$inputs/linux-entry" "$inputs/developer-target"
		linux_interpreter_sha256=$(sha256sum "$inputs/linux-interpreter" | awk '{ print $1 }')
		linux_libc_sha256=$(sha256sum "$inputs/linux-libc" | awk '{ print $1 }')
	else
		cp "$native_artifacts/$developer_binary" "$inputs/developer-target"
		test "$(sha256sum "$inputs/developer-target" | awk '{ print $1 }')" = \
		    "$(manifest_value "$native_artifacts/build.manifest" "$developer_manifest_key")"
	fi
	developer_target_sha256=$(sha256sum "$inputs/developer-target" | awk '{ print $1 }')
	readelf -n "$inputs/native-root" | grep -q 'SIX'
	if readelf -l "$inputs/native-root" | grep -q ' INTERP '; then
		echo "the native developer supervisor contains an ELF interpreter" >&2
		exit 1
	fi
fi
cp "$native_artifacts/native-atom" "$inputs/native-atom"
cp "$native_artifacts/$sxi_launcher_name" "$inputs/native-sxi-launch"
cp "$sxi_entry_source" "$inputs/native-sxi-entry"
cp "$native_artifacts/native-compat-launch" \
    "$inputs/native-compat-launch"
cp "$native_artifacts/compat-freebsd-target" \
    "$inputs/compat-freebsd-target"
cp "$native_artifacts/native-linux-launch" "$inputs/native-linux-launch"
cp "$native_artifacts/compat-linux-target" "$inputs/compat-linux-target"
cp "$native_artifacts/compat-linux32-target" "$inputs/compat-linux32-target"
cp "$native_artifacts/native-context-fault" "$inputs/native-context-fault"
cp "$native_artifacts/native-root-power-restricted" \
    "$inputs/native-root-power-restricted"
cp "$native_artifacts/native-root-power-revoked" \
    "$inputs/native-root-power-revoked"
cp "$native_artifacts/native-root-power-closed" \
    "$inputs/native-root-power-closed"
cp "$native_artifacts/exec-check" "$inputs/compat-root"
cp "$native_artifacts/artifacts.sha256" \
    "$inputs/native-artifacts.sha256"
cp "$native_artifacts/build.manifest" "$inputs/native-build.manifest"
cp "$trust_anchor" "$inputs/ta_sig.pem"
cp "$signer_certs" "$inputs/signer.certs"
cp "$efi_signing_cert" "$inputs/efi-signer.pem"
chmod 0444 "$inputs/ta_sig.pem" "$inputs/signer.certs" \
    "$inputs/efi-signer.pem"
printf '%s\n' 'SIX SXI runtime manifest evidence' > "$inputs/sxi-manifest"
printf '%s\n' 'SIX SXI runtime publisher evidence' > "$inputs/sxi-publisher"
sxi_release_id=$(sha256sum "$inputs/native-sxi-entry" | awk '{ print $1 }')
SIX_SXI_PERSONALITY=$sxi_personality \
python3 -B "$root/tools/six/sxi/build-admission.py" \
    "$inputs/sxi-admission" org.singularity.runtime 1 1 1 amd64 \
    "$sxi_entry_guest_path" \
    /usr/local/share/six-sxi/Manifest.cose \
    /usr/local/share/six-sxi/Publisher.certs \
    "$inputs/native-sxi-entry" "$inputs/sxi-manifest" \
    "$inputs/sxi-publisher" "$sxi_release_id" >/dev/null
chmod 0444 "$inputs/sxi-admission" "$inputs/sxi-manifest" \
    "$inputs/sxi-publisher"
cp "$native_artifacts/native-sxi-update" "$inputs/native-sxi-update"
slots=$inputs/sxi-slots
mkdir "$slots"
cp "$inputs/sxi-publisher" "$slots/publisher"
for release in 1 2; do
	cp "$native_artifacts/native-sxi-entry-$release" "$slots/slot-$release.entry"
	printf 'SIX SXI slot %s manifest evidence\n' "$release" > \
	    "$slots/slot-$release.manifest"
	python3 -B "$root/tools/six/sxi/build-admission.py" \
	    "$slots/slot-$release.admission" org.singularity.runtime \
	    "$release" 1 1 amd64 "/usr/local/libexec/six-sxi-slot-$release" \
	    "/usr/local/share/six-sxi/slot-$release.manifest" \
	    /usr/local/share/six-sxi/Publisher.certs \
	    "$slots/slot-$release.entry" "$slots/slot-$release.manifest" \
	    "$slots/publisher" \
	    "$(sha256sum "$slots/slot-$release.entry" | awk '{ print $1 }')" \
	    >/dev/null
done
python3 -B "$root/tools/six/sxi/build-admission.py" \
    "$slots/slot-forged.admission" org.singularity.runtime 2 1 1 amd64 \
    /usr/local/libexec/six-sxi-slot-1 \
    /usr/local/share/six-sxi/slot-1.manifest \
    /usr/local/share/six-sxi/Publisher.certs \
    "$slots/slot-2.entry" "$slots/slot-1.manifest" "$slots/publisher" \
    "$(sha256sum "$slots/slot-2.entry" | awk '{ print $1 }')" >/dev/null
python3 -I -c 'import sys
data = bytearray(open(sys.argv[1], "rb").read())
data[-1] ^= 1
open(sys.argv[2], "wb").write(data)' "$slots/slot-2.admission" \
    "$slots/slot-tampered.admission"
cmp -s "$slots/slot-2.admission" "$slots/slot-tampered.admission" && exit 1
{
	for release in 1 2; do
		printf '/usr/local/share/six-sxi/slot-%s.admission six_sxi_admission slot-%s.admission\n' \
		    "$release" "$release"
		printf '/usr/local/libexec/six-sxi-slot-%s six_launch_sxi slot-%s.entry\n' \
		    "$release" "$release"
		printf '/usr/local/share/six-sxi/slot-%s.manifest six_sxi_manifest slot-%s.manifest\n' \
		    "$release" "$release"
	done
	printf '%s\n' '/usr/local/share/six-sxi/Publisher.certs six_sxi_publisher publisher'
	printf '%s\n' '/usr/local/share/six-sxi/slot-forged.admission six_sxi_admission slot-forged.admission'
	printf '%s\n' '/usr/local/share/six-sxi/slot-tampered.admission unlisted slot-tampered.admission'
} > "$inputs/sxi-slots.list"
chmod 0444 "$slots"/* "$inputs/sxi-slots.list"

signed_efi=$run_dir/signed-efi
"$root/tools/six/sign-efi-loader.sh" \
    "$world_stage/boot/loader.efi" "$efi_signing_key" \
    "$efi_signing_cert" "$signed_efi"
cp -Rp "$world_stage/boot" "$inputs/boot"
chmod -R u+w "$inputs/boot"
if [ -e "$inputs/boot/SIX" ]; then
	rm -r "$inputs/boot/SIX"
fi
cp -Rp "$kernel_stage" "$inputs/boot/SIX"
cp "$signed_efi/loader.efi" "$inputs/boot/loader.efi"
cp "$native_dir/loader.conf" "$inputs/boot/loader.conf"
cp "$native_dir/loader.conf.local" "$inputs/boot/loader.conf.local"
if [ "$gate_scope" = developer ]; then
	sed -i 's/^vfs.six.development_root_rw="1"$/vfs.six.development_root_rw="0"/' \
	    "$inputs/boot/loader.conf.local"
	grep -Fxq 'vfs.six.development_root_rw="0"' \
	    "$inputs/boot/loader.conf.local"
fi
if [ "$developer_complete" -eq 1 ]; then
	printf '%s\n' 'hint.uart.1.at="isa"' 'hint.uart.1.port="0x2f8"' \
	    'hint.uart.1.irq="3"' >> "$inputs/boot/loader.conf.local"
fi
if [ "$boot_linux" -eq 1 ]; then
	readelf -sW "$inputs/boot/SIX/kernel" > "$inputs/kernel.symbols"
	for module in linprocfs linsysfs fdescfs tmpfs; do
		if awk -v name="${module}_vfsconf" \
		    '$8 == name { found = 1 } END { exit !found }' \
		    "$inputs/kernel.symbols"; then
			printf 'SIX_BOOT_LINUX_VFS_INPUT type=%s source=builtin\n' \
			    "$module"
			continue
		fi
		test -f "$inputs/boot/SIX/$module.ko"
		printf '%s_load="YES"\n' "$module" >> "$inputs/boot/loader.conf.local"
		printf 'SIX_BOOT_LINUX_VFS_INPUT type=%s source=module\n' "$module"
	done
fi
if [ "$sxi_visible_console" -eq 1 ]; then
	sed -i 's/^console="comconsole"$/console="comconsole,efi"/' \
	    "$inputs/boot/loader.conf.local"
fi
cp "$native_dir/loader.ve.strict" "$inputs/boot/loader.ve.strict"
rm -f "$inputs/boot/manifest" "$inputs/boot/manifest.sig" \
    "$inputs/boot/manifest.certs" "$inputs/boot/six.manifest" \
    "$inputs/boot/six.manifest.sig" "$inputs/boot/six.manifest.certs"
signed_boot=$run_dir/signed-boot
"$root/tools/six/sign-boot-manifest.sh" "$inputs/boot" \
    "$signing_key" "$inputs/signer.certs" "$signed_boot"
cp "$signed_boot/manifest" "$signed_boot/manifest.sig" \
    "$signed_boot/manifest.certs" "$inputs/boot/"
chmod -R a-w "$inputs/boot"

kernel_files=$run_dir/kernel-stage.sha256
(
	cd "$inputs/boot/SIX"
	find . -type f -printf '%P\n' | LC_ALL=C sort |
	while IFS= read -r relative; do
		sha256sum "$relative"
	done
) > "$kernel_files"
kernel_links=$run_dir/kernel-stage.links
(
	cd "$inputs/boot/SIX"
	find . -type l -printf '%P\t%l\n' | LC_ALL=C sort
) > "$kernel_links"
boot_files=$run_dir/boot-tree.sha256
(
	cd "$inputs/boot"
	find . \( -type f -o -type l \) -printf '%P\n' | LC_ALL=C sort |
	while IFS= read -r relative; do
		sha256sum "$relative"
	done
) > "$boot_files"
boot_links=$run_dir/boot-tree.links
(
	cd "$inputs/boot"
	find . -type l -printf '%P\t%l\n' | LC_ALL=C sort
) > "$boot_links"
module_count=$(find "$inputs/boot/SIX" -type f -name '*.ko' | \
    wc -l | tr -d ' ')
test "$module_count" -gt 0
kernel_sha256=$(sha256sum "$inputs/boot/SIX/kernel" | awk '{ print $1 }')
unsigned_loader_sha256=$(sha256sum "$world_stage/boot/loader.efi" | \
    awk '{ print $1 }')
signed_loader_sha256=$(sha256sum "$inputs/boot/loader.efi" | \
    awk '{ print $1 }')
native_root_sha256=$(sha256sum "$inputs/native-root" | awk '{ print $1 }')
native_atom_sha256=$(sha256sum "$inputs/native-atom" | awk '{ print $1 }')
native_sxi_launch_sha256=$(sha256sum "$inputs/native-sxi-launch" | \
    awk '{ print $1 }')
native_sxi_entry_sha256=$(sha256sum "$inputs/native-sxi-entry" | \
    awk '{ print $1 }')
sxi_admission_sha256=$(sha256sum "$inputs/sxi-admission" | awk '{ print $1 }')
sxi_manifest_sha256=$(sha256sum "$inputs/sxi-manifest" | awk '{ print $1 }')
sxi_publisher_sha256=$(sha256sum "$inputs/sxi-publisher" | awk '{ print $1 }')
native_compat_launch_sha256=$(sha256sum \
    "$inputs/native-compat-launch" | awk '{ print $1 }')
compat_freebsd_target_sha256=$(sha256sum \
    "$inputs/compat-freebsd-target" | awk '{ print $1 }')
native_linux_launch_sha256=$(sha256sum "$inputs/native-linux-launch" | \
    awk '{ print $1 }')
compat_linux_target_sha256=$(sha256sum "$inputs/compat-linux-target" | \
    awk '{ print $1 }')
compat_linux32_target_sha256=$(sha256sum "$inputs/compat-linux32-target" | \
    awk '{ print $1 }')
native_context_fault_sha256=$(sha256sum "$inputs/native-context-fault" | \
    awk '{ print $1 }')
restricted_root_sha256=$(sha256sum \
    "$inputs/native-root-power-restricted" | awk '{ print $1 }')
revoked_root_sha256=$(sha256sum "$inputs/native-root-power-revoked" | \
    awk '{ print $1 }')
closed_root_sha256=$(sha256sum "$inputs/native-root-power-closed" | \
    awk '{ print $1 }')
compat_root_sha256=$(sha256sum "$inputs/compat-root" | awk '{ print $1 }')
boot_manifest_sha256=$(sha256sum "$inputs/boot/manifest" | awk '{ print $1 }')
target_base_sha256=$(sha256sum "$target_base" | awk '{ print $1 }')
prepared_base_sha256=$(sha256sum "$prepared_base" | awk '{ print $1 }')
builder_base_sha256=$(sha256sum "$builder_base" | awk '{ print $1 }')
ovmf_code_sha256=$(sha256sum /usr/share/OVMF/OVMF_CODE_4M.fd | \
    awk '{ print $1 }')
ovmf_vars_sha256=$(sha256sum /usr/share/OVMF/OVMF_VARS_4M.fd | \
    awk '{ print $1 }')
secure_ovmf_code_sha256=$(sha256sum "$secure_ovmf_code" | awk '{ print $1 }')
secure_ovmf_vars_sha256=$(sha256sum "$secure_ovmf_vars" | awk '{ print $1 }')
target_size_bytes=$(manifest_value "$target_inputs" target_size_bytes)
state_volume_bytes=67108864
test "$(manifest_value "$kernel_build" kernel_sha256)" = "$kernel_sha256"
test "$(manifest_value "$kernel_build" stage_kernel_sha256)" = \
    "$kernel_sha256"
test "$(manifest_value "$kernel_build" module_count)" = "$module_count"
test "$(manifest_value "$kernel_build" stage_module_count)" = \
    "$module_count"
test "$(manifest_value "$kernel_build" stage_files_sha256)" = \
    "$(sha256sum "$kernel_files" | awk '{ print $1 }')"
test "$(manifest_value "$kernel_build" stage_links_sha256)" = \
    "$(sha256sum "$kernel_links" | awk '{ print $1 }')"
test "$(manifest_value "$world_build" stage_loader_sha256)" = \
    "$unsigned_loader_sha256"
test "$(manifest_value "$native_artifacts/build.manifest" \
    "$native_root_manifest_key")" = "$native_root_sha256"
test "$(manifest_value "$native_artifacts/build.manifest" \
    native_atom_sha256)" = "$native_atom_sha256"
test "$(manifest_value "$native_artifacts/build.manifest" \
    "$sxi_launcher_key")" = "$native_sxi_launch_sha256"
if [ "$sxi_entry_source" = "$native_artifacts/native-sxi-entry" ]; then
	test "$(manifest_value "$native_artifacts/build.manifest" \
	    native_sxi_entry_sha256)" = "$native_sxi_entry_sha256"
fi
test "$(manifest_value "$native_artifacts/build.manifest" \
    native_compat_launch_sha256)" = "$native_compat_launch_sha256"
test "$(manifest_value "$native_artifacts/build.manifest" \
    compat_freebsd_target_sha256)" = "$compat_freebsd_target_sha256"
test "$(manifest_value "$native_artifacts/build.manifest" \
    native_linux_launch_sha256)" = "$native_linux_launch_sha256"
test "$(manifest_value "$native_artifacts/build.manifest" \
    compat_linux_target_sha256)" = "$compat_linux_target_sha256"
test "$(manifest_value "$native_artifacts/build.manifest" \
    linux_matrix_cases)" = 17
test "$(manifest_value "$native_artifacts/build.manifest" \
    compat_linux32_target_sha256)" = "$compat_linux32_target_sha256"
test "$(manifest_value "$native_artifacts/build.manifest" \
    linux32_matrix_cases)" = 17
test "$(manifest_value "$native_artifacts/build.manifest" \
    native_context_fault_sha256)" = "$native_context_fault_sha256"
test "$(manifest_value "$native_artifacts/build.manifest" \
    native_root_power_restricted_sha256)" = "$restricted_root_sha256"
test "$(manifest_value "$native_artifacts/build.manifest" \
    native_root_power_revoked_sha256)" = "$revoked_root_sha256"
test "$(manifest_value "$native_artifacts/build.manifest" \
    native_root_power_closed_sha256)" = "$closed_root_sha256"
test "$(manifest_value "$native_artifacts/build.manifest" \
    compat_root_sha256)" = "$compat_root_sha256"
test "$(manifest_value "$native_artifacts/build.manifest" \
    artifact_count)" = \
    "$(wc -l < "$native_artifacts/artifacts.sha256" | tr -d ' ')"

readelf -h -l -n "$inputs/native-root" > "$run_dir/native-root.readelf"
readelf -h -l -n "$inputs/native-atom" > "$run_dir/native-atom.readelf"
readelf -h -l -n "$inputs/native-sxi-launch" > \
    "$run_dir/native-sxi-launch.readelf"
readelf -h -l -n "$inputs/native-sxi-entry" > \
    "$run_dir/native-sxi-entry.readelf"
readelf -h -l -n "$inputs/native-compat-launch" > \
    "$run_dir/native-compat-launch.readelf"
readelf -h -l "$inputs/compat-freebsd-target" > \
    "$run_dir/compat-freebsd-target.readelf"
readelf -h -l -n "$inputs/native-context-fault" > \
    "$run_dir/native-context-fault.readelf"
readelf -h -l "$inputs/compat-root" > "$run_dir/compat-root.readelf"
qemu-img info --backing-chain --output=json "$target_base" > \
    "$run_dir/target-base-chain.json"
if grep -F '"backing-filename"' "$run_dir/target-base-chain.json" \
    >/dev/null; then
	echo "the native-root target base must be standalone" >&2
	exit 1
fi
qemu-img check "$target_base" > "$run_dir/target-base-check.log"
qemu-img info --backing-chain --output=json "$prepared_base" > \
    "$run_dir/builder-base-chain.json"
grep -F "\"filename\": \"$builder_base\"" \
    "$run_dir/builder-base-chain.json" >/dev/null
qemu-img check "$prepared_base" > "$run_dir/prepared-base-check.log"

positive_signed=$run_dir/signed-launch-root
atom_signed=$run_dir/signed-atom
sxi_signed=$run_dir/signed-sxi-launch
compat_launch_signed=$run_dir/signed-compat-launch
linux_launch_signed=$run_dir/signed-linux-launch
linux32_launch_signed=$run_dir/signed-linux32-launch
context_fault_signed=$run_dir/signed-context-fault
lookalike_signed=$run_dir/signed-lookalike
compat_signed=$run_dir/signed-compatibility
restricted_signed=$run_dir/signed-power-restricted
revoked_signed=$run_dir/signed-power-revoked
closed_signed=$run_dir/signed-power-closed
if [ "$developer_complete" -eq 1 ]; then
	"$root/tools/six/sign-launch-manifest.sh" "$inputs/native-root" \
	    /usr/local/libexec/six-native-root "$signing_key" \
	    "$inputs/signer.certs" "$positive_signed" developer-runtime-launch \
	    "$inputs/developer-target" /usr/local/libexec/six-developer-target \
	    "$inputs/runtime-code.inventory" "$runtime_inventory_sha256"
elif [ "$gate_scope" = developer ] && [ "$developer_dynamic" -eq 1 ]; then
	"$root/tools/six/sign-launch-manifest.sh" "$inputs/native-root" \
	    /usr/local/libexec/six-native-root "$signing_key" \
	    "$inputs/signer.certs" "$positive_signed" developer-dynamic-launch \
	    "$inputs/developer-target" /usr/local/libexec/six-developer-target \
	    "$inputs/linux-interpreter" "/compat/linux$linux_interpreter_path" \
	    "$inputs/linux-libc" "$linux_guest_libc"
elif [ "$gate_scope" = developer ]; then
	"$root/tools/six/sign-launch-manifest.sh" "$inputs/native-root" \
	    /usr/local/libexec/six-native-root "$signing_key" \
	    "$inputs/signer.certs" "$positive_signed" developer-launch \
	    "$inputs/developer-target" /usr/local/libexec/six-developer-target
else
	"$root/tools/six/sign-launch-manifest.sh" "$inputs/native-root" \
	    /usr/local/libexec/six-native-root "$signing_key" \
	    "$inputs/signer.certs" "$positive_signed" launch-root
fi
"$root/tools/six/sign-launch-manifest.sh" "$inputs/native-atom" \
    /usr/local/libexec/six-native-root "$signing_key" \
    "$inputs/signer.certs" "$atom_signed" launch-root
"$root/tools/six/sign-launch-manifest.sh" "$inputs/native-sxi-launch" \
    /usr/local/libexec/six-native-root "$signing_key" \
    "$inputs/signer.certs" "$sxi_signed" sxi-launch \
    "$inputs/sxi-admission" /usr/local/libexec/six-sxi-admission \
    "$inputs/native-sxi-entry" "$sxi_entry_guest_path" \
    "$inputs/sxi-manifest" /usr/local/share/six-sxi/Manifest.cose \
    "$inputs/sxi-publisher" /usr/local/share/six-sxi/Publisher.certs
sxi_update_signed=$run_dir/signed-sxi-update
"$root/tools/six/sign-launch-manifest.sh" "$inputs/native-sxi-update" \
    /usr/local/libexec/six-native-root "$signing_key" \
    "$inputs/signer.certs" "$sxi_update_signed" sxi-update \
    "$inputs/sxi-slots.list" "$slots"
test "$(grep -c ' six_sxi_admission$' "$sxi_update_signed/six.manifest")" = 3
grep -F 'slot-tampered' "$sxi_update_signed/six.manifest" >/dev/null && exit 1
"$root/tools/six/sign-launch-manifest.sh" \
    "$inputs/native-compat-launch" \
    /usr/local/libexec/six-native-root "$signing_key" \
    "$inputs/signer.certs" "$compat_launch_signed" compat-launch \
    "$inputs/compat-freebsd-target" \
    /usr/local/libexec/six-compat-target
"$root/tools/six/sign-launch-manifest.sh" "$inputs/native-linux-launch" \
    /usr/local/libexec/six-native-root "$signing_key" \
    "$inputs/signer.certs" "$linux_launch_signed" compat-launch \
    "$inputs/compat-linux-target" /usr/local/libexec/six-compat-target
"$root/tools/six/sign-launch-manifest.sh" "$inputs/native-linux-launch" \
    /usr/local/libexec/six-native-root "$signing_key" \
    "$inputs/signer.certs" "$linux32_launch_signed" compat-launch \
    "$inputs/compat-linux32-target" /usr/local/libexec/six-compat-target
"$root/tools/six/sign-launch-manifest.sh" "$inputs/native-context-fault" \
    /usr/local/libexec/six-native-root "$signing_key" \
    "$inputs/signer.certs" "$context_fault_signed" launch-root
"$root/tools/six/sign-launch-manifest.sh" "$inputs/native-root" \
    /usr/local/libexec/six-native-root "$signing_key" \
    "$inputs/signer.certs" "$lookalike_signed" lookalike
"$root/tools/six/sign-launch-manifest.sh" "$inputs/compat-root" \
    /usr/local/libexec/six-native-root "$signing_key" \
    "$inputs/signer.certs" "$compat_signed" launch-root
"$root/tools/six/sign-launch-manifest.sh" \
    "$inputs/native-root-power-restricted" \
    /usr/local/libexec/six-native-root "$signing_key" \
    "$inputs/signer.certs" "$restricted_signed" launch-root
"$root/tools/six/sign-launch-manifest.sh" \
    "$inputs/native-root-power-revoked" \
    /usr/local/libexec/six-native-root "$signing_key" \
    "$inputs/signer.certs" "$revoked_signed" launch-root
"$root/tools/six/sign-launch-manifest.sh" \
    "$inputs/native-root-power-closed" \
    /usr/local/libexec/six-native-root "$signing_key" \
    "$inputs/signer.certs" "$closed_signed" launch-root
grep -Fx "/usr/local/libexec/six-native-root sha256=$native_root_sha256 six_launch_root" \
    "$positive_signed/six.manifest" >/dev/null
grep -Fx "/usr/local/libexec/six-native-root sha256=$native_atom_sha256 six_launch_root" \
    "$atom_signed/six.manifest" >/dev/null
grep -Fx "/usr/local/libexec/six-native-root sha256=$native_sxi_launch_sha256 six_launch_root" \
    "$sxi_signed/six.manifest" >/dev/null
grep -Fx "/usr/local/libexec/six-sxi-admission sha256=$sxi_admission_sha256 six_sxi_admission" \
    "$sxi_signed/six.manifest" >/dev/null
grep -Fx "$sxi_entry_guest_path sha256=$native_sxi_entry_sha256 six_launch_sxi" \
    "$sxi_signed/six.manifest" >/dev/null
grep -Fx "/usr/local/share/six-sxi/Manifest.cose sha256=$sxi_manifest_sha256 six_sxi_manifest" \
    "$sxi_signed/six.manifest" >/dev/null
grep -Fx "/usr/local/share/six-sxi/Publisher.certs sha256=$sxi_publisher_sha256 six_sxi_publisher" \
    "$sxi_signed/six.manifest" >/dev/null
grep -Fx "/usr/local/libexec/six-native-root sha256=$native_compat_launch_sha256 six_launch_root" \
    "$compat_launch_signed/six.manifest" >/dev/null
grep -Fx "/usr/local/libexec/six-compat-target sha256=$compat_freebsd_target_sha256 six_compat_image" \
    "$compat_launch_signed/six.manifest" >/dev/null
grep -Fx "/usr/local/libexec/six-native-root sha256=$native_linux_launch_sha256 six_launch_root" \
    "$linux_launch_signed/six.manifest" >/dev/null
grep -Fx "/usr/local/libexec/six-compat-target sha256=$compat_linux_target_sha256 six_compat_image" \
    "$linux_launch_signed/six.manifest" >/dev/null
grep -Fx "/usr/local/libexec/six-native-root sha256=$native_linux_launch_sha256 six_launch_root" \
    "$linux32_launch_signed/six.manifest" >/dev/null
grep -Fx "/usr/local/libexec/six-compat-target sha256=$compat_linux32_target_sha256 six_compat_image" \
    "$linux32_launch_signed/six.manifest" >/dev/null
grep -Fx "/usr/local/libexec/six-native-root sha256=$native_context_fault_sha256 six_launch_root" \
    "$context_fault_signed/six.manifest" >/dev/null
grep -Fx "/usr/local/libexec/six-native-root sha256=$native_root_sha256 six_launch_root_suffix" \
    "$lookalike_signed/six.manifest" >/dev/null
grep -Fx "/usr/local/libexec/six-native-root sha256=$compat_root_sha256 six_launch_root" \
    "$compat_signed/six.manifest" >/dev/null
grep -Fx "/usr/local/libexec/six-native-root sha256=$restricted_root_sha256 six_launch_root" \
    "$restricted_signed/six.manifest" >/dev/null
grep -Fx "/usr/local/libexec/six-native-root sha256=$revoked_root_sha256 six_launch_root" \
    "$revoked_signed/six.manifest" >/dev/null
grep -Fx "/usr/local/libexec/six-native-root sha256=$closed_root_sha256 six_launch_root" \
    "$closed_signed/six.manifest" >/dev/null

if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
	acceleration_args='-accel kvm -cpu host'
	acceleration=kvm
elif [ "$allow_tcg" -eq 1 ]; then
	acceleration_args='-accel tcg -cpu max'
	acceleration=tcg
else
	echo "the certified native-root gate requires KVM" >&2
	exit 1
fi

cp "$native_dir/image-user-data" "$run_dir/user-data"
cp "$native_dir/image-meta-data" "$run_dir/meta-data"
provision_local=$native_dir/image-provision.local
if [ "$developer_complete" -eq 1 ]; then
	sed -i 's#/dev/cd0#/dev/vtbd2#g' "$run_dir/user-data"
	sed 's#/dev/cd0#/dev/vtbd2#g' "$native_dir/image-provision.local" \
	    > "$inputs/image-provision.local"
	provision_local=$inputs/image-provision.local
fi
cp /usr/share/OVMF/OVMF_CODE_4M.fd "$run_dir/OVMF_CODE_4M.fd"
cp /usr/share/OVMF/OVMF_VARS_4M.fd "$run_dir/OVMF_VARS_4M.template.fd"
cp "$secure_ovmf_code" "$run_dir/OVMF_CODE_4M.secboot.fd"
cp "$secure_ovmf_vars" "$run_dir/OVMF_VARS_4M.secboot.template.fd"
qemu-system-x86_64 --version > "$run_dir/qemu.version"
test "$(sha256sum "$run_dir/OVMF_CODE_4M.fd" | awk '{ print $1 }')" = \
    "$ovmf_code_sha256"
test "$(sha256sum "$run_dir/OVMF_VARS_4M.template.fd" | \
    awk '{ print $1 }')" = "$ovmf_vars_sha256"
test "$(sha256sum "$run_dir/OVMF_CODE_4M.secboot.fd" | awk '{ print $1 }')" = \
    "$secure_ovmf_code_sha256"
test "$(sha256sum "$run_dir/OVMF_VARS_4M.secboot.template.fd" | \
    awk '{ print $1 }')" = "$secure_ovmf_vars_sha256"
cloud-localds "$run_dir/seed.iso" "$run_dir/user-data" \
    "$run_dir/meta-data"

write_mode_inputs()
{
	mode=$1
	signed=$2
	root_image=$3
	mode_inputs=$4
	root_image_sha256=$(sha256sum "$root_image" | awk '{ print $1 }')
	efi_loader_sha256=$signed_loader_sha256
	if [ "$mode" = firmware-reject ]; then
		efi_loader_sha256=$unsigned_loader_sha256
	fi
	{
		printf 'gate_mode=%s\n' "$mode"
		printf 'target_size_bytes=%s\n' "$target_size_bytes"
		printf 'state_volume_bytes=%s\n' "$state_volume_bytes"
		printf 'kernel_sha256=%s\n' "$kernel_sha256"
		printf 'kernel_stage_manifest_sha256=%s\n' \
		    "$(sha256sum "$kernel_files" | awk '{ print $1 }')"
		printf 'kernel_stage_links_sha256=%s\n' \
		    "$(sha256sum "$kernel_links" | awk '{ print $1 }')"
		printf 'kernel_module_count=%s\n' "$module_count"
		printf 'unsigned_loader_sha256=%s\n' "$unsigned_loader_sha256"
		printf 'signed_loader_sha256=%s\n' "$signed_loader_sha256"
		printf 'efi_loader_sha256=%s\n' "$efi_loader_sha256"
		printf 'boot_manifest_sha256=%s\n' "$boot_manifest_sha256"
		printf 'boot_tree_manifest_sha256=%s\n' \
		    "$(sha256sum "$boot_files" | awk '{ print $1 }')"
		printf 'boot_tree_links_sha256=%s\n' \
		    "$(sha256sum "$boot_links" | awk '{ print $1 }')"
		printf 'root_image_sha256=%s\n' "$root_image_sha256"
		if [ "$gate_scope" = developer ] && [ "$mode" = launch-root ]; then
			printf 'developer_image_sha256=%s\n' "$developer_target_sha256"
			printf 'boot_linux_prepare=%s\n' "$boot_linux"
			if [ "$developer_complete" -eq 1 ]; then
				printf 'runtime_inventory_sha256=%s\n' "$runtime_inventory_sha256"
				printf '%s\n' 'target_layout=cloud-ufs-p5-efi-p2'
				if [ "$developer_target" = steam ]; then
					printf '%s\n' 'developer_steam_state=1'
				fi
			fi
			if [ "$developer_dynamic" -eq 1 ]; then
				printf 'linux_runtime_bits=%s\n' "$linux_runtime_bits"
				printf 'linux_interpreter_sha256=%s\n' "$linux_interpreter_sha256"
				printf 'linux_libc_sha256=%s\n' "$linux_libc_sha256"
			fi
		fi
		if [ "$mode" = compat-launch ]; then
			printf 'compat_image_sha256=%s\n' \
			    "$compat_freebsd_target_sha256"
		elif [ "$mode" = linux-launch ]; then
			printf 'compat_image_sha256=%s\n' \
			    "$compat_linux_target_sha256"
		elif [ "$mode" = linux32-launch ]; then
			printf 'compat_image_sha256=%s\n' \
			    "$compat_linux32_target_sha256"
		fi
		if [ "$mode" = sxi-launch ]; then
			printf 'sxi_admission_sha256=%s\n' "$sxi_admission_sha256"
			printf 'sxi_entry_sha256=%s\n' "$native_sxi_entry_sha256"
			printf 'sxi_entry_path=%s\n' "$sxi_entry_guest_path"
			printf 'sxi_manifest_sha256=%s\n' "$sxi_manifest_sha256"
			printf 'sxi_publisher_sha256=%s\n' "$sxi_publisher_sha256"
		fi
		if [ "$mode" = sxi-update ]; then
			printf 'sxi_slot_list_sha256=%s\n' \
			    "$(sha256sum "$inputs/sxi-slots.list" | awk '{ print $1 }')"
		fi
		printf 'manifest_sha256=%s\n' \
		    "$(sha256sum "$signed/six.manifest" | awk '{ print $1 }')"
		printf 'manifest_signature_sha256=%s\n' \
		    "$(sha256sum "$signed/six.manifest.sig" | awk '{ print $1 }')"
		printf 'manifest_certs_sha256=%s\n' \
		    "$(sha256sum "$signed/six.manifest.certs" | awk '{ print $1 }')"
		printf 'manifest_inputs_sha256=%s\n' \
		    "$(sha256sum "$signed/six-launch-manifest.inputs" | awk '{ print $1 }')"
	} > "$mode_inputs"
}

build_payload()
{
	mode=$1
	signed=$2
	root_image=$3
	mode_dir=$run_dir/$mode
	mode_inputs=$mode_dir/image-inputs
	compat_graft=
	sxi_grafts=
	if [ "$gate_scope" = developer ] && [ "$mode" = launch-root ]; then
		compat_graft="developer-image=$inputs/developer-target"
		if [ "$developer_complete" -eq 1 ]; then
			compat_graft="$compat_graft runtime-code.inventory=$inputs/runtime-code.inventory"
		fi
		if [ "$developer_dynamic" -eq 1 ]; then
			compat_graft="$compat_graft linux-interpreter=$inputs/linux-interpreter"
			compat_graft="$compat_graft linux-libc=$inputs/linux-libc"
		fi
	fi
	if [ "$mode" = compat-launch ]; then
		compat_graft="compat-image=$inputs/compat-freebsd-target"
	elif [ "$mode" = linux-launch ]; then
		compat_graft="compat-image=$inputs/compat-linux-target"
	elif [ "$mode" = linux32-launch ]; then
		compat_graft="compat-image=$inputs/compat-linux32-target"
	fi
	if [ "$mode" = sxi-launch ]; then
		sxi_grafts="sxi-admission=$inputs/sxi-admission"
		sxi_grafts="$sxi_grafts sxi-entry=$inputs/native-sxi-entry"
		sxi_grafts="$sxi_grafts sxi-manifest=$inputs/sxi-manifest"
		sxi_grafts="$sxi_grafts sxi-publisher=$inputs/sxi-publisher"
	elif [ "$mode" = sxi-update ]; then
		sxi_grafts="sxi-slots=$inputs/sxi-slots"
		sxi_grafts="$sxi_grafts sxi-slots.list=$inputs/sxi-slots.list"
	fi
	mkdir "$mode_dir"
	write_mode_inputs "$mode" "$signed" "$root_image" "$mode_inputs"
	# Both graft variables intentionally expand to zero or several path specs.
	# shellcheck disable=SC2086
	genisoimage -quiet -R -J -uid 0 -gid 0 -graft-points \
	    -o "$mode_dir/payload.iso" \
	    "boot=$inputs/boot" \
	    "kernel-stage.sha256=$kernel_files" \
	    "kernel-stage.links=$kernel_links" \
	    "boot-tree.sha256=$boot_files" \
	    "boot-tree.links=$boot_links" \
	    "root-image=$root_image" \
	    $compat_graft \
	    $sxi_grafts \
	    "unsigned-loader.efi=$world_stage/boot/loader.efi" \
	    "six.manifest=$signed/six.manifest" \
	    "six.manifest.sig=$signed/six.manifest.sig" \
	    "six.manifest.certs=$signed/six.manifest.certs" \
	    "six-launch-manifest.inputs=$signed/six-launch-manifest.inputs" \
	    "image-inputs=$mode_inputs" \
	    "image-provision.local=$provision_local" \
	    "provision-image.sh=$native_dir/provision-image.sh"
}

build_payload launch-root "$positive_signed" "$inputs/native-root"
if [ "$diagnostic" -eq 0 ] && [ "$gate_scope" = full ]; then
	build_payload atom "$atom_signed" "$inputs/native-atom"
	build_payload sxi-launch "$sxi_signed" "$inputs/native-sxi-launch"
	build_payload compat-launch "$compat_launch_signed" \
	    "$inputs/native-compat-launch"
	build_payload linux-launch "$linux_launch_signed" \
	    "$inputs/native-linux-launch"
	build_payload linux32-launch "$linux32_launch_signed" \
	    "$inputs/native-linux-launch"
	build_payload context-fault "$context_fault_signed" \
	    "$inputs/native-context-fault"
	build_payload lookalike "$lookalike_signed" "$inputs/native-root"
	build_payload compatibility "$compat_signed" "$inputs/compat-root"
	build_payload power-restricted "$restricted_signed" \
	    "$inputs/native-root-power-restricted"
	build_payload power-revoked "$revoked_signed" \
	    "$inputs/native-root-power-revoked"
	build_payload power-closed "$closed_signed" \
	    "$inputs/native-root-power-closed"
	build_payload firmware-reject "$positive_signed" "$inputs/native-root"
elif [ "$gate_scope" = linux ]; then
	build_payload linux-launch "$linux_launch_signed" \
	    "$inputs/native-linux-launch"
	build_payload linux32-launch "$linux32_launch_signed" \
	    "$inputs/native-linux-launch"
elif [ "$gate_scope" = sxi ] || [ "$gate_scope" = sxi-demo ]; then
	build_payload sxi-launch "$sxi_signed" "$inputs/native-sxi-launch"
elif [ "$gate_scope" = sxi-update ]; then
	build_payload sxi-update "$sxi_update_signed" "$inputs/native-sxi-update"
elif [ "$gate_scope" = s4 ] || [ "$gate_scope" = s5s6 ]; then
	build_payload atom "$atom_signed" "$inputs/native-atom"
fi
require_free_floor

run_vm()
{
	status_file=$1
	log_file=$2
	time_limit=$3
	firmware_mode=$4
	shift 4
	case "$firmware_mode" in
		builder)
			machine_args='-machine q35'
			network_args='-net none'
			;;
		secure)
			machine_args='-machine q35,smm=on -global driver=cfi.pflash01,property=secure,value=on'
			network_args='-netdev user,id=net0,restrict=on -device virtio-net-pci,netdev=net0'
			;;
		*)
			echo "invalid firmware mode: $firmware_mode" >&2
			exit 2
			;;
	esac
	(
		set +e
		# shellcheck disable=SC2086
		timeout --signal=TERM --kill-after=10 "$time_limit" \
		    prlimit --fsize="$overlay_limit_bytes" \
		    qemu-system-x86_64 $acceleration_args \
		    $machine_args -m 2048 -smp 2 "$@" \
		    $network_args \
		    -display none -serial stdio -monitor none -no-reboot
		printf '%s\n' "$?" > "$status_file"
	) 2>&1 | prlimit --fsize="$log_limit_bytes" tee "$log_file"
}

builder_template=$run_dir/builder-template.qcow2
qemu-img create -q -f qcow2 -F qcow2 -b "$prepared_base" \
    "$builder_template"
cp "$run_dir/OVMF_VARS_4M.template.fd" "$run_dir/setup-vars.fd"
payload_drive='format=raw,media=cdrom,readonly=on'
if [ "$developer_complete" -eq 1 ]; then
	payload_drive='if=virtio,format=raw,readonly=on'
fi
run_vm "$run_dir/setup.status" "$run_dir/setup.log" 180 builder \
    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$run_dir/OVMF_CODE_4M.fd" \
    -drive "if=pflash,format=raw,unit=1,file=$run_dir/setup-vars.fd" \
    -drive "if=virtio,format=qcow2,file=$builder_template" \
    -drive "if=virtio,format=raw,readonly=on,file=$run_dir/seed.iso" \
    -drive "$payload_drive,file=$run_dir/launch-root/payload.iso"
test "$(sed -n '1p' "$run_dir/setup.status")" = 0
tr -d '\r' < "$run_dir/setup.log" > "$run_dir/setup.normalized.log"
grep -Fx 'SIX_NATIVE_ROOT_BUILDER_SETUP_OK' \
    "$run_dir/setup.normalized.log" >/dev/null
require_overlay_limits "$builder_template"

provision_mode_tpm()
{
	tpm_state=$mode_dir/tpm
	capture=$mode_dir/tpm-capture.qcow2
	capture_vars=$mode_dir/OVMF_VARS_4M.capture.fd
	cp "$run_dir/OVMF_VARS_4M.secboot.template.fd" "$capture_vars"
	qemu-img create -q -f qcow2 -F qcow2 -b "$target" "$capture"
	"$swtpm_env" start "$tpm_state"
	# shellcheck disable=SC2046
	run_vm "$mode_dir/tpm-capture.status" "$mode_dir/tpm-capture.log" 180 \
	    secure \
	    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$run_dir/OVMF_CODE_4M.secboot.fd" \
	    -drive "if=pflash,format=raw,unit=1,file=$capture_vars" \
	    -drive "if=virtio,format=qcow2,file=$capture" \
	    $("$swtpm_env" args "$tpm_state")
	"$swtpm_env" stop "$tpm_state"
	rm -f "$capture" "$capture_vars"
	tr -d '\r' < "$mode_dir/tpm-capture.log" > \
	    "$mode_dir/tpm-capture.normalized.log"
	tpm_reached=$(grep -Fc 'six_tpm: unseal refused, rc=0x18b' \
	    "$mode_dir/tpm-capture.normalized.log" || true)
	case "$mode:$tpm_reached" in
	lookalike:0|compatibility:0|*:1)
		;;
	*)
		echo "the $mode capture boot did not reach the TPM gate" >&2
		exit 1
		;;
	esac
	"$swtpm_env" resume-tools "$tpm_state"
	TPM2TOOLS_TCTI=$("$swtpm_env" tcti "$tpm_state") \
	    tpm2_pcrread sha256:7,8,9,10,11 > "$mode_dir/tpm-capture.pcrread"
	"$swtpm_env" stop "$tpm_state"
	sed -n \
	    's/^[[:space:]]*\(7\|8\|9\|10\|11\)[[:space:]]*:[[:space:]]*0x\([0-9A-Fa-f]*\)$/\2/p' \
	    "$mode_dir/tpm-capture.pcrread" | tr 'A-F' 'a-f' > \
	    "$mode_dir/tpm-capture.pcrs"
	if [ "$(wc -l < "$mode_dir/tpm-capture.pcrs")" -ne 5 ] ||
	    grep -Ev '^[0-9a-f]{64}$' "$mode_dir/tpm-capture.pcrs" >/dev/null; then
		echo "missing or ambiguous PCR values for $mode" >&2
		exit 1
	fi
	pcr_source=$mode_dir/tpm-capture.pcrs
	if [ "$tpm_reached" = 0 ]; then
		pcr_source=$run_dir/launch-root/tpm-capture.pcrs
	fi
	python3 - "$pcr_source" "$mode_dir/tpm-pcr-values.bin" <<'PCR'
import pathlib
import sys

values = pathlib.Path(sys.argv[1]).read_text().splitlines()
payload = b"".join(bytes.fromhex(value) for value in values)
if len(payload) != 160:
    raise SystemExit("invalid SIX PCR payload length")
pathlib.Path(sys.argv[2]).write_bytes(payload)
PCR
	printf '%s' 'SIX-MEASURED-BOOT-v1' > "$mode_dir/tpm-secret.bin"
	"$swtpm_env" start-tools "$tpm_state"
	TPM2TOOLS_TCTI=$("$swtpm_env" tcti "$tpm_state") \
	    "$seal_blob" "$mode_dir/tpm-pcr-values.bin" \
	    "$mode_dir/tpm-secret.bin" > "$mode_dir/tpm-seal.log" 2>&1
	"$swtpm_env" stop "$tpm_state"
}

run_mode()
{
	mode=$1
	mode_dir=$run_dir/$mode
	builder=$mode_dir/builder.qcow2
	target=$mode_dir/target.qcow2
	builder_vars=$mode_dir/OVMF_VARS_4M.builder.fd
	secure_vars=$mode_dir/OVMF_VARS_4M.secboot.fd
	qemu-img create -q -f qcow2 -F qcow2 -b "$builder_template" "$builder"
	qemu-img create -q -f qcow2 -F qcow2 -b "$target_base" "$target" \
	    "$((target_size_bytes + state_volume_bytes))"
	cp "$run_dir/OVMF_VARS_4M.template.fd" "$builder_vars"
	run_vm "$mode_dir/provision.status" "$mode_dir/provision.log" 300 builder \
	    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$run_dir/OVMF_CODE_4M.fd" \
	    -drive "if=pflash,format=raw,unit=1,file=$builder_vars" \
	    -drive "if=virtio,format=qcow2,file=$builder" \
	    -drive "if=virtio,format=qcow2,file=$target" \
	    -drive "$payload_drive,file=$mode_dir/payload.iso"
	test "$(sed -n '1p' "$mode_dir/provision.status")" = 0
	tr -d '\r' < "$mode_dir/provision.log" > \
	    "$mode_dir/provision.normalized.log"
	mode_root_sha256=$(manifest_value "$mode_dir/image-inputs" root_image_sha256)
	grep -Fx "SIX_NATIVE_ROOT_PROVISIONED_OK mode=$mode kernel=$kernel_sha256 root=$mode_root_sha256 modules=$module_count" \
	    "$mode_dir/provision.normalized.log" >/dev/null
	require_overlay_limits "$builder" "$target"
	require_free_floor
	if [ "$gate_scope" = s4 ] || [ "$gate_scope" = s5s6 ] ||
	    [ "$gate_scope" = mts ] ||
	    [ "$gate_scope" = resources ] || [ "$gate_scope" = developer ] ||
	    [ "$gate_scope" = linux ] ||
	    [ "$gate_scope" = sxi ] || [ "$gate_scope" = sxi-demo ] ||
	    [ "$gate_scope" = sxi-update ]; then
		return
	fi

	cp "$run_dir/OVMF_VARS_4M.secboot.template.fd" "$secure_vars"
	boot_limit=180
	expected_status=0
	if [ "$mode" = firmware-reject ]; then
		boot_limit=30
		expected_status=124
	fi
	tpm_args=
	if [ "$mode" != firmware-reject ]; then
		provision_mode_tpm
		"$swtpm_env" start "$tpm_state"
		tpm_args=$("$swtpm_env" args "$tpm_state")
	fi
	# shellcheck disable=SC2086
	run_vm "$mode_dir/boot.status" "$mode_dir/boot.log" "$boot_limit" secure \
	    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$run_dir/OVMF_CODE_4M.secboot.fd" \
	    -drive "if=pflash,format=raw,unit=1,file=$secure_vars" \
	    -drive "if=virtio,format=qcow2,file=$target" $tpm_args
	if [ "$mode" != firmware-reject ]; then
		"$swtpm_env" stop "$tpm_state"
	fi
	test "$(sed -n '1p' "$mode_dir/boot.status")" = "$expected_status"
	tr -d '\r' < "$mode_dir/boot.log" > "$mode_dir/boot.normalized.log"
	qemu-img check "$target" > "$mode_dir/target-check.log"
	qemu-img check "$builder" > "$mode_dir/builder-check.log"
	require_overlay_limits "$builder" "$target"
	require_free_floor
}

case "$gate_scope" in
s4|s5s6)
	run_mode atom
	;;
sxi|sxi-demo)
	run_mode sxi-launch
	;;
sxi-update)
	run_mode sxi-update
	;;
linux)
	run_mode linux-launch
	run_mode linux32-launch
	;;
*)
	run_mode launch-root
	;;
esac
if [ "$gate_scope" = s4 ] || [ "$gate_scope" = s5s6 ]; then
	SIX_ALLOW_TCG=$allow_tcg SIX_TPM_TARGET_MODE=atom \
	    SIX_TPM_SUCCESS_MARKER='SIX_NATIVE_ATOM_OK generation=2 clones=2 waits=2 failures=1 power=capability personality=six_sysent' \
	    "$measured_boot" "$run_dir" "$run_dir/measured-boot-s4"
elif [ "$gate_scope" = mts ]; then
	SIX_ALLOW_TCG=$allow_tcg SIX_TPM_TARGET_MODE=launch-root \
	    "$measured_boot" "$run_dir" "$run_dir/measured-boot-mts"
elif [ "$gate_scope" = resources ] || [ "$gate_scope" = developer ]; then
	SIX_ALLOW_TCG=$allow_tcg SIX_TPM_TARGET_MODE=launch-root \
	    SIX_TPM_SECOND_SERIAL=$developer_complete \
	    SIX_TPM_SUCCESS_MARKER='SIX_NATIVE_ROOT_OK generation=1 authority=handles identity=preserved power=capability personality=six_sysent' \
	    "$measured_boot" "$run_dir" "$run_dir/measured-boot-$gate_scope"
elif [ "$gate_scope" = linux ]; then
	for mode in linux-launch linux32-launch; do
		SIX_ALLOW_TCG=$allow_tcg SIX_TPM_TARGET_MODE=$mode \
		    SIX_TPM_SUCCESS_MARKER='SIX_S3_COMPAT_LAUNCH_OK personality=3 ticket=consumed principal=preserved domain=preserved credentials=locked' \
		    "$measured_boot" "$run_dir" "$run_dir/measured-boot-$mode"
	done
elif [ "$gate_scope" = sxi ]; then
	SIX_ALLOW_TCG=$allow_tcg SIX_TPM_TARGET_MODE=sxi-launch \
	    SIX_TPM_SUCCESS_MARKER='SIX_SXI_LAUNCH_OK generation=2 authority=none confinement=managed-native-sxi image=admitted' \
	    "$measured_boot" "$run_dir" "$run_dir/measured-boot-sxi"
elif [ "$gate_scope" = sxi-update ]; then
	update_marker='SIX_NATIVE_ROOT_OK generation=2 authority=handles identity=preserved power=capability personality=six_sysent'
	update_pcr_mode=observe
	if [ "$kernel_kernconf" = SIX ]; then
		update_pcr_mode=unseal-proof
	fi
	SIX_ALLOW_TCG=$allow_tcg SIX_TPM_TARGET_MODE=sxi-update \
	    SIX_TPM_POSITIVE_PCR_MODE=$update_pcr_mode \
	    SIX_TPM_SUCCESS_MARKER=$update_marker \
	    "$measured_boot" "$run_dir" "$run_dir/measured-boot-sxi-update"
	update_log=$run_dir/measured-boot-sxi-update/positive.normalized.log
	grep -F 'SecureBoot: 1, SetupMode: 0' "$update_log" >/dev/null
	grep -F 'Verified /boot/SIX/kernel' "$update_log" >/dev/null
	test "$(grep -Fxc "$update_marker" "$update_log")" = 1
	if grep -Eq 'init died|Unverified|cannot verify' "$update_log"; then
		echo "the SXI update boot failed" >&2
		exit 1
	fi
	update_launches=0
	if [ "$kernel_kernconf" = SIX-DEV ]; then
		update_launches=$(grep -Fxc 'SIX_SXI_LAUNCH_OK generation=2 authority=none confinement=managed-native-sxi image=admitted' \
		    "$update_log" || true)
		test "$update_launches" = 4
	fi
	printf 'SIX_SXI_UPDATE_GATE_OK install=slot-1 update=slot-2 rollback=slot-1 floor=2 forged=denied tampered=denied stale=denied launches=%s kernel=%s\n' \
	    "$update_launches" "$kernel_kernconf" | tee "$run_dir/sxi-update.evidence"
	exit 0
fi
if [ "$gate_scope" = sxi-demo ]; then
	qemu-img check "$run_dir/sxi-launch/target.qcow2" > \
	    "$run_dir/sxi-launch/target-check.log"
	printf 'SIX SXI demo image prepared: %s\n' \
	    "$run_dir/sxi-launch/target.qcow2"
	exit 0
fi
if [ "$diagnostic" -eq 1 ]; then
	final_commit=$(git -C "$root" rev-parse HEAD)
	final_tree=$(git -C "$root" rev-parse 'HEAD^{tree}')
	final_status=$(git -C "$root" status --porcelain --untracked-files=normal)
	test "$final_commit" = "$source_commit"
	test "$final_tree" = "$source_tree"
	test "$final_status" = "$source_status"
	diagnostic_target=$run_dir/launch-root/target.qcow2
	diagnostic_evidence=$run_dir/evidence.manifest
	{
		printf '%s\n' 'certification=none'
		printf '%s\n' 'certification_scope=measured-boot-diagnostic'
		printf '%s\n' 'purpose=measured-boot-diagnostic'
		printf '%s\n' 'run_mode=launch-root-only'
		printf 'provenance_mode=%s\n' "$provenance"
		printf 'provenance_branch=%s\n' "$source_branch"
		printf 'source_commit=%s\n' "$source_commit"
		printf 'source_tree=%s\n' "$source_tree"
		printf 'source_status=%s\n' "$source_state"
		printf 'source_status_sha256=%s\n' "$source_status_sha256"
		printf 'kernel_manifest_sha256=%s\n' \
		    "$(sha256sum "$kernel_build" | awk '{ print $1 }')"
		printf 'kernel_source_commit=%s\n' "$kernel_source_commit"
		printf 'kernel_source_tree=%s\n' "$kernel_source_tree"
		printf 'kernel_source_dirty=%s\n' "$kernel_source_dirty"
		printf 'kernel_incremental=%s\n' "$kernel_incremental"
		printf 'kernel_sha256=%s\n' "$kernel_sha256"
		printf 'world_manifest_sha256=%s\n' \
		    "$(sha256sum "$world_build" | awk '{ print $1 }')"
		printf 'world_source_commit=%s\n' "$world_source_commit"
		printf 'world_source_tree=%s\n' "$world_source_tree"
		printf 'world_source_dirty=%s\n' "$world_source_dirty"
		printf 'world_incremental=%s\n' "$world_incremental"
		printf 'unsigned_loader_sha256=%s\n' "$unsigned_loader_sha256"
		printf 'signed_loader_sha256=%s\n' "$signed_loader_sha256"
		printf 'native_manifest_sha256=%s\n' \
		    "$(sha256sum "$native_artifacts/build.manifest" | awk '{ print $1 }')"
		printf 'native_source_commit=%s\n' "$native_source_commit"
		printf 'native_source_tree=%s\n' "$native_source_tree"
		printf 'native_source_dirty=%s\n' "$native_source_dirty"
		printf 'target_qcow2_sha256=%s\n' \
		    "$(sha256sum "$diagnostic_target" | awk '{ print $1 }')"
		printf 'trust_anchor_sha256=%s\n' "$trust_anchor_sha256"
		printf 'acceleration=%s\n' "$acceleration"
		printf 'gate_script_sha256=%s\n' \
		    "$(sha256sum "$root/tools/six/run-native-root-image.sh" | awk '{ print $1 }')"
	} > "$diagnostic_evidence"
	require_free_floor
	printf 'SIX measured-boot diagnostic image prepared without certification: %s\n' \
	    "$diagnostic_target"
	exit 0
fi
if [ "$gate_scope" = full ]; then
	running=0
	for full_mode in atom sxi-launch compat-launch linux-launch \
	    linux32-launch lookalike compatibility \
	    power-restricted power-revoked power-closed firmware-reject; do
		(
			run_mode "$full_mode" > "$run_dir/$full_mode.gate.log" 2>&1
			: > "$run_dir/$full_mode.gate.ok"
		) &
		running=$((running + 1))
		if [ "$running" -ge "$gate_parallel" ]; then
			wait -n 2>/dev/null || wait
			running=$((running - 1))
		fi
	done
	wait
	for full_mode in atom sxi-launch compat-launch linux-launch \
	    linux32-launch lookalike compatibility \
	    power-restricted power-revoked power-closed firmware-reject; do
		cat "$run_dir/$full_mode.gate.log"
		test -f "$run_dir/$full_mode.gate.ok" || {
			echo "the $full_mode gate boot did not complete" >&2
			exit 1
		}
	done
fi

case "$gate_scope" in
s4|s5s6)
	positive_log=$run_dir/measured-boot-s4/positive.normalized.log
	;;
mts)
	positive_log=$run_dir/measured-boot-mts/positive.normalized.log
	;;
resources|developer)
	positive_log=$run_dir/measured-boot-$gate_scope/positive.normalized.log
	;;
sxi)
	positive_log=$run_dir/measured-boot-sxi/positive.normalized.log
	;;
*)
	positive_log=$run_dir/launch-root/boot.normalized.log
	;;
esac
if [ "$gate_scope" = s4 ] || [ "$gate_scope" = s5s6 ]; then
	atom_log=$positive_log
else
	atom_log=$run_dir/atom/boot.normalized.log
fi
if [ "$gate_scope" = sxi ]; then
	sxi_log=$positive_log
else
	sxi_log=$run_dir/sxi-launch/boot.normalized.log
fi
compat_launch_log=$run_dir/compat-launch/boot.normalized.log
linux_launch_log=$run_dir/linux-launch/boot.normalized.log
linux32_launch_log=$run_dir/linux32-launch/boot.normalized.log
context_fault_log=$run_dir/context-fault/boot.normalized.log
lookalike_log=$run_dir/lookalike/boot.normalized.log
compat_log=$run_dir/compatibility/boot.normalized.log
restricted_log=$run_dir/power-restricted/boot.normalized.log
revoked_log=$run_dir/power-revoked/boot.normalized.log
closed_log=$run_dir/power-closed/boot.normalized.log
firmware_reject_log=$run_dir/firmware-reject/boot.normalized.log

require_secure_chain()
{
	chain_log=$1
	grep -F 'SecureBoot: 1, SetupMode: 0' "$chain_log" >/dev/null
	grep -E 'Verified /boot/(manifest|lua/\.\./manifest) signed by ' \
	    "$chain_log" >/dev/null
	grep -F 'Verified /boot/SIX/kernel' "$chain_log" >/dev/null
	if grep -Eiq 'Unverified|cannot verify|can.t verify' "$chain_log"; then
		echo "secure boot verification failed" >&2
		exit 1
	fi
}

require_linux_matrix()
{
	matrix_log=$1
	require_secure_chain "$matrix_log"
	if [ "$kernel_kernconf" = SIX-DEV ]; then
		grep -Fx 'SIX_DEVELOPER_CONTEXT_OK opt_in=1 grants=separate identity=unprivileged copy=bound native=denied stale=denied' \
		    "$matrix_log" >/dev/null
	fi
	matrix_marker='SIX_S3_COMPAT_LAUNCH_OK personality=3 ticket=consumed '
	matrix_marker="${matrix_marker}principal=preserved domain=preserved credentials=locked"
	for marker in "$matrix_marker" \
	    'SIX_L2_LINUX_POLICY_OK allowed=29 denied=29' \
	    'SIX_L2_LINUX32_POLICY_OK allowed=17 denied=31' \
	    'init died (signal 0, exit 0)' \
	    'panic: Going nowhere without my init!'; do
		test "$(grep -Fxc "$marker" "$matrix_log")" = 1
	done
	test "$(grep -Fc 'panic:' "$matrix_log")" = 1
	if grep -Eiq 'Fatal trap|init: not found|unseal refused|SIX_[A-Z0-9_]*_FAIL' \
	    "$matrix_log"; then
		echo "unexpected Linux matrix failure marker" >&2
		exit 1
	fi
}

if [ "$gate_scope" = linux ]; then
	linux_launch_log=$run_dir/measured-boot-linux-launch/positive.normalized.log
	linux32_launch_log=$run_dir/measured-boot-linux32-launch/positive.normalized.log
	require_linux_matrix "$linux_launch_log"
	require_linux_matrix "$linux32_launch_log"
	test "$(git -C "$root" rev-parse HEAD)" = "$source_commit"
	test -z "$(git -C "$root" status --porcelain --untracked-files=normal)"
	{
		printf '%s\n' 'certification=linux-runtime-candidate-incremental'
		printf '%s\n' 'certification_scope=confined-linux32-linux64'
		printf 'source_commit=%s\n' "$source_commit"
		printf 'source_tree=%s\n' "$source_tree"
		printf '%s\n' 'source_status=clean'
		printf 'kernel_sha256=%s\n' "$kernel_sha256"
		printf 'compat_linux_target_sha256=%s\n' "$compat_linux_target_sha256"
		printf 'compat_linux32_target_sha256=%s\n' "$compat_linux32_target_sha256"
		printf '%s\n' 'linux64_confined_cases=17' 'linux32_confined_cases=17'
		printf '%s\n' 'unconfined_control=not-tested'
		printf '%s\n' 'termination=bounded-pid1-exit-fixture'
		for mode in linux-launch linux32-launch; do
			printf '%s_positive_log_sha256=%s\n' "$mode" \
			    "$(sha256sum "$run_dir/measured-boot-$mode/positive.normalized.log" | awk '{ print $1 }')"
			printf '%s_tpm_evidence_sha256=%s\n' "$mode" \
			    "$(sha256sum "$run_dir/measured-boot-$mode/evidence.manifest" | awk '{ print $1 }')"
		done
		printf 'acceleration=%s\n' "$acceleration"
	} > "$run_dir/evidence.manifest"
	require_free_floor
	printf 'SIX Linux32/Linux64 runtime gate passed in CANDIDATE mode: %s\n' "$run_dir"
	exit 0
fi

if [ "$gate_scope" = s4 ] || [ "$gate_scope" = s5s6 ]; then
	require_secure_chain "$atom_log"
	for marker in \
	    'SIX_S4_RESOURCE_OK typed=1 lineage=1 rights=1 cross_principal=1 cross_domain=1 revoke=1' \
	    'SIX_RESOURCE_MAPPING_OK hidden=2 unfaulted=3 descendants=1 tag=1 no_map=1 quota=1' \
	    'SIX_RESOURCE_MAPPING_PTE_OK hidden=2 resident=2 wired=1 quota=1' \
	    'SIX_MAC_QUARANTINE_OK active_guards=2 admission=closed epoch_reopen=denied dead=preserved' \
	    'SIX_NATIVE_ATOM_OK generation=2 clones=2 waits=2 failures=1 power=capability personality=six_sysent'; do
		test "$(grep -Fc "$marker" "$atom_log")" = 1
	done
	if [ "$gate_scope" = s5s6 ]; then
		for marker in \
		    'SIX_S5_IPC_OK hooks=pipe,socket,posix,sysv directional_grant=1 inherit=1 revoke=1' \
		    'SIX_S6_NETWORK_OK raw_native=absent raw_linux=denied typed=connection,listener endpoint=bound revoke=1'; do
			test "$(grep -Fc "$marker" "$atom_log")" = 1
		done
	fi
	test "$(grep -Fc 'All buffers synced.' "$atom_log")" = 1
	if grep -Eiq 'panic:|Fatal trap|init: not found|atom\[|/sbin/init|/bin/sh|SIX_MAC_CONTEXT_FAIL' \
	    "$atom_log"; then
		echo "unexpected failure marker in $gate_scope runtime boot" >&2
		exit 1
	fi
	final_commit=$(git -C "$root" rev-parse HEAD)
	final_tree=$(git -C "$root" rev-parse 'HEAD^{tree}')
	final_status=$(git -C "$root" status --porcelain --untracked-files=normal)
	test "$final_commit" = "$source_commit"
	test "$final_tree" = "$source_tree"
	test "$final_status" = "$source_status"
	evidence=$run_dir/evidence.manifest
	certification=s4-runtime-candidate-incremental
	if [ "$gate_scope" = s5s6 ]; then
		certification=s5-s6-runtime-candidate-incremental
	fi
	{
		printf 'certification=%s\n' "$certification"
		printf '%s\n' 'certification_scope=kernel-file-state-runtime'
		printf 'source_commit=%s\n' "$source_commit"
		printf 'source_tree=%s\n' "$source_tree"
		printf 'source_status=%s\n' "$source_state"
		printf 'source_status_sha256=%s\n' "$source_status_sha256"
		printf 'kernel_sha256=%s\n' "$kernel_sha256"
		printf '%s\n' 'file_authority=passed'
		printf '%s\n' 'state_authority=passed'
		printf '%s\n' 'resource_lineage=passed'
		printf '%s\n' 'resource_revocation=passed'
		if [ "$gate_scope" = s5s6 ]; then
			printf '%s\n' 'ipc_authority=passed'
			printf '%s\n' 'network_authority=passed'
		fi
		printf 'measured_boot_manifest_sha256=%s\n' \
		    "$(sha256sum "$run_dir/measured-boot-s4/evidence.manifest" | awk '{ print $1 }')"
		printf 'acceleration=%s\n' "$acceleration"
		printf 'gate_script_sha256=%s\n' \
		    "$(sha256sum "$root/tools/six/run-native-root-image.sh" | awk '{ print $1 }')"
	} > "$evidence"
	require_free_floor
	printf 'SIX %s runtime gate passed in CANDIDATE mode: %s\n' \
	    "$gate_scope" "$run_dir"
	exit 0
fi

if [ "$gate_scope" = resources ] || [ "$gate_scope" = developer ]; then
	if [ "$developer_complete" -eq 1 ]; then
		require_secure_chain "$positive_log"
		test "$(sha256sum "$target_base" | awk '{ print $1 }')" = \
		    "$target_base_sha256"
		test "$(sha256sum "$prepared_base" | awk '{ print $1 }')" = \
		    "$prepared_base_sha256"
		test "$(sha256sum "$builder_base" | awk '{ print $1 }')" = \
		    "$builder_base_sha256"
		test "$(git -C "$root" rev-parse HEAD)" = "$source_commit"
		test "$(git -C "$root" rev-parse 'HEAD^{tree}')" = "$source_tree"
		test -z "$(git -C "$root" status --porcelain --untracked-files=normal)"
		python3 -B "$root/tools/six/extract-steam-screen.py" \
		    "$run_dir/measured-boot-developer/positive.developer.log" \
		    "$run_dir/steam-screen.png"
		{
			printf '%s\n' 'certification=none' 'scope=steam-window-observation'
			printf 'source_commit=%s\n' "$source_commit"
			printf 'source_tree=%s\n' "$source_tree"
			printf '%s\n' 'source_status=clean' 'visual_review=required'
			printf 'kernel_sha256=%s\n' "$kernel_sha256"
			printf 'runtime_inventory_sha256=%s\n' "$runtime_inventory_sha256"
			printf 'screen_sha256=%s\n' \
			    "$(sha256sum "$run_dir/steam-screen.png" | awk '{ print $1 }')"
			printf 'measured_boot_manifest_sha256=%s\n' \
			    "$(sha256sum "$run_dir/measured-boot-developer/evidence.manifest" | awk '{ print $1 }')"
		} > "$run_dir/observation.manifest"
		require_free_floor
		printf 'SIX Steam window observation requires visual review: %s\n' "$run_dir/steam-screen.png"
		exit 0
	fi
	require_secure_chain "$positive_log"
	if [ "$kernel_kernconf" = SIX-DEV ]; then
		grep -Fx 'SIX_DEVELOPER_CONTEXT_OK opt_in=1 grants=separate identity=unprivileged copy=bound native=denied stale=denied' \
		    "$positive_log" >/dev/null
	fi
	for marker in \
	    'SIX_TPM_LAUNCH_GATE_OK policy=7,8,9,10,11 cap=8-12' \
	    'SIX_NATIVE_ROOT_OK generation=1 authority=handles identity=preserved power=capability personality=six_sysent' \
	    'All buffers synced.'; do
		test "$(grep -Fc "$marker" "$positive_log")" = 1
	done
	if [ "$gate_scope" = developer ]; then
		test "$(grep -Fxc "SIX_DEVELOPER_SPAWN_OK personality=$developer_personality unconfined=1 identity=unprivileged native_pid1=retained" "$positive_log")" = 1
	fi
	if [ "$boot_linux" -eq 1 ]; then
		test "$(grep -Fxc 'SIX_BOOT_LINUX_PREPARE_OK volumes=9 noexec=1 nosuid=1 temporary=bounded caller=native-launch-root' "$positive_log")" = 2
	fi
	if grep -Eiq 'panic:|Fatal trap|init: not found|SIX_[A-Z0-9_]*_FAIL' \
	    "$positive_log"; then
		echo "unexpected failure marker in native resource boot" >&2
		exit 1
	fi
	test "$(git -C "$root" rev-parse HEAD)" = "$source_commit"
	test "$(git -C "$root" rev-parse 'HEAD^{tree}')" = "$source_tree"
	test -z "$(git -C "$root" status --porcelain --untracked-files=normal)"
	{
		printf 'certification=native-%s-candidate-incremental\n' "$gate_scope"
		if [ "$gate_scope" = developer ]; then
			printf '%s\n' 'certification_scope=unconfined-developer-runtime'
		else
			printf '%s\n' 'certification_scope=kernel-native-resource-runtime'
		fi
		printf 'source_commit=%s\n' "$source_commit"
		printf 'source_tree=%s\n' "$source_tree"
		printf '%s\n' 'source_status=clean'
		printf 'kernel_sha256=%s\n' "$kernel_sha256"
		printf '%s=%s\n' "$native_root_manifest_key" "$native_root_sha256"
		if [ "$gate_scope" = developer ]; then
			printf 'developer_target=%s\n' "$developer_target"
			printf 'developer_personality=%s\n' "$developer_personality"
			printf 'developer_target_sha256=%s\n' "$developer_target_sha256"
			printf '%s\n' 'developer_spawn=passed' 'replay=denied'
			printf '%s\n' 'identity=unprivileged'
			if [ "$developer_dynamic" -eq 0 ]; then
				printf '%s\n' 'native_reentry=denied'
			fi
			printf '%s\n' 'accounting_release=passed' 'steam=not-tested'
			if [ "$boot_linux" -eq 1 ]; then
				printf '%s\n' 'boot_linux_prepare=passed' 'boot_linux_repeat=passed'
				printf '%s\n' 'boot_linux_child=denied' 'boot_linux_stale=denied'
				if [ "$developer_target" = bsd ]; then
					printf '%s\n' 'boot_linux_mount_privilege=denied' 'boot_linux_temporary_io=passed'
				fi
			fi
			if [ "$developer_dynamic" -eq 1 ]; then
				printf '%s\n' 'linux_dynamic_entry=passed'
				printf 'linux_runtime_bits=%s\n' "$linux_runtime_bits"
				printf 'linux_runtime_manifest_sha256=%s\n' \
				    "$(sha256sum "$inputs/linux-runtime.manifest" | awk '{ print $1 }')"
				printf 'linux_interpreter_sha256=%s\n' "$linux_interpreter_sha256"
				printf 'linux_libc_sha256=%s\n' "$linux_libc_sha256"
			elif [ "$developer_target" != bsd ]; then
				printf '%s\n' 'linux_unconfined_control_cases=17'
			fi
		else
			printf '%s\n' 'syscall5=passed' 'clock_random_timer_wait=passed'
			printf '%s\n' 'channel_transfer_revocation=passed'
			printf '%s\n' 'memory_wxorx_thread_join=passed'
		fi
		printf 'positive_log_sha256=%s\n' \
		    "$(sha256sum "$positive_log" | awk '{ print $1 }')"
		printf 'measured_boot_manifest_sha256=%s\n' \
		    "$(sha256sum "$run_dir/measured-boot-$gate_scope/evidence.manifest" | awk '{ print $1 }')"
		printf 'acceleration=%s\n' "$acceleration"
	} > "$run_dir/evidence.manifest"
	require_free_floor
	printf 'SIX native %s runtime gate passed in CANDIDATE mode: %s\n' \
	    "$gate_scope" "$run_dir"
	exit 0
fi

if [ "$gate_scope" = mts ]; then
	require_secure_chain "$positive_log"
	for marker in \
	    'SIX_MTS_PAGER_KERNEL_OK pager=registered object=swap page=resident migration=checked' \
	    'SIX_MTS_PAGER_METADATA_OK admission=bounded lifetime=last-reference stale=denied revoked=denied shadow=checked wait=denied page_node=accounted page_abort=checked radix=reserved object_bucket=accounted swap_constructor=checked swap_reserve=denied swap_io_record=checked pager_identity=checked swap_copy_pin=checked coalesce_transition=checked' \
	    'SIX_S2_DOMAIN_KERNEL_OK charge=1 budget=1 stale=1 unauthorized=3 transfer=1 exit_release=1' \
	    'SIX_EFFECT_GUARD_OK domain_revoke=1 active_drain=1 new_ops=denied post_return=denied' \
	    'SIX_AUTHORITY_RACE_OK close_reuse=1 revoke_drain=1 restrict_consume=1 derive_revoke=2' \
	    'SIX_S7_DMA_OK iommu=required quiesce=1 unmap=1 reset=1 quarantine=device,domain mediated=1' \
	    'SIX_S7_DMA_IDENTITY_OK domain=1 generation=1 context=1 stale_cleanup=1 overflow=1 refs=1' \
	    'SIX_S7_DMA_DOMAIN_OK backends=2 unrelated=1 admission=closed failure=retained' \
	    'SIX_S7_DMA_EPOCH_OK drain=1 admission=closed publish=after_drain failure=retained' \
	    'SIX_S7_DETACH_OK lookup=closed dma=drained failure=retained repeat=denied' \
	    'SIX_S7_SUBJECT_OK guard=live context=bound lineage=checked mediated_map=denied refs=returned' \
	    'SIX_S7_ASSIGN_OK activation=before_publish identity=exact failure=drained quarantine=retained' \
	    'SIX_MAC_QUARANTINE_OK active_guards=2 admission=closed epoch_reopen=denied dead=preserved' \
	    'SIX_S8_PORTAL_OK identity=kernel nonce=kernel one_shot=1 rights=subset scope=bound stale=denied cross_domain=denied audit=sanitized' \
	    'SIX_NATIVE_ROOT_OK generation=2 authority=handles identity=preserved power=capability personality=six_sysent'; do
		test "$(grep -Fc "$marker" "$positive_log")" = 1
	done
	test "$(grep -Fc 'All buffers synced.' "$positive_log")" = 1
	if grep -Eiq 'panic:|Fatal trap|init: not found|SIX_MTS_PAGER_KERNEL_FAIL|SIX_S2_DOMAIN_KERNEL_FAIL|SIX_AUTHORITY_RACE_FAIL|SIX_S7_DMA_FAIL|SIX_S8_PORTAL_FAIL' \
	    "$positive_log"; then
		echo "unexpected failure marker in USH/MTS runtime boot" >&2
		exit 1
	fi
	final_commit=$(git -C "$root" rev-parse HEAD)
	final_tree=$(git -C "$root" rev-parse 'HEAD^{tree}')
	final_status=$(git -C "$root" status --porcelain --untracked-files=normal)
	test "$final_commit" = "$source_commit"
	test "$final_tree" = "$source_tree"
	test "$final_status" = "$source_status"
	evidence=$run_dir/evidence.manifest
	{
		printf '%s\n' 'certification=mts-runtime-candidate-incremental'
		printf '%s\n' 'certification_scope=kernel-ush-mts-runtime'
		printf 'source_commit=%s\n' "$source_commit"
		printf 'source_tree=%s\n' "$source_tree"
		printf 'source_status=%s\n' "$source_state"
		printf 'source_status_sha256=%s\n' "$source_status_sha256"
		printf 'kernel_sha256=%s\n' "$kernel_sha256"
		printf '%s\n' 'mts_pager=registered'
		printf '%s\n' 'mts_object=swap-backed'
		printf '%s\n' 'mts_page=resident'
		printf '%s\n' 'mts_migration=kernel-path-checked'
		printf '%s\n' 'mts_domain_control=passed'
		printf '%s\n' 'ush_effect_guard=passed'
		printf '%s\n' 'ush_authority_races=passed'
		printf '%s\n' 'device_dma_lifecycle=mock-backend-passed'
		printf '%s\n' 'portal_authority=passed'
		printf 'acceleration=%s\n' "$acceleration"
		printf 'gate_script_sha256=%s\n' \
		    "$(sha256sum "$root/tools/six/run-native-root-image.sh" | awk '{ print $1 }')"
	} > "$evidence"
	require_free_floor
	printf 'SIX USH/MTS runtime gate passed in CANDIDATE mode: %s\n' \
	    "$run_dir"
	exit 0
fi

if [ "$gate_scope" = sxi ]; then
	require_secure_chain "$sxi_log"
	test "$(grep -Fc 'SIX_SXI_LAUNCH_OK generation=2 authority=none confinement=managed-native-sxi image=admitted' \
	    "$sxi_log")" = 1
	test "$(grep -Fc 'SIX_NATIVE_ATOM_OK generation=2 clones=2 waits=2 failures=1 power=capability personality=six_sysent' \
	    "$sxi_log")" = 1
	test "$(grep -Fc 'All buffers synced.' "$sxi_log")" = 1
	if grep -Eiq 'panic:|Fatal trap|init: not found|atom\[|/sbin/init|/bin/sh|SIX_S0_[A-Z_]*FAIL|SIX_MAC_CONTEXT_FAIL' \
	    "$sxi_log"; then
		echo "unexpected failure marker in SXI launch boot" >&2
		exit 1
	fi
	final_commit=$(git -C "$root" rev-parse HEAD)
	final_tree=$(git -C "$root" rev-parse 'HEAD^{tree}')
	final_status=$(git -C "$root" status --porcelain --untracked-files=normal)
	test "$final_commit" = "$source_commit"
	test "$final_tree" = "$source_tree"
	test "$final_status" = "$source_status"
	evidence=$run_dir/evidence.manifest
	{
		printf '%s\n' 'certification=sxi-launch-candidate-incremental'
		printf '%s\n' 'certification_scope=kernel-sxi-launch'
		printf 'source_commit=%s\n' "$source_commit"
		printf 'source_tree=%s\n' "$source_tree"
		printf 'source_status=%s\n' "$source_state"
		printf 'source_status_sha256=%s\n' "$source_status_sha256"
		printf 'kernel_sha256=%s\n' "$kernel_sha256"
		printf 'native_sxi_launch_sha256=%s\n' "$native_sxi_launch_sha256"
		printf 'native_sxi_entry_sha256=%s\n' "$native_sxi_entry_sha256"
		printf 'sxi_admission_sha256=%s\n' "$sxi_admission_sha256"
		printf 'sxi_manifest_sha256=%s\n' "$sxi_manifest_sha256"
		printf 'sxi_publisher_sha256=%s\n' "$sxi_publisher_sha256"
		printf '%s\n' 'sxi_generation=2'
		printf '%s\n' 'sxi_authority=none'
		printf '%s\n' 'sxi_confinement=managed-native-sxi'
		printf '%s\n' 'sxi_parent_wait=passed'
		if [ "$sxi_state_lifecycle" -eq 1 ]; then
			printf '%s\n' 'state_lifecycle=passed'
			printf '%s\n' 'state_lifecycle_scope=receipts-target-grants-revocation'
		fi
		printf 'acceleration=%s\n' "$acceleration"
		printf 'gate_script_sha256=%s\n' \
		    "$(sha256sum "$root/tools/six/run-native-root-image.sh" | awk '{ print $1 }')"
	} > "$evidence"
	require_free_floor
	printf 'SIX SXI launch gate passed in CANDIDATE mode: %s\n' "$run_dir"
	exit 0
fi

for chain_log in "$positive_log" "$atom_log" \
	"$sxi_log" "$compat_launch_log" "$linux_launch_log" "$linux32_launch_log" \
	"$lookalike_log" "$compat_log" \
    "$restricted_log" "$revoked_log" "$closed_log"; do
	require_secure_chain "$chain_log"
done
test "$(grep -Fc 'SIX_NATIVE_ROOT_OK generation=2 authority=handles identity=preserved power=capability personality=six_sysent' \
    "$positive_log")" = 1
test "$(grep -Fc 'All buffers synced.' "$positive_log")" = 1
if grep -Eiq 'panic:|Fatal trap|init: not found|atom\[|/sbin/init|/bin/sh' \
    "$positive_log"; then
	echo "unexpected compatibility or failure marker in native-root boot" >&2
	exit 1
fi
grep -F 'Verified /boot/six.manifest signed by ' "$positive_log" >/dev/null
for tpm_log in "$positive_log" "$atom_log" "$sxi_log" "$compat_launch_log" \
    "$linux_launch_log" "$linux32_launch_log" "$restricted_log" \
    "$revoked_log" "$closed_log"; do
	test "$(grep -Fc 'SIX_TPM_LAUNCH_GATE_OK policy=7,8,9,10,11 cap=8-12' \
	    "$tpm_log")" = 1
	if grep -Fq 'unseal refused' "$tpm_log"; then
		echo "a sealed production boot was refused by the TPM: $tpm_log" >&2
		exit 1
	fi
done

grep -Fx 'init died (signal 0, exit 0)' "$compat_launch_log" >/dev/null
grep -F 'panic: Going nowhere without my init!' \
    "$compat_launch_log" >/dev/null
if grep -Eiq 'Fatal trap|init: not found|atom\[|/sbin/init|/bin/sh' \
    "$compat_launch_log"; then
	echo "unexpected compatibility launch failure marker" >&2
	exit 1
fi

for matrix_log in "$linux_launch_log" "$linux32_launch_log"; do
	grep -E '^six: confined Linux pid 1 \(six-compat-target\) denied syscall [0-9]+ \(status 0x5310\)$' \
	    "$matrix_log" >/dev/null
	test "$(grep -Fxc 'init died (signal 0, exit 0)' "$matrix_log")" = 1
	test "$(grep -Fxc 'panic: Going nowhere without my init!' \
	    "$matrix_log")" = 1
	test "$(grep -Fc 'panic:' "$matrix_log")" = 1
	if grep -Eiq 'Fatal trap|init: not found|unseal refused|SIX_[A-Z0-9_]*_FAIL' \
	    "$matrix_log"; then
		echo "unexpected Linux matrix failure marker" >&2
		exit 1
	fi
done

test "$(grep -Fc 'SIX_NATIVE_ATOM_OK generation=2 clones=2 waits=2 failures=1 power=capability personality=six_sysent' \
    "$atom_log")" = 1
test "$(grep -Fc 'All buffers synced.' "$atom_log")" = 1
if grep -Eiq 'panic:|Fatal trap|init: not found|atom\[|/sbin/init|/bin/sh' \
    "$atom_log"; then
	echo "unexpected compatibility or failure marker in native Atom boot" >&2
	exit 1
fi
grep -F 'Verified /boot/six.manifest signed by ' "$atom_log" >/dev/null

test "$(grep -Fc 'SIX_NATIVE_ATOM_OK generation=2 clones=2 waits=2 failures=1 power=capability personality=six_sysent' \
    "$sxi_log")" = 1
test "$(grep -Fc 'All buffers synced.' "$sxi_log")" = 1
if grep -Eiq 'panic:|Fatal trap|init: not found|atom\[|/sbin/init|/bin/sh' \
    "$sxi_log"; then
	echo "unexpected compatibility or failure marker in SXI boot" >&2
	exit 1
fi

grep -F 'Verified /boot/six.manifest signed by ' "$lookalike_log" >/dev/null
grep -Fx 'exec /usr/local/libexec/six-native-root: error 80' \
    "$lookalike_log" >/dev/null
grep -Fx 'init: not found in path /usr/local/libexec/six-native-root' \
    "$lookalike_log" >/dev/null
grep -F 'panic: no init' "$lookalike_log" >/dev/null
if grep -Fq 'SIX_NATIVE_ROOT_OK' "$lookalike_log" ||
    grep -Fq 'SIX_TPM_LAUNCH_GATE_OK' "$lookalike_log"; then
	echo "lookalike manifest token acquired launch-root authority" >&2
	exit 1
fi

grep -F 'Verified /boot/six.manifest signed by ' "$compat_log" >/dev/null
grep -Fx 'exec /usr/local/libexec/six-native-root: error 80' \
    "$compat_log" >/dev/null
grep -F 'panic: no init' "$compat_log" >/dev/null
if grep -Fq 'SIX_NATIVE_ROOT_OK' "$compat_log" ||
    grep -Fq 'SIX_TPM_LAUNCH_GATE_OK' "$compat_log"; then
	echo "signed compatibility image became the native launch root" >&2
	exit 1
fi

for power_case in 'power-restricted:89' 'power-revoked:90' \
    'power-closed:91'; do
	power_mode=${power_case%%:*}
	power_exit=${power_case#*:}
	power_log=$run_dir/$power_mode/boot.normalized.log
	grep -F 'Verified /boot/six.manifest signed by ' "$power_log" >/dev/null
	grep -Fx "init died (signal 0, exit $power_exit)" "$power_log" >/dev/null
	grep -F 'panic: Going nowhere without my init!' "$power_log" >/dev/null
	if grep -Fq 'SIX_NATIVE_ROOT_OK' "$power_log"; then
		echo "attenuated POWER authority was regained after replacement" >&2
		exit 1
	fi
done

if grep -Eq 'SecureBoot:|Verified /boot/manifest|SIX [^ ]* kernel|SIX_NATIVE_ROOT' \
    "$firmware_reject_log"; then
	echo "unsigned EFI loader crossed the firmware trust boundary" >&2
	exit 1
fi

test "$(sha256sum "$target_base" | awk '{ print $1 }')" = \
    "$target_base_sha256"
test "$(sha256sum "$prepared_base" | awk '{ print $1 }')" = \
    "$prepared_base_sha256"
test "$(sha256sum "$builder_base" | awk '{ print $1 }')" = \
    "$builder_base_sha256"
test "$(sha256sum "$trust_anchor" | awk '{ print $1 }')" = \
    "$trust_anchor_sha256"
test "$(sha256sum /usr/share/OVMF/OVMF_CODE_4M.fd | awk '{ print $1 }')" = \
    "$ovmf_code_sha256"
test "$(sha256sum /usr/share/OVMF/OVMF_VARS_4M.fd | awk '{ print $1 }')" = \
    "$ovmf_vars_sha256"
test "$(sha256sum "$secure_ovmf_code" | awk '{ print $1 }')" = \
    "$secure_ovmf_code_sha256"
test "$(sha256sum "$secure_ovmf_vars" | awk '{ print $1 }')" = \
    "$secure_ovmf_vars_sha256"
(cd "$native_artifacts" && sha256sum -c artifacts.sha256)

final_commit=$(git -C "$root" rev-parse HEAD)
final_tree=$(git -C "$root" rev-parse 'HEAD^{tree}')
final_status=$(git -C "$root" status --porcelain --untracked-files=normal)
test "$final_commit" = "$source_commit"
test "$final_tree" = "$source_tree"
test -z "$final_status"

ephemeral_manifest_sha256=none
if [ "$compact_evidence" -eq 1 ]; then
	ephemeral_manifest=$run_dir/ephemeral-artifacts.manifest
	ephemeral_modes='launch-root atom sxi-launch compat-launch linux-launch linux32-launch lookalike compatibility power-restricted power-revoked power-closed firmware-reject'
	{
		printf '%s\n' 'retention=removed-after-successful-gate'
		artifact=$run_dir/builder-template.qcow2
		test -f "$artifact" || {
			echo "missing compact evidence artifact: $artifact" >&2
			exit 1
		}
		printf 'path=%s size=%s allocated_kb=%s\n' \
		    'builder-template.qcow2' "$(stat -c '%s' "$artifact")" \
		    "$(du -k "$artifact" | awk '{ print $1 }')"
		for mode in $ephemeral_modes; do
			for name in payload.iso builder.qcow2 target.qcow2; do
				artifact=$run_dir/$mode/$name
				test -f "$artifact" || {
					echo "missing compact evidence artifact: $artifact" >&2
					exit 1
				}
				printf 'path=%s size=%s allocated_kb=%s\n' \
				    "$mode/$name" "$(stat -c '%s' "$artifact")" \
				    "$(du -k "$artifact" | awk '{ print $1 }')"
			done
		done
	} > "$ephemeral_manifest"
	ephemeral_manifest_sha256=$(sha256sum "$ephemeral_manifest" | awk '{ print $1 }')
	rm -f -- "$run_dir/builder-template.qcow2"
	for mode in $ephemeral_modes; do
		rm -f -- "$run_dir/$mode/payload.iso" \
		    "$run_dir/$mode/builder.qcow2" \
		    "$run_dir/$mode/target.qcow2"
	done
fi

evidence_files=$run_dir/evidence-files.sha256
(
	cd "$run_dir"
	find . -type f ! -name evidence.manifest \
	    ! -name evidence-files.sha256 -printf '%P\n' | LC_ALL=C sort |
	while IFS= read -r relative; do
		sha256sum "$relative"
	done
) > "$evidence_files"
evidence=$run_dir/evidence.manifest
{
	printf 'provenance_mode=%s\n' "$provenance"
	printf 'provenance_branch=%s\n' "$source_branch"
	printf '%s\n' 'certification_scope=native-launch-behavior-without-root-trust'
	if [ "$provenance" = main ]; then
		if [ "$kernel_incremental" -eq 1 ] ||
		    [ "$world_incremental" -eq 1 ]; then
			printf '%s\n' 'certification=native-launch-main-line-incremental'
		else
			printf '%s\n' 'certification=native-launch-main-line'
		fi
		printf '%s\n' \
		    'certification_note=origin/main provenance with manifest-bound inputs; root trust is certified only by run-root-trust-image.sh'
	elif [ "$kernel_incremental" -eq 1 ] || [ "$world_incremental" -eq 1 ]; then
		printf '%s\n' 'certification=native-launch-candidate-incremental'
		printf '%s\n' \
		    'certification_note=candidate provenance with incremental inputs; root trust is out of scope'
	else
		printf '%s\n' 'certification=native-launch-candidate'
		printf '%s\n' \
		    'certification_note=candidate provenance; root trust is out of scope'
	fi
	printf 'source_commit=%s\n' "$source_commit"
	printf 'source_tree=%s\n' "$source_tree"
	printf '%s\n' 'source_status=clean'
	printf 'kernel_incremental=%s\n' "$kernel_incremental"
	printf 'world_incremental=%s\n' "$world_incremental"
	printf 'evidence_retention=%s\n' \
	    "$([ "$compact_evidence" -eq 1 ] && printf compact || printf full)"
	printf 'ephemeral_manifest_sha256=%s\n' "$ephemeral_manifest_sha256"
	printf 'origin_main=%s\n' "$origin_commit"
	printf 'kernel_sha256=%s\n' "$kernel_sha256"
	printf 'unsigned_loader_sha256=%s\n' "$unsigned_loader_sha256"
	printf 'signed_loader_sha256=%s\n' "$signed_loader_sha256"
	printf 'boot_manifest_sha256=%s\n' "$boot_manifest_sha256"
	printf 'boot_tree_manifest_sha256=%s\n' \
	    "$(sha256sum "$boot_files" | awk '{ print $1 }')"
	printf 'native_root_sha256=%s\n' "$native_root_sha256"
	printf 'native_atom_sha256=%s\n' "$native_atom_sha256"
	printf 'native_sxi_launch_sha256=%s\n' "$native_sxi_launch_sha256"
	printf 'native_sxi_entry_sha256=%s\n' "$native_sxi_entry_sha256"
	printf 'sxi_admission_sha256=%s\n' "$sxi_admission_sha256"
	printf 'native_context_fault_sha256=%s\n' \
	    "$native_context_fault_sha256"
	printf 'restricted_root_sha256=%s\n' "$restricted_root_sha256"
	printf 'revoked_root_sha256=%s\n' "$revoked_root_sha256"
	printf 'closed_root_sha256=%s\n' "$closed_root_sha256"
	printf 'compat_root_sha256=%s\n' "$compat_root_sha256"
	printf 'native_linux_launch_sha256=%s\n' "$native_linux_launch_sha256"
	printf 'compat_linux_target_sha256=%s\n' "$compat_linux_target_sha256"
	printf 'compat_linux32_target_sha256=%s\n' "$compat_linux32_target_sha256"
	printf '%s\n' 'linux_matrix_confined_cases=17'
	printf 'trust_anchor_sha256=%s\n' "$trust_anchor_sha256"
	printf 'target_base_sha256=%s\n' "$target_base_sha256"
	printf 'prepared_base_sha256=%s\n' "$prepared_base_sha256"
	printf 'builder_base_sha256=%s\n' "$builder_base_sha256"
	printf 'ovmf_code_sha256=%s\n' "$ovmf_code_sha256"
	printf 'ovmf_vars_template_sha256=%s\n' "$ovmf_vars_sha256"
	printf 'secure_ovmf_code_sha256=%s\n' "$secure_ovmf_code_sha256"
	printf 'secure_ovmf_vars_template_sha256=%s\n' \
	    "$secure_ovmf_vars_sha256"
	printf 'kernel_module_count=%s\n' "$module_count"
	printf 'acceleration=%s\n' "$acceleration"
	printf '%s\n' 'positive_manifest_token=six_launch_root'
	printf '%s\n' 'negative_manifest_token=six_launch_root_suffix'
	printf '%s\n' 'secure_boot=enabled'
	printf '%s\n' 'unsigned_loader=rejected'
	printf '%s\n' 'compatibility_launch_root=rejected'
	printf '%s\n' 'power_restricted_after_replace=denied'
	printf '%s\n' 'power_revoked_after_replace=denied'
	printf '%s\n' 'power_closed_after_replace=absent'
	printf '%s\n' 'positive_generation=2'
	printf '%s\n' 'positive_personality=six_sysent'
	printf '%s\n' 'native_atom_generation=2'
	printf '%s\n' 'native_atom_clones=2'
	printf '%s\n' 'native_atom_waits=2'
	printf '%s\n' 'native_atom_failures=1'
	printf '%s\n' 'sxi_launch_generation=2'
	printf '%s\n' 'sxi_launch_authority=none'
	printf '%s\n' 'sxi_launch_confinement=managed-native-sxi'
	printf '%s\n' 'context_fault=developer-scope'
	printf '%s\n' 'production_tpm=sealed-per-image'
	printf 'gate_script_sha256=%s\n' \
	    "$(sha256sum "$root/tools/six/run-native-root-image.sh" | awk '{ print $1 }')"
	printf 'sign_script_sha256=%s\n' \
	    "$(sha256sum "$root/tools/six/sign-launch-manifest.sh" | awk '{ print $1 }')"
	printf 'boot_sign_script_sha256=%s\n' \
	    "$(sha256sum "$root/tools/six/sign-boot-manifest.sh" | awk '{ print $1 }')"
	printf 'efi_sign_script_sha256=%s\n' \
	    "$(sha256sum "$root/tools/six/sign-efi-loader.sh" | awk '{ print $1 }')"
	printf 'provision_script_sha256=%s\n' \
	    "$(sha256sum "$native_dir/provision-image.sh" | awk '{ print $1 }')"
	printf 'evidence_files_sha256=%s\n' \
	    "$(sha256sum "$evidence_files" | awk '{ print $1 }')"
} > "$evidence"

require_free_floor
if [ "$provenance" = main ]; then
	printf 'SIX native launch behavior gate passed: %s\n' "$run_dir"
else
	printf 'SIX native launch behavior gate passed in CANDIDATE mode (branch %s, commit %s): %s\n' \
	    "$source_branch" "$source_commit" "$run_dir"
fi
