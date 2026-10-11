#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

root=$(CDPATH='' cd -- "$(dirname "$0")/../.." && pwd)
lab_root=${SIX_LAB_ROOT:-$root/..}
obj_root=$lab_root/six-obj
run_id=${1:-root-trust1}
sequence=${SIX_ROOT_SEQUENCE:-}
kernel_run=${SIX_KERNEL_RUN:-allblocksv2disc1}
arm64_kernel_run=${SIX_ARM64_KERNEL_RUN:-sealarm1}
native_run=${SIX_NATIVE_RUN:-native-root1}
world_run=${SIX_WORLD_RUN:-native-root1}
prepared_base=${SIX_PREPARED_BASE:-$lab_root/freebsd-boot/artifacts/prepared-base.qcow2}
kernel_root=$obj_root/amd64/$kernel_run
native_root=$obj_root/native-abi/amd64/$native_run/native-root
native_build=$obj_root/native-abi/amd64/$native_run/build.manifest
root_gate_mode=${SIX_ROOT_GATE_MODE:-native-root}
case "$root_gate_mode" in
native-root)
	success_marker='SIX_NATIVE_ROOT_OK generation=2 authority=handles identity=preserved power=capability personality=six_sysent'
	;;
antirollback)
	native_root=$obj_root/native-abi/amd64/$native_run/native-rollback
	success_marker='SIX_NATIVE_ROOT_OK generation=1 authority=handles identity=preserved power=capability personality=six_sysent'
	;;
*)
	echo "invalid root trust gate mode: $root_gate_mode" >&2
	exit 2
	;;
esac
world_root=$obj_root/world/amd64/$world_run
world_stage=${SIX_WORLD_STAGE:-$world_root/stage}
world_build=${SIX_WORLD_BUILD:-$world_root/six-world-build.manifest}
trust_anchor=${SIX_LOADER_TRUST_ANCHOR:-}
signing_key=${SIX_SIGNING_KEY:-}
signer_certs=${SIX_SIGNER_CERTS:-$trust_anchor}
efi_signing_key=${SIX_EFI_SIGNING_KEY:-}
efi_signing_cert=${SIX_EFI_SIGNING_CERT:-}
base_ovmf_code=${SIX_OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.fd}
base_ovmf_vars=${SIX_OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.fd}
secure_ovmf_code=${SIX_SECURE_OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.snakeoil.fd}
secure_ovmf_vars=${SIX_SECURE_OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.snakeoil.fd}
run_root=${SIX_ROOT_TRUST_ROOT:-$obj_root/root-trust-gate}
run_dir=$run_root/$run_id
data_size_bytes=${SIX_ROOT_DATA_SIZE_BYTES:-536870912}
target_size_bytes=${SIX_ROOT_TARGET_SIZE_BYTES:-2147483648}
minimum_kb=$((20 * 1024 * 1024))
run_budget_gib=${SIX_RUN_BUDGET_GIB:-8}
allow_tcg=${SIX_ALLOW_TCG:-0}

for named_run in "$run_id" "$kernel_run" "$arm64_kernel_run" \
    "$native_run" "$world_run"; do
	case "$named_run" in
		''|.|..|*[!A-Za-z0-9._-]*)
			echo "invalid run ID: $named_run" >&2
			exit 2
			;;
	esac
done
case "$sequence" in
	''|*[!0-9]*)
		echo "SIX_ROOT_SEQUENCE must be a positive integer" >&2
		exit 2
		;;
esac
case "$allow_tcg" in
	0|1)
		;;
	*)
		echo "SIX_ALLOW_TCG must be 0 or 1" >&2
		exit 2
		;;
esac
case "$run_budget_gib" in
	''|0|*[!0-9]*)
		echo "SIX_RUN_BUDGET_GIB must be a positive integer" >&2
		exit 2
		;;
esac
for size in "$data_size_bytes" "$target_size_bytes"; do
	case "$size" in
		''|0|*[!0-9]*)
			echo "root trust image sizes must be positive integers" >&2
			exit 2
			;;
	esac
done
if [ $((data_size_bytes % 4096)) -ne 0 ]; then
	echo "SIX_ROOT_DATA_SIZE_BYTES must be a multiple of 4096" >&2
	exit 2
fi

for command_name in awk chmod cloud-localds cmp cp df dirname du find \
    genisoimage git grep mkdir openssl prlimit python3 qemu-img \
    qemu-system-x86_64 realpath rm sed sha256sum stat timeout tr; do
	command -v "$command_name" >/dev/null 2>&1 || {
		echo "missing command: $command_name" >&2
		exit 1
	}
done
python3 - "$sequence" <<'PY'
import sys

value = int(sys.argv[1], 10)
if value <= 0 or value > (1 << 64) - 1:
    raise SystemExit("SIX_ROOT_SEQUENCE is outside the positive uint64 range")
PY
for input in "$prepared_base" "$native_root" "$native_build" \
    "$world_stage/boot/loader.efi" "$world_build" "$trust_anchor" \
    "$signing_key" "$signer_certs" \
    "$efi_signing_key" "$efi_signing_cert" "$base_ovmf_code" \
    "$base_ovmf_vars" "$secure_ovmf_code" "$secure_ovmf_vars" \
    "$root/tools/six/native-root/image-user-data" \
    "$root/tools/six/native-root/image-meta-data" \
    "$root/tools/six/native-root/image-provision.local" \
    "$root/tools/six/root-trust/provision-gate-data.sh" \
    "$root/tools/six/root-trust/loader.conf.local" \
    "$root/tools/six/root-trust/provision-final-image.sh"; do
	if [ -z "$input" ] || [ ! -f "$input" ]; then
		echo "missing root trust input: $input" >&2
		exit 1
	fi
done
if [ -n "$(git -C "$root" status --porcelain --untracked-files=normal)" ]; then
	echo "the SIX source tree must be clean" >&2
	exit 1
fi

manifest_value()
{
	manifest=$1
	key=$2
	count=$(awk -F= -v key="$key" '$1 == key { count++ }
	    END { print count + 0 }' "$manifest")
	if [ "$count" -ne 1 ]; then
		echo "expected one $key in $manifest" >&2
		exit 1
	fi
	sed -n "s/^${key}=//p" "$manifest"
}

require_capacity()
{
	available_kb=$(df -Pk "$run_root" | awk 'NR == 2 { print $4 }')
	used_kb=0
	if [ -d "$run_dir" ]; then
		used_kb=$(du -sk "$run_dir" | awk '{ print $1 }')
	fi
	if [ "$used_kb" -gt $((run_budget_gib * 1024 * 1024)) ]; then
		echo "root trust gate exceeds its ${run_budget_gib} GiB budget" >&2
		exit 1
	fi
	if [ "$available_kb" -lt "$minimum_kb" ]; then
		echo "root trust gate crossed the 20 GiB free-space floor" >&2
		exit 1
	fi
}

run_vm()
{
	status_file=$1
	log_file=$2
	time_limit=$3
	firmware=$4
	shift 4
	set +e
	# shellcheck disable=SC2086
	timeout --signal=TERM --kill-after=10 "$time_limit" \
	    prlimit --fsize=2684354560 \
	    qemu-system-x86_64 $acceleration_args \
	    $firmware -m 2048 -smp 2 "$@" \
	    -net none -display none -serial stdio -monitor none -no-reboot \
	    > "$log_file" 2>&1
	status=$?
	set -e
	printf '%s\n' "$status" > "$status_file"
}

provision()
{
	name=$1
	payload=$2
	target=$3
	extra_drive=${4:-}
	case "$target" in
		*.raw)
			target_format=raw
			;;
		*.qcow2)
			target_format=qcow2
			;;
		*)
			echo "unsupported provisioning target format: $target" >&2
			exit 2
			;;
	esac
	dir=$run_dir/$name
	builder=$dir/builder.qcow2
	vars=$dir/vars.fd
	mkdir "$dir"
	qemu-img create -q -f qcow2 -F qcow2 -b "$builder_template" "$builder"
	cp "$run_dir/OVMF_VARS_4M.template.fd" "$vars"
	# shellcheck disable=SC2086
	run_vm "$dir/status" "$dir/log" 360 '-machine q35' \
	    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$run_dir/OVMF_CODE_4M.fd" \
	    -drive "if=pflash,format=raw,unit=1,file=$vars" \
	    -drive "if=virtio,format=qcow2,file=$builder" \
	    -drive "if=virtio,format=$target_format,file=$target" $extra_drive \
	    -drive "format=raw,media=cdrom,readonly=on,file=$payload"
	test "$(sed -n '1p' "$dir/status")" = 0
	tr -d '\r' < "$dir/log" > "$dir/normalized.log"
	require_capacity
}

mkdir -p "$run_root"
require_capacity
if [ -e "$run_dir" ]; then
	echo "root trust run already exists: $run_dir" >&2
	exit 1
fi
mkdir "$run_dir"
source_commit=$(git -C "$root" rev-parse HEAD)
source_tree=$(git -C "$root" rev-parse 'HEAD^{tree}')
test "$(manifest_value "$native_build" source_commit)" = "$source_commit"
test "$(manifest_value "$native_build" source_tree)" = "$source_tree"
test "$(manifest_value "$native_build" source_dirty)" = 0
if [ "$root_gate_mode" = antirollback ]; then
	test "$(manifest_value "$native_build" native_rollback_sha256)" = \
	    "$(sha256sum "$native_root" | awk '{ print $1 }')"
fi
world_source_commit=$(manifest_value "$world_build" source_commit)
git -C "$root" merge-base --is-ancestor "$world_source_commit" \
    "$source_commit"
git -C "$root" diff --quiet "$world_source_commit" "$source_commit" -- \
    stand lib/libsecureboot tools/six/build-world.sh
test "$(manifest_value "$world_build" source_dirty)" = 0
test "$(manifest_value "$world_build" stage)" = 1
for world_feature in loader_veriexec loader_efi_secureboot \
    loader_veriexec_vectx loader_veriexec_pass_manifest \
    loader_veriexec_self_tests; do
	test "$(manifest_value "$world_build" "$world_feature")" = 1
done
trust_anchor_sha256=$(sha256sum "$trust_anchor" | awk '{ print $1 }')
test "$(manifest_value "$world_build" loader_trust_anchor_sha256)" = \
    "$trust_anchor_sha256"
test "$(manifest_value "$world_build" loader_generated_trust_anchor_sha256)" = \
    "$trust_anchor_sha256"
test "$(manifest_value "$world_build" loader_embedded_trust_anchor_sha256)" = \
    "$trust_anchor_sha256"
for private_key in "$signing_key" "$efi_signing_key"; do
	case "$private_key" in
	"$root"/*|"$run_dir"/*)
		echo "a private signing key cannot be stored in source or evidence" >&2
		exit 1
		;;
	esac
done

if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
	acceleration_args='-accel kvm -cpu host'
	acceleration=kvm
elif [ "$allow_tcg" -eq 1 ]; then
	acceleration_args='-accel tcg -cpu max'
	acceleration=tcg
else
	echo "the root trust gate requires KVM" >&2
	exit 1
fi

cp "$base_ovmf_code" "$run_dir/OVMF_CODE_4M.fd"
cp "$base_ovmf_vars" "$run_dir/OVMF_VARS_4M.template.fd"
cp "$secure_ovmf_code" "$run_dir/OVMF_CODE_4M.secboot.fd"
cp "$secure_ovmf_vars" "$run_dir/OVMF_VARS_4M.secboot.template.fd"
cp "$root/tools/six/native-root/image-user-data" "$run_dir/user-data"
cp "$root/tools/six/native-root/image-meta-data" "$run_dir/meta-data"
cloud-localds "$run_dir/seed.iso" "$run_dir/user-data" "$run_dir/meta-data"
genisoimage -quiet -R -J -uid 0 -gid 0 -graft-points \
    -o "$run_dir/setup.iso" \
    "image-provision.local=$root/tools/six/native-root/image-provision.local"

builder_template=$run_dir/builder-template.qcow2
qemu-img create -q -f qcow2 -F qcow2 -b "$prepared_base" "$builder_template"
cp "$run_dir/OVMF_VARS_4M.template.fd" "$run_dir/setup-vars.fd"
run_vm "$run_dir/setup.status" "$run_dir/setup.log" 180 '-machine q35' \
    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$run_dir/OVMF_CODE_4M.fd" \
    -drive "if=pflash,format=raw,unit=1,file=$run_dir/setup-vars.fd" \
    -drive "if=virtio,format=qcow2,file=$builder_template" \
    -drive "if=virtio,format=raw,readonly=on,file=$run_dir/seed.iso" \
    -drive "format=raw,media=cdrom,readonly=on,file=$run_dir/setup.iso"
test "$(sed -n '1p' "$run_dir/setup.status")" = 0
tr -d '\r' < "$run_dir/setup.log" > "$run_dir/setup.normalized.log"
grep -Fx 'SIX_NATIVE_ROOT_BUILDER_SETUP_OK' \
    "$run_dir/setup.normalized.log" >/dev/null

signed_launch=$run_dir/signed-launch
"$root/tools/six/sign-launch-manifest.sh" "$native_root" \
    /usr/local/libexec/six-native-root "$signing_key" "$signer_certs" \
    "$signed_launch" launch-root
launch_root_sha256=$(sha256sum "$native_root" | awk '{ print $1 }')
manifest_sha256=$(sha256sum "$signed_launch/six.manifest" | awk '{ print $1 }')
manifest_signature_sha256=$(sha256sum "$signed_launch/six.manifest.sig" | awk '{ print $1 }')
manifest_certs_sha256=$(sha256sum "$signed_launch/six.manifest.certs" | awk '{ print $1 }')

data_image=$run_dir/root-data.raw
qemu-img create -q -f raw "$data_image" "$data_size_bytes"
data_inputs=$run_dir/data-inputs
{
	printf 'data_size_bytes=%s\n' "$data_size_bytes"
	printf 'launch_root_sha256=%s\n' "$launch_root_sha256"
	printf 'manifest_sha256=%s\n' "$manifest_sha256"
	printf 'manifest_signature_sha256=%s\n' "$manifest_signature_sha256"
	printf 'manifest_certs_sha256=%s\n' "$manifest_certs_sha256"
} > "$data_inputs"
data_iso=$run_dir/data.iso
genisoimage -quiet -R -J -uid 0 -gid 0 -graft-points -o "$data_iso" \
    "image-inputs=$data_inputs" "launch-root=$native_root" \
    "six.manifest=$signed_launch/six.manifest" \
    "six.manifest.sig=$signed_launch/six.manifest.sig" \
    "six.manifest.certs=$signed_launch/six.manifest.certs" \
    "provision-image.sh=$root/tools/six/root-trust/provision-gate-data.sh"
provision data "$data_iso" "$data_image"
grep -Fx "SIX_ROOT_GATE_DATA_OK launch=$launch_root_sha256 bytes=$data_size_bytes" \
    "$run_dir/data/normalized.log" >/dev/null

trust_inputs=$run_dir/root-trust-inputs
"$root/tools/six/build-root-trust.sh" "$data_image" "$trust_inputs" \
    "$sequence"
test "$(manifest_value "$trust_inputs/root-trust.manifest" source_commit)" = \
    "$source_commit"
test "$(manifest_value "$trust_inputs/root-trust.manifest" source_tree)" = \
    "$source_tree"
test "$(manifest_value "$trust_inputs/root-trust.manifest" source_dirty)" = 0
test "$(manifest_value "$trust_inputs/root-trust.manifest" release_sequence)" = \
    "$sequence"
root_payload=$trust_inputs/six-root.payload
root_anchor_json=$trust_inputs/six-root-anchor.json
root_payload_sha256=$(sha256sum "$root_payload" | awk '{ print $1 }')
root_payload_size=$(stat -c %s "$root_payload")
if [ "$target_size_bytes" -lt $((root_payload_size + 1024 * 1024 * 1024)) ]; then
	echo "SIX_ROOT_TARGET_SIZE_BYTES is too small for the root payload" >&2
	exit 1
fi

incremental=0
reuse_toolchain=0
if [ -f "$kernel_root/six-kernel-build.manifest" ] ||
    [ -f "$kernel_root/six-kernel-build.manifest.tmp" ]; then
	incremental=1
	reuse_toolchain=1
fi
SIX_OBJROOT="$obj_root" SIX_STAGE=1 SIX_INCREMENTAL="$incremental" \
SIX_REUSE_KERNEL_TOOLCHAIN="$reuse_toolchain" \
SIX_ROOT_ANCHOR_JSON="$root_anchor_json" SIX_ROOT_PAYLOAD="$root_payload" \
    "$root/tools/six/build-kernel.sh" amd64 "$kernel_run"
kernel_build=$kernel_root/six-kernel-build.manifest
kernel_stage=$kernel_root/stage/boot/SIX
test "$(manifest_value "$kernel_build" source_commit)" = "$source_commit"
test "$(manifest_value "$kernel_build" source_tree)" = "$source_tree"
test "$(manifest_value "$kernel_build" source_dirty)" = 0
test "$(manifest_value "$kernel_build" machine)" = amd64
test "$(manifest_value "$kernel_build" kernconf)" = SIX
test "$(manifest_value "$kernel_build" stage)" = 1
test "$(manifest_value "$kernel_build" root_anchor_enabled)" = 1
test "$(manifest_value "$kernel_build" root_anchor_json_sha256)" = \
    "$(sha256sum "$root_anchor_json" | awk '{ print $1 }')"
test "$(manifest_value "$kernel_build" root_payload_sha256)" = \
    "$root_payload_sha256"
test "$(manifest_value "$kernel_build" root_anchor_sequence)" = \
    "$sequence"

arm64_kernel_root=$obj_root/arm64/$arm64_kernel_run
arm64_incremental=0
arm64_reuse_toolchain=0
if [ -f "$arm64_kernel_root/six-kernel-build.manifest" ] ||
    [ -f "$arm64_kernel_root/six-kernel-build.manifest.tmp" ]; then
	arm64_incremental=1
	arm64_reuse_toolchain=1
fi
SIX_OBJROOT="$obj_root" SIX_STAGE=1 SIX_INCREMENTAL="$arm64_incremental" \
SIX_REUSE_KERNEL_TOOLCHAIN="$arm64_reuse_toolchain" \
SIX_ROOT_ANCHOR_JSON="$root_anchor_json" SIX_ROOT_PAYLOAD="$root_payload" \
    "$root/tools/six/build-kernel.sh" arm64 "$arm64_kernel_run"
arm64_kernel_build=$arm64_kernel_root/six-kernel-build.manifest
test "$(manifest_value "$arm64_kernel_build" source_commit)" = "$source_commit"
test "$(manifest_value "$arm64_kernel_build" source_tree)" = "$source_tree"
test "$(manifest_value "$arm64_kernel_build" source_dirty)" = 0
test "$(manifest_value "$arm64_kernel_build" machine)" = arm64
test "$(manifest_value "$arm64_kernel_build" kernconf)" = SIX
test "$(manifest_value "$arm64_kernel_build" stage)" = 1
test "$(manifest_value "$arm64_kernel_build" root_anchor_enabled)" = 1
test "$(manifest_value "$arm64_kernel_build" root_anchor_json_sha256)" = \
    "$(sha256sum "$root_anchor_json" | awk '{ print $1 }')"
test "$(manifest_value "$arm64_kernel_build" root_payload_sha256)" = \
    "$root_payload_sha256"
test "$(manifest_value "$arm64_kernel_build" root_anchor_sequence)" = \
    "$sequence"

boot=$run_dir/boot
cp -Rp "$world_stage/boot" "$boot"
chmod -R u+w "$boot"
rm -rf "$boot/SIX"
cp -Rp "$kernel_stage" "$boot/SIX"
cp "$root/tools/six/native-root/loader.conf" "$boot/loader.conf"
cp "$root/tools/six/root-trust/loader.conf.local" "$boot/loader.conf.local"
cp "$root/tools/six/native-root/loader.ve.strict" "$boot/loader.ve.strict"
signed_efi=$run_dir/signed-efi
"$root/tools/six/sign-efi-loader.sh" "$world_stage/boot/loader.efi" \
    "$efi_signing_key" "$efi_signing_cert" "$signed_efi"
cp "$signed_efi/loader.efi" "$boot/loader.efi"
rm -f "$boot/manifest" "$boot/manifest.sig" "$boot/manifest.certs" \
    "$boot/six.manifest" "$boot/six.manifest.sig" \
    "$boot/six.manifest.certs"
cp "$signed_launch/six.manifest" "$signed_launch/six.manifest.sig" \
    "$signed_launch/six.manifest.certs" "$boot/"
signed_boot=$run_dir/signed-boot
"$root/tools/six/sign-boot-manifest.sh" "$boot" "$signing_key" \
    "$signer_certs" "$signed_boot"
cp "$signed_boot/manifest" "$signed_boot/manifest.sig" \
    "$signed_boot/manifest.certs" "$boot/"
chmod -R a-w "$boot"
kernel_sha256=$(sha256sum "$boot/SIX/kernel" | awk '{ print $1 }')
loader_sha256=$(sha256sum "$boot/loader.efi" | awk '{ print $1 }')

make_final_iso()
{
	name=$1
	payload=$2
	iso=$run_dir/$name.iso
	payload_sha256=$(sha256sum "$payload" | awk '{ print $1 }')
	payload_size=$(stat -c %s "$payload")
	inputs=$run_dir/$name-inputs
	{
		printf 'target_size_bytes=%s\n' "$target_size_bytes"
		printf 'root_payload_size=%s\n' "$payload_size"
		printf 'root_payload_sha256=%s\n' "$payload_sha256"
		printf 'kernel_sha256=%s\n' "$kernel_sha256"
		printf 'loader_sha256=%s\n' "$loader_sha256"
	} > "$inputs"
	genisoimage -quiet -R -J -uid 0 -gid 0 -graft-points -o "$iso" \
	    "boot=$boot" "image-inputs=$inputs" \
	    "provision-image.sh=$root/tools/six/root-trust/provision-final-image.sh"
}

tampered_payload=$run_dir/six-root-tampered.payload
cp --reflink=auto --sparse=always "$root_payload" "$tampered_payload"
python3 - "$tampered_payload" "$data_size_bytes" <<'PY'
import pathlib
import sys

path = pathlib.Path(sys.argv[1])
offset = int(sys.argv[2]) + 4096
with path.open("r+b", buffering=0) as stream:
    stream.seek(offset)
    value = stream.read(1)
    if len(value) != 1:
        raise SystemExit("root trust payload is too short")
    stream.seek(offset)
    stream.write(bytes((value[0] ^ 1,)))
PY
make_final_iso positive "$root_payload"
make_final_iso tampered "$tampered_payload"

positive_target=$run_dir/positive/target.qcow2
tampered_target=$run_dir/tampered/target.qcow2
mkdir -p "$run_dir/positive" "$run_dir/tampered"
qemu-img create -q -f qcow2 "$positive_target" "$target_size_bytes"
qemu-img create -q -f qcow2 "$tampered_target" "$target_size_bytes"
provision positive-build "$run_dir/positive.iso" "$positive_target" \
    "-drive if=virtio,format=raw,readonly=on,file=$root_payload"
provision tampered-build "$run_dir/tampered.iso" "$tampered_target" \
    "-drive if=virtio,format=raw,readonly=on,file=$tampered_payload"

SIX_ALLOW_TCG="$allow_tcg" SIX_TPM_TARGET_MODE=positive \
SIX_TPM_POSITIVE_PCR_MODE=unseal-proof \
SIX_TPM_SUCCESS_MARKER="$success_marker" \
    "$root/tools/six/tpm/measured-boot-positive.sh" "$run_dir" \
    "$run_dir/measured-boot-positive"
cp "$run_dir/measured-boot-positive/positive.normalized.log" \
    "$run_dir/positive.normalized.log"

cp "$run_dir/OVMF_VARS_4M.secboot.template.fd" \
    "$run_dir/tampered-vars.fd"
run_vm "$run_dir/tampered.status" "$run_dir/tampered.log" 120 \
    '-machine q35,smm=on -global driver=cfi.pflash01,property=secure,value=on' \
    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$run_dir/OVMF_CODE_4M.secboot.fd" \
    -drive "if=pflash,format=raw,unit=1,file=$run_dir/tampered-vars.fd" \
    -drive "if=virtio,format=qcow2,file=$tampered_target"
tr -d '\r' < "$run_dir/tampered.log" > "$run_dir/tampered.normalized.log"
grep -E 'verity.*(mismatch|failed)|root hash.*mismatch' \
    "$run_dir/tampered.normalized.log" >/dev/null
if grep -Eq 'SIX_NATIVE_ROOT_OK|SIX_TPM_LAUNCH_GATE_OK' \
    "$run_dir/tampered.normalized.log"; then
	echo "tampered root reached the native launch gate" >&2
	exit 1
fi

test "$(git -C "$root" rev-parse HEAD)" = "$source_commit"
test "$(git -C "$root" rev-parse 'HEAD^{tree}')" = "$source_tree"
test -z "$(git -C "$root" status --porcelain --untracked-files=normal)"
measured_boot_evidence=$run_dir/measured-boot-positive/evidence.manifest
test -f "$measured_boot_evidence"
root_trust_manifest=$trust_inputs/root-trust.manifest
root_trust_artifacts=$trust_inputs/artifacts.sha256
for evidence_input in "$root_trust_manifest" "$root_trust_artifacts" \
    "$measured_boot_evidence" "$run_dir/positive.normalized.log" \
    "$run_dir/tampered.normalized.log"; do
	test -f "$evidence_input"
done
{
	printf 'source_commit=%s\n' "$source_commit"
	printf 'root_gate_mode=%s\n' "$root_gate_mode"
	printf 'source_tree=%s\n' "$source_tree"
	printf 'release_sequence=%s\n' "$sequence"
	printf 'kernel_run=%s\n' "$kernel_run"
	printf 'kernel_incremental=%s\n' "$incremental"
	printf 'arm64_kernel_run=%s\n' "$arm64_kernel_run"
	printf 'arm64_kernel_incremental=%s\n' "$arm64_incremental"
	printf 'kernel_sha256=%s\n' "$kernel_sha256"
	printf 'positive_target_sha256=%s\n' \
	    "$(sha256sum "$positive_target" | awk '{ print $1 }')"
	printf 'secure_firmware_sha256=%s\n' \
	    "$(sha256sum "$run_dir/OVMF_CODE_4M.secboot.fd" | awk '{ print $1 }')"
	printf 'positive_vars_sha256=%s\n' \
	    "$(sha256sum "$run_dir/measured-boot-positive/positive.vars.fd" | awk '{ print $1 }')"
	printf 'root_payload_sha256=%s\n' "$root_payload_sha256"
	printf 'root_anchor_json_sha256=%s\n' \
	    "$(sha256sum "$root_anchor_json" | awk '{ print $1 }')"
	printf 'tampered_payload_sha256=%s\n' \
	    "$(sha256sum "$tampered_payload" | awk '{ print $1 }')"
	printf 'loader_sha256=%s\n' "$loader_sha256"
	printf 'world_source_commit=%s\n' "$world_source_commit"
	printf 'acceleration=%s\n' "$acceleration"
	printf 'root_trust_manifest_sha256=%s\n' \
	    "$(sha256sum "$root_trust_manifest" | awk '{ print $1 }')"
	printf 'root_trust_artifacts_sha256=%s\n' \
	    "$(sha256sum "$root_trust_artifacts" | awk '{ print $1 }')"
	printf 'measured_boot_evidence_sha256=%s\n' \
	    "$(sha256sum "$measured_boot_evidence" | awk '{ print $1 }')"
	printf 'positive_log_sha256=%s\n' \
	    "$(sha256sum "$run_dir/positive.normalized.log" | awk '{ print $1 }')"
	printf 'tampered_log_sha256=%s\n' \
	    "$(sha256sum "$run_dir/tampered.normalized.log" | awk '{ print $1 }')"
	printf '%s\n' 'positive_root=verified'
	printf '%s\n' 'tampered_root=rejected'
	printf '%s\n' 'tpm_policy=sha256:7,8,9,10,11'
} > "$run_dir/evidence.manifest"
require_capacity
printf 'SIX_ROOT_TRUST_GATE_OK sequence=%s kernel=%s root=%s\n' \
    "$sequence" "$kernel_sha256" "$root_payload_sha256"
