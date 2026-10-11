#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
run_id=${1:-nativeabi1}

case "$run_id" in
	''|.|..|*[!A-Za-z0-9._-]*)
		echo "invalid run ID: $run_id" >&2
		exit 2
		;;
esac

lab_root=${SIX_LAB_ROOT:-$root/..}
obj_root=$lab_root/six-obj
kernel_stage=${SIX_KERNEL_STAGE:-$obj_root/stages/amd64/identity2/boot/SIX}
native_artifacts=${SIX_NATIVE_ARTIFACTS:-$obj_root/native-abi/amd64/identity2}
target_base=${SIX_TARGET_BASE:-$obj_root/images/amd64/run7/six-atom.qcow2}
target_evidence=${SIX_TARGET_EVIDENCE:-$obj_root/images/amd64/run7/evidence.manifest}
base_inputs=${SIX_BASE_INPUTS:-$obj_root/images/amd64/run7/image-inputs}
prepared_base=${SIX_PREPARED_BASE:-$lab_root/freebsd-boot/artifacts/prepared-base.qcow2}
builder_base=${SIX_BUILDER_BASE:-$lab_root/freebsd-boot/artifacts/FreeBSD-15.1-RELEASE-amd64-BASIC-CLOUDINIT-ufs.qcow2}
native_dir=$root/tools/six/native-abi
boot_dir=$root/tools/six/boot
run_root=${SIX_IMAGE_ROOT:-$obj_root/images/amd64}
run_dir=$run_root/$run_id

expected_target_base=c71fe4f365f664e9b639bf6e5ec00bce27a7940e311f9a7d9ed331e5473a050f
expected_target_evidence=001053b5b6723877cb473e1958799a0696a17771ef5ffd0842c7b8213bf26d97
expected_base_inputs=95c5e3267f9c37f204e72bba43f7d326cce2d627fbecd21023ae96ca1db93a55
expected_prepared_base=d0e91ba15882677fada342ecf91fe4cfca280c809e6ef3a8deede05670804265
expected_builder_base=a5289152ea5b9145cc89e58ab83186173e43b5ba1ed4e9358b8f357241476229
expected_base_kernel=c57831ce90e2419b1acde303564af28f4e65e5b068febd4823551b6ed664c8f3
expected_kernel=402074c9fa58be1c490dd6a0401bb1d45143c0027299b4ed3ebb4c3cf48f59fc
expected_kernel_stage=b7c1772abafa4fe874f2c71da2b3f567f4240a8713185d0eca8ec58882c806d8
expected_kernel_links=3b2a008e110bfc466c8ccb5a786c5dfc396aebf96539b66bf40c5f4e0dff4d3b
expected_artifacts=642d5ce6b168ddcc175a8eb87eb4d2e6094c4192ecdd4f538d60e6e9792c7492
expected_native_build=c32dee2891aba9ac05b697820ff23ba71bdbfe6885aa0fcb820ec550823aaf33
expected_ovmf_code=a5708766c49ee39db0f4e7e53d73376e2dbc0d45bf12501c0977c48412bf8902
expected_ovmf_vars=5d2ac383371b408398accee7ec27c8c09ea5b74a0de0ceea6513388b15be5d1e
kernel_source_commit=1efe4ddf0b0715a8ec66e9ef956843ec2bdb190c
kernel_source_tree=62e4dcd5a0b6d30dfe51abeaf9fc7a5cc53902f7
native_source_commit=1efe4ddf0b0715a8ec66e9ef956843ec2bdb190c
native_source_tree=62e4dcd5a0b6d30dfe51abeaf9fc7a5cc53902f7
expected_modules=856
expected_kernel_files=858
expected_kernel_link_count=2
expected_native_files=19
exec_accepted_count=3
accepted_count=4
rejected_count=13
minimum_kb=$((20 * 1024 * 1024))
run_budget_kb=$((6 * 1024 * 1024))
overlay_limit_bytes=2684354560
log_limit_bytes=67108864

for command_name in awk cloud-localds cmp cp df du find genisoimage git grep \
    mkdir prlimit qemu-img qemu-system-x86_64 realpath sed sha256sum sort \
    stat tail tee timeout tr wc; do
	command -v "$command_name" >/dev/null 2>&1 || {
		echo "missing command: $command_name" >&2
		exit 1
	}
done

lab_root=$(realpath "$lab_root")
obj_root=$lab_root/six-obj
kernel_stage=$(realpath "$kernel_stage")
native_artifacts=$(realpath "$native_artifacts")
target_base=$(realpath "$target_base")
target_evidence=$(realpath "$target_evidence")
base_inputs=$(realpath "$base_inputs")
prepared_base=$(realpath "$prepared_base")
builder_base=$(realpath "$builder_base")
run_root=${SIX_IMAGE_ROOT:-$obj_root/images/amd64}
run_dir=$run_root/$run_id

for artifact in "$kernel_stage/kernel" "$native_artifacts/artifacts.sha256" \
    "$native_artifacts/build.manifest" "$native_artifacts/exec-check" \
    "$target_base" "$target_evidence" "$base_inputs" "$prepared_base" \
    "$builder_base" /usr/share/OVMF/OVMF_CODE_4M.fd \
    /usr/share/OVMF/OVMF_VARS_4M.fd "$native_dir/image-user-data" \
    "$native_dir/image-meta-data" "$native_dir/image-provision.local" \
    "$native_dir/provision-image.sh" "$native_dir/run-tests.sh" \
    "$native_dir/units/default.target" \
    "$native_dir/units/six-native-abi-test.service" \
    "$boot_dir/six-atom-boot-proof" "$boot_dir/six-atom-poweroff" \
    "$boot_dir/units/six-atom-boot-proof.service" \
    "$boot_dir/units/atom-poweroff.service" \
    "$boot_dir/units/atom-poweroff.timer"; do
	test -f "$artifact" || {
		echo "missing native ABI image input: $artifact" >&2
		exit 1
	}
done

source_status=$(git -C "$root" status --porcelain --untracked-files=normal)
test -z "$source_status" || {
	echo "the SIX source tree is not clean" >&2
	exit 1
}
source_commit=$(git -C "$root" rev-parse HEAD)
source_tree=$(git -C "$root" rev-parse 'HEAD^{tree}')
origin_commit=$(git -C "$root" rev-parse origin/main)
test "$source_commit" = "$origin_commit" || {
	echo "local main does not match origin/main" >&2
	exit 1
}
test "$(git -C "$root" rev-parse "${kernel_source_commit}^{tree}")" = \
    "$kernel_source_tree"
git -C "$root" merge-base --is-ancestor "$kernel_source_commit" \
    "$source_commit"

test "$(sha256sum "$base_inputs" | awk '{ print $1 }')" = \
    "$expected_base_inputs"

base_value()
{
	key=$1
	value=$(sed -n "s/^${key}=//p" "$base_inputs")
	test -n "$value" || {
		echo "missing base image field: $key" >&2
		exit 1
	}
	printf '%s\n' "$value"
}

world_source_commit=$(base_value world_source_commit)
world_source_tree=$(base_value world_source_tree)
world_source_epoch=$(base_value world_source_epoch)
world_digest=$(base_value world_digest)
world_metadata_sha256=$(base_value world_metadata_sha256)
world_complete_mtree_sha256=$(base_value world_complete_mtree_sha256)
world_manifest_sha256=$(base_value world_manifest_sha256)
loader_sha256=$(base_value loader_sha256)
atom_sha256=$(base_value atom_sha256)
target_size_bytes=$(base_value target_size_bytes)
base_kernel_sha256=$(base_value kernel_sha256)
test "$base_kernel_sha256" = "$expected_base_kernel"

test "$(sha256sum "$target_base" | awk '{ print $1 }')" = \
    "$expected_target_base"
test "$(sha256sum "$target_evidence" | awk '{ print $1 }')" = \
    "$expected_target_evidence"
test "$(sha256sum "$base_inputs" | awk '{ print $1 }')" = \
    "$expected_base_inputs"
test "$(sha256sum "$prepared_base" | awk '{ print $1 }')" = \
    "$expected_prepared_base"
test "$(sha256sum "$builder_base" | awk '{ print $1 }')" = \
    "$expected_builder_base"
test "$(sha256sum "$kernel_stage/kernel" | awk '{ print $1 }')" = \
    "$expected_kernel"
test "$(sha256sum "$native_artifacts/artifacts.sha256" | awk \
    '{ print $1 }')" = "$expected_artifacts"
test "$(sha256sum "$native_artifacts/build.manifest" | awk \
    '{ print $1 }')" = "$expected_native_build"
test "$(sha256sum /usr/share/OVMF/OVMF_CODE_4M.fd | awk \
    '{ print $1 }')" = "$expected_ovmf_code"
test "$(sha256sum /usr/share/OVMF/OVMF_VARS_4M.fd | awk \
    '{ print $1 }')" = "$expected_ovmf_vars"
/usr/bin/grep -Fx "source_commit=$native_source_commit" \
    "$native_artifacts/build.manifest" >/dev/null
/usr/bin/grep -Fx "source_tree=$native_source_tree" \
    "$native_artifacts/build.manifest" >/dev/null
/usr/bin/grep -Fx 'machine=amd64' \
    "$native_artifacts/build.manifest" >/dev/null
(cd "$native_artifacts" && sha256sum -c artifacts.sha256)
test "$(wc -l < "$native_artifacts/artifacts.sha256" | tr -d ' ')" = \
    "$expected_native_files"
module_count=$(find "$kernel_stage" -type f -name '*.ko' | \
    wc -l | tr -d ' ')
test "$module_count" = "$expected_modules"

require_initial_capacity()
{
	available_kb=$(df -Pk "$run_root" | awk 'NR == 2 { print $4 }')
	required_kb=$((minimum_kb + run_budget_kb))
	if [ "$available_kb" -lt "$required_kb" ]; then
		echo "insufficient space to preserve the 20 GiB SIX reserve" >&2
		exit 1
	fi
}

require_free_floor()
{
	available_kb=$(df -Pk "$run_root" | awk 'NR == 2 { print $4 }')
	if [ "$available_kb" -lt "$minimum_kb" ]; then
		echo "the native ABI run crossed the 20 GiB free-space floor" >&2
		exit 1
	fi
	if [ -d "$run_dir" ]; then
		used_kb=$(du -sk "$run_dir" | awk '{ print $1 }')
		if [ "$used_kb" -gt "$run_budget_kb" ]; then
			echo "native ABI run exceeds the 6 GiB capacity budget" >&2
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
mkdir "$run_dir"

input_snapshot=$run_dir/inputs
mkdir "$input_snapshot"
kernel_payload=$input_snapshot/SIX
native_payload=$input_snapshot/native-abi
base_inputs_consumed=$input_snapshot/base-image-inputs
target_evidence_consumed=$input_snapshot/base-evidence.manifest
cp -Rp "$kernel_stage" "$kernel_payload"
cp -Rp "$native_artifacts" "$native_payload"
cp "$base_inputs" "$base_inputs_consumed"
cp "$target_evidence" "$target_evidence_consumed"
test "$(sha256sum "$kernel_payload/kernel" | awk '{ print $1 }')" = \
    "$expected_kernel"
test "$(sha256sum "$native_payload/artifacts.sha256" | awk \
    '{ print $1 }')" = "$expected_artifacts"
test "$(sha256sum "$native_payload/build.manifest" | awk \
    '{ print $1 }')" = "$expected_native_build"
test "$(sha256sum "$base_inputs_consumed" | awk '{ print $1 }')" = \
    "$expected_base_inputs"
test "$(sha256sum "$target_evidence_consumed" | awk '{ print $1 }')" = \
    "$expected_target_evidence"
(cd "$native_payload" && sha256sum -c artifacts.sha256)

target_chain=$run_dir/target-base-chain.json
qemu-img info --backing-chain --output=json "$target_base" > "$target_chain"
if grep -F '"backing-filename"' "$target_chain" >/dev/null; then
	echo "the certified target base must be standalone" >&2
	exit 1
fi
qemu-img check "$target_base" > "$run_dir/target-base-check.log"

kernel_files=$run_dir/kernel-stage.sha256
(
	cd "$kernel_payload"
	find . -type f -printf '%P\n' | LC_ALL=C sort |
	while IFS= read -r relative; do
		sha256sum "$relative"
	done
) > "$kernel_files"
kernel_links=$run_dir/kernel-stage.links
(
	cd "$kernel_payload"
	find . -type l -printf '%P\t%l\n' | LC_ALL=C sort
) > "$kernel_links"
test "$(sha256sum "$kernel_files" | awk '{ print $1 }')" = \
    "$expected_kernel_stage"
test "$(sha256sum "$kernel_links" | awk '{ print $1 }')" = \
    "$expected_kernel_links"
test "$(wc -l < "$kernel_files" | tr -d ' ')" = \
    "$expected_kernel_files"
test "$(wc -l < "$kernel_links" | tr -d ' ')" = \
    "$expected_kernel_link_count"

if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
	acceleration_args='-accel kvm -cpu host'
	acceleration=kvm
else
	acceleration_args='-accel tcg -cpu max'
	acceleration=tcg
fi

inputs=$run_dir/image-inputs
{
	printf 'image_source_commit=%s\n' "$source_commit"
	printf 'image_source_tree=%s\n' "$source_tree"
	printf 'world_source_commit=%s\n' "$world_source_commit"
	printf 'world_source_tree=%s\n' "$world_source_tree"
	printf 'world_source_epoch=%s\n' "$world_source_epoch"
	printf 'world_digest=%s\n' "$world_digest"
	printf 'world_metadata_sha256=%s\n' "$world_metadata_sha256"
	printf 'world_complete_mtree_sha256=%s\n' \
	    "$world_complete_mtree_sha256"
	printf 'world_manifest_sha256=%s\n' "$world_manifest_sha256"
	printf 'loader_sha256=%s\n' "$loader_sha256"
	printf 'kernel_source_commit=%s\n' "$kernel_source_commit"
	printf 'kernel_source_tree=%s\n' "$kernel_source_tree"
	printf 'kernel_stage_manifest_sha256=%s\n' "$expected_kernel_stage"
	printf 'kernel_stage_links_sha256=%s\n' "$expected_kernel_links"
	printf 'base_kernel_sha256=%s\n' "$base_kernel_sha256"
	printf 'kernel_sha256=%s\n' "$expected_kernel"
	printf 'kernel_module_count=%s\n' "$module_count"
	printf 'atom_sha256=%s\n' "$atom_sha256"
	printf 'target_size_bytes=%s\n' "$target_size_bytes"
	printf 'base_inputs_sha256=%s\n' "$expected_base_inputs"
	printf 'native_source_commit=%s\n' "$native_source_commit"
	printf 'native_source_tree=%s\n' "$native_source_tree"
	printf 'native_artifacts_manifest_sha256=%s\n' "$expected_artifacts"
	printf 'native_build_manifest_sha256=%s\n' "$expected_native_build"
	printf 'native_accepted_count=%s\n' "$accepted_count"
	printf 'native_rejected_count=%s\n' "$rejected_count"
	printf 'acceleration=%s\n' "$acceleration"
} > "$inputs"

cp "$native_dir/image-user-data" "$run_dir/user-data"
cp "$native_dir/image-meta-data" "$run_dir/meta-data"
cp /usr/share/OVMF/OVMF_CODE_4M.fd "$run_dir/OVMF_CODE_4M.fd"
cp /usr/share/OVMF/OVMF_VARS_4M.fd "$run_dir/OVMF_VARS_4M.fd"
test "$(sha256sum "$run_dir/OVMF_CODE_4M.fd" | awk '{ print $1 }')" = \
    "$expected_ovmf_code"
test "$(sha256sum "$run_dir/OVMF_VARS_4M.fd" | awk '{ print $1 }')" = \
    "$expected_ovmf_vars"
ovmf_vars_initial=$run_dir/OVMF_VARS_4M.initial.sha256
printf '%s  %s\n' "$expected_ovmf_vars" OVMF_VARS_4M.fd > \
    "$ovmf_vars_initial"
qemu-system-x86_64 --version > "$run_dir/qemu.version"
qemu-img info --backing-chain --output=json "$prepared_base" > \
    "$run_dir/builder-base-chain.json"
grep -F "\"filename\": \"$builder_base\"" \
    "$run_dir/builder-base-chain.json" >/dev/null

seed=$run_dir/seed.iso
cloud-localds "$seed" "$run_dir/user-data" "$run_dir/meta-data"
payload=$run_dir/payload.iso
genisoimage -quiet -R -J -uid 0 -gid 0 -graft-points \
    -o "$payload" \
    "SIX=$kernel_payload" \
    "kernel-stage.sha256=$kernel_files" \
    "kernel-stage.links=$kernel_links" \
    "native-abi=$native_payload" \
    "image-inputs=$inputs" \
    "image-provision.local=$native_dir/image-provision.local" \
    "provision-image.sh=$native_dir/provision-image.sh" \
    "run-tests.sh=$native_dir/run-tests.sh" \
    "six-atom-boot-proof=$boot_dir/six-atom-boot-proof" \
    "six-atom-poweroff=$boot_dir/six-atom-poweroff" \
    "units/default.target=$native_dir/units/default.target" \
    "units/six-native-abi-test.service=$native_dir/units/six-native-abi-test.service" \
    "units/six-atom-boot-proof.service=$boot_dir/units/six-atom-boot-proof.service" \
    "units/atom-poweroff.service=$boot_dir/units/atom-poweroff.service" \
    "units/atom-poweroff.timer=$boot_dir/units/atom-poweroff.timer"

builder=$run_dir/builder-overlay.qcow2
target=$run_dir/six-native-abi.qcow2
qemu-img create -q -f qcow2 -F qcow2 -b "$prepared_base" "$builder"
qemu-img create -q -f qcow2 -F qcow2 -b "$target_base" "$target"
qemu-img info --backing-chain --output=json "$target" > \
    "$run_dir/target-overlay-chain.json"
grep -F "\"filename\": \"$target_base\"" \
    "$run_dir/target-overlay-chain.json" >/dev/null
require_free_floor

ovmf_code=$run_dir/OVMF_CODE_4M.fd
vars=$run_dir/OVMF_VARS_4M.fd
setup_log=$run_dir/setup.log
setup_status_path=$run_dir/setup.status
(
	set +e
	# shellcheck disable=SC2086
	timeout --signal=TERM --kill-after=10 180 \
	    prlimit --fsize="$overlay_limit_bytes" qemu-system-x86_64 \
	    $acceleration_args \
	    -machine q35 -m 2048 -smp 2 \
	    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$ovmf_code" \
	    -drive "if=pflash,format=raw,unit=1,file=$vars" \
	    -drive "if=virtio,format=qcow2,file=$builder" \
	    -drive "if=virtio,format=raw,readonly=on,file=$seed" \
	    -drive "format=raw,media=cdrom,readonly=on,file=$payload" \
	    -netdev user,id=net0,restrict=on \
	    -device virtio-net-pci,netdev=net0 \
	    -display none -serial stdio -monitor none -no-reboot
	printf '%s\n' "$?" > "$setup_status_path"
) 2>&1 | prlimit --fsize="$log_limit_bytes" tee "$setup_log"

setup_status=$(sed -n '1p' "$setup_status_path")
test "$setup_status" = 0 || {
	echo "native ABI builder setup exited with status $setup_status" >&2
	exit 1
}
prlimit --fsize="$log_limit_bytes" tr -d '\r' < "$setup_log" > \
    "$run_dir/setup.normalized.log"
grep -Fx 'SIX_NATIVE_ABI_BUILDER_SETUP_OK' \
    "$run_dir/setup.normalized.log"
require_overlay_limits "$builder"
require_free_floor

provision_log=$run_dir/provision.log
provision_status_path=$run_dir/provision.status
(
	set +e
	# shellcheck disable=SC2086
	timeout --signal=TERM --kill-after=10 300 \
	    prlimit --fsize="$overlay_limit_bytes" qemu-system-x86_64 \
	    $acceleration_args \
	    -machine q35 -m 2048 -smp 2 \
	    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$ovmf_code" \
	    -drive "if=pflash,format=raw,unit=1,file=$vars" \
	    -drive "if=virtio,format=qcow2,file=$builder" \
	    -drive "if=virtio,format=qcow2,file=$target" \
	    -drive "format=raw,media=cdrom,readonly=on,file=$payload" \
	    -netdev user,id=net0,restrict=on \
	    -device virtio-net-pci,netdev=net0 \
	    -display none -serial stdio -monitor none -no-reboot
	printf '%s\n' "$?" > "$provision_status_path"
) 2>&1 | prlimit --fsize="$log_limit_bytes" tee "$provision_log"

provision_status=$(sed -n '1p' "$provision_status_path")
test "$provision_status" = 0 || {
	echo "native ABI provisioning exited with status $provision_status" >&2
	exit 1
}
prlimit --fsize="$log_limit_bytes" tr -d '\r' < "$provision_log" > \
    "$run_dir/provision.normalized.log"
grep -Fx "SIX_NATIVE_ABI_PROVISIONED_OK kernel=$expected_kernel artifacts=$expected_artifacts modules=$module_count" \
    "$run_dir/provision.normalized.log"
require_overlay_limits "$builder" "$target"
require_free_floor

boot_log=$run_dir/boot.log
boot_status_path=$run_dir/boot.status
(
	set +e
	# shellcheck disable=SC2086
	timeout --signal=TERM --kill-after=10 180 \
	    prlimit --fsize="$overlay_limit_bytes" qemu-system-x86_64 \
	    $acceleration_args \
	    -machine q35 -m 2048 -smp 2 \
	    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$ovmf_code" \
	    -drive "if=pflash,format=raw,unit=1,file=$vars" \
	    -drive "if=virtio,format=qcow2,file=$target" \
	    -netdev user,id=net0,restrict=on \
	    -device virtio-net-pci,netdev=net0 \
	    -display none -serial stdio -monitor none -no-reboot
	printf '%s\n' "$?" > "$boot_status_path"
) 2>&1 | prlimit --fsize="$log_limit_bytes" tee "$boot_log"

boot_status=$(sed -n '1p' "$boot_status_path")
test "$boot_status" = 0 || {
	echo "native SIX ABI boot exited with status $boot_status" >&2
	exit 1
}
normalized=$run_dir/boot.normalized.log
prlimit --fsize="$log_limit_bytes" tr -d '\r' < "$boot_log" > \
    "$normalized"
kernel_source_short=$(printf '%.12s' "$kernel_source_commit")
test "$(grep -Ec "^SIX 0\\.1-DEVELOPMENT main-n[0-9]+-${kernel_source_short} SIX amd64$" \
    "$normalized")" = 1
grep -Fx 'atom[1]: booting, target=default.target' "$normalized"
grep -Fx "SIX_ATOM_BOOT_OK ostype=SIX release=0.1-DEVELOPMENT ident=SIX bootfile=/boot/SIX/kernel kernel=$expected_kernel atom=$atom_sha256 pid1=sinit world=$world_source_commit" \
    "$normalized"
test "$(grep -Ec '^SIX_NATIVE_EXEC_OK path=.*/native-(authority|valid(-osabi-six)?)$' \
    "$normalized")" = "$exec_accepted_count"
grep -Fx 'SIX_NATIVE_TASK_REPLACE_OK generation=2 old_handles=closed negative=8' \
    "$normalized"
grep -Fx 'SIX_NATIVE_IDENTITY_OK principal=preserved domain=preserved shadow=legacy-privilege-denied image_dac=capability' \
    "$normalized"
grep -Fx 'SIX_NATIVE_BOOTSTRAP_DENY_OK path=/usr/local/libexec/six-native-abi/native-valid errno=13' \
    "$normalized"
for mode in aio pdeath pending-signal posix-timer prof-timer real-timer \
    virtual-timer; do
	grep -Fx "SIX_NATIVE_BOUNDARY_DENY_OK mode=$mode path=/usr/local/libexec/six-native-abi/native-valid errno=13" \
	    "$normalized"
done
grep -Fx 'SIX_NATIVE_TRANSITION_ABORT_OK path=/usr/local/libexec/six-native-abi/native-valid errno=5' \
    "$normalized"
test "$(grep -Ec '^SIX_NATIVE_REJECT_OK path=.*/native-[^ ]+ errno=8$' \
    "$normalized")" = "$rejected_count"
grep -Fx "SIX_NATIVE_ABI_RUNTIME_OK accepted=$accepted_count rejected=$rejected_count" \
    "$normalized"
grep -Fx 'SIX_AUTHORITY_RACE_OK close_reuse=1 revoke_drain=1 restrict_consume=1 derive_revoke=2' \
    "$normalized"
effect_marker='SIX_EFFECT_GUARD_OK domain_revoke=1 active_drain=1 '
effect_marker="${effect_marker}new_ops=denied post_return=denied"
grep -Fx "$effect_marker" "$normalized"
grep -Fx 'SIX_MAC_CONTEXT_OK immutable=1 credentials=locked subject=kernel' \
    "$normalized"
developer_marker='SIX_DEVELOPER_CONTEXT_OK opt_in=1 grants=separate '
developer_marker="${developer_marker}identity=unprivileged copy=bound native=denied stale=denied"
grep -Fx "$developer_marker" "$normalized"
mac_effect_marker='SIX_MAC_EFFECT_GUARD_OK bind-race=1 '
mac_effect_marker="${mac_effect_marker}stale-generation=1 stale-epoch=1 "
mac_effect_marker="${mac_effect_marker}revoking=1 revoked=1 drain=1"
grep -Fx "$mac_effect_marker" "$normalized"
mac_marker='SIX_MAC_NEGATIVE_OK missing=1 zero=4 relabel=2 '
mac_marker="${mac_marker}credentials=11 privilege=1 corrupt=6 "
mac_marker="${mac_marker}lifetime=1 mismatch=2 stale=2"
grep -Fx "$mac_marker" "$normalized"
grep -Fx 'SIX_S0_BOOTSTRAP_CONTEXT_OK identity=allocated bind=after-identity' \
    "$normalized"
grep -Fx 'SIX_S0_REPLACE_GUARD_OK authority=held domain=held context=matched' \
    "$normalized"
test "$(grep -Fc 'SIX_S0_FORK_CONTEXT_OK inherited=exact lifetime=held' \
    "$normalized")" = 2
test "$(grep -Fc 'SIX_S0_WAIT_GUARD_OK wait=notified reap=guarded' \
    "$normalized")" = 2
grep -Fx 'SIX_S0_POWEROFF_GUARD_OK authority=held domain=held' \
    "$normalized"
grep -Fx 'SIX_S0_NEGATIVE_GATE_OK mac=1 transition=1' "$normalized"
for artifact in native-bad-desc-size native-bad-epoch \
    native-bad-struct-size native-duplicate-note native-malformed-note \
    native-newer-kernel native-osabi-only native-oversized-note \
    native-reserved-set native-truncated-note native-unaligned-note \
    native-unsupported-feature native-with-interp; do
	grep -Fx "SIX_NATIVE_REJECT_OK path=/usr/local/libexec/six-native-abi/$artifact errno=8" \
	    "$normalized"
done
grep -Fx 'SIX_ATOM_PROOF_FILE_OK' "$normalized"
grep -Fx 'ATOM_CONTROL_SOCKET_OK' "$normalized"
grep -Fx 'ATOM_CTL_LIST_RC=0' "$normalized"
grep -Fx 'atom[1]: got signal terminated, shutting down' "$normalized"
grep -Fx 'atom[1]: powering off' "$normalized"
grep -Fx 'All buffers synced.' "$normalized"
failure_pattern='panic:|Fatal trap|SIX_ATOM_BOOT_FAIL|required unit .* failed'
failure_pattern="${failure_pattern}|SIX_NATIVE_ABI_RUNTIME_FAIL"
failure_pattern="${failure_pattern}|SIX_AUTHORITY_RACE_FAIL"
failure_pattern="${failure_pattern}|SIX_MAC_CONTEXT_FAIL"
failure_pattern="${failure_pattern}|SIX_S0_[A-Z_]*FAIL|^SIX .*dirty"
if grep -Eiq "$failure_pattern" \
    "$normalized"; then
	echo "failure marker found in native SIX ABI boot log" >&2
	exit 1
fi
tail -n 1 "$normalized" | grep -Eq \
    '^(Uptime: [0-9]+[smhd]([0-9]+[smhd])*$|acpi0: Powering system off)$'
require_overlay_limits "$target"

qemu-img check "$target" > "$run_dir/target-overlay-check.log"
qemu-img check "$builder" > "$run_dir/builder-overlay-check.log"
require_free_floor

kernel_files_final=$run_dir/kernel-stage.final.sha256
(
	cd "$kernel_stage"
	find . -type f -printf '%P\n' | LC_ALL=C sort |
	while IFS= read -r relative; do
		sha256sum "$relative"
	done
) > "$kernel_files_final"
kernel_links_final=$run_dir/kernel-stage.final.links
(
	cd "$kernel_stage"
	find . -type l -printf '%P\t%l\n' | LC_ALL=C sort
) > "$kernel_links_final"
cmp -s "$kernel_files" "$kernel_files_final" || {
	echo "the staged native ABI kernel changed during the run" >&2
	exit 1
}
cmp -s "$kernel_links" "$kernel_links_final" || {
	echo "the staged native ABI links changed during the run" >&2
	exit 1
}
test "$(sha256sum "$target_base" | awk '{ print $1 }')" = \
    "$expected_target_base"
test "$(sha256sum "$target_evidence" | awk '{ print $1 }')" = \
    "$expected_target_evidence"
test "$(sha256sum "$base_inputs" | awk '{ print $1 }')" = \
    "$expected_base_inputs"
test "$(sha256sum "$prepared_base" | awk '{ print $1 }')" = \
    "$expected_prepared_base"
test "$(sha256sum "$builder_base" | awk '{ print $1 }')" = \
    "$expected_builder_base"
test "$(sha256sum "$native_artifacts/artifacts.sha256" | awk \
    '{ print $1 }')" = "$expected_artifacts"
test "$(sha256sum "$native_artifacts/build.manifest" | awk \
    '{ print $1 }')" = "$expected_native_build"
test "$(sha256sum "$base_inputs_consumed" | awk '{ print $1 }')" = \
    "$expected_base_inputs"
test "$(sha256sum "$target_evidence_consumed" | awk '{ print $1 }')" = \
    "$expected_target_evidence"
test "$(sha256sum "$native_payload/artifacts.sha256" | awk \
    '{ print $1 }')" = "$expected_artifacts"
test "$(sha256sum "$native_payload/build.manifest" | awk \
    '{ print $1 }')" = "$expected_native_build"
test "$(sha256sum /usr/share/OVMF/OVMF_CODE_4M.fd | awk \
    '{ print $1 }')" = "$expected_ovmf_code"
test "$(sha256sum /usr/share/OVMF/OVMF_VARS_4M.fd | awk \
    '{ print $1 }')" = "$expected_ovmf_vars"
test "$(sha256sum "$ovmf_code" | awk '{ print $1 }')" = \
    "$expected_ovmf_code"
grep -Fx "$expected_ovmf_vars  OVMF_VARS_4M.fd" \
    "$ovmf_vars_initial" >/dev/null
ovmf_vars_final=$run_dir/OVMF_VARS_4M.final.sha256
sha256sum "$vars" > "$ovmf_vars_final"
(cd "$native_artifacts" && sha256sum -c artifacts.sha256)
(cd "$native_payload" && sha256sum -c artifacts.sha256)

manifest=$run_dir/evidence.manifest
{
	printf 'source_commit=%s\n' "$source_commit"
	printf 'source_tree=%s\n' "$source_tree"
	printf 'source_status=clean\n'
	printf 'origin_main=%s\n' "$origin_commit"
	printf 'kernel_source_commit=%s\n' "$kernel_source_commit"
	printf 'kernel_source_tree=%s\n' "$kernel_source_tree"
	printf 'native_source_commit=%s\n' "$native_source_commit"
	printf 'native_source_tree=%s\n' "$native_source_tree"
	printf 'world_source_commit=%s\n' "$world_source_commit"
	printf 'world_source_tree=%s\n' "$world_source_tree"
	printf 'kernel_sha256=%s\n' "$expected_kernel"
	printf 'native_artifacts_manifest_sha256=%s\n' "$expected_artifacts"
	printf 'target_base_sha256=%s\n' "$expected_target_base"
	printf 'ovmf_code_sha256=%s\n' "$expected_ovmf_code"
	printf 'ovmf_vars_template_sha256=%s\n' "$expected_ovmf_vars"
	printf 'overlay_limit_bytes=%s\n' "$overlay_limit_bytes"
	printf 'log_limit_bytes=%s\n' "$log_limit_bytes"
	printf 'accepted_count=%s\n' "$accepted_count"
	printf 'rejected_count=%s\n' "$rejected_count"
	printf 'setup_status=%s\n' "$setup_status"
	printf 'provision_status=%s\n' "$provision_status"
	printf 'boot_status=%s\n' "$boot_status"
	printf 'acceleration=%s\n' "$acceleration"
	sha256sum "$root/tools/six/run-native-abi-image.sh" \
	    "$native_dir/image-user-data" "$native_dir/image-meta-data" \
	    "$native_dir/image-provision.local" \
	    "$native_dir/provision-image.sh" "$native_dir/run-tests.sh" \
	    "$native_dir/units/default.target" \
	    "$native_dir/units/six-native-abi-test.service" \
	    "$boot_dir/six-atom-boot-proof" "$boot_dir/six-atom-poweroff" \
	    "$boot_dir/units/six-atom-boot-proof.service" \
	    "$boot_dir/units/atom-poweroff.service" \
	    "$boot_dir/units/atom-poweroff.timer" "$target_base" \
	    "$target_evidence" "$target_evidence_consumed" "$base_inputs" \
	    "$base_inputs_consumed" "$prepared_base" \
	    "$builder_base" "$native_artifacts/artifacts.sha256" \
	    "$native_artifacts/build.manifest" \
	    "$native_payload/artifacts.sha256" \
	    "$native_payload/build.manifest" "$kernel_files" \
	    "$kernel_files_final" "$kernel_links" "$kernel_links_final" \
	    "$inputs" "$run_dir/user-data" "$run_dir/meta-data" "$seed" \
	    "$payload" "$builder" "$target" "$target_chain" \
	    "$run_dir/target-overlay-chain.json" \
	    "$run_dir/builder-base-chain.json" "$run_dir/qemu.version" \
	    "$ovmf_code" "$vars" "$ovmf_vars_initial" "$ovmf_vars_final" \
	    "$run_dir/target-base-check.log" \
	    "$run_dir/target-overlay-check.log" \
	    "$run_dir/builder-overlay-check.log" "$setup_status_path" \
	    "$setup_log" "$run_dir/setup.normalized.log" \
	    "$provision_status_path" "$provision_log" \
	    "$run_dir/provision.normalized.log" "$boot_status_path" \
	    "$boot_log" "$normalized"
} > "$manifest"

final_commit=$(git -C "$root" rev-parse HEAD)
final_tree=$(git -C "$root" rev-parse 'HEAD^{tree}')
final_status=$(git -C "$root" status --porcelain --untracked-files=normal)
test "$final_commit" = "$source_commit"
test "$final_tree" = "$source_tree"
test -z "$final_status"
require_free_floor

printf 'SIX native ABI image boot passed: %s\n' "$run_dir"
