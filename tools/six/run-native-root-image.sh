#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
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
minimum_kb=$((20 * 1024 * 1024))
run_budget_kb=$((6 * 1024 * 1024))
overlay_limit_bytes=2684354560
log_limit_bytes=67108864
allow_tcg=${SIX_ALLOW_TCG:-0}

case "$allow_tcg" in
	0|1)
		;;
	*)
		echo "SIX_ALLOW_TCG must be 0 or 1" >&2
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

for command_name in awk chmod cloud-localds cmp cp df du find genisoimage git \
    grep mkdir openssl prlimit qemu-img qemu-system-x86_64 readelf \
    realpath rm sbsign sbverify sed sha256sum sort stat tail tee timeout tr wc; do
	command -v "$command_name" >/dev/null 2>&1 || {
		echo "missing command: $command_name" >&2
		exit 1
	}
done

lab_root=$(realpath "$lab_root")
obj_root=$lab_root/six-obj
run_root=${SIX_IMAGE_ROOT:-$obj_root/images/amd64}
run_dir=$run_root/$run_id
kernel_stage=$(realpath "$kernel_stage")
kernel_build=$(realpath "$kernel_build")
world_stage=$(realpath "$world_stage")
world_build=$(realpath "$world_build")
native_artifacts=$(realpath "$native_artifacts")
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
	"$native_artifacts/native-atom" \
	"$native_artifacts/native-compat-launch" \
	"$native_artifacts/compat-freebsd-target" \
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
	"$root/tools/six/sign-boot-manifest.sh" \
	"$root/tools/six/sign-efi-loader.sh"; do
	test -e "$artifact" || {
		echo "missing native-root gate input: $artifact" >&2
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
	manifest_result=$(sed -n "s/^${manifest_key}=//p" "$manifest_file")
	test -n "$manifest_result" || {
		echo "missing $manifest_key in $manifest_file" >&2
		exit 1
	}
	printf '%s\n' "$manifest_result"
}

test "$(manifest_value "$kernel_build" source_commit)" = "$source_commit"
test "$(manifest_value "$kernel_build" source_tree)" = "$source_tree"
test "$(manifest_value "$kernel_build" source_dirty)" = 0
test "$(manifest_value "$kernel_build" machine)" = amd64
test "$(manifest_value "$kernel_build" stage)" = 1
test "$(manifest_value "$kernel_build" incremental)" = 0
test "$(manifest_value "$world_build" source_commit)" = "$source_commit"
test "$(manifest_value "$world_build" source_tree)" = "$source_tree"
test "$(manifest_value "$world_build" source_dirty)" = 0
test "$(manifest_value "$world_build" machine)" = amd64
test "$(manifest_value "$world_build" stage)" = 1
test "$(manifest_value "$world_build" incremental)" = 0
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
grep -Fx "source_commit=$source_commit" \
    "$native_artifacts/build.manifest" >/dev/null
grep -Fx "source_tree=$source_tree" \
    "$native_artifacts/build.manifest" >/dev/null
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
		echo "insufficient space to preserve the 20 GiB SIX reserve" >&2
		exit 1
	fi
}

require_free_floor()
{
	available_kb=$(df -Pk "$run_root" | awk 'NR == 2 { print $4 }')
	if [ "$available_kb" -lt "$minimum_kb" ]; then
		echo "the native-root gate crossed the 20 GiB free-space floor" >&2
		exit 1
	fi
	if [ -d "$run_dir" ]; then
		used_kb=$(du -sk "$run_dir" | awk '{ print $1 }')
		if [ "$used_kb" -gt "$run_budget_kb" ]; then
			echo "native-root gate exceeds the 6 GiB capacity budget" >&2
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
cp "$native_artifacts/native-atom" "$inputs/native-atom"
cp "$native_artifacts/native-compat-launch" \
    "$inputs/native-compat-launch"
cp "$native_artifacts/compat-freebsd-target" \
    "$inputs/compat-freebsd-target"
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
native_compat_launch_sha256=$(sha256sum \
    "$inputs/native-compat-launch" | awk '{ print $1 }')
compat_freebsd_target_sha256=$(sha256sum \
    "$inputs/compat-freebsd-target" | awk '{ print $1 }')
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
    native_root_sha256)" = "$native_root_sha256"
test "$(manifest_value "$native_artifacts/build.manifest" \
    native_atom_sha256)" = "$native_atom_sha256"
test "$(manifest_value "$native_artifacts/build.manifest" \
    native_compat_launch_sha256)" = "$native_compat_launch_sha256"
test "$(manifest_value "$native_artifacts/build.manifest" \
    compat_freebsd_target_sha256)" = "$compat_freebsd_target_sha256"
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
compat_launch_signed=$run_dir/signed-compat-launch
context_fault_signed=$run_dir/signed-context-fault
lookalike_signed=$run_dir/signed-lookalike
compat_signed=$run_dir/signed-compatibility
restricted_signed=$run_dir/signed-power-restricted
revoked_signed=$run_dir/signed-power-revoked
closed_signed=$run_dir/signed-power-closed
"$root/tools/six/sign-launch-manifest.sh" "$inputs/native-root" \
    /usr/local/libexec/six-native-root "$signing_key" \
    "$inputs/signer.certs" "$positive_signed" launch-root
"$root/tools/six/sign-launch-manifest.sh" "$inputs/native-atom" \
    /usr/local/libexec/six-native-root "$signing_key" \
    "$inputs/signer.certs" "$atom_signed" launch-root
"$root/tools/six/sign-launch-manifest.sh" \
    "$inputs/native-compat-launch" \
    /usr/local/libexec/six-native-root "$signing_key" \
    "$inputs/signer.certs" "$compat_launch_signed" compat-launch \
    "$inputs/compat-freebsd-target" \
    /usr/local/libexec/six-compat-target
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
grep -Fx "/usr/local/libexec/six-native-root sha256=$native_compat_launch_sha256 six_launch_root" \
    "$compat_launch_signed/six.manifest" >/dev/null
grep -Fx "/usr/local/libexec/six-compat-target sha256=$compat_freebsd_target_sha256 six_compat_image" \
    "$compat_launch_signed/six.manifest" >/dev/null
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
		if [ "$mode" = compat-launch ]; then
			printf 'compat_image_sha256=%s\n' \
			    "$compat_freebsd_target_sha256"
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
	if [ "$mode" = compat-launch ]; then
		compat_graft="compat-image=$inputs/compat-freebsd-target"
	fi
	mkdir "$mode_dir"
	write_mode_inputs "$mode" "$signed" "$root_image" "$mode_inputs"
	genisoimage -quiet -R -J -uid 0 -gid 0 -graft-points \
	    -o "$mode_dir/payload.iso" \
	    "boot=$inputs/boot" \
	    "kernel-stage.sha256=$kernel_files" \
	    "kernel-stage.links=$kernel_links" \
	    "boot-tree.sha256=$boot_files" \
	    "boot-tree.links=$boot_links" \
	    "root-image=$root_image" \
	    $compat_graft \
	    "unsigned-loader.efi=$world_stage/boot/loader.efi" \
	    "six.manifest=$signed/six.manifest" \
	    "six.manifest.sig=$signed/six.manifest.sig" \
	    "six.manifest.certs=$signed/six.manifest.certs" \
	    "six-launch-manifest.inputs=$signed/six-launch-manifest.inputs" \
	    "image-inputs=$mode_inputs" \
	    "image-provision.local=$native_dir/image-provision.local" \
	    "provision-image.sh=$native_dir/provision-image.sh"
}

build_payload launch-root "$positive_signed" "$inputs/native-root"
build_payload atom "$atom_signed" "$inputs/native-atom"
build_payload compat-launch "$compat_launch_signed" \
    "$inputs/native-compat-launch"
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
			;;
		secure)
			machine_args='-machine q35,smm=on -global driver=cfi.pflash01,property=secure,value=on'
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
		    -netdev user,id=net0,restrict=on \
		    -device virtio-net-pci,netdev=net0 \
		    -display none -serial stdio -monitor none -no-reboot
		printf '%s\n' "$?" > "$status_file"
	) 2>&1 | prlimit --fsize="$log_limit_bytes" tee "$log_file"
}

builder_template=$run_dir/builder-template.qcow2
qemu-img create -q -f qcow2 -F qcow2 -b "$prepared_base" \
    "$builder_template"
cp "$run_dir/OVMF_VARS_4M.template.fd" "$run_dir/setup-vars.fd"
run_vm "$run_dir/setup.status" "$run_dir/setup.log" 180 builder \
    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$run_dir/OVMF_CODE_4M.fd" \
    -drive "if=pflash,format=raw,unit=1,file=$run_dir/setup-vars.fd" \
    -drive "if=virtio,format=qcow2,file=$builder_template" \
    -drive "if=virtio,format=raw,readonly=on,file=$run_dir/seed.iso" \
    -drive "format=raw,media=cdrom,readonly=on,file=$run_dir/launch-root/payload.iso"
test "$(sed -n '1p' "$run_dir/setup.status")" = 0
tr -d '\r' < "$run_dir/setup.log" > "$run_dir/setup.normalized.log"
grep -Fx 'SIX_NATIVE_ROOT_BUILDER_SETUP_OK' \
    "$run_dir/setup.normalized.log" >/dev/null
require_overlay_limits "$builder_template"

run_mode()
{
	mode=$1
	mode_dir=$run_dir/$mode
	builder=$mode_dir/builder.qcow2
	target=$mode_dir/target.qcow2
	builder_vars=$mode_dir/OVMF_VARS_4M.builder.fd
	secure_vars=$mode_dir/OVMF_VARS_4M.secboot.fd
	qemu-img create -q -f qcow2 -F qcow2 -b "$builder_template" "$builder"
	qemu-img create -q -f qcow2 -F qcow2 -b "$target_base" "$target"
	cp "$run_dir/OVMF_VARS_4M.template.fd" "$builder_vars"
	run_vm "$mode_dir/provision.status" "$mode_dir/provision.log" 300 builder \
	    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$run_dir/OVMF_CODE_4M.fd" \
	    -drive "if=pflash,format=raw,unit=1,file=$builder_vars" \
	    -drive "if=virtio,format=qcow2,file=$builder" \
	    -drive "if=virtio,format=qcow2,file=$target" \
	    -drive "format=raw,media=cdrom,readonly=on,file=$mode_dir/payload.iso"
	test "$(sed -n '1p' "$mode_dir/provision.status")" = 0
	tr -d '\r' < "$mode_dir/provision.log" > \
	    "$mode_dir/provision.normalized.log"
	mode_root_sha256=$(manifest_value "$mode_dir/image-inputs" root_image_sha256)
	grep -Fx "SIX_NATIVE_ROOT_PROVISIONED_OK mode=$mode kernel=$kernel_sha256 root=$mode_root_sha256 modules=$module_count" \
	    "$mode_dir/provision.normalized.log" >/dev/null
	require_overlay_limits "$builder" "$target"
	require_free_floor

	cp "$run_dir/OVMF_VARS_4M.secboot.template.fd" "$secure_vars"
	boot_limit=180
	expected_status=0
	if [ "$mode" = firmware-reject ]; then
		boot_limit=30
		expected_status=124
	fi
	run_vm "$mode_dir/boot.status" "$mode_dir/boot.log" "$boot_limit" secure \
	    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$run_dir/OVMF_CODE_4M.secboot.fd" \
	    -drive "if=pflash,format=raw,unit=1,file=$secure_vars" \
	    -drive "if=virtio,format=qcow2,file=$target"
	test "$(sed -n '1p' "$mode_dir/boot.status")" = "$expected_status"
	tr -d '\r' < "$mode_dir/boot.log" > "$mode_dir/boot.normalized.log"
	qemu-img check "$target" > "$mode_dir/target-check.log"
	qemu-img check "$builder" > "$mode_dir/builder-check.log"
	require_overlay_limits "$builder" "$target"
	require_free_floor
}

run_mode launch-root
run_mode atom
run_mode compat-launch
run_mode context-fault
run_mode lookalike
run_mode compatibility
run_mode power-restricted
run_mode power-revoked
run_mode power-closed
run_mode firmware-reject

positive_log=$run_dir/launch-root/boot.normalized.log
atom_log=$run_dir/atom/boot.normalized.log
compat_launch_log=$run_dir/compat-launch/boot.normalized.log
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

for chain_log in "$positive_log" "$atom_log" "$context_fault_log" \
    "$compat_launch_log" "$lookalike_log" "$compat_log" \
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

compat_marker='SIX_S3_COMPAT_LAUNCH_OK personality=2 ticket=consumed '
compat_marker="${compat_marker}principal=preserved domain=preserved "
compat_marker="${compat_marker}credentials=locked"
test "$(grep -Fc "$compat_marker" "$compat_launch_log")" = 1
grep -Fx 'init died (signal 0, exit 0)' "$compat_launch_log" >/dev/null
grep -F 'panic: Going nowhere without my init!' \
    "$compat_launch_log" >/dev/null
if grep -Eiq 'Fatal trap|init: not found|atom\[|/sbin/init|/bin/sh' \
    "$compat_launch_log"; then
	echo "unexpected compatibility launch failure marker" >&2
	exit 1
fi

test "$(grep -Fc 'SIX_NATIVE_ATOM_OK generation=2 clones=2 waits=2 failures=1 power=capability personality=six_sysent' \
    "$atom_log")" = 1
test "$(grep -Fc 'All buffers synced.' "$atom_log")" = 1
if grep -Eiq 'panic:|Fatal trap|init: not found|atom\[|/sbin/init|/bin/sh' \
    "$atom_log"; then
	echo "unexpected compatibility or failure marker in native Atom boot" >&2
	exit 1
fi
grep -F 'Verified /boot/six.manifest signed by ' "$atom_log" >/dev/null

for fault_case in 'missing-context:80' 'identity-mismatch:80' \
    'post-bind-rollback:5'; do
	fault_mode=${fault_case%:*}
	fault_errno=${fault_case#*:}
	test "$(grep -Fc "SIX_S0_EXEC_NEGATIVE_OK mode=$fault_mode errno=$fault_errno" \
	    "$context_fault_log")" = 1
done
context_isolation='SIX_S0_CONTEXT_FAULT_ISOLATION_OK replacement=1 '
context_isolation="${context_isolation}previous_identity=unchanged "
context_isolation="${context_isolation}domain_generation=unchanged"
test "$(grep -Fc "$context_isolation" "$context_fault_log")" = 1
context_gate='SIX_S0_CONTEXT_FAULT_GATE_OK waits=3 signals=3 '
context_gate="${context_gate}parent=unchanged shared_identity=unchanged "
context_gate="${context_gate}domain_generation=1 policy_epoch=1"
test "$(grep -Fc "$context_gate" "$context_fault_log")" = 1
context_root='SIX_NATIVE_CONTEXT_FAULT_OK generation=2 clones=3 waits=3 '
context_root="${context_root}failures=3 power=capability personality=six_sysent"
test "$(grep -Fc "$context_root" "$context_fault_log")" = 1
test "$(grep -Fc 'SIX_S0_FORK_CONTEXT_OK inherited=exact lifetime=held' \
    "$context_fault_log")" = 3
test "$(grep -Fc 'SIX_S0_WAIT_GUARD_OK observation=nonreaping reap=guarded' \
    "$context_fault_log")" = 3
test "$(grep -Fc 'SIX_S0_REPLACE_GUARD_OK authority=held domain=held context=matched' \
    "$context_fault_log")" = 1
test "$(grep -Fc 'SIX_S0_POWEROFF_GUARD_OK authority=held domain=held' \
    "$context_fault_log")" = 1
test "$(grep -Fc 'All buffers synced.' "$context_fault_log")" = 1
if grep -Eiq 'panic:|Fatal trap|init: not found|atom\[|/sbin/init|/bin/sh|SIX_S0_[A-Z_]*FAIL|SIX_MAC_CONTEXT_FAIL' \
    "$context_fault_log"; then
	echo "unexpected compatibility or failure marker in context-fault boot" >&2
	exit 1
fi
grep -F 'Verified /boot/six.manifest signed by ' \
    "$context_fault_log" >/dev/null

grep -F 'Verified /boot/six.manifest signed by ' "$lookalike_log" >/dev/null
grep -Fx 'exec /usr/local/libexec/six-native-root: error 80' \
    "$lookalike_log" >/dev/null
grep -Fx 'init: not found in path /usr/local/libexec/six-native-root' \
    "$lookalike_log" >/dev/null
grep -F 'panic: no init' "$lookalike_log" >/dev/null
if grep -Fq 'SIX_NATIVE_ROOT_OK' "$lookalike_log"; then
	echo "lookalike manifest token acquired launch-root authority" >&2
	exit 1
fi

grep -F 'Verified /boot/six.manifest signed by ' "$compat_log" >/dev/null
grep -Fx 'exec /usr/local/libexec/six-native-root: error 80' \
    "$compat_log" >/dev/null
grep -F 'panic: no init' "$compat_log" >/dev/null
if grep -Fq 'SIX_NATIVE_ROOT_OK' "$compat_log"; then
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
	if [ "$provenance" = main ]; then
		printf '%s\n' 'certification=main-line'
		printf '%s\n' \
		    'certification_note=provenance is origin/main; this run is a main-line certification'
	else
		printf '%s\n' 'certification=candidate-only'
		printf '%s\n' \
		    'certification_note=provenance is a candidate branch and NOT origin/main; this run is NOT a main-line certification and must never be quoted as one'
	fi
	printf 'source_commit=%s\n' "$source_commit"
	printf 'source_tree=%s\n' "$source_tree"
	printf '%s\n' 'source_status=clean'
	printf 'origin_main=%s\n' "$origin_commit"
	printf 'kernel_sha256=%s\n' "$kernel_sha256"
	printf 'unsigned_loader_sha256=%s\n' "$unsigned_loader_sha256"
	printf 'signed_loader_sha256=%s\n' "$signed_loader_sha256"
	printf 'boot_manifest_sha256=%s\n' "$boot_manifest_sha256"
	printf 'boot_tree_manifest_sha256=%s\n' \
	    "$(sha256sum "$boot_files" | awk '{ print $1 }')"
	printf 'native_root_sha256=%s\n' "$native_root_sha256"
	printf 'native_atom_sha256=%s\n' "$native_atom_sha256"
	printf 'native_context_fault_sha256=%s\n' \
	    "$native_context_fault_sha256"
	printf 'restricted_root_sha256=%s\n' "$restricted_root_sha256"
	printf 'revoked_root_sha256=%s\n' "$revoked_root_sha256"
	printf 'closed_root_sha256=%s\n' "$closed_root_sha256"
	printf 'compat_root_sha256=%s\n' "$compat_root_sha256"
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
	printf '%s\n' 'context_fault_generation=2'
	printf '%s\n' 'context_fault_clones=3'
	printf '%s\n' 'context_fault_waits=3'
	printf '%s\n' 'context_fault_signals=3'
	printf '%s\n' 'context_fault_parent_identity=unchanged'
	printf '%s\n' 'context_fault_shared_identity=unchanged'
	printf '%s\n' 'context_fault_domain_generation=1'
	printf '%s\n' 'context_fault_policy_epoch=1'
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
	printf 'SIX native launch-root image gate passed: %s\n' "$run_dir"
else
	printf 'SIX native launch-root image gate passed in CANDIDATE mode (branch %s, commit %s), NOT a main-line certification: %s\n' \
	    "$source_branch" "$source_commit" "$run_dir"
fi
