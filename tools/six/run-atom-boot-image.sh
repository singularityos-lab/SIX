#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
run_id=${1:-run1}

case "$run_id" in
	''|.|..|*[!A-Za-z0-9._-]*)
		echo "invalid run ID: $run_id" >&2
		exit 2
		;;
esac

lab_root=${SIX_LAB_ROOT:-$root/..}
obj_root=$lab_root/six-obj
world_run=${SIX_WORLD_RUN:-$obj_root/world/amd64/repro1}
world_stage=$world_run/stage
world_manifest=$world_run/six-world-build.manifest
kernel_stage=${SIX_KERNEL_STAGE:-$lab_root/freebsd-boot/runtime/six-boot/repro1-stage/boot/SIX}
kernel_evidence=${SIX_KERNEL_EVIDENCE:-$lab_root/freebsd-boot/runtime/six-boot/runs/repro1-uefi7/evidence.manifest}
atom_path=${SIX_ATOM_PATH:-$lab_root/atom-port/artifacts/sinit-freebsd-amd64}
prepared_base=${SIX_PREPARED_BASE:-$lab_root/freebsd-boot/artifacts/prepared-base.qcow2}
builder_base=${SIX_BUILDER_BASE:-$lab_root/freebsd-boot/artifacts/FreeBSD-15.1-RELEASE-amd64-BASIC-CLOUDINIT-ufs.qcow2}
boot_dir=$root/tools/six/boot
run_root=${SIX_IMAGE_ROOT:-$obj_root/images/amd64}
run_dir=$run_root/$run_id

expected_world_digest=d9318075ddfb8016de6af94a19c1f38ed236166fc936707a39bce51e0eab1476
expected_world_manifest=ae19419e1a307b084b853d6ae0c54edea176fdd07d70f3f97ddc0e380ff7eeee
expected_world_files=9f6553c0c30cf6d78bf7326179771f551cff9dc99d08e6eecad440f92148655a
expected_world_links=0239ea74c4535615cba6d6991e7566843982a4a17f229d46d6cfd00a651e271a
expected_world_dirs=40a31435cd11cce6633324b81bd83d89c0d1a51bb07602e380542d948e6cad34
expected_world_modes=2301a7b51a743872f546d0b99236970c01c98d052aa2d285429a4ae2aa53bfd9
expected_world_special=e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
expected_world_metadata=7710af67c95c049c2b71235e5fb005de07cee1759f4bce35b9f985a8a411d1f3
expected_world_hardlinks=2c89accda757ab122b674d1fa1f9a5adb7bcd6b058bc52b27db518555d2b61f5
expected_world_complete_mtree=02177cfc7bdcbcf85feabf9533ff539ffde88bbac3ce1a7d14ecc6c69436b505
kernel_source_commit=c1fa0f011ebaca414bb7c72ed757eb73f9aab8d9
expected_kernel_evidence=686146c3a1c344456a3d8ce0c7c8ba130d6b8e3de23f928aafd3b32817956910
expected_kernel_stage=d5b81ced24734554b967066d6b0ed220c78f4ae073699d3a47ffb69b4c85687b
expected_kernel_links=3b2a008e110bfc466c8ccb5a786c5dfc396aebf96539b66bf40c5f4e0dff4d3b
expected_kernel=c57831ce90e2419b1acde303564af28f4e65e5b068febd4823551b6ed664c8f3
expected_atom=36e9f99d1dafc71112b89f64d4d7d704eec19828a6449007057448086de1002e
expected_base=d0e91ba15882677fada342ecf91fe4cfca280c809e6ef3a8deede05670804265
expected_builder_base=a5289152ea5b9145cc89e58ab83186173e43b5ba1ed4e9358b8f357241476229
expected_modules=856
target_size=4G
target_size_bytes=4294967296
minimum_kb=$((20 * 1024 * 1024))
image_budget_kb=$((14 * 1024 * 1024))

for command_name in awk cloud-localds cmp cp df du find genisoimage git grep \
    gzip qemu-img qemu-system-x86_64 realpath sed sha256sum sort tail tar tee \
    timeout tr wc xargs; do
	command -v "$command_name" >/dev/null 2>&1 || {
		echo "missing command: $command_name" >&2
		exit 1
	}
done

lab_root=$(realpath "$lab_root")
obj_root=$lab_root/six-obj
world_run=$(realpath "$world_run")
world_stage=$(realpath "$world_stage")
world_manifest=$(realpath "$world_manifest")
kernel_stage=$(realpath "$kernel_stage")
kernel_evidence=$(realpath "$kernel_evidence")
atom_path=$(realpath "$atom_path")
prepared_base=$(realpath "$prepared_base")
builder_base=$(realpath "$builder_base")
run_root=${SIX_IMAGE_ROOT:-$obj_root/images/amd64}
run_dir=$run_root/$run_id

for artifact in "$world_manifest" "$world_stage/METALOG" \
    "$world_stage/boot/loader.efi" "$kernel_stage/kernel" \
    "$kernel_evidence" "$atom_path" \
    "$prepared_base" "$builder_base" /usr/share/OVMF/OVMF_CODE_4M.fd \
    /usr/share/OVMF/OVMF_VARS_4M.fd "$boot_dir/atom-image-user-data" \
    "$boot_dir/atom-image-meta-data" "$boot_dir/provision-atom-image.sh" \
    "$boot_dir/six-image-provision.local" \
    "$boot_dir/six-atom-boot-proof" "$boot_dir/six-atom-poweroff" \
    "$boot_dir/units/default.target" \
    "$boot_dir/units/six-atom-boot-proof.service" \
    "$boot_dir/units/atom-poweroff.service" \
    "$boot_dir/units/atom-poweroff.timer"; do
	test -f "$artifact" || {
		echo "missing image input: $artifact" >&2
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

manifest_value()
{
	key=$1
	value=$(sed -n "s/^${key}=//p" "$world_manifest")
	test -n "$value" || {
		echo "missing world manifest field: $key" >&2
		exit 1
	}
	printf '%s\n' "$value"
}

world_source_commit=$(manifest_value source_commit)
world_source_tree=$(manifest_value source_tree)
world_source_epoch=$(manifest_value source_epoch)
test "$(manifest_value source_dirty)" = 0
test "$(manifest_value machine)" = amd64
test "$(manifest_value target_arch)" = amd64
test "$(manifest_value stage)" = 1
test "$(manifest_value incremental)" = 0

test "$(sha256sum "$world_manifest" | awk '{ print $1 }')" = \
    "$expected_world_manifest"
test "$(sha256sum "$kernel_stage/kernel" | awk '{ print $1 }')" = \
    "$expected_kernel"
test "$(sha256sum "$atom_path" | awk '{ print $1 }')" = "$expected_atom"
test "$(sha256sum "$prepared_base" | awk '{ print $1 }')" = "$expected_base"
test "$(sha256sum "$builder_base" | awk '{ print $1 }')" = \
    "$expected_builder_base"
module_count=$(find "$kernel_stage" -type f -name '*.ko' | wc -l | tr -d ' ')
test "$module_count" = "$expected_modules"

require_initial_capacity()
{
	available_kb=$(df -Pk "$run_root" | awk 'NR == 2 { print $4 }')
	required_kb=$((minimum_kb + image_budget_kb))
	if [ "$available_kb" -lt "$required_kb" ]; then
		echo "insufficient space to preserve the 20 GiB SIX reserve" >&2
		exit 1
	fi
}

require_free_floor()
{
	available_kb=$(df -Pk "$run_root" | awk 'NR == 2 { print $4 }')
	if [ "$available_kb" -lt "$minimum_kb" ]; then
		echo "the SIX image run crossed the 20 GiB free-space floor" >&2
		exit 1
	fi
	if [ -d "$run_dir" ]; then
		used_kb=$(du -sk "$run_dir" | awk '{ print $1 }')
		if [ "$used_kb" -gt "$image_budget_kb" ]; then
			echo "image run exceeds the 14 GiB capacity budget" >&2
			exit 1
		fi
	fi
}

write_world_inventory()
{
	prefix=$1
	(
		cd "$world_stage"
		find . -xdev -type f ! -path './METALOG' -printf '%P\n' |
			LC_ALL=C sort > "$prefix.files"
		find . -xdev -type f ! -path './METALOG' -print0 |
			LC_ALL=C sort -z | xargs -0r sha256sum --zero \
			> "$prefix.sha256"
		find . -xdev -type l -printf '%P\t%l\n' |
			LC_ALL=C sort > "$prefix.links"
		find . -xdev -type d -printf '%P\n' |
			LC_ALL=C sort > "$prefix.dirs"
		find . -xdev \( -type f -o -type l -o -type d \) \
			-printf '%m\t%y\t%P\n' |
			LC_ALL=C sort > "$prefix.modes"
		find . -xdev ! -type f ! -type l ! -type d -printf '%y\t%P\n' |
			LC_ALL=C sort > "$prefix.special"
		LC_ALL=C sort METALOG > "$prefix.metalog"
		find . -xdev -type f -links +1 -printf '%i\t%P\n' |
			LC_ALL=C sort -n -k1,1 -k2,2 |
			awk -F '\t' '
				NR == 1 { inode = $1; paths = $2; count = 1; next }
				$1 == inode { paths = paths "|" $2; count++; next }
				{
					if (count > 1) print paths
					inode = $1; paths = $2; count = 1
				}
				END { if (count > 1) print paths }
			' | LC_ALL=C sort > "$prefix.hardlinks"
	)
}

require_inventory_digest()
{
	file=$1
	expected=$2
	actual=$(sha256sum "$file" | awk '{ print $1 }')
	if [ "$actual" != "$expected" ]; then
		echo "unexpected staged world inventory: $file" >&2
		exit 1
	fi
}

mkdir -p "$run_root"
require_initial_capacity
if [ -e "$run_dir" ]; then
	echo "run directory already exists: $run_dir" >&2
	exit 1
fi
mkdir "$run_dir"

world_prefix=$run_dir/world.initial
write_world_inventory "$world_prefix"
world_files=$world_prefix.sha256
require_inventory_digest "$world_prefix.files" "$expected_world_files"
require_inventory_digest "$world_prefix.sha256" "$expected_world_digest"
require_inventory_digest "$world_prefix.links" "$expected_world_links"
require_inventory_digest "$world_prefix.dirs" "$expected_world_dirs"
require_inventory_digest "$world_prefix.modes" "$expected_world_modes"
require_inventory_digest "$world_prefix.special" "$expected_world_special"
require_inventory_digest "$world_prefix.metalog" "$expected_world_metadata"
require_inventory_digest "$world_prefix.hardlinks" "$expected_world_hardlinks"
test ! -s "$world_prefix.special"
test "$(wc -l < "$world_prefix.files" | tr -d ' ')" = 37325
test "$(wc -l < "$world_prefix.links" | tr -d ' ')" = 1359
test "$(wc -l < "$world_prefix.dirs" | tr -d ' ')" = 2350
world_digest=$expected_world_digest

kernel_files=$run_dir/kernel-stage.sha256
(
	cd "$kernel_stage"
	find . -type f -printf '%P\n' | LC_ALL=C sort |
	while IFS= read -r relative; do
		sha256sum "$relative"
	done
) > "$kernel_files"
certified_kernel_files=$run_dir/kernel-stage.certified.sha256
awk -v prefix="$kernel_stage/" '
	index($2, prefix) == 1 {
		print $1 "  " substr($2, length(prefix) + 1)
	}
' "$kernel_evidence" | LC_ALL=C sort -k2,2 > "$certified_kernel_files"
test "$(sha256sum "$kernel_evidence" | awk '{ print $1 }')" = \
    "$expected_kernel_evidence"
test "$(sha256sum "$kernel_files" | awk '{ print $1 }')" = \
    "$expected_kernel_stage"
test "$(wc -l < "$kernel_files" | tr -d ' ')" = 858
cmp -s "$kernel_files" "$certified_kernel_files" || {
	echo "kernel stage does not match the certified UEFI evidence" >&2
	exit 1
}
kernel_links=$run_dir/kernel-stage.links
(
	cd "$kernel_stage"
	find . -type l -printf '%P\t%l\n' | LC_ALL=C sort
) > "$kernel_links"
test "$(sha256sum "$kernel_links" | awk '{ print $1 }')" = \
    "$expected_kernel_links"
test "$(wc -l < "$kernel_links" | tr -d ' ')" = 2
require_free_floor

world_archive=$run_dir/world.tgz
world_complete_mtree=$run_dir/world-complete.mtree
{
	printf '#mtree 2.0\n'
	(
		cd "$world_stage"
		find . -xdev -type d -printf '%p\t%m\n' | LC_ALL=C sort
	) | while IFS="$(printf '\t')" read -r path mode; do
		printf '%s type=dir uname=root gname=wheel mode=0%s\n' \
		    "$path" "$mode"
	done
	sed '1{/^#mtree 2.0$/d;}' "$world_stage/METALOG"
} > "$world_complete_mtree"
world_complete_mtree_sha256=$(sha256sum "$world_complete_mtree" | \
    awk '{ print $1 }')
test "$world_complete_mtree_sha256" = "$expected_world_complete_mtree"
tar --format=pax --sort=name --mtime="@$world_source_epoch" \
    --clamp-mtime --one-file-system --numeric-owner --owner=0 --group=0 \
    --pax-option=delete=atime,delete=ctime --use-compress-program='gzip -n' \
    -cf "$world_archive" \
    -C "$world_stage" .
world_archive_sha256=$(sha256sum "$world_archive" | awk '{ print $1 }')
world_manifest_sha256=$(sha256sum "$world_manifest" | awk '{ print $1 }')
kernel_sha256=$(sha256sum "$kernel_stage/kernel" | awk '{ print $1 }')
atom_sha256=$(sha256sum "$atom_path" | awk '{ print $1 }')
loader_sha256=$(sha256sum "$world_stage/boot/loader.efi" | awk '{ print $1 }')
require_free_floor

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
	printf 'world_metadata_sha256=%s\n' "$expected_world_metadata"
	printf 'world_complete_mtree_sha256=%s\n' \
	    "$world_complete_mtree_sha256"
	printf 'world_manifest_sha256=%s\n' "$world_manifest_sha256"
	printf 'world_archive_sha256=%s\n' "$world_archive_sha256"
	printf 'loader_sha256=%s\n' "$loader_sha256"
	printf 'kernel_source_commit=%s\n' "$kernel_source_commit"
	printf 'kernel_stage_manifest_sha256=%s\n' "$expected_kernel_stage"
	printf 'kernel_stage_links_sha256=%s\n' "$expected_kernel_links"
	printf 'kernel_sha256=%s\n' "$kernel_sha256"
	printf 'kernel_module_count=%s\n' "$module_count"
	printf 'atom_sha256=%s\n' "$atom_sha256"
	printf 'target_size_bytes=%s\n' "$target_size_bytes"
	printf 'acceleration=%s\n' "$acceleration"
} > "$inputs"

cp "$world_manifest" "$run_dir/world-build.manifest"
cp "$boot_dir/atom-image-user-data" "$run_dir/user-data"
cp "$boot_dir/atom-image-meta-data" "$run_dir/meta-data"
cp /usr/share/OVMF/OVMF_CODE_4M.fd "$run_dir/OVMF_CODE_4M.fd"
cp /usr/share/OVMF/OVMF_VARS_4M.fd "$run_dir/OVMF_VARS_4M.fd"
qemu-system-x86_64 --version > "$run_dir/qemu.version"
qemu-img info --backing-chain --output=json "$prepared_base" > \
    "$run_dir/builder-chain.json"
grep -F "\"filename\": \"$builder_base\"" \
    "$run_dir/builder-chain.json" >/dev/null

seed=$run_dir/seed.iso
cloud-localds "$seed" "$run_dir/user-data" "$run_dir/meta-data"
payload=$run_dir/payload.iso
genisoimage -quiet -R -J -uid 0 -gid 0 -graft-points \
    -o "$payload" \
    "world.tgz=$world_archive" \
    "world-build.manifest=$run_dir/world-build.manifest" \
    "world-complete.mtree=$world_complete_mtree" \
    "image-inputs=$inputs" \
    "kernel-stage.sha256=$kernel_files" \
    "kernel-stage.links=$kernel_links" \
    "SIX=$kernel_stage" \
    "sinit=$atom_path" \
    "provision-atom-image.sh=$boot_dir/provision-atom-image.sh" \
    "six-image-provision.local=$boot_dir/six-image-provision.local" \
    "six-atom-boot-proof=$boot_dir/six-atom-boot-proof" \
    "six-atom-poweroff=$boot_dir/six-atom-poweroff" \
    "units=$boot_dir/units"

builder=$run_dir/builder-overlay.qcow2
qemu-img create -q -f qcow2 -F qcow2 -b "$prepared_base" "$builder"
require_free_floor

ovmf_code=$run_dir/OVMF_CODE_4M.fd
vars=$run_dir/OVMF_VARS_4M.fd
setup_log=$run_dir/setup.log
setup_status_path=$run_dir/setup.status
(
	set +e
	# shellcheck disable=SC2086
	timeout --signal=TERM --kill-after=10 180 qemu-system-x86_64 \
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
) 2>&1 | tee "$setup_log"

setup_status=$(sed -n '1p' "$setup_status_path")
test "$setup_status" = 0 || {
	echo "builder setup exited with status $setup_status" >&2
	exit 1
}
tr -d '\r' < "$setup_log" > "$run_dir/setup.normalized.log"
grep -Fx 'SIX_ATOM_BUILDER_SETUP_OK' "$run_dir/setup.normalized.log"
require_free_floor

target=$run_dir/six-atom.qcow2
qemu-img create -q -f qcow2 "$target" "$target_size"
provision_log=$run_dir/provision.log
provision_status_path=$run_dir/provision.status
(
	set +e
	# shellcheck disable=SC2086
	timeout --signal=TERM --kill-after=10 600 qemu-system-x86_64 \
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
) 2>&1 | tee "$provision_log"

provision_status=$(sed -n '1p' "$provision_status_path")
test "$provision_status" = 0 || {
	echo "image provisioning exited with status $provision_status" >&2
	exit 1
}
tr -d '\r' < "$provision_log" > "$run_dir/provision.normalized.log"
grep -Fx "SIX_ATOM_IMAGE_PROVISIONED_OK world=$world_digest kernel=$kernel_sha256 atom=$atom_sha256 modules=$module_count" \
    "$run_dir/provision.normalized.log"
require_free_floor

boot_log=$run_dir/boot.log
boot_status_path=$run_dir/boot.status
(
	set +e
	# shellcheck disable=SC2086
	timeout --signal=TERM --kill-after=10 180 qemu-system-x86_64 \
	    $acceleration_args \
	    -machine q35 -m 2048 -smp 2 \
	    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$ovmf_code" \
	    -drive "if=pflash,format=raw,unit=1,file=$vars" \
	    -drive "if=virtio,format=qcow2,file=$target" \
	    -netdev user,id=net0,restrict=on \
	    -device virtio-net-pci,netdev=net0 \
	    -display none -serial stdio -monitor none -no-reboot
	printf '%s\n' "$?" > "$boot_status_path"
) 2>&1 | tee "$boot_log"

boot_status=$(sed -n '1p' "$boot_status_path")
test "$boot_status" = 0 || {
	echo "SIX Atom boot exited with status $boot_status" >&2
	exit 1
}
normalized=$run_dir/boot.normalized.log
tr -d '\r' < "$boot_log" > "$normalized"
grep -Fx 'atom[1]: booting, target=default.target' "$normalized"
grep -Fx "SIX_ATOM_BOOT_OK ostype=SIX release=0.1-DEVELOPMENT ident=SIX bootfile=/boot/SIX/kernel kernel=$kernel_sha256 atom=$atom_sha256 pid1=sinit world=$world_source_commit" \
    "$normalized"
grep -Fx 'SIX_ATOM_PROOF_FILE_OK' "$normalized"
grep -Fx 'ATOM_CONTROL_SOCKET_OK' "$normalized"
grep -Fx 'ATOM_CTL_LIST_RC=0' "$normalized"
grep -Fx 'atom[1]: got signal terminated, shutting down' "$normalized"
test "$(grep -Fxc 'ok' "$normalized")" = 1
grep -Fx 'atom[1]: powering off' "$normalized"
grep -Fx 'All buffers synced.' "$normalized"
grep -Eq '^Uptime: [0-9]+[smhd]([0-9]+[smhd])*$' "$normalized"
if grep -Eiq 'panic:|Fatal trap|SIX_ATOM_BOOT_FAIL|read-only file system|required unit .* failed' \
    "$normalized"; then
	echo "failure marker found in SIX Atom boot log" >&2
	exit 1
fi
tail -n 1 "$normalized" | grep -Eq \
    '^(Uptime: [0-9]+[smhd]([0-9]+[smhd])*$|acpi0: Powering system off)$'
qemu-img check "$target" > "$run_dir/qemu-img-check.log"
qemu-img check "$builder" > "$run_dir/builder-qemu-img-check.log"
require_free_floor

world_final_prefix=$run_dir/world.final
write_world_inventory "$world_final_prefix"
for inventory in files sha256 links dirs modes special metalog hardlinks; do
	cmp -s "$world_prefix.$inventory" \
	    "$world_final_prefix.$inventory" || {
		echo "the staged world changed during the image run: $inventory" >&2
		exit 1
	}
done
test "$(sha256sum "$world_manifest" | awk '{ print $1 }')" = \
    "$world_manifest_sha256"
test "$(sha256sum "$kernel_stage/kernel" | awk '{ print $1 }')" = \
    "$kernel_sha256"
test "$(sha256sum "$atom_path" | awk '{ print $1 }')" = "$atom_sha256"
test "$(sha256sum "$prepared_base" | awk '{ print $1 }')" = "$expected_base"
test "$(sha256sum "$builder_base" | awk '{ print $1 }')" = \
    "$expected_builder_base"
test "$(sha256sum "$kernel_evidence" | awk '{ print $1 }')" = \
    "$expected_kernel_evidence"
kernel_files_final=$run_dir/kernel-stage.final.sha256
(
	cd "$kernel_stage"
	find . -type f -printf '%P\n' | LC_ALL=C sort |
	while IFS= read -r relative; do
		sha256sum "$relative"
	done
) > "$kernel_files_final"
cmp -s "$kernel_files" "$kernel_files_final" || {
	echo "the certified kernel stage changed during the image run" >&2
	exit 1
}
kernel_links_final=$run_dir/kernel-stage.final.links
(
	cd "$kernel_stage"
	find . -type l -printf '%P\t%l\n' | LC_ALL=C sort
) > "$kernel_links_final"
cmp -s "$kernel_links" "$kernel_links_final" || {
	echo "the certified kernel links changed during the image run" >&2
	exit 1
}

manifest=$run_dir/evidence.manifest
{
	printf 'source_commit=%s\n' "$source_commit"
	printf 'source_tree=%s\n' "$source_tree"
	printf 'source_status=clean\n'
	printf 'origin_main=%s\n' "$origin_commit"
	printf 'world_source_commit=%s\n' "$world_source_commit"
	printf 'world_source_tree=%s\n' "$world_source_tree"
	printf 'world_digest=%s\n' "$world_digest"
	printf 'kernel_source_commit=%s\n' "$kernel_source_commit"
	printf 'kernel_sha256=%s\n' "$kernel_sha256"
	printf 'atom_sha256=%s\n' "$atom_sha256"
	printf 'module_count=%s\n' "$module_count"
	printf 'setup_status=%s\n' "$setup_status"
	printf 'provision_status=%s\n' "$provision_status"
	printf 'boot_status=%s\n' "$boot_status"
	printf 'acceleration=%s\n' "$acceleration"
	for inventory in files sha256 links dirs modes special metalog hardlinks; do
		sha256sum "$world_prefix.$inventory" \
		    "$world_final_prefix.$inventory"
	done
	sha256sum "$root/tools/six/run-atom-boot-image.sh" \
	    "$boot_dir/atom-image-user-data" "$boot_dir/atom-image-meta-data" \
	    "$boot_dir/provision-atom-image.sh" \
	    "$boot_dir/six-image-provision.local" \
	    "$boot_dir/six-atom-boot-proof" "$boot_dir/six-atom-poweroff" \
	    "$boot_dir/units/default.target" \
	    "$boot_dir/units/six-atom-boot-proof.service" \
	    "$boot_dir/units/atom-poweroff.service" \
	    "$boot_dir/units/atom-poweroff.timer" "$world_manifest" \
	    "$run_dir/user-data" "$run_dir/meta-data" "$inputs" \
	    "$run_dir/world-build.manifest" "$world_complete_mtree" \
	    "$world_archive" \
	    "$kernel_files" "$certified_kernel_files" "$kernel_files_final" \
	    "$kernel_links" "$kernel_links_final" \
	    "$kernel_evidence" "$atom_path" \
	    "$prepared_base" "$builder_base" "$run_dir/builder-chain.json" \
	    "$builder" "$ovmf_code" "$vars" "$seed" "$payload" "$target" \
	    "$run_dir/qemu.version" \
	    "$run_dir/qemu-img-check.log" "$run_dir/builder-qemu-img-check.log" \
	    "$setup_status_path" \
	    "$setup_log" "$run_dir/setup.normalized.log" "$provision_status_path" \
	    "$boot_status_path" "$provision_log" \
	    "$run_dir/provision.normalized.log" "$boot_log" "$normalized"
} > "$manifest"

final_commit=$(git -C "$root" rev-parse HEAD)
final_tree=$(git -C "$root" rev-parse 'HEAD^{tree}')
final_status=$(git -C "$root" status --porcelain --untracked-files=normal)
test "$final_commit" = "$source_commit"
test "$final_tree" = "$source_tree"
test -z "$final_status"
require_free_floor

printf 'SIX Atom image boot passed: %s\n' "$run_dir"
