#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

media=/mnt/six-media
root=/mnt/six-native-root
target=vtbd1

for artifact in SIX/kernel kernel-stage.sha256 kernel-stage.links \
	image-inputs native-abi/artifacts.sha256 native-abi/build.manifest \
	native-abi/exec-check native-abi/native-valid \
	native-abi/native-valid-osabi-six native-abi/native-task-replace \
	run-tests.sh \
    six-atom-boot-proof six-atom-poweroff units/default.target \
    units/six-atom-boot-proof.service units/six-native-abi-test.service \
    units/atom-poweroff.service units/atom-poweroff.timer; do
	test -e "$media/$artifact"
done

. "$media/image-inputs"

verify_kernel_stage()
{
	local prefix expected relative

	prefix=$1
	while read -r expected relative; do
		test -f "$prefix/$relative"
		test "$(/sbin/sha256 -q "$prefix/$relative")" = "$expected"
	done < "$media/kernel-stage.sha256"
}

verify_kernel_links()
{
	local prefix tab relative link_target

	prefix=$1
	tab=$(printf '\t')
	while IFS="$tab" read -r relative link_target; do
		test -L "$prefix/$relative"
		test "$(/usr/bin/readlink "$prefix/$relative")" = "$link_target"
	done < "$media/kernel-stage.links"
}

test "$(/sbin/sha256 -q "$media/SIX/kernel")" = "$kernel_sha256"
test "$(/sbin/sha256 -q "$media/kernel-stage.sha256")" = \
    "$kernel_stage_manifest_sha256"
test "$(/sbin/sha256 -q "$media/kernel-stage.links")" = \
    "$kernel_stage_links_sha256"
test "$(/sbin/sha256 -q "$media/native-abi/artifacts.sha256")" = \
    "$native_artifacts_manifest_sha256"
test "$(/sbin/sha256 -q "$media/native-abi/build.manifest")" = \
    "$native_build_manifest_sha256"
while read -r expected relative; do
	test -f "$media/native-abi/$relative"
	test "$(/sbin/sha256 -q "$media/native-abi/$relative")" = "$expected"
done < "$media/native-abi/artifacts.sha256"
verify_kernel_stage "$media/SIX"
verify_kernel_links "$media/SIX"

test "$(/usr/sbin/diskinfo "/dev/$target" | \
    /usr/bin/awk '{ print $3 }')" = "$target_size_bytes"
/sbin/fsck_ufs -p /dev/gpt/six-root
/bin/mkdir -p "$root"
/sbin/mount -t ufs /dev/gpt/six-root "$root"
test "$(/sbin/sha256 -q "$root/boot/SIX/kernel")" = \
    "$base_kernel_sha256"
test "$(/sbin/sha256 -q "$root/etc/six/image-inputs")" = \
    "$base_inputs_sha256"
test "$(/sbin/sha256 -q "$root/sbin/sinit")" = "$atom_sha256"
test "$(/sbin/sha256 -q "$root/etc/six/world-build.manifest")" = \
    "$world_manifest_sha256"

/bin/rm -rf "$root/boot/SIX"
/bin/cp -Rp "$media/SIX" "$root/boot/SIX"
/bin/mkdir -p "$root/etc/atom/system" "$root/etc/six" \
    "$root/usr/local/libexec/six-native-abi"
/bin/cp -p "$media/units/default.target" \
    "$media/units/six-atom-boot-proof.service" \
    "$media/units/six-native-abi-test.service" \
    "$media/units/atom-poweroff.service" \
    "$media/units/atom-poweroff.timer" "$root/etc/atom/system/"
/bin/cp -p "$media/six-atom-boot-proof" \
    "$media/six-atom-poweroff" "$media/run-tests.sh" \
    "$root/usr/local/libexec/"
/bin/chmod 0755 "$root/usr/local/libexec/six-atom-boot-proof" \
    "$root/usr/local/libexec/six-atom-poweroff" \
    "$root/usr/local/libexec/run-tests.sh"
/bin/mv "$root/usr/local/libexec/run-tests.sh" \
    "$root/usr/local/libexec/six-native-abi-run"
/bin/cp -p "$media/native-abi/artifacts.sha256" \
    "$root/etc/six/native-abi-artifacts.sha256"
/bin/cp -p "$media/native-abi/build.manifest" \
    "$root/etc/six/native-abi-build.manifest"
/bin/cp -p "$media/native-abi/"native-* \
    "$media/native-abi/exec-check" \
    "$root/usr/local/libexec/six-native-abi/"
/bin/chmod 0555 "$root/usr/local/libexec/six-native-abi/"*
/bin/chmod 0500 \
    "$root/usr/local/libexec/six-native-abi/native-task-replace"
/bin/cp -p "$media/image-inputs" "$root/etc/six/image-inputs"
/bin/cp -p "$media/kernel-stage.sha256" \
    "$root/etc/six/kernel-stage.sha256"
/bin/cp -p "$media/kernel-stage.links" \
    "$root/etc/six/kernel-stage.links"

verify_kernel_stage "$root/boot/SIX"
verify_kernel_links "$root/boot/SIX"
test "$(/sbin/sha256 -q "$root/boot/SIX/kernel")" = "$kernel_sha256"
module_count=$(/usr/bin/find "$root/boot/SIX" -type f -name '*.ko' | \
    /usr/bin/wc -l | /usr/bin/tr -d ' ')
test "$module_count" = "$kernel_module_count"
/sbin/umount "$root"
/sbin/fsck_ufs -fy /dev/gpt/six-root

/usr/sbin/sysrc six_native_abi_provision_enable=NO >/dev/null
test "$(/usr/sbin/sysrc -n six_native_abi_provision_enable)" = NO

printf 'SIX_NATIVE_ABI_PROVISIONED_OK kernel=%s artifacts=%s modules=%s\n' \
    "$kernel_sha256" "$native_artifacts_manifest_sha256" "$module_count" \
    | /usr/bin/tee /dev/ttyu0 >/dev/null
/bin/sync
/bin/sleep 2
/sbin/shutdown -p now
