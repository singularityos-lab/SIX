#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

media=/mnt/six-media
root=/mnt/six-root
efi=/mnt/six-efi
target=vtbd1
expected_size=4294967296

for artifact in world.tgz world-complete.mtree SIX/kernel kernel-stage.sha256 \
    kernel-stage.links sinit image-inputs six-atom-boot-proof \
    six-atom-poweroff units/default.target \
    units/six-atom-boot-proof.service units/atom-poweroff.service \
    units/atom-poweroff.timer; do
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

test "$target_size_bytes" = "$expected_size"
test "$(/sbin/sha256 -q "$media/world.tgz")" = "$world_archive_sha256"
test "$(/sbin/sha256 -q "$media/world-complete.mtree")" = \
    "$world_complete_mtree_sha256"
test "$(/sbin/sha256 -q "$media/SIX/kernel")" = "$kernel_sha256"
test "$(/sbin/sha256 -q "$media/kernel-stage.sha256")" = \
    "$kernel_stage_manifest_sha256"
test "$(/sbin/sha256 -q "$media/kernel-stage.links")" = \
    "$kernel_stage_links_sha256"
test "$(/sbin/sha256 -q "$media/sinit")" = "$atom_sha256"
verify_kernel_stage "$media/SIX"
verify_kernel_links "$media/SIX"

actual_size=$(/usr/sbin/diskinfo "/dev/$target" | /usr/bin/awk '{ print $3 }')
test "$actual_size" = "$expected_size"
if /sbin/gpart show "$target" >/dev/null 2>&1; then
	echo "target disk is not empty: $target" >&2
	exit 1
fi

/sbin/gpart create -s gpt "$target"
/sbin/gpart add -a 1m -s 260m -t efi -l six-efi "$target"
/sbin/gpart add -a 1m -t freebsd-ufs -l six-root "$target"
/sbin/newfs_msdos -F 32 -c 1 -L SIXEFI /dev/gpt/six-efi
/sbin/newfs -U -L SIXROOT /dev/gpt/six-root

/bin/mkdir -p "$root" "$efi"
/sbin/mount -t ufs /dev/gpt/six-root "$root"
/usr/bin/tar -xpf "$media/world.tgz" -C "$root"
test "$(LC_ALL=C /usr/bin/sort "$root/METALOG" | /sbin/sha256 -q)" = \
    "$world_metadata_sha256"
/usr/sbin/mtree -U -i -e -N "$root/etc" -f "$media/world-complete.mtree" \
    -p "$root"
/usr/sbin/mtree -e -N "$root/etc" -f "$media/world-complete.mtree" \
    -p "$root"
test "$(/usr/bin/stat -f '%Mp%Lp:%u:%g' "$root/tmp")" = 1777:0:0
test "$(/usr/bin/stat -f '%Mp%Lp:%u:%g' "$root/var/tmp")" = 1777:0:0
test "$(/usr/bin/stat -f '%Mp%Lp:%u:%g' "$root/root")" = 0750:0:0

test ! -e "$root/boot/SIX"
/bin/cp -Rp "$media/SIX" "$root/boot/SIX"
/bin/cp -p "$media/sinit" "$root/sbin/sinit"
/bin/chmod 0755 "$root/sbin/sinit"
/bin/mkdir -p "$root/etc/atom/system" "$root/etc/six" \
    "$root/usr/local/libexec"
/bin/cp -p "$media/units/default.target" \
    "$media/units/six-atom-boot-proof.service" \
    "$media/units/atom-poweroff.service" \
    "$media/units/atom-poweroff.timer" "$root/etc/atom/system/"
/bin/cp -p "$media/six-atom-boot-proof" \
    "$media/six-atom-poweroff" "$root/usr/local/libexec/"
/bin/chmod 0755 "$root/usr/local/libexec/six-atom-boot-proof" \
    "$root/usr/local/libexec/six-atom-poweroff"
/bin/cp -p "$media/image-inputs" "$root/etc/six/image-inputs"
/bin/cp -p "$media/world-build.manifest" \
    "$root/etc/six/world-build.manifest"
/bin/cp -p "$media/world-complete.mtree" \
    "$root/etc/six/world-complete.mtree"
/bin/cp -p "$media/kernel-stage.sha256" \
    "$root/etc/six/kernel-stage.sha256"
/bin/cp -p "$media/kernel-stage.links" "$root/etc/six/kernel-stage.links"

{
	printf '%s\n' 'kernel="SIX"'
	printf '%s\n' 'init_path="/sbin/sinit:/sbin/init"'
	printf '%s\n' 'vfs.root.mountfrom="ufs:/dev/gpt/six-root"'
	printf '%s\n' 'boot_multicons="YES"'
	printf '%s\n' 'boot_serial="YES"'
	printf '%s\n' 'console="comconsole,efi"'
	printf '%s\n' 'comconsole_speed="115200"'
} > "$root/boot/loader.conf.local"
printf '%s\n' '/dev/gpt/six-root / ufs rw 1 1' > "$root/etc/fstab"

/sbin/mount_msdosfs /dev/gpt/six-efi "$efi"
/bin/mkdir -p "$efi/EFI/BOOT"
/bin/cp -p "$root/boot/loader.efi" "$efi/EFI/BOOT/BOOTX64.EFI"
test "$(/sbin/sha256 -q "$efi/EFI/BOOT/BOOTX64.EFI")" = \
    "$loader_sha256"
/bin/sync
/sbin/umount "$efi"
/sbin/umount "$root"

/sbin/fsck_ufs -fy /dev/gpt/six-root
/sbin/fsck_msdosfs -p /dev/gpt/six-efi

/sbin/mount -t ufs /dev/gpt/six-root "$root"
test "$(/sbin/sha256 -q "$root/boot/SIX/kernel")" = "$kernel_sha256"
test "$(/sbin/sha256 -q "$root/sbin/sinit")" = "$atom_sha256"
test "$(/sbin/sha256 -q "$root/etc/six/world-build.manifest")" = \
    "$world_manifest_sha256"
test "$(/sbin/sha256 -q "$root/etc/six/world-complete.mtree")" = \
    "$world_complete_mtree_sha256"
verify_kernel_stage "$root/boot/SIX"
verify_kernel_links "$root/boot/SIX"
module_count=$(/usr/bin/find "$root/boot/SIX" -type f -name '*.ko' | \
    /usr/bin/wc -l | /usr/bin/tr -d ' ')
test "$module_count" = "$kernel_module_count"
/sbin/umount "$root"

/usr/sbin/sysrc six_image_provision_enable=NO >/dev/null
test "$(/usr/sbin/sysrc -n six_image_provision_enable)" = NO

printf 'SIX_ATOM_IMAGE_PROVISIONED_OK world=%s kernel=%s atom=%s modules=%s\n' \
    "$world_digest" "$kernel_sha256" "$atom_sha256" "$module_count" \
    | /usr/bin/tee /dev/ttyu0 >/dev/null
/bin/sync
/bin/sleep 2
/sbin/shutdown -p now
