#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

media=/mnt/six-media
boot=/mnt/six-boot
efi=/mnt/six-efi
target=vtbd1
payload=vtbd2

for artifact in boot/loader.efi boot/SIX/kernel boot/manifest \
    boot/manifest.sig boot/manifest.certs image-inputs; do
	test -f "$media/$artifact"
done
. "$media/image-inputs"

test "$(/usr/sbin/diskinfo "/dev/$target" | \
    /usr/bin/awk '{ print $3 }')" = "$target_size_bytes"
test "$(/usr/sbin/diskinfo "/dev/$payload" | \
    /usr/bin/awk '{ print $3 }')" = "$root_payload_size"
test $((root_payload_size % 512)) -eq 0
test "$(/sbin/sha256 -q "/dev/$payload")" = "$root_payload_sha256"
if /sbin/gpart show "$target" >/dev/null 2>&1; then
	echo "target disk is not empty: $target" >&2
	exit 1
fi

root_sectors=$((root_payload_size / 512))
/sbin/gpart create -s gpt "$target"
/sbin/gpart add -a 1m -s 260m -t efi -l six-efi "$target"
/sbin/gpart add -a 1m -s 512m -t freebsd-ufs -l six-boot "$target"
/sbin/gpart add -a 1 -s "$root_sectors" -t freebsd-ufs \
    -l six-root "$target"
test "$(/usr/sbin/diskinfo /dev/gpt/six-root | \
    /usr/bin/awk '{ print $3 }')" = "$root_payload_size"
/sbin/newfs_msdos -F 32 -c 1 -L SIXEFI /dev/gpt/six-efi
/sbin/newfs -U -L SIXBOOT /dev/gpt/six-boot
/bin/dd if="/dev/$payload" of=/dev/gpt/six-root bs=1m
test "$(/sbin/sha256 -q /dev/gpt/six-root)" = "$root_payload_sha256"

/bin/mkdir -p "$boot" "$efi"
/sbin/mount -t ufs /dev/gpt/six-boot "$boot"
/sbin/mount_msdosfs /dev/gpt/six-efi "$efi"
/bin/cp -Rp "$media/boot" "$boot/boot"
/bin/mkdir -p "$efi/EFI/BOOT"
/bin/cp -p "$boot/boot/loader.efi" "$efi/EFI/BOOT/BOOTX64.EFI"
test "$(/sbin/sha256 -q "$boot/boot/SIX/kernel")" = "$kernel_sha256"
test "$(/sbin/sha256 -q "$boot/boot/loader.efi")" = "$loader_sha256"
test "$(/sbin/sha256 -q "$efi/EFI/BOOT/BOOTX64.EFI")" = \
    "$loader_sha256"
/bin/sync
/sbin/umount "$efi"
/sbin/umount "$boot"
/sbin/fsck_ufs -fy /dev/gpt/six-boot
/sbin/fsck_msdosfs -p /dev/gpt/six-efi

/usr/sbin/sysrc six_native_root_provision_enable=NO >/dev/null
test "$(/usr/sbin/sysrc -n six_native_root_provision_enable)" = NO
printf 'SIX_ROOT_FINAL_PROVISIONED_OK kernel=%s root=%s bytes=%s\n' \
    "$kernel_sha256" "$root_payload_sha256" "$root_payload_size" \
    | /usr/bin/tee /dev/ttyu0 >/dev/null
/bin/sync
/bin/sleep 2
/sbin/shutdown -p now
