#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

media=/mnt/six-media
root=/mnt/six-data-root
target=vtbd1

for artifact in image-inputs launch-root six.manifest six.manifest.sig \
    six.manifest.certs; do
	test -f "$media/$artifact"
done
. "$media/image-inputs"

test "$(/usr/sbin/diskinfo "/dev/$target" | \
    /usr/bin/awk '{ print $3 }')" = "$data_size_bytes"
test "$(/sbin/sha256 -q "$media/launch-root")" = \
    "$launch_root_sha256"
test "$(/sbin/sha256 -q "$media/six.manifest")" = \
    "$manifest_sha256"
test "$(/sbin/sha256 -q "$media/six.manifest.sig")" = \
    "$manifest_signature_sha256"
test "$(/sbin/sha256 -q "$media/six.manifest.certs")" = \
    "$manifest_certs_sha256"

/sbin/newfs -U -L SIXROOTDATA "/dev/$target"
/bin/mkdir -p "$root"
/sbin/mount -t ufs "/dev/$target" "$root"
/bin/mkdir -p "$root/.mount" "$root/boot" "$root/dev" "$root/etc" \
    "$root/usr/local/libexec"
/bin/cp -p "$media/launch-root" \
    "$root/usr/local/libexec/six-native-root"
/bin/chmod 0555 "$root/usr/local/libexec/six-native-root"
/bin/cp -p "$media/six.manifest" "$media/six.manifest.sig" \
    "$media/six.manifest.certs" "$root/boot/"
/bin/chmod 0444 "$root/boot/six.manifest" \
    "$root/boot/six.manifest.sig" "$root/boot/six.manifest.certs"
{
	printf '%s\n' '.onfail panic'
	printf '%s\n' '.timeout 10'
	printf '%s\n' 'ufs:/dev/gpt/six-root.six ro'
} > "$root/.mount.conf"
{
	printf '%s\n' '/dev/gpt/six-root.six / ufs ro 1 1'
	printf '%s\n' '/dev/gpt/six-boot /boot ufs ro 1 1'
} > "$root/etc/fstab"
/bin/sync
/sbin/umount "$root"
/sbin/fsck_ufs -fy "/dev/$target"

/usr/sbin/sysrc six_native_root_provision_enable=NO >/dev/null
test "$(/usr/sbin/sysrc -n six_native_root_provision_enable)" = NO
printf 'SIX_ROOT_GATE_DATA_OK launch=%s bytes=%s\n' \
    "$launch_root_sha256" "$data_size_bytes" \
    | /usr/bin/tee /dev/ttyu0 >/dev/null
/bin/sync
/bin/sleep 2
/sbin/shutdown -p now
