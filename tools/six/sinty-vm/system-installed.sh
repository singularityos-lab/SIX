#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

D=/.mount
L=/compat/linux
export LC_ALL=C PATH=/usr/bin:/bin:/sbin:/usr/sbin

if [ ! -s "$D/.atom-install-id" ] || [ ! -f "$D/.atom-var" ] ||
    [ ! -f "$D/boot/rootfs/deployment.json" ] || [ ! -d "$D/home" ] ||
    [ ! -d "$D/etc-upper" ]; then
	echo "SIX: installed Sinty data layout not found" >&2
	exit 1
fi

/sbin/mount -u -o rw -t f2fs /dev/f2fs/atom-data "$D"
/sbin/mount -t nullfs "$D" "$L/var"
/sbin/mount -t nullfs "$D/home" "$L/home"
/sbin/mount -t nullfs "$D/boot" "$L/boot"
/sbin/mount -t msdosfs /dev/msdosfs/SINGEFI "$L/boot/efi"
if [ ! -f "$L/boot/efi/EFI/atom/boot-state" ]; then
	echo "SIX: installed Sinty boot selector not found" >&2
	exit 1
fi
/sbin/mount -t unionfs -o noatime "$D/etc-upper" "$L/etc"
/bin/mkdir -p "$L/run/atom" "$L/var/lib/NetworkManager/system-connections" \
    "$L/var/lib/singularity" "$L/var/lib/greetd" "$L/var/log"

/sbin/sysctl kern.module_path="/usr/lib/six/kmod;$(/sbin/sysctl -n kern.module_path)" >/dev/null
/sbin/sysctl kern.coredump=0 kern.logsigexit=1 vfs.usermount=1 >/dev/null
/sbin/mount -t devfs devfs "$L/dev"
/sbin/mount -t tmpfs -o mode=1777 tmpfs "$L/dev/shm"
/sbin/mount -t tmpfs -o mode=1777,nosuid tmpfs "$L/tmp"
/sbin/mount -t cgroup2 cgroup2 "$L/sys/fs/cgroup"
/sbin/mount -t fdescfs -o linrdlnk null "$L/proc/.sixfd"
/sbin/mount -t fdescfs -o linrdlnk,sixpid null "$L/proc/.sixpid"
/sbin/mount -t fdescfs -o sixpid,fdinfo null "$L/proc/.sixfdinfo"
/sbin/mount -t fdescfs -o linrdlnk null "$L/dev/fd"
: > "$L/run/atom/installed"

G=$L/usr/local/six-drm
six_gpu() {
	nvidia=
	for v in $(/usr/sbin/pciconf -l | /usr/bin/awk '
		/class=0x03/ {
			vendor = device = ""
			for (i = 1; i <= NF; i++) {
				if ($i ~ /^vendor=/) vendor = substr($i, 8)
				if ($i ~ /^device=/) device = substr($i, 8)
			}
			if (vendor != "") print vendor ":" device
		}' | /usr/bin/sort -u); do
		case "$v" in
		0x8086:*) echo i915kms ;;
		0x1002:*) echo amdgpu radeonkms ;;
		0x10de:*|0x12d2:*) nvidia=nouveau ;;
		0x1af4:0x1050) echo linuxkpi_virtio virtio_gpu_drm ;;
		esac
	done
	[ -z "$nvidia" ] || echo "$nvidia"
}
D0=$(six_gpu)
if [ -n "$D0" ]; then
	/sbin/sysctl hw.sixdrm.render=0 >/dev/null 2>&1 || :
	for m in iic lindebugfs linuxkpi_video dmabuf drm ttm $D0; do
		/sbin/kldstat -qm "$m" >/dev/null 2>&1 || /sbin/kldload "$G/$m.ko" 2>&1 | /usr/bin/sed 's/^/SIX_SYS gpu /'
	done
	n=0
	while [ ! -e /dev/dri/card0 ] && [ "$n" -lt 40 ]; do /bin/sleep 0.25; n=$((n + 1)); done
	if /usr/sbin/pciconf -l | /usr/bin/grep -q 'vendor=0x1002 device=0x5159'; then
		/bin/mkdir -p $L/etc/singularity
		: > $L/etc/singularity/render-software
	fi
	V=$(/usr/bin/awk -F: '$1 == "video" { print $3 }' $L/etc/group)
	for c in /dev/drm/[0-9] $L/dev/drm/[0-9]; do
		[ -e "$c" ] && /usr/sbin/chown "root:$V" "$c" && /bin/chmod 0660 "$c"
	done
	for c in /dev/drm/1[0-9][0-9] $L/dev/drm/1[0-9][0-9]; do
		[ -e "$c" ] && /bin/chmod 0666 "$c"
	done
	if [ -e /dev/dri/card0 ]; then
		echo SIX_GPU_CARD "$D0"
	else
		/sbin/sysctl hw.sixdrm.render=1 >/dev/null 2>&1 || :
		echo SIX_GPU_NONE "$D0"
	fi
fi
/bin/sh /usr/local/share/six-sinty/six-wlan.sh > "$L/run/six-wlan.log" 2>&1 &
(while :; do /usr/sbin/sixuvcd >> "$L/run/sixuvcd.log" 2>&1 || :; /bin/sleep 5; done) &
/sbin/ifconfig lo0 inet 127.0.0.1/8 up || :
(while :; do
	for w in "$L"/run/user/*/pipewire-0; do
		[ -S "$w" ] || continue
		"$L/usr/bin/python3" -I /usr/local/share/six-sinty/asuser.py \
		    "$L/run/six-audio.log" /usr/libexec/six-audio-session || :
		while [ -S "$w" ]; do /bin/sleep 5; done
	done
	/bin/sleep 5
done) &
exec "$L/usr/lib/sinit/sinit" init --force --target graphical.target
