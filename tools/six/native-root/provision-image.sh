#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

media=/mnt/six-media
root=/mnt/six-native-root
efi=/mnt/six-native-efi
target=vtbd1
root_device=/dev/gpt/six-root
efi_device=/dev/gpt/six-efi

for artifact in boot/SIX/kernel boot/loader.efi boot/manifest \
    boot/manifest.sig boot/manifest.certs boot-tree.sha256 \
    boot-tree.links kernel-stage.sha256 kernel-stage.links \
    root-image unsigned-loader.efi six.manifest six.manifest.sig \
    six.manifest.certs six-launch-manifest.inputs image-inputs; do
	test -f "$media/$artifact"
done

. "$media/image-inputs"

if [ -n "${runtime_inventory_sha256:-}" ]; then
	test "$gate_mode" = launch-root
	test "${boot_linux_prepare:-0}" = 1
	test "${target_layout:-}" = cloud-ufs-p5-efi-p2
	test -f "$media/runtime-code.inventory"
	test ! -L "$media/runtime-code.inventory"
	test "$(/sbin/sha256 -q "$media/runtime-code.inventory")" = \
	    "$runtime_inventory_sha256"
	test "$(/sbin/gpart show -p "$target" | \
	    /usr/bin/awk '$4 == "freebsd-ufs" { print $3 }')" = vtbd1p5
	test "$(/sbin/gpart show -p "$target" | \
	    /usr/bin/awk '$4 == "efi" { print $3 }')" = vtbd1p2
	root_device=/dev/vtbd1p5
	efi_device=/dev/vtbd1p2
fi
if [ -n "${developer_image_sha256:-}" ]; then
	test "$gate_mode" = launch-root
	test -f "$media/developer-image"
fi

if [ "$gate_mode" = compat-launch ] || [ "$gate_mode" = linux-launch ] ||
    [ "$gate_mode" = linux32-launch ]; then
	test -f "$media/compat-image"
	test -n "$compat_image_sha256"
fi
if [ "$gate_mode" = sxi-launch ]; then
	for artifact in sxi-admission sxi-entry sxi-manifest sxi-publisher; do
		test -f "$media/$artifact"
	done
	test -n "$sxi_admission_sha256"
	test -n "$sxi_entry_sha256"
	test -n "$sxi_manifest_sha256"
	test -n "$sxi_publisher_sha256"
	case "$sxi_entry_path" in
	/usr/local/libexec/*)
		sxi_entry_name=${sxi_entry_path#/usr/local/libexec/}
		case "$sxi_entry_name" in
		''|*/*|*[!A-Za-z0-9._-]*)
			exit 1
			;;
		esac
		;;
	*)
		exit 1
		;;
	esac
fi

if [ "$gate_mode" = sxi-update ]; then
	test -f "$media/sxi-slots.list"
	test -d "$media/sxi-slots"
	test "$(/sbin/sha256 -q "$media/sxi-slots.list")" = \
	    "$sxi_slot_list_sha256"
fi

install_sxi_slots()
{
	local guest class name extra listed count

	count=0
	while read -r guest class name extra; do
		test -z "$extra"
		case "$guest" in
		/usr/local/libexec/six-sxi-slot-[12]|/usr/local/share/six-sxi/*)
			;;
		*)
			exit 1
			;;
		esac
		case "$name" in
		''|*/*|*[!A-Za-z0-9._-]*)
			exit 1
			;;
		esac
		test -f "$media/sxi-slots/$name"
		/bin/cp "$media/sxi-slots/$name" "$root$guest"
		if [ "$class" = six_launch_sxi ]; then
			/bin/chmod 0555 "$root$guest"
		else
			/bin/chmod 0444 "$root$guest"
		fi
		listed=$(/usr/bin/grep -c "^$guest sha256=" "$media/six.manifest" || true)
		if [ "$class" = unlisted ]; then
			test "$listed" = 0
		else
			/usr/bin/grep -Fx "$guest sha256=$(/sbin/sha256 -q "$root$guest") $class" \
			    "$media/six.manifest" >/dev/null
		fi
		count=$((count + 1))
	done < "$media/sxi-slots.list"
	test "$count" = 9
}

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

verify_boot_tree()
{
	local prefix expected relative

	prefix=$1
	while read -r expected relative; do
		test -f "$prefix/$relative"
		test "$(/sbin/sha256 -q "$prefix/$relative")" = "$expected"
	done < "$media/boot-tree.sha256"
}

verify_boot_links()
{
	local prefix tab relative link_target

	prefix=$1
	tab=$(printf '\t')
	while IFS="$tab" read -r relative link_target; do
		test -L "$prefix/$relative"
		test "$(/usr/bin/readlink "$prefix/$relative")" = "$link_target"
	done < "$media/boot-tree.links"
}

verify_runtime()
{
	local relative expected extra count

	count=0
	while read -r relative expected extra; do
		test -z "$extra"
		test -f "$root$relative"
		test ! -L "$root$relative"
		test "sha256=$(/sbin/sha256 -q "$root$relative")" = "$expected"
		count=$((count + 1))
	done < "$media/runtime-code.inventory"
	test "$count" -gt 0
	test "$count" -le 8192
	printf 'SIX_DEVELOPER_RUNTIME_FILES_OK count=%s\n' "$count"
}

prepare_linux_mountpoint()
{
	local directory entries name parent

	directory=$1
	parent=$directory
	while [ "${parent%/*}" != "$parent" ]; do
		parent=${parent%/*}
		test ! -L "$root/$parent"
		if [ -e "$root/$parent" ]; then
			test -d "$root/$parent"
		fi
	done
	test ! -L "$root/$directory"
	/bin/mkdir -p "$root/$directory"
	if [ "$directory" = tmp ] &&
	    [ -n "${runtime_inventory_sha256:-}" ]; then
		for name in .X11-unix .XIM-unix .ICE-unix .font-unix; do
			test ! -L "$root/tmp/$name"
			if [ -e "$root/tmp/$name" ]; then
				/bin/rmdir "$root/tmp/$name"
			fi
		done
	fi
	entries=$(/usr/bin/find "$root/$directory" -mindepth 1 -maxdepth 1 -print)
	test -z "$entries"
}

prepare_steam_state()
{
	local directory name bundle digest code seed bytes

	test "$gate_mode" = launch-root
	test "${boot_linux_prepare:-0}" = 1
	test -n "${runtime_inventory_sha256:-}"
	for directory in etc etc/ssl compat compat/linux compat/linux/etc \
	    home home/steam home/steam/.steam home/steam/.steam/steam; do
		test -d "$root/$directory"
		test ! -L "$root/$directory"
	done
	code=$root/home/steam/.steam/steam
	seed=$code/.six-installed-manifest
	test -f "$seed"
	test ! -L "$seed"
	test "$(/usr/bin/stat -f '%u %g %Lp' "$seed")" = '0 0 444'
	bytes=$(/usr/bin/stat -f '%z' "$seed")
	test "$bytes" -gt 0
	test "$bytes" -le 4194304
	for name in public/html resource/streaming_client; do
		test "$(/usr/bin/grep -Ec "^$name/,-1;[0-9]+;0$" "$seed")" = 1
		test -d "$code/${name%/*}"
		test ! -L "$code/${name%/*}"
		directory=$code/$name
		test ! -L "$directory"
		if [ -e "$directory" ]; then
			test -d "$directory"
		else
			/bin/mkdir "$directory"
			/usr/sbin/chown 0:0 "$directory"
			/bin/chmod 0755 "$directory"
		fi
	done
	printf 'SIX_STEAM_INSTALL_DIRECTORIES_PREPARED count=2 runtime=not-tested\n'
	for directory in compat/linux/etc/ssl compat/linux/etc/ssl/certs; do
		test ! -L "$root/$directory"
		if [ -e "$root/$directory" ]; then
			test -d "$root/$directory"
		else
			/bin/mkdir "$root/$directory"
			/usr/sbin/chown 0:0 "$root/$directory"
			/bin/chmod 0755 "$root/$directory"
		fi
	done
	bundle=$root/etc/ssl/cert.pem
	test -f "$bundle"
	test ! -L "$bundle"
	test "$(/usr/bin/stat -f '%u %g %Lp' "$bundle")" = '0 0 444'
	/usr/bin/grep -q '^-----BEGIN CERTIFICATE-----$' "$bundle"
	digest=$(/sbin/sha256 -q "$bundle")
	directory=$root/compat/linux/etc/ssl/certs/ca-certificates.crt
	test ! -e "$directory"
	test ! -L "$directory"
	/bin/cp "$bundle" "$directory"
	/usr/sbin/chown 0:0 "$directory"
	/bin/chmod 0444 "$directory"
	test "$(/sbin/sha256 -q "$directory")" = "$digest"
	for name in logs package tmp; do
		directory=$root/home/steam/.steam/steam/$name
		test ! -L "$directory"
		if [ -e "$directory" ]; then
			/bin/rmdir "$directory"
		fi
		/bin/ln -s "/tmp/six-steam/$name" "$directory"
	done
	printf 'SIX_STEAM_STATE_PREPARED ca_sha256=%s links=logs,package,tmp runtime=not-tested\n' \
	    "$digest"
}

test "$(/sbin/sha256 -q "$media/boot/SIX/kernel")" = "$kernel_sha256"
test "$(/sbin/sha256 -q "$media/kernel-stage.sha256")" = \
    "$kernel_stage_manifest_sha256"
test "$(/sbin/sha256 -q "$media/kernel-stage.links")" = \
    "$kernel_stage_links_sha256"
test "$(/sbin/sha256 -q "$media/boot/loader.efi")" = \
    "$signed_loader_sha256"
test "$(/sbin/sha256 -q "$media/unsigned-loader.efi")" = \
    "$unsigned_loader_sha256"
test "$(/sbin/sha256 -q "$media/boot/manifest")" = \
    "$boot_manifest_sha256"
test "$(/sbin/sha256 -q "$media/root-image")" = "$root_image_sha256"
test "$(/sbin/sha256 -q "$media/six.manifest")" = "$manifest_sha256"
test "$(/sbin/sha256 -q "$media/six.manifest.sig")" = \
    "$manifest_signature_sha256"
test "$(/sbin/sha256 -q "$media/six.manifest.certs")" = \
    "$manifest_certs_sha256"
test "$(/sbin/sha256 -q "$media/six-launch-manifest.inputs")" = \
    "$manifest_inputs_sha256"
test "$(/sbin/sha256 -q "$media/boot-tree.sha256")" = \
    "$boot_tree_manifest_sha256"
test "$(/sbin/sha256 -q "$media/boot-tree.links")" = \
    "$boot_tree_links_sha256"
verify_kernel_stage "$media/boot/SIX"
verify_kernel_links "$media/boot/SIX"
verify_boot_tree "$media/boot"
verify_boot_links "$media/boot"

test "$(/usr/sbin/diskinfo "/dev/$target" | \
    /usr/bin/awk '{ print $3 }')" = \
    "$((target_size_bytes + state_volume_bytes))"
/sbin/gpart recover "$target" >/dev/null
/sbin/fsck_ufs -p "$root_device"
/sbin/fsck_msdosfs -p "$efi_device"
/bin/mkdir -p "$root" "$efi"
if [ -n "${runtime_inventory_sha256:-}" ]; then
	/sbin/mount -r -o nosuid,noexec -t ufs "$root_device" "$root"
	verify_runtime
	/sbin/umount "$root"
	/sbin/gpart modify -i 5 -l six-root "$target"
	/sbin/gpart modify -i 2 -l six-efi "$target"
fi
/sbin/mount -t ufs "$root_device" "$root"
/sbin/mount_msdosfs "$efi_device" "$efi"

/bin/mkdir -p "$root/.attribute/system"
if [ ! -e "$root/.attribute/system/six" ]; then
	/usr/sbin/extattrctl initattr 64 "$root/.attribute/system/six"
fi
/bin/chmod 0600 "$root/.attribute/system/six"

/bin/rm -r "$root/boot"
/bin/cp -Rp "$media/boot" "$root/boot"
/bin/mkdir -p "$root/usr/local/libexec" "$efi/EFI/BOOT"
/bin/cp -p "$media/root-image" \
    "$root/usr/local/libexec/six-native-root"
/bin/chmod 0555 "$root/usr/local/libexec/six-native-root"
if [ -n "${developer_image_sha256:-}" ]; then
	/bin/cp -p "$media/developer-image" \
	    "$root/usr/local/libexec/six-developer-target"
	/bin/chmod 0555 "$root/usr/local/libexec/six-developer-target"
	test "$(/sbin/sha256 -q "$root/usr/local/libexec/six-developer-target")" = \
	    "$developer_image_sha256"
fi
if [ -n "${linux_interpreter_sha256:-}" ]; then
	test "$gate_mode" = launch-root
	test "${boot_linux_prepare:-0}" = 1
	test "$(/sbin/sha256 -q "$media/linux-interpreter")" = "$linux_interpreter_sha256"
	test "$(/sbin/sha256 -q "$media/linux-libc")" = "$linux_libc_sha256"
	case "${linux_runtime_bits:-64}" in
	32)
		linux_library_dir=$root/compat/linux/lib
		linux_interpreter=ld-linux.so.2
		;;
	64)
		linux_library_dir=$root/compat/linux/lib64
		linux_interpreter=ld-linux-x86-64.so.2
		;;
	*) exit 1 ;;
	esac
	/bin/mkdir -p "$linux_library_dir"
	/bin/cp "$media/linux-interpreter" "$linux_library_dir/$linux_interpreter"
	/bin/cp "$media/linux-libc" "$linux_library_dir/libc.so.6"
	/usr/sbin/chown 0:0 "$linux_library_dir/$linux_interpreter" \
	    "$linux_library_dir/libc.so.6"
	/bin/chmod 0555 "$linux_library_dir/$linux_interpreter" \
	    "$linux_library_dir/libc.so.6"
fi
if [ "${boot_linux_prepare:-0}" = 1 ]; then
	test "$gate_mode" = launch-root
	test -n "${developer_image_sha256:-}"
	for directory in compat/linux/proc compat/linux/sys tmp \
	    compat/linux/dev/fd compat/linux/dev/shm; do
		prepare_linux_mountpoint "$directory"
		/usr/sbin/chown 0:0 "$root/$directory"
		/bin/chmod 0755 "$root/$directory"
	done
fi
case "${developer_steam_state:-0}" in
0) ;;
1) prepare_steam_state ;;
*) exit 1 ;;
esac
if [ "$gate_mode" = atom ] || [ "$gate_mode" = sxi-launch ] ||
    [ "$gate_mode" = sxi-update ]; then
	/bin/mkdir -p "$root/var/db" /mnt/six-state
	/sbin/gpart add -t freebsd-ufs -a 1m -l six-state "$target" >/dev/null
	/sbin/newfs -O 2 -U /dev/gpt/six-state >/dev/null
	/sbin/mount -t ufs /dev/gpt/six-state /mnt/six-state
	: > /mnt/six-state/six-state-test
	/bin/chmod 0600 /mnt/six-state/six-state-test
	if [ "$gate_mode" = sxi-update ]; then
		: > /mnt/six-state/six-sxi-registry
		/bin/chmod 0600 /mnt/six-state/six-sxi-registry
	fi
	/sbin/umount /mnt/six-state
fi
if [ "$gate_mode" = compat-launch ] || [ "$gate_mode" = linux-launch ] ||
    [ "$gate_mode" = linux32-launch ]; then
	/bin/cp -p "$media/compat-image" \
	    "$root/usr/local/libexec/six-compat-target"
	/bin/chmod 0555 "$root/usr/local/libexec/six-compat-target"
fi
if [ "$gate_mode" = sxi-update ]; then
	/bin/mkdir -p "$root/usr/local/share/six-sxi"
	install_sxi_slots
fi
if [ "$gate_mode" = sxi-launch ]; then
	/bin/mkdir -p "$root/usr/local/share/six-sxi"
	/bin/cp -p "$media/sxi-admission" \
	    "$root/usr/local/libexec/six-sxi-admission"
	/bin/cp -p "$media/sxi-entry" \
	    "$root$sxi_entry_path"
	/bin/cp -p "$media/sxi-manifest" \
	    "$root/usr/local/share/six-sxi/Manifest.cose"
	/bin/cp -p "$media/sxi-publisher" \
	    "$root/usr/local/share/six-sxi/Publisher.certs"
	/bin/chmod 0444 "$root/usr/local/libexec/six-sxi-admission" \
	    "$root/usr/local/share/six-sxi/Manifest.cose" \
	    "$root/usr/local/share/six-sxi/Publisher.certs"
	/bin/chmod 0555 "$root$sxi_entry_path"
fi
/bin/cp -p "$media/six.manifest" "$media/six.manifest.sig" \
    "$media/six.manifest.certs" "$root/boot/"
/bin/chmod 0444 "$root/boot/six.manifest" \
    "$root/boot/six.manifest.sig" "$root/boot/six.manifest.certs"

if [ "$efi_loader_sha256" = "$signed_loader_sha256" ]; then
	/bin/cp -p "$root/boot/loader.efi" "$efi/EFI/BOOT/BOOTX64.EFI"
else
	test "$efi_loader_sha256" = "$unsigned_loader_sha256"
	/bin/cp -p "$media/unsigned-loader.efi" \
	    "$efi/EFI/BOOT/BOOTX64.EFI"
fi

verify_kernel_stage "$root/boot/SIX"
verify_kernel_links "$root/boot/SIX"
verify_boot_tree "$root/boot"
verify_boot_links "$root/boot"
test "$(/sbin/sha256 -q "$root/boot/SIX/kernel")" = "$kernel_sha256"
test "$(/sbin/sha256 -q "$root/boot/loader.efi")" = \
    "$signed_loader_sha256"
test "$(/sbin/sha256 -q "$efi/EFI/BOOT/BOOTX64.EFI")" = \
    "$efi_loader_sha256"
test "$(/sbin/sha256 -q \
    "$root/usr/local/libexec/six-native-root")" = "$root_image_sha256"
if [ "$gate_mode" = compat-launch ] || [ "$gate_mode" = linux-launch ] ||
    [ "$gate_mode" = linux32-launch ]; then
	test "$(/sbin/sha256 -q \
	    "$root/usr/local/libexec/six-compat-target")" = \
	    "$compat_image_sha256"
fi
if [ "$gate_mode" = sxi-launch ]; then
	test "$(/sbin/sha256 -q \
	    "$root/usr/local/libexec/six-sxi-admission")" = \
	    "$sxi_admission_sha256"
	test "$(/sbin/sha256 -q \
	    "$root$sxi_entry_path")" = \
	    "$sxi_entry_sha256"
	test "$(/sbin/sha256 -q \
	    "$root/usr/local/share/six-sxi/Manifest.cose")" = \
	    "$sxi_manifest_sha256"
	test "$(/sbin/sha256 -q \
	    "$root/usr/local/share/six-sxi/Publisher.certs")" = \
	    "$sxi_publisher_sha256"
fi
test "$(/sbin/sha256 -q "$root/boot/six.manifest")" = \
    "$manifest_sha256"
module_count=$(/usr/bin/find "$root/boot/SIX" -type f -name '*.ko' | \
    /usr/bin/wc -l | /usr/bin/tr -d ' ')
test "$module_count" = "$kernel_module_count"
if [ -n "${runtime_inventory_sha256:-}" ]; then
	verify_runtime
fi

/bin/sync
/sbin/umount "$efi"
/sbin/umount "$root"
/sbin/fsck_ufs -fy "$root_device"
/sbin/fsck_msdosfs -p "$efi_device"

/usr/sbin/sysrc six_native_root_provision_enable=NO >/dev/null
test "$(/usr/sbin/sysrc -n six_native_root_provision_enable)" = NO

printf 'SIX_NATIVE_ROOT_PROVISIONED_OK mode=%s kernel=%s root=%s modules=%s\n' \
    "$gate_mode" "$kernel_sha256" "$root_image_sha256" \
    "$module_count" | /usr/bin/tee /dev/ttyu0 >/dev/null
/bin/sync
/bin/sleep 2
/sbin/shutdown -p now
