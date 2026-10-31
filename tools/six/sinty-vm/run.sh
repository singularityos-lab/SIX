#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu
S=/work/six
REPO=$S/repo
ID=${1:?run id}
KRUN=${SIX_KERNEL_RUN:-kd2}
NRUN=${SIX_NATIVE_RUN:-na8}
H=$S/harness-sinty
R=$H/run-$ID
K=$S/six-obj/amd64/$KRUN/stage/boot/SIX-DEV
W=$S/six-obj/world/amd64/w3/stage
N=$S/six-obj/native-abi/amd64/$NRUN
SINTY=${SIX_SINTY_ROOT:-/work/hotfix/root}
MKIMG=$S/six-obj/arm64/kda1/work/six/repo/arm64.aarch64/tmp/legacy/usr/bin/mkimg
MAKEFS=$S/six-obj/world/arm64/wa1/work/six/repo/arm64.aarch64/tmp/legacy/bin/makefs
ND=$REPO/tools/six/native-root
ACCEL=${SIX_ACCEL:-tcg}
test ! -e "$R"
mkdir -p "$R"
B=$R/boot
cp -Rp "$W/boot" "$B"
chmod -R u+w "$B"
rm -rf "$B/SIX" "$B/kernel"
cp -Rp "$K" "$B/SIX"
"$REPO/tools/six/sign-efi-loader.sh" "$W/boot/loader.efi" \
    "$S/keys/efi-key-plain.pem" "$S/keys/efi-cert.pem" "$R/signed-efi"
cp "$R/signed-efi/loader.efi" "$B/loader.efi"
cp "$ND/loader.conf" "$B/loader.conf"
sed 's/^vfs.six.development_root_rw="1"$/vfs.six.development_root_rw="0"/' \
    "$ND/loader.conf.local" > "$B/loader.conf.local"
grep -Fxq 'vfs.six.development_root_rw="0"' "$B/loader.conf.local"
printf '%s\n' 'hint.uart.1.at="isa"' 'hint.uart.1.port="0x2f8"' \
    'hint.uart.1.irq="3"' >> "$B/loader.conf.local"
readelf -sW "$B/SIX/kernel" > "$R/kernel.symbols"
printf '%s\n' 'compat.linux.debug="3"' >> "$B/loader.conf.local"
for module in linprocfs linsysfs fdescfs tmpfs nullfs vmm linuxkvm; do
	if awk -v name="${module}_vfsconf" '$8 == name { found = 1 } END { exit !found }' \
	    "$R/kernel.symbols"; then
		continue
	fi
	test -f "$B/SIX/$module.ko"
	printf '%s_load="YES"\n' "$module" >> "$B/loader.conf.local"
done
printf '%s\n' 'vfs.six.development_sxi_admit="1"' >> "$B/loader.conf.local"
printf '%s\n' 'vfs.six.unverified_linux="1"' >> "$B/loader.conf.local"
printf '%s\n' 'hw.usb.usbhid.enable="1"' 'hw.syscons.disable="1"' >> "$B/loader.conf.local"
cp "$ND/loader.ve.strict" "$B/loader.ve.strict"
rm -f "$B/manifest" "$B/manifest.sig" "$B/manifest.certs" "$B"/six.manifest*
T=$R/tree
mkdir -p "$T/usr/local/libexec" "$T/usr/local/share/six-sinty" "$T/dev" \
    "$T/tmp" "$T/.attribute/system" "$T/compat" "$T/usr/lib"
for d in bin sbin lib libexec etc usr/bin usr/sbin usr/libexec; do
	cp -Rp "$W/$d" "$T/$d"
done
(cd "$W/usr/lib" && find . -maxdepth 1 \( -name '*.so' -o -name '*.so.*' \) \
    -exec cp -Pp {} "$T/usr/lib/" \;)
cp -R --no-dereference --preserve=mode,timestamps,links "$SINTY" "$T/compat/linux"
L=$T/compat/linux
for d in proc sys dev tmp run var; do
	rm -rf "$L/$d"
done
mkdir -p "$L/proc" "$L/sys" "$L/dev/fd" "$L/dev/shm" "$L/run" "$L/var" "$L/tmp"
rm -rf "$L/etc/NetworkManager/system-connections"
cp -R --no-dereference --preserve=mode "$H/overlay/." "$L/"
cp /work/hotfix/schemas-extra/*.gschema.xml "$L/usr/share/glib-2.0/schemas/"
glib-compile-schemas "$L/usr/share/glib-2.0/schemas"
printf '%s\n' 'six:x:1002:68:SIX developer:/tmp/sinty/home:/usr/bin/bash' >> "$L/etc/passwd"
printf '%s\n' 'dialer:x:68:' >> "$L/etc/group"
cp "$N/${SIX_LAUNCHER:-native-developer-sinty}" "$T/usr/local/libexec/six-native-root"
cp "$W/bin/sh" "$T/usr/local/libexec/six-developer-target"
chmod 0555 "$T/usr/local/libexec/six-native-root" \
    "$T/usr/local/libexec/six-developer-target"
cp "$H/session.sh" "$H/system.sh" "$H/probe.py" "$H/agent.py" "$H/asuser.py" "$T/usr/local/share/six-sinty/"
if [ -n "${SIX_APPSWEEP:-}" ]; then cp "$H/sweep.py" "$T/usr/local/share/six-sinty/sweep.py"; fi
sed -i "s/\${SIX_WAIT:-480}/${SIX_WAIT:-480}/" "$T/usr/local/share/six-sinty/system.sh"
cp "$H/miniwl" "$L/usr/bin/six-miniwl"
cp "$H/display/six-display" "$L/usr/bin/six-display"
chmod 0555 "$L/usr/bin/six-display"
cp "$H/display/sinty-nmd" "$L/usr/bin/sinty-nmd"
chmod 0555 "$L/usr/bin/sinty-nmd"
cp "$H/display/sxid" "$L/usr/libexec/sxid"
cp "$H/display/sinit" "$L/usr/lib/sinit/sinit"
cp "$H/display/six-audio" "$H/six-audio-session" "$L/usr/libexec/"
chmod 0555 "$L/usr/libexec/six-audio" "$L/usr/libexec/six-audio-session"
chmod 0555 "$L/usr/libexec/sxid"
cp "$H/six-sxi-admit" "$T/usr/local/libexec/six-sxi-admit"
chmod 0555 "$T/usr/local/libexec/six-sxi-admit"
chmod 0555 "$L/usr/bin/six-miniwl"
if [ -n "${SIX_SWEEP:-}" ]; then : > "$T/usr/local/share/six-sinty/sweep"; fi
chmod 0444 "$T/usr/local/share/six-sinty/session.sh" "$T/usr/local/share/six-sinty/system.sh" \
    "$T/usr/local/share/six-sinty/probe.py"
python3 -c 'import struct,sys; open(sys.argv[1],"wb").write(struct.pack("<III",0x00b5d5ec,1,64))' \
    "$T/.attribute/system/six"
chmod 0600 "$T/.attribute/system/six"
python3 -I - "$T" "$R/runtime-code.inventory" <<'PY'
import hashlib, os, re, stat, sys
root, out = sys.argv[1], sys.argv[2]
allowed = re.compile(r"^/(compat/linux|usr/local|lib|libexec|usr/lib|bin|sbin|usr/bin|usr/sbin)/")
chars = re.compile(r"^[A-Za-z0-9_./+-]+$")
skip = {"/usr/local/libexec/six-native-root", "/usr/local/libexec/six-developer-target"}
rows, dropped = [], 0
for base, dirs, files in os.walk(root):
    dirs.sort()
    for name in sorted(files):
        full = os.path.join(base, name)
        st = os.lstat(full)
        if not stat.S_ISREG(st.st_mode):
            continue
        with open(full, "rb") as f:
            head = f.read(4)
        if head != b"\x7fELF" and not (head[:2] == b"#!" and st.st_mode & 0o111):
            continue
        path = "/" + os.path.relpath(full, root)
        if path in skip or not allowed.match(path):
            continue
        if not chars.match(path) or len(path) > 1023:
            dropped += 1
            continue
        h = hashlib.sha256(open(full, "rb").read()).hexdigest()
        rows.append(f"{path} sha256={h}\n")
assert 0 < len(rows) <= 8192, len(rows)
open(out, "w").writelines(rows)
print(f"inventory entries={len(rows)} dropped={dropped}")
PY
INV_SHA=$(sha256sum "$R/runtime-code.inventory" | awk '{ print $1 }')
"$REPO/tools/six/sign-launch-manifest.sh" "$T/usr/local/libexec/six-native-root" \
    /usr/local/libexec/six-native-root "$S/keys/signing-key.pem" \
    "$S/keys/ta_sig.pem" "$R/signed-launch" developer-runtime-launch \
    "$T/usr/local/libexec/six-developer-target" \
    /usr/local/libexec/six-developer-target \
    "$R/runtime-code.inventory" "$INV_SHA"
cp "$R/signed-launch/six.manifest" "$R/signed-launch/six.manifest.sig" \
    "$R/signed-launch/six.manifest.certs" "$B/"
"$REPO/tools/six/sign-boot-manifest.sh" "$B" "$S/keys/signing-key.pem" \
    "$S/keys/ta_sig.pem" "$R/signed-boot"
cp "$R/signed-boot/manifest" "$R/signed-boot/manifest.sig" \
    "$R/signed-boot/manifest.certs" "$B/"
cp -Rp "$B" "$T/boot"
chown -R 0:0 "$T"
"$MAKEFS" -t ffs -B le -o version=2 -b 15% -f 15% "$R/root.ufs" "$T" >/dev/null
rm -rf "$T"
truncate -s 64M "$R/esp.img"
mkfs.vfat -F 32 "$R/esp.img" >/dev/null
mmd -i "$R/esp.img" ::/EFI ::/EFI/BOOT
mcopy -i "$R/esp.img" "$B/loader.efi" ::/EFI/BOOT/BOOTX64.EFI
"$MKIMG" -s gpt -f raw -p efi/six-efi:="$R/esp.img" \
    -p freebsd-ufs/six-root:="$R/root.ufs" -o "$R/disk.img"
rm -f "$R/root.ufs" "$R/esp.img"
E=$REPO/tools/six/tpm/swtpm-env.sh
SEAL=$REPO/tools/six/tpm/seal-blob.sh
export SIX_SWTPM_RUNTIME_ROOT=$S/tmp/tpmrt
mkdir -p "$SIX_SWTPM_RUNTIME_ROOT"
ST=$R/tpm
TPMSOCK="$SIX_SWTPM_RUNTIME_ROOT/six-swtpm/$(printf %s "$ST" | sha256sum | cut -c1-16)/control.sock"
boot()
{
	for try in 1 2 3 4 5; do
		cp /usr/share/OVMF/OVMF_VARS_4M.snakeoil.fd "$R/$1.vars.fd"
		rm -f "$R/$1.qcow2" "$R/$1.serial.log" "$R/$1.session.log"
		qemu-img create -q -f qcow2 -F raw -b "$R/disk.img" "$R/$1.qcow2"
		"$E" start "$ST"
		timeout "${2:-1800}" qemu-system-x86_64 -machine q35 -accel "$ACCEL" \
		  -cpu max -smp 2 -m 4096 \
		  -drive if=pflash,format=raw,readonly=on,file=/usr/share/OVMF/OVMF_CODE_4M.secboot.fd \
		  -drive if=pflash,format=raw,file="$R/$1.vars.fd" \
		  -drive if=none,id=disk0,format=qcow2,file="$R/$1.qcow2" \
		  -device virtio-blk-pci,drive=disk0 \
		  -drive if=none,id=data0,format=qcow2,file="$R/data.qcow2" -device virtio-blk-pci,drive=data0 \
		  -chardev socket,id=chrtpm,path="$TPMSOCK" -tpmdev emulator,id=tpm0,chardev=chrtpm \
		  -device tpm-tis,tpmdev=tpm0 \
		  -nographic -no-reboot -serial file:"$R/$1.serial.log" \
		  -serial file:"$R/$1.session.log" -monitor none -display none \
		  -qmp unix:/work/six/tmp/q-$ID-$1.sock,server,nowait \
		  -device qemu-xhci -device usb-tablet \
		  ${SIX_NIC:--net none} &
		q=$!
		n=0
		ready=0
		while [ "$n" -lt 40 ] && kill -0 "$q" 2>/dev/null; do
			grep -aq 'TCG2: TPM present' "$R/$1.serial.log" 2>/dev/null && { ready=1; break; }
			grep -aq 'no usable TPM' "$R/$1.serial.log" 2>/dev/null && break
			sleep 1
			n=$((n + 1))
		done
		if [ "$ready" = 1 ]; then
			wait "$q" || true
			"$E" stop "$ST" || true
			break
		fi
		kill "$q" 2>/dev/null || true
		wait "$q" 2>/dev/null || true
		"$E" stop "$ST" || true
		echo "boot $1 attempt $try: firmware did not arm the TPM"
	done
	tr -d '\r' < "$R/$1.serial.log" > "$R/$1.log"
	tr -d '\r' < "$R/$1.session.log" > "$R/$1.session.txt" || true
	rm -f "$R/$1.qcow2"
}
qemu-img create -q -f qcow2 "$R/data.qcow2" 8G
boot capture 900
"$E" resume-tools "$ST"
TPM2TOOLS_TCTI=$("$E" tcti "$ST") tpm2_pcrread sha256:7,8,9,10,11 > "$R/capture.pcrread"
"$E" stop "$ST"
sed -n 's/^[[:space:]]*\(7\|8\|9\|10\|11\)[[:space:]]*:[[:space:]]*0x\([0-9A-Fa-f]*\)$/\2/p' \
    "$R/capture.pcrread" | tr 'A-F' 'a-f' > "$R/capture.pcrs"
test "$(grep -Ec '^[0-9a-f]{64}$' "$R/capture.pcrs")" = 5
grep -Fq 'six_tpm: unseal refused, rc=0x18b' "$R/capture.log"
python3 -I - "$R/capture.pcrs" "$R/pcr.bin" <<'PY'
import pathlib, sys
v = b"".join(bytes.fromhex(x) for x in pathlib.Path(sys.argv[1]).read_text().split())
assert len(v) == 160
pathlib.Path(sys.argv[2]).write_bytes(v)
PY
printf '%s' 'SIX-MEASURED-BOOT-v1' > "$R/secret.bin"
"$E" start-tools "$ST"
TPM2TOOLS_TCTI=$("$E" tcti "$ST") "$SEAL" "$R/pcr.bin" "$R/secret.bin" > "$R/seal.log" 2>&1
"$E" stop "$ST"
if [ -n "${SIX_BUNDLE_ONLY:-}" ]; then echo bundle-ready; exit 0; fi
boot positive "${SIX_SESSION_TIMEOUT:-3600}"
grep -E 'SecureBoot|SIX_TPM_LAUNCH_GATE_OK|SIX_NATIVE_ROOT_OK|unseal|panic|SIX_BOOT_LINUX' "$R/positive.log" || true
grep -E '^SIX_SINTY_' "$R/positive.session.txt" || true
echo harness-done
