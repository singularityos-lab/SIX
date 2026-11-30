#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
#
# Boot the arm64 launch root under Secure Boot and a measured TPM policy.
# The capture boot finds no sealed object, the mismatched policy is refused,
# and only the exact PCR 7-11 policy reaches the native root.
#
set -eu

root=$(CDPATH='' cd -- "$(dirname "$0")/../.." && pwd)
mode=${1:-}
run_id=${2:-}
case "$mode" in
launch-root|developer) ;;
*)
	echo "usage: $0 launch-root|developer run-id" >&2
	exit 2
	;;
esac
case "$run_id" in
''|*/*|*[!A-Za-z0-9._-]*)
	echo "invalid run ID: $run_id" >&2
	exit 2
	;;
esac

obj_root=$root/../six-obj
kernel_run=${SIX_ARM64_KERNEL_RUN:-repro1}
world_run=${SIX_ARM64_WORLD_RUN:-repro1}
native_run=${SIX_ARM64_NATIVE_RUN:-repro1}
kernconf=${SIX_KERNCONF:-SIX-DEV}
signing_key=${SIX_SIGNING_KEY:-}
trust_anchor=${SIX_LOADER_TRUST_ANCHOR:-}
efi_signing_key=${SIX_EFI_SIGNING_KEY:-}
efi_signing_cert=${SIX_EFI_SIGNING_CERT:-}
firmware_code=${SIX_AAVMF_CODE:-/usr/share/AAVMF/AAVMF_CODE.secboot.fd}
firmware_vars=${SIX_AAVMF_VARS:-/usr/share/AAVMF/AAVMF_VARS.snakeoil.fd}
boot_timeout=${SIX_ARM64_BOOT_TIMEOUT:-2400}

kernel_dir=$obj_root/arm64/$kernel_run
kernel_stage=$kernel_dir/stage/boot/$kernconf
world_dir=$obj_root/world/arm64/$world_run
world_stage=$world_dir/stage
native_dir=$obj_root/native-abi/arm64/$native_run
legacy_bin=$world_dir$root/arm64.aarch64/tmp/legacy
native_root_dir=$root/tools/six/native-root
swtpm_env=$root/tools/six/tpm/swtpm-env.sh
seal_blob=$root/tools/six/tpm/seal-blob.sh
run_dir=$obj_root/images/arm64/$run_id

for input in "$signing_key" "$trust_anchor" "$efi_signing_key" \
    "$efi_signing_cert" "$firmware_code" "$firmware_vars" \
    "$kernel_stage/kernel" "$kernel_dir/six-kernel-build.manifest" \
    "$world_stage/boot/loader.efi" "$world_dir/six-world-build.manifest" \
    "$native_dir/build.manifest" "$native_dir/native-root" \
    "$legacy_bin/bin/makefs" "$legacy_bin/usr/bin/mkimg"; do
	if [ ! -f "$input" ]; then
		echo "missing arm64 native root input: $input" >&2
		exit 1
	fi
done
for command_name in mcopy mkfs.vfat mmd python3 qemu-img \
    qemu-system-aarch64 sha256sum swtpm tpm2_pcrread; do
	if ! command -v "$command_name" >/dev/null 2>&1; then
		echo "missing arm64 native root tool: $command_name" >&2
		exit 1
	fi
done

source_commit=$(git -C "$root" rev-parse HEAD)
if [ -n "$(git -C "$root" status --porcelain --untracked-files=normal)" ]; then
	echo "the arm64 native root gate requires a clean source tree" >&2
	exit 1
fi
for manifest in "$kernel_dir/six-kernel-build.manifest" \
    "$world_dir/six-world-build.manifest" "$native_dir/build.manifest"; do
	grep -Fx "source_commit=$source_commit" "$manifest" >/dev/null || {
		echo "$manifest was not built from $source_commit" >&2
		exit 1
	}
	grep -Fx 'machine=arm64' "$manifest" >/dev/null || {
		echo "$manifest is not an arm64 build" >&2
		exit 1
	}
done
grep -Fx "kernconf=$kernconf" "$kernel_dir/six-kernel-build.manifest" \
    >/dev/null
case "$kernconf:$mode" in
SIX-DEV:*|SIX:launch-root) ;;
*)
	echo "kernel $kernconf cannot run the $mode gate" >&2
	exit 2
	;;
esac

if [ -e "$run_dir" ]; then
	echo "arm64 native root run already exists: $run_dir" >&2
	exit 1
fi
mkdir -p "$run_dir"
tpm_state=$run_dir/tpm
SIX_SWTPM_RUNTIME_ROOT=${SIX_SWTPM_RUNTIME_ROOT:-$run_dir/swtpm}
export SIX_SWTPM_RUNTIME_ROOT
mkdir -p "$SIX_SWTPM_RUNTIME_ROOT"
tpm_socket=$SIX_SWTPM_RUNTIME_ROOT/six-swtpm/$(printf '%s' "$tpm_state" |
    sha256sum | cut -c1-16)/control.sock
cleanup()
{
	"$swtpm_env" stop "$tpm_state" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

boot=$run_dir/boot
cp -Rp "$world_stage/boot" "$boot"
chmod -R u+w "$boot"
rm -rf "$boot/SIX" "$boot/kernel"
cp -Rp "$kernel_stage" "$boot/SIX"
"$root/tools/six/sign-efi-loader.sh" "$world_stage/boot/loader.efi" \
    "$efi_signing_key" "$efi_signing_cert" "$run_dir/signed-efi"
cp "$run_dir/signed-efi/loader.efi" "$boot/loader.efi"
cp "$native_root_dir/loader.conf" "$boot/loader.conf"
grep -v '^linux_load=' "$native_root_dir/loader.conf.local" > \
    "$boot/loader.conf.local"
if [ "$mode" = developer ]; then
	sed -i 's/^vfs.six.development_root_rw="1"$/vfs.six.development_root_rw="0"/' \
	    "$boot/loader.conf.local"
	grep -Fxq 'vfs.six.development_root_rw="0"' "$boot/loader.conf.local"
fi
cp "$native_root_dir/loader.ve.strict" "$boot/loader.ve.strict"
rm -f "$boot/manifest" "$boot/manifest.sig" "$boot/manifest.certs" \
    "$boot/six.manifest" "$boot/six.manifest.sig" "$boot/six.manifest.certs"

if [ "$mode" = developer ]; then
	cp "$native_dir/native-developer-spawn" "$run_dir/native-root"
	cp "$native_dir/developer-target" "$run_dir/developer-target"
	"$root/tools/six/sign-launch-manifest.sh" "$run_dir/native-root" \
	    /usr/local/libexec/six-native-root "$signing_key" \
	    "$trust_anchor" "$run_dir/signed-launch" developer-launch \
	    "$run_dir/developer-target" /usr/local/libexec/six-developer-target
else
	cp "$native_dir/native-root" "$run_dir/native-root"
	"$root/tools/six/sign-launch-manifest.sh" "$run_dir/native-root" \
	    /usr/local/libexec/six-native-root "$signing_key" \
	    "$trust_anchor" "$run_dir/signed-launch" launch-root
fi
"$root/tools/six/sign-boot-manifest.sh" "$boot" "$signing_key" \
    "$trust_anchor" "$run_dir/signed-boot"
cp "$run_dir/signed-boot/manifest" "$run_dir/signed-boot/manifest.sig" \
    "$run_dir/signed-boot/manifest.certs" "$boot/"
cp "$run_dir/signed-launch/six.manifest" \
    "$run_dir/signed-launch/six.manifest.sig" \
    "$run_dir/signed-launch/six.manifest.certs" "$boot/"

tree=$run_dir/tree
mkdir -p "$tree/usr/local/libexec" "$tree/dev" "$tree/tmp" \
    "$tree/.attribute/system"
cp -Rp "$boot" "$tree/boot"
cp "$run_dir/native-root" "$tree/usr/local/libexec/six-native-root"
chmod 0555 "$tree/usr/local/libexec/six-native-root"
if [ "$mode" = developer ]; then
	cp "$run_dir/developer-target" \
	    "$tree/usr/local/libexec/six-developer-target"
	chmod 0555 "$tree/usr/local/libexec/six-developer-target"
fi
python3 -I - "$tree/.attribute/system/six" <<'PY'
import pathlib
import struct
import sys

pathlib.Path(sys.argv[1]).write_bytes(struct.pack("<III", 0x00b5d5ec, 1, 64))
PY
chmod 0600 "$tree/.attribute/system/six"
chown -R 0:0 "$tree"
"$legacy_bin/bin/makefs" -t ffs -B le -o version=2 -s 512m \
    "$run_dir/root.ufs" "$tree" >/dev/null
truncate -s 64M "$run_dir/esp.img"
mkfs.vfat -F 32 "$run_dir/esp.img" >/dev/null
mmd -i "$run_dir/esp.img" ::/EFI ::/EFI/BOOT
mcopy -i "$run_dir/esp.img" "$boot/loader.efi" ::/EFI/BOOT/BOOTAA64.EFI
"$legacy_bin/usr/bin/mkimg" -s gpt -f raw \
    -p efi/six-efi:="$run_dir/esp.img" \
    -p freebsd-ufs/six-root:="$run_dir/root.ufs" -o "$run_dir/disk.img"
rm -rf "$tree" "$run_dir/root.ufs" "$run_dir/esp.img"

run_boot()
{
	name=$1
	cp "$firmware_vars" "$run_dir/$name.vars.fd"
	qemu-img create -q -f qcow2 -F raw -b "$run_dir/disk.img" \
	    "$run_dir/$name.qcow2"
	"$swtpm_env" start "$tpm_state"
	set +e
	timeout --signal=TERM --kill-after=10 "$boot_timeout" \
	    qemu-system-aarch64 -M virt -cpu cortex-a57 -smp 2 -m 2048 \
	    -drive "if=pflash,format=raw,readonly=on,file=$firmware_code" \
	    -drive "if=pflash,format=raw,file=$run_dir/$name.vars.fd" \
	    -drive "if=virtio,format=qcow2,file=$run_dir/$name.qcow2" \
	    -chardev "socket,id=chrtpm,path=$tpm_socket" \
	    -tpmdev emulator,id=tpm0,chardev=chrtpm \
	    -device tpm-tis-device,tpmdev=tpm0 \
	    -display none -monitor none -no-reboot \
	    -serial "file:$run_dir/$name.serial.log"
	printf '%s\n' "$?" > "$run_dir/$name.status"
	set -e
	"$swtpm_env" stop "$tpm_state"
	tr -d '\r' < "$run_dir/$name.serial.log" > "$run_dir/$name.log"
	rm -f "$run_dir/$name.qcow2" "$run_dir/$name.vars.fd"
}

run_boot capture
capture_log=$run_dir/capture.log
for pcr in 7 8 9 10 11; do
	sed -n "s/.*SIX_TPM_PCR_DBG phase=post-extend pcr=$pcr val=\([0-9a-f]*\).*/\1/p" \
	    "$capture_log" | sort -u
done > "$run_dir/capture.pcrs"
if [ "$(grep -Ec '^[0-9a-f]{64}$' "$run_dir/capture.pcrs")" != 5 ] ||
    [ "$(wc -l < "$run_dir/capture.pcrs")" != 5 ]; then
	"$swtpm_env" resume-tools "$tpm_state"
	TPM2TOOLS_TCTI=$("$swtpm_env" tcti "$tpm_state") \
	    tpm2_pcrread sha256:7,8,9,10,11 > "$run_dir/capture.pcrread"
	"$swtpm_env" stop "$tpm_state"
	sed -n \
	    's/^[[:space:]]*\(7\|8\|9\|10\|11\)[[:space:]]*:[[:space:]]*0x\([0-9A-Fa-f]*\)$/\2/p' \
	    "$run_dir/capture.pcrread" | tr 'A-F' 'a-f' > "$run_dir/capture.pcrs"
fi
test "$(grep -Ec '^[0-9a-f]{64}$' "$run_dir/capture.pcrs")" = 5
test "$(wc -l < "$run_dir/capture.pcrs")" = 5
grep -F '   SecureBoot: 1, SetupMode: 0' "$capture_log" >/dev/null
test "$(grep -Fc 'six_tpm: unseal refused, rc=0x18b' "$capture_log")" = 1
if grep -Eq 'SIX_TPM_LAUNCH_GATE_OK|SIX_NATIVE_ROOT_OK' "$capture_log"; then
	echo "the unprovisioned arm64 capture boot reached the launch root" >&2
	exit 1
fi

python3 -I - "$run_dir/capture.pcrs" "$run_dir/pcr-values.bin" \
    "$run_dir/mismatch-pcr-values.bin" <<'PY'
import pathlib
import sys

values = pathlib.Path(sys.argv[1]).read_text().split()
payload = b"".join(bytes.fromhex(value) for value in values)
if len(payload) != 160:
    raise SystemExit("invalid SIX PCR payload length")
pathlib.Path(sys.argv[2]).write_bytes(payload)
mismatch = bytearray(payload)
mismatch[64] ^= 1
pathlib.Path(sys.argv[3]).write_bytes(mismatch)
PY
printf '%s' 'SIX-MEASURED-BOOT-v1' > "$run_dir/secret.bin"

"$swtpm_env" start-tools "$tpm_state"
TPM2TOOLS_TCTI=$("$swtpm_env" tcti "$tpm_state") \
    "$seal_blob" "$run_dir/mismatch-pcr-values.bin" "$run_dir/secret.bin" \
    > "$run_dir/mismatch-seal.log" 2>&1
"$swtpm_env" stop "$tpm_state"
run_boot mismatch
mismatch_log=$run_dir/mismatch.log
test "$(grep -Fc 'six_tpm: unseal refused, rc=0x99d' "$mismatch_log")" = 1
if grep -Eq 'SIX_TPM_LAUNCH_GATE_OK|SIX_NATIVE_ROOT_OK' "$mismatch_log"; then
	echo "the mismatched arm64 PCR policy reached the launch root" >&2
	exit 1
fi

"$swtpm_env" start-tools "$tpm_state"
TPM2TOOLS_TCTI=$("$swtpm_env" tcti "$tpm_state") \
    "$seal_blob" "$run_dir/pcr-values.bin" "$run_dir/secret.bin" \
    > "$run_dir/seal.log" 2>&1
"$swtpm_env" stop "$tpm_state"
run_boot positive
positive_log=$run_dir/positive.log
test "$(sed -n '1p' "$run_dir/positive.status")" = 0
grep -F '   SecureBoot: 1, SetupMode: 0' "$positive_log" >/dev/null
grep -F 'Verified /boot/six.manifest signed by ' "$positive_log" >/dev/null
test "$(grep -Fc 'SIX_TPM_LAUNCH_GATE_OK policy=7,8,9,10,11 cap=8-12' \
    "$positive_log")" = 1
if grep -Eiq 'panic:|Fatal trap|unseal refused|SIX_[A-Z0-9_]*_FAIL' \
    "$positive_log"; then
	echo "the positive arm64 boot log contains a failure marker" >&2
	exit 1
fi
if [ "$mode" = developer ]; then
	generation=1
	s0_markers='SIX_S0_BOOTSTRAP_CONTEXT_OK SIX_S0_WAIT_GUARD_OK SIX_S0_POWEROFF_GUARD_OK SIX_DEVELOPER_SPAWN_OK'
else
	generation=2
	s0_markers='SIX_S0_BOOTSTRAP_CONTEXT_OK SIX_S0_REPLACE_GUARD_OK SIX_S0_POWEROFF_GUARD_OK'
fi
if [ "$kernconf" = SIX ]; then
	if grep -Eq 'SIX_(S[0-8]|MTS|MAC|DEVELOPER|TPM_PCR|TPM_EVLOG)_[A-Z0-9_]*' \
	    "$positive_log"; then
		echo "the production arm64 kernel printed a development marker" >&2
		exit 1
	fi
else
	for marker in $s0_markers SIX_S1_PROCESS_CONTROL_OK \
	    SIX_S1_PROCESS_NEGATIVE_OK SIX_S2_DOMAIN_KERNEL_OK \
	    SIX_S3_COMPAT_TICKET_OK SIX_S3_COMPAT_NEGATIVE_OK \
	    SIX_S4_RESOURCE_OK SIX_S5_IPC_OK SIX_S6_NETWORK_OK \
	    SIX_S7_DEVICE_OK SIX_S7_DMA_OK SIX_S7_ASSIGN_OK SIX_S7_DETACH_OK \
	    SIX_S8_PORTAL_OK SIX_MTS_PAGER_KERNEL_OK \
	    SIX_MTS_PAGER_METADATA_OK SIX_MAC_NEGATIVE_OK; do
		grep -E "(^|[^A-Z0-9_])$marker( |$)" "$positive_log" \
		    >/dev/null || {
			echo "missing arm64 runtime marker: $marker" >&2
			exit 1
		}
	done
fi
test "$(grep -Ec "^SIX_NATIVE_ROOT_OK generation=$generation authority=handles identity=preserved power=capability personality=six_sysent$" \
    "$positive_log")" = 1
grep -Fx 'All buffers synced.' "$positive_log" >/dev/null

{
	printf 'source_commit=%s\n' "$source_commit"
	printf 'mode=%s\n' "$mode"
	printf 'kernconf=%s\n' "$kernconf"
	printf 'kernel_sha256=%s\n' \
	    "$(sha256sum "$boot/SIX/kernel" | awk '{ print $1 }')"
	printf 'loader_sha256=%s\n' \
	    "$(sha256sum "$boot/loader.efi" | awk '{ print $1 }')"
	printf 'native_root_sha256=%s\n' \
	    "$(sha256sum "$run_dir/native-root" | awk '{ print $1 }')"
	printf 'launch_manifest_sha256=%s\n' \
	    "$(sha256sum "$boot/six.manifest" | awk '{ print $1 }')"
	printf 'firmware_code_sha256=%s\n' \
	    "$(sha256sum "$firmware_code" | awk '{ print $1 }')"
	printf 'capture_pcrs_sha256=%s\n' \
	    "$(sha256sum "$run_dir/capture.pcrs" | awk '{ print $1 }')"
	printf 'positive_log_sha256=%s\n' \
	    "$(sha256sum "$positive_log" | awk '{ print $1 }')"
	printf '%s\n' 'pcr_policy=sha256:7,8,9,10,11'
	printf '%s\n' 'negative_policy=pcr9-bit0-flipped'
} > "$run_dir/evidence.manifest"
rm -f "$run_dir/disk.img" "$run_dir/secret.bin"
trap - EXIT INT TERM
cleanup
printf 'SIX_ARM64_NATIVE_ROOT_GATE_OK mode=%s secureboot=1 absent=denied mismatch=denied positive=unseal kernel=%s\n' \
    "$mode" "$kernconf"
