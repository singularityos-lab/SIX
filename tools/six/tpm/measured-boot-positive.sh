#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
#
# Prove the SIX measured-boot path against a provisioned diagnostic target.
# The gate rejects absent and mismatched policies before it accepts the exact
# PCR 7-11 policy and reaches the launch root.
#
set -eu

root=$(CDPATH='' cd -- "$(dirname "$0")/../../.." && pwd)
source_run=${1:-}
if [ -z "$source_run" ]; then
	echo "usage: $0 <diagnostic-run-dir> [evidence-dir]" >&2
	exit 2
fi
source_run=$(realpath "$source_run")
evidence=${2:-$source_run/measured-boot-positive}
target_mode=${SIX_TPM_TARGET_MODE:-launch-root}
target=$source_run/$target_mode/target.qcow2
code=$source_run/OVMF_CODE_4M.secboot.fd
vars_template=$source_run/OVMF_VARS_4M.secboot.template.fd
swtpm_env=$root/tools/six/tpm/swtpm-env.sh
seal_blob=$root/tools/six/tpm/seal-blob.sh
minimum_kb=$((20 * 1024 * 1024))
success_marker=${SIX_TPM_SUCCESS_MARKER:-SIX_NATIVE_ROOT_OK generation=2 authority=handles identity=preserved power=capability personality=six_sysent}
positive_pcr_mode=${SIX_TPM_POSITIVE_PCR_MODE:-observe}
allow_tcg=${SIX_ALLOW_TCG:-0}
second_serial=${SIX_TPM_SECOND_SERIAL:-0}
case "$second_serial" in
0) ;;
1) test "$target_mode" = launch-root ;;
*) echo "SIX_TPM_SECOND_SERIAL must be 0 or 1" >&2; exit 2 ;;
esac
compat_exit=0
case "$target_mode" in
compat-launch|linux-launch|linux32-launch)
	compat_exit=1
	personality=3
	[ "$target_mode" != compat-launch ] || personality=2
	expected_marker="SIX_S3_COMPAT_LAUNCH_OK personality=$personality ticket=consumed principal=preserved domain=preserved credentials=locked"
	test "$success_marker" = "$expected_marker" || {
		echo "compatibility mode requires its exact launch marker" >&2
		exit 2
	}
	;;
launch-root|positive|atom|sxi-launch|sxi-update)
	;;
*)
	echo "invalid measured-boot target mode" >&2
	exit 2
	;;
esac

case "$allow_tcg" in
0|1) ;;
*)
	echo "SIX_ALLOW_TCG must be 0 or 1" >&2
	exit 2
	;;
esac
case "$positive_pcr_mode" in
observe|unseal-proof) ;;
*)
	echo "SIX_TPM_POSITIVE_PCR_MODE must be observe or unseal-proof" >&2
	exit 2
	;;
esac

for command_name in awk cmp cp df dirname grep mkdir prlimit python3 qemu-img \
    qemu-system-x86_64 realpath sed sha256sum sort timeout \
    tpm2_pcrread tpm2_readpublic tr; do
	command -v "$command_name" >/dev/null 2>&1 || {
		echo "missing command: $command_name" >&2
		exit 1
	}
done
for artifact in "$target" "$code" "$vars_template" "$swtpm_env" \
    "$seal_blob"; do
	test -f "$artifact" || {
		echo "missing measured-boot input: $artifact" >&2
		exit 1
	}
done
if [ -r /dev/kvm ] && [ -w /dev/kvm ]; then
	acceleration_args='-accel kvm -cpu host'
	acceleration=kvm
elif [ "$allow_tcg" -eq 1 ]; then
	acceleration_args='-accel tcg -cpu max'
	acceleration=tcg
else
	echo "the SIX measured-boot gate requires KVM" >&2
	exit 1
fi
if [ -e "$evidence" ]; then
	echo "measured-boot evidence already exists: $evidence" >&2
	exit 1
fi
available_kb=$(df -Pk "$(dirname "$evidence")" | awk 'NR == 2 { print $4 }')
if [ "$available_kb" -lt "$minimum_kb" ]; then
	echo "the SIX measured-boot gate requires 20 GiB free" >&2
	exit 1
fi

mkdir "$evidence"
state=$evidence/tpm
cleanup()
{
	"$swtpm_env" stop "$state" 2>/dev/null || true
}
trap cleanup EXIT INT TERM

run_boot()
{
	name=$1
	log=$evidence/$name.log
	status=$evidence/$name.status
	vars=$evidence/$name.vars.fd
	disk=$evidence/$name.qcow2
	cp "$vars_template" "$vars"
	qemu-img create -q -f qcow2 -F qcow2 -b "$target" "$disk"
	"$swtpm_env" start "$state"
	tpm_args=$("$swtpm_env" args "$state")
	set --
	boot_timeout=120
	if [ "$second_serial" = 1 ]; then
		set -- -serial "file:$evidence/$name.developer.log" \
		    -net none -device e1000e
		boot_timeout=240
	fi
	ulimit -c 0
	set +e
	# shellcheck disable=SC2086
	timeout --signal=TERM --kill-after=10 "$boot_timeout" \
	    prlimit --fsize=2684354560 \
	    qemu-system-x86_64 $acceleration_args \
	    -machine q35,smm=on \
	    -global driver=cfi.pflash01,property=secure,value=on \
	    -m 2048 -smp 2 \
	    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$code" \
	    -drive "if=pflash,format=raw,unit=1,file=$vars" \
	    -drive "if=virtio,format=qcow2,file=$disk" \
	    $tpm_args -display none -serial stdio "$@" -monitor none -no-reboot \
	    > "$log" 2>&1
	boot_status=$?
	set -e
	printf '%s\n' "$boot_status" > "$status"
	"$swtpm_env" stop "$state"
	tr -d '\r' < "$log" > "$evidence/$name.normalized.log"
}

capture_pcrs()
{
	log=$1
	hex_file=$2
	bin_file=$3
	: > "$hex_file"
	for pcr in 7 8 9 10 11; do
		value=$(sed -n \
		    "s/.*SIX_TPM_PCR_DBG phase=post-extend pcr=$pcr val=\([0-9a-f]*\).*/\1/p" \
		    "$log" | sort -u)
		if [ "${#value}" -ne 64 ]; then
			: > "$hex_file"
			break
		fi
		printf '%s\n' "$value" >> "$hex_file"
	done
	if [ "$(wc -l < "$hex_file")" -ne 5 ]; then
		pcr_read=$hex_file.read
		"$swtpm_env" resume-tools "$state"
		TPM2TOOLS_TCTI=$("$swtpm_env" tcti "$state") \
		    tpm2_pcrread sha256:7,8,9,10,11 > "$pcr_read"
		sed -n \
		    's/^[[:space:]]*\(7\|8\|9\|10\|11\)[[:space:]]*:[[:space:]]*0x\([0-9A-Fa-f]*\)$/\2/p' \
		    "$pcr_read" | tr 'A-F' 'a-f' > "$hex_file"
	fi
	"$swtpm_env" stop "$state"
	if [ "$(wc -l < "$hex_file")" -ne 5 ] ||
	    grep -Ev '^[0-9a-f]{64}$' "$hex_file" >/dev/null; then
		echo "missing or ambiguous PCR values after $log" >&2
		exit 1
	fi
	python3 - "$hex_file" "$bin_file" <<'PY'
import pathlib
import sys

values = pathlib.Path(sys.argv[1]).read_text().splitlines()
payload = b"".join(bytes.fromhex(value) for value in values)
if len(payload) != 160:
    raise SystemExit("invalid SIX PCR payload length")
pathlib.Path(sys.argv[2]).write_bytes(payload)
PY
}

run_boot capture
capture_log=$evidence/capture.normalized.log
capture_pcrs "$capture_log" "$evidence/capture.pcrs" \
    "$evidence/pcr-values.bin"
test "$(grep -Fc 'six_tpm: unseal refused, rc=0x18b' "$capture_log")" = 1
if grep -Eq 'SIX_TPM_LAUNCH_GATE_OK|SIX_NATIVE_ROOT_OK' "$capture_log" ||
    grep -Fq "$success_marker" "$capture_log"; then
	echo "the unprovisioned capture boot reached the launch root" >&2
	exit 1
fi

python3 - "$evidence/pcr-values.bin" "$evidence/mismatch-pcr-values.bin" <<'PY'
import pathlib
import sys

payload = bytearray(pathlib.Path(sys.argv[1]).read_bytes())
if len(payload) != 160:
    raise SystemExit("invalid SIX PCR payload length")
payload[64] ^= 1
pathlib.Path(sys.argv[2]).write_bytes(payload)
PY

"$swtpm_env" start-tools "$state"
TPM2TOOLS_TCTI=$("$swtpm_env" tcti "$state")
export TPM2TOOLS_TCTI
printf '%s' 'SIX-MEASURED-BOOT-v1' > "$evidence/secret.bin"
"$seal_blob" "$evidence/mismatch-pcr-values.bin" "$evidence/secret.bin" \
    > "$evidence/mismatch-seal.log" 2>&1
tpm2_readpublic -c 0x81010001 > "$evidence/mismatch-sealed-object.txt"
"$swtpm_env" stop "$state"

run_boot mismatch
mismatch_log=$evidence/mismatch.normalized.log
test "$(sed -n '1p' "$evidence/mismatch.status")" = 0
capture_pcrs "$mismatch_log" "$evidence/mismatch.pcrs" \
    "$evidence/mismatch-observed-pcr-values.bin"
cmp "$evidence/capture.pcrs" "$evidence/mismatch.pcrs"
test "$(grep -Fc 'six_tpm: unseal refused, rc=0x99d' "$mismatch_log")" = 1
if grep -Eq 'SIX_TPM_LAUNCH_GATE_OK|SIX_NATIVE_ROOT_OK' "$mismatch_log" ||
    grep -Fq "$success_marker" "$mismatch_log"; then
	echo "the mismatched PCR policy reached the launch root" >&2
	exit 1
fi

"$swtpm_env" start-tools "$state"
"$seal_blob" "$evidence/pcr-values.bin" "$evidence/secret.bin" \
    > "$evidence/seal.log" 2>&1
tpm2_readpublic -c 0x81010001 > "$evidence/sealed-object.txt"
"$swtpm_env" stop "$state"

run_boot positive
positive_log=$evidence/positive.normalized.log
test "$(sed -n '1p' "$evidence/positive.status")" = 0
if [ "$positive_pcr_mode" = unseal-proof ]; then
	positive_pcr_observation=unseal-proof
else
	capture_pcrs "$positive_log" "$evidence/positive.pcrs" \
	    "$evidence/positive-pcr-values.bin"
	if cmp -s "$evidence/capture.pcrs" "$evidence/positive.pcrs"; then
		positive_pcr_observation=pre-cap
	else
		test "$(sed -n '1p' "$evidence/capture.pcrs")" = \
		    "$(sed -n '1p' "$evidence/positive.pcrs")"
		for line in 2 3 4 5; do
			test "$(sed -n "${line}p" "$evidence/capture.pcrs")" != \
			    "$(sed -n "${line}p" "$evidence/positive.pcrs")"
		done
		positive_pcr_observation=post-cap
	fi
fi
test "$(grep -Fc 'SIX_TPM_LAUNCH_GATE_OK policy=7,8,9,10,11 cap=8-12' \
    "$positive_log")" = 1
test "$(grep -Fc "$success_marker" "$positive_log")" = 1
if [ "$compat_exit" = 1 ]; then
	test "$(grep -Fxc 'init died (signal 0, exit 0)' "$positive_log")" = 1
	test "$(grep -Fxc 'panic: Going nowhere without my init!' "$positive_log")" = 1
	test "$(grep -Fc 'panic:' "$positive_log")" = 1
elif grep -Fq 'panic:' "$positive_log"; then
	echo "the positive measured-boot log contains a panic" >&2
	exit 1
fi
if grep -Eiq 'unseal refused|Fatal trap|unmount of .* failed|SIX_[A-Z0-9_]*_FAIL' "$positive_log"; then
	echo "the positive measured-boot log contains a failure marker" >&2
	exit 1
fi

{
	printf 'source_run=%s\n' "$source_run"
	printf 'target_mode=%s\n' "$target_mode"
	printf 'acceleration=%s\n' "$acceleration"
	printf 'target_sha256=%s\n' "$(sha256sum "$target" | awk '{ print $1 }')"
	printf 'capture_pcrs_sha256=%s\n' \
	    "$(sha256sum "$evidence/capture.pcrs" | awk '{ print $1 }')"
	printf 'mismatch_log_sha256=%s\n' \
	    "$(sha256sum "$mismatch_log" | awk '{ print $1 }')"
	printf 'positive_log_sha256=%s\n' \
	    "$(sha256sum "$positive_log" | awk '{ print $1 }')"
	printf '%s\n' 'pcr_policy=sha256:7,8,9,10,11'
	printf '%s\n' 'negative_policy=pcr9-bit0-flipped'
	printf '%s\n' 'kernel_tpm_gate=unseal_then_cap_8_12'
	printf 'positive_pcr_observation=%s\n' "$positive_pcr_observation"
	printf '%s\n' 'sealed_handle=0x81010001'
	printf 'success_marker=%s\n' "$success_marker"
	printf 'compatibility_exit_fixture=%s\n' "$compat_exit"
} > "$evidence/evidence.manifest"
available_kb=$(df -Pk "$evidence" | awk 'NR == 2 { print $4 }')
if [ "$available_kb" -lt "$minimum_kb" ]; then
	echo "the SIX measured-boot gate crossed the 20 GiB floor" >&2
	exit 1
fi

trap - EXIT INT TERM
cleanup
printf '%s\n' \
    'SIX_MEASURED_BOOT_GATE_OK absent=denied mismatch=denied positive=unseal'
