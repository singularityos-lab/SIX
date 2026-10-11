#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

if [ "$#" != 3 ]; then
	echo "usage: $0 <committed-root-run> <older-root-run> <new-evidence-dir>" >&2
	exit 2
fi
root=$(CDPATH='' cd -- "$(dirname "$0")/../.." && pwd)
current=$(realpath "$1")
older=$(realpath "$2")
evidence=$3
case "$evidence" in
/*) ;;
*) echo "evidence directory must be absolute" >&2; exit 2 ;;
esac
test ! -e "$evidence"
test -z "$(git -C "$root" status --porcelain --untracked-files=normal)"
commit=$(git -C "$root" rev-parse HEAD)
tree=$(git -C "$root" rev-parse 'HEAD^{tree}')
available=$(df -Pk "$(dirname "$evidence")" | awk 'NR == 2 { print $4 }')
test "$available" -ge $((20 * 1024 * 1024))
test -r /dev/kvm && test -w /dev/kvm
for command in qemu-system-x86_64 qemu-img timeout prlimit python3 sha256sum; do
	command -v "$command" >/dev/null
done

value()
{
	file=$1
	key=$2
	count=$(awk -F= -v key="$key" '$1 == key { n++ } END { print n+0 }' "$file")
	test "$count" = 1
	sed -n "s/^$key=//p" "$file"
}

for run in "$current" "$older"; do
	manifest=$run/evidence.manifest
	for file in "$manifest" "$run/positive.normalized.log" \
	    "$run/tampered.normalized.log" "$run/positive/target.qcow2" \
	    "$run/OVMF_CODE_4M.secboot.fd" \
	    "$run/measured-boot-positive/positive.vars.fd"; do
		test -f "$file" && test ! -L "$file"
	done
	test "$(value "$manifest" source_commit)" = "$commit"
	test "$(value "$manifest" source_tree)" = "$tree"
	test "$(value "$manifest" positive_root)" = verified
	test "$(value "$manifest" tampered_root)" = rejected
	test "$(value "$manifest" positive_log_sha256)" = \
	    "$(sha256sum "$run/positive.normalized.log" | awk '{ print $1 }')"
	test "$(value "$manifest" tampered_log_sha256)" = \
	    "$(sha256sum "$run/tampered.normalized.log" | awk '{ print $1 }')"
	test "$(value "$manifest" positive_target_sha256)" = \
	    "$(sha256sum "$run/positive/target.qcow2" | awk '{ print $1 }')"
	test "$(value "$manifest" secure_firmware_sha256)" = \
	    "$(sha256sum "$run/OVMF_CODE_4M.secboot.fd" | awk '{ print $1 }')"
	test "$(value "$manifest" positive_vars_sha256)" = \
	    "$(sha256sum "$run/measured-boot-positive/positive.vars.fd" | awk '{ print $1 }')"
done
test "$(value "$current/evidence.manifest" root_gate_mode)" = antirollback
test "$(value "$older/evidence.manifest" root_gate_mode)" = native-root
test "$(value "$current/evidence.manifest" secure_firmware_sha256)" = \
    "$(value "$older/evidence.manifest" secure_firmware_sha256)"
sequence=$(value "$current/evidence.manifest" release_sequence)
old_sequence=$(value "$older/evidence.manifest" release_sequence)
python3 - "$sequence" "$old_sequence" <<'PY'
import sys
current, older = map(int, sys.argv[1:])
if not 0 < older < current < 1 << 64:
    raise SystemExit("rollback input sequences are not ordered uint64 values")
PY
grep -F "six: anti-rollback floor unset; allowing release sequence $sequence (first boot)" \
    "$current/positive.normalized.log" >/dev/null
success='SIX_NATIVE_ROOT_OK generation=1 authority=handles identity=preserved power=capability personality=six_sysent'
test "$(grep -Fc "$success" "$current/positive.normalized.log")" = 1

mkdir -m 700 "$evidence"
state=$evidence/tpm
mkdir -m 700 "$state"
cp -Rp "$current/measured-boot-positive/tpm/state" "$state/state"
vars=$evidence/persistent.vars.fd
cp "$current/measured-boot-positive/positive.vars.fd" "$vars"
initial_vars=$(sha256sum "$vars" | awk '{ print $1 }')
code=$current/OVMF_CODE_4M.secboot.fd
swtpm=$root/tools/six/tpm/swtpm-env.sh
cleanup()
{
	"$swtpm" stop "$state" 2>/dev/null || true
}
trap cleanup EXIT HUP INT TERM

boot()
{
	name=$1
	base=$2
	disk=$evidence/$name.qcow2
	qemu-img create -q -f qcow2 -F qcow2 -b "$base" "$disk"
	"$swtpm" start "$state"
	tpm_args=$("$swtpm" args "$state")
	set +e
	# shellcheck disable=SC2086
	timeout --signal=TERM --kill-after=10 120 \
	    prlimit --fsize=2684354560 \
	    qemu-system-x86_64 -accel kvm -cpu host -machine q35,smm=on \
	    -global driver=cfi.pflash01,property=secure,value=on \
	    -m 2048 -smp 2 \
	    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$code" \
	    -drive "if=pflash,format=raw,unit=1,file=$vars" \
	    -drive "if=virtio,format=qcow2,file=$disk" $tpm_args \
	    -net none -device e1000e -display none -serial stdio -monitor none -no-reboot \
	    > "$evidence/$name.log" 2>&1
	status=$?
	set -e
	printf '%s\n' "$status" > "$evidence/$name.status"
	"$swtpm" stop "$state"
	tr -d '\r' < "$evidence/$name.log" > "$evidence/$name.normalized.log"
}

boot reboot "$current/positive/target.qcow2"
test "$(sed -n '1p' "$evidence/reboot.status")" = 0
grep -F "six: anti-rollback ok, release sequence $sequence >= floor $sequence" \
    "$evidence/reboot.normalized.log" >/dev/null
test "$(grep -Fc "$success" "$evidence/reboot.normalized.log")" = 1
grep -F 'All buffers synced.' "$evidence/reboot.normalized.log" >/dev/null
if grep -Eiq 'panic:|Fatal trap|unseal refused|unmount of .* failed' \
    "$evidence/reboot.normalized.log"; then
	echo "current release failed with the persisted floor" >&2
	exit 1
fi
after_reboot=$(sha256sum "$vars" | awk '{ print $1 }')
boot older "$older/positive/target.qcow2"
grep -F "release sequence $old_sequence is below the anti-rollback floor $sequence; refusing to boot a signed-but-old release" \
    "$evidence/older.normalized.log" >/dev/null
if grep -Eq 'SIX_NATIVE_ROOT_OK|SIX_TPM_LAUNCH_GATE_OK' \
    "$evidence/older.normalized.log"; then
	echo "signed old release reached the launch root" >&2
	exit 1
fi
test "$(git -C "$root" rev-parse HEAD)" = "$commit"
test -z "$(git -C "$root" status --porcelain --untracked-files=normal)"
available=$(df -Pk "$evidence" | awk 'NR == 2 { print $4 }')
test "$available" -ge $((20 * 1024 * 1024))
{
	printf 'source_commit=%s\nsource_tree=%s\n' "$commit" "$tree"
	printf 'release_sequence=%s\nolder_sequence=%s\n' "$sequence" "$old_sequence"
	printf 'committed_root_evidence_sha256=%s\n' \
	    "$(sha256sum "$current/evidence.manifest" | awk '{ print $1 }')"
	printf 'older_root_evidence_sha256=%s\n' \
	    "$(sha256sum "$older/evidence.manifest" | awk '{ print $1 }')"
	printf 'initial_vars_sha256=%s\nreboot_vars_sha256=%s\n' "$initial_vars" "$after_reboot"
	printf 'final_vars_sha256=%s\n' "$(sha256sum "$vars" | awk '{ print $1 }')"
	printf 'reboot_log_sha256=%s\n' "$(sha256sum "$evidence/reboot.normalized.log" | awk '{ print $1 }')"
	printf 'older_log_sha256=%s\n' "$(sha256sum "$evidence/older.normalized.log" | awk '{ print $1 }')"
	printf '%s\n' 'persisted_floor=passed' 'same_vars=passed' 'signed_older=rejected'
} > "$evidence/evidence.manifest"
printf 'SIX_ANTIROLLBACK_RUNTIME_OK sequence=%s older=%s persisted=1 signed-old=denied\n' \
    "$sequence" "$old_sequence"
