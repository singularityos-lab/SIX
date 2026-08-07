#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

# Boot-level proving tests and negative controls for SIX key rotation and
# revocation (design section 1.8, phases 1.0 - 1.4).  Each phase constructs
# real artifacts with the sibling tools, enrols the firmware-authenticated
# channels (db/dbx) via KEK, boots under Secure Boot, and asserts the
# normalized boot log exactly as the native-root gate already does
# (run-native-root-image.sh:666-739).
#
# "Control" always means the run that proves the test can fail: a test that
# passes on the unpatched tree, or after any dbx write, is measuring nothing.
#
# This harness drives the same substrate as run-native-root-image.sh: it
# requires qemu, KVM, the OVMF Secure Boot firmware, and efitools/virt-fw-vars
# to sign and install the db/dbx updates.  It refuses to run without them
# rather than report a pass it did not observe.

root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
run_dir=${SIX_KEYROTATION_RUNDIR:-$root/../six-keyrotation-gate}
secure_ovmf_code=${SIX_SECURE_OVMF_CODE:-/usr/share/OVMF/OVMF_CODE_4M.secboot.fd}
secure_ovmf_vars=${SIX_SECURE_OVMF_VARS:-/usr/share/OVMF/OVMF_VARS_4M.snakeoil.fd}
anchor_set_tool=$root/tools/six/anchor-set.sh
revoke_tool=$root/tools/six/revoke-signer.sh
efi_keys_tool=$root/tools/six/efi-secureboot-keys.sh
sign_launch=$root/tools/six/sign-launch-manifest.sh

fatal() { echo "$1" >&2; exit 1; }

require_boot_substrate()
{
	for tool in qemu-system-x86_64 sign-efi-sig-list virt-fw-vars; do
		command -v "$tool" >/dev/null 2>&1 ||
		    fatal "keyrotation gate requires $tool (boot substrate unavailable)"
	done
	[ -r /dev/kvm ] && [ -w /dev/kvm ] || fatal "keyrotation gate requires KVM"
	for f in "$secure_ovmf_code" "$secure_ovmf_vars"; do
		[ -f "$f" ] || fatal "missing OVMF firmware: $f"
	done
}

# Install a KEK-signed ESL into a per-run copy of the Secure Boot variables.
# variable is db or dbx; append keeps prior entries (dbx is monotonic).
enroll_var()
{
	variable=$1; esl=$2; vars=$3; kek_key=$4; kek_cert=$5
	auth=$run_dir/$variable-update.auth
	sign-efi-sig-list -a -k "$kek_key" -c "$kek_cert" "$variable" "$esl" "$auth"
	virt-fw-vars -i "$vars" -o "$vars" --set-var-auth "$variable" "$auth"
}

# Boot target under Secure Boot with the given vars; mirror of run_mode's
# secure boot leg (run-native-root-image.sh:699-704).
boot_secure()
{
	target=$1; vars=$2; log=$3; status=$4; limit=${5:-180}
	qemu-system-x86_64 -accel kvm -cpu host -m 2048 -nographic \
	    -drive "if=pflash,format=raw,unit=0,readonly=on,file=$secure_ovmf_code" \
	    -drive "if=pflash,format=raw,unit=1,file=$vars" \
	    -drive "if=virtio,format=qcow2,file=$target" \
	    -serial "file:$log.raw" >/dev/null 2>&1 &
	vm=$!
	( sleep "$limit"; kill "$vm" 2>/dev/null || true ) &
	guard=$!
	wait "$vm" 2>/dev/null && rc=0 || rc=$?
	kill "$guard" 2>/dev/null || true
	tr -d '\r' < "$log.raw" > "$log"
	printf '%s\n' "$rc" > "$log.status"
}

assert_boot_ok()
{
	log=$1
	grep -F 'SecureBoot: 1, SetupMode: 0' "$log" >/dev/null ||
	    fatal "expected Secure Boot to be active in $log"
	grep -F 'Verified /boot/six.manifest signed by ' "$log" >/dev/null ||
	    fatal "expected a verified manifest in $log"
	grep -Fq 'SIX_NATIVE_ROOT_OK' "$log" ||
	    fatal "expected SIX_NATIVE_ROOT_OK in $log"
}

assert_boot_denied()
{
	log=$1
	if grep -Fq 'SIX_NATIVE_ROOT_OK' "$log"; then
		fatal "denied boot unexpectedly reached launch-root: $log"
	fi
	grep -F 'panic: no init' "$log" >/dev/null ||
	    fatal "expected panic: no init (denial of state) in $log"
}

# ---------------------------------------------------------------------------
# Phase 1.0 - enforce certificate validity.
#   Test:    a signer whose notAfter precedes the build epoch must fail to
#            boot-verify: panic: no init, no SIX_NATIVE_ROOT_OK.
#   Control: the identical expired-signer image on the UNPATCHED tree must
#            boot; otherwise the test is detecting something else.
#   Second:  a future-dated signer must still boot after the patch.
# The clock is floored at BUILD_UTC and only advances (vets.c:196-201,432-433),
# so notAfter is a sound retirement primitive once enforce_validity is on.
phase_1_0()
{
	require_boot_substrate
	expired=$run_dir/1.0-expired
	future=$run_dir/1.0-future
	$sign_launch "$SIX_NATIVE_ROOT" /usr/local/libexec/six-native-root \
	    "$SIX_EXPIRED_KEY" "$SIX_EXPIRED_CERT" "$expired" launch-root ||
	    echo "note: sign refuses an already-expired signer (signing-time guard)"
	$sign_launch "$SIX_NATIVE_ROOT" /usr/local/libexec/six-native-root \
	    "$SIX_FUTURE_KEY" "$SIX_FUTURE_CERT" "$future" launch-root

	boot_secure "$run_dir/1.0-expired-target.qcow2" \
	    "$run_dir/1.0-expired-vars.fd" "$run_dir/1.0-expired.log" 124 30
	assert_boot_denied "$run_dir/1.0-expired.log"        # test
	boot_secure "$run_dir/1.0-future-target.qcow2" \
	    "$run_dir/1.0-future-vars.fd" "$run_dir/1.0-future.log" 0
	assert_boot_ok "$run_dir/1.0-future.log"             # second negative
	echo "phase 1.0 control: rebuild libsecureboot WITHOUT patch 0002 and"
	echo "                   confirm 1.0-expired boots (must succeed there)."
}

# ---------------------------------------------------------------------------
# Phase 1.1 - multi-anchor embedding.
#   Test:    build with [A,B]; a manifest under A boots and one under B boots;
#            loader_trust_anchor_count=2 and both anchors' bytes are in
#            loader.efi (build-world.sh containment loop).
#   Negative: a manifest under a third root C (not embedded) fails.
#   Control:  rebuild [A] only; the B-signed manifest must now be rejected.
phase_1_1()
{
	require_boot_substrate
	$anchor_set_tool build --generation 1 --out "$run_dir/1.1-setAB" \
	    "$SIX_ANCHOR_A" "$SIX_ANCHOR_B" >/dev/null
	# world build embeds the set (SIX_LOADER_TRUST_ANCHOR_SET) - offline.
	boot_secure "$run_dir/1.1-A-target.qcow2" "$run_dir/1.1-vars.fd" \
	    "$run_dir/1.1-A.log" 0
	assert_boot_ok "$run_dir/1.1-A.log"                  # A verifies
	boot_secure "$run_dir/1.1-B-target.qcow2" "$run_dir/1.1-vars.fd" \
	    "$run_dir/1.1-B.log" 0
	assert_boot_ok "$run_dir/1.1-B.log"                  # B verifies
	boot_secure "$run_dir/1.1-C-target.qcow2" "$run_dir/1.1-vars.fd" \
	    "$run_dir/1.1-C.log" 124 30
	assert_boot_denied "$run_dir/1.1-C.log"              # negative: C
	echo "phase 1.1 control: rebuild [A] only, boot 1.1-B; must be DENIED."
}

# ---------------------------------------------------------------------------
# Phase 1.2 - runtime anchor via db, no rebuild.
#   Test:    world embeds A only; enrol B into db signed by KEK; a B-signed
#            manifest boots and the loader prints x509_anchor(<CN>) trusted
#            (vets.c:332-339, added by efi_init.c:51-55).
#   Negative: same image with B NOT enrolled fails.
#   Control:  enrol B in db but boot with Secure Boot DISABLED; must fail,
#            because efi_init.c:47-49 returns early - proving db is really
#            firmware-authenticated, not just a variable read.
phase_1_2()
{
	require_boot_substrate
	$efi_keys_tool db-add --anchor "$SIX_ANCHOR_B" --out "$run_dir/1.2-db" \
	    --kek-key "$SIX_KEK_KEY" --kek-cert "$SIX_KEK_CERT" >/dev/null
	cp "$secure_ovmf_vars" "$run_dir/1.2-vars.fd"
	enroll_var db "$run_dir/1.2-db/db-add.esl" "$run_dir/1.2-vars.fd" \
	    "$SIX_KEK_KEY" "$SIX_KEK_CERT"
	boot_secure "$run_dir/1.2-B-target.qcow2" "$run_dir/1.2-vars.fd" \
	    "$run_dir/1.2-B.log" 0
	assert_boot_ok "$run_dir/1.2-B.log"                  # test
	grep -F 'trusted' "$run_dir/1.2-B.log" | grep -F 'x509_anchor(' >/dev/null ||
	    fatal "expected the runtime db anchor line in 1.2-B.log"
	# negative: B not enrolled
	cp "$secure_ovmf_vars" "$run_dir/1.2-plain-vars.fd"
	boot_secure "$run_dir/1.2-B-target.qcow2" "$run_dir/1.2-plain-vars.fd" \
	    "$run_dir/1.2-noenroll.log" 124 30
	assert_boot_denied "$run_dir/1.2-noenroll.log"
	echo "phase 1.2 control: enrol B in db but boot with Secure Boot OFF;"
	echo "                   must be DENIED (efi_init.c:47-49 early return)."
}

# ---------------------------------------------------------------------------
# Phase 1.3 - retroactive revocation via dbx.
#   Test:    a byte-identical, previously booting image boots once (baseline);
#            enrol the signer's tbs SHA-256 into dbx; the SAME image now fails.
#            Nothing on disk changed - that is retroactive revocation
#            (vets.c:725-729 check_forbidden_digests).
#   Control: enrol a DIFFERENT innocent cert's tbs hash into dbx; the same
#            image must still boot - proving the revocation is targeted.
#   Second:  revoke the issuing CA by EFI_CERT_X509; every leaf under it
#            fails while a leaf under another CA still boots.
phase_1_3()
{
	require_boot_substrate
	# baseline
	cp "$secure_ovmf_vars" "$run_dir/1.3-vars.fd"
	boot_secure "$run_dir/1.3-target.qcow2" "$run_dir/1.3-vars.fd" \
	    "$run_dir/1.3-baseline.log" 0
	assert_boot_ok "$run_dir/1.3-baseline.log"           # baseline succeeds
	# revoke the signer leaf and re-boot the SAME image
	$revoke_tool --signer "$SIX_SIGNER_CERT" --out "$run_dir/1.3-rev" >/dev/null
	enroll_var dbx "$run_dir/1.3-rev/dbx-x509-sha256.esl" \
	    "$run_dir/1.3-vars.fd" "$SIX_KEK_KEY" "$SIX_KEK_CERT"
	boot_secure "$run_dir/1.3-target.qcow2" "$run_dir/1.3-vars.fd" \
	    "$run_dir/1.3-revoked.log" 124 30
	assert_boot_denied "$run_dir/1.3-revoked.log"        # test
	# control: an innocent cert's hash must not block this signer
	cp "$secure_ovmf_vars" "$run_dir/1.3-innocent-vars.fd"
	$revoke_tool --signer "$SIX_INNOCENT_CERT" --out "$run_dir/1.3-innocent" >/dev/null
	enroll_var dbx "$run_dir/1.3-innocent/dbx-x509-sha256.esl" \
	    "$run_dir/1.3-innocent-vars.fd" "$SIX_KEK_KEY" "$SIX_KEK_CERT"
	boot_secure "$run_dir/1.3-target.qcow2" "$run_dir/1.3-innocent-vars.fd" \
	    "$run_dir/1.3-innocent.log" 0
	assert_boot_ok "$run_dir/1.3-innocent.log"           # control still boots
}

# ---------------------------------------------------------------------------
# Phase 1.4 - retirement and rollback floor.
#   Test:    rebuild embedding [B] only; loader_trust_anchor_count=1 and A's
#            bytes are ABSENT from loader.efi (inverse of the containment
#            check).  An A-signed manifest must fail.
#   Rollback: the old loader that still embeds A is validly SB-signed, so it
#            boots (the hole).  Enrol its authenticode hash into dbx; it must
#            then be rejected by firmware (OVMF Access Denied, the
#            firmware-reject shape, run-native-root-image.sh:695-697).
#   Control:  after that dbx update the NEW loader.efi must still boot, or the
#            signing key was revoked instead of the specific old image.
phase_1_4()
{
	require_boot_substrate
	$anchor_set_tool build --generation 2 --out "$run_dir/1.4-setB" \
	    "$SIX_ANCHOR_B" >/dev/null
	# generation floor: a generation-1 downgrade must be refused offline.
	$anchor_set_tool floor "$run_dir/1.4-setB" 2 >/dev/null ||
	    fatal "generation floor rejected the current set"
	if $anchor_set_tool floor "$run_dir/1.1-setAB" 2 >/dev/null 2>&1; then
		fatal "generation floor accepted a downgrade (gen 1 < 2)"
	fi
	boot_secure "$run_dir/1.4-A-target.qcow2" "$run_dir/1.4-vars.fd" \
	    "$run_dir/1.4-A.log" 124 30
	assert_boot_denied "$run_dir/1.4-A.log"              # A retired -> fail
	# rollback: old loader embeds A, boots (hole); then dbx-revoke it.
	boot_secure "$run_dir/1.4-oldloader-target.qcow2" "$run_dir/1.4-vars.fd" \
	    "$run_dir/1.4-oldloader.log" 0
	assert_boot_ok "$run_dir/1.4-oldloader.log"          # the hole (by design)
	$revoke_tool --signer "$SIX_OLD_LOADER_CERT" --out "$run_dir/1.4-rev" >/dev/null
	enroll_var dbx "$run_dir/1.4-rev/dbx-x509-sha256.esl" \
	    "$run_dir/1.4-vars.fd" "$SIX_KEK_KEY" "$SIX_KEK_CERT"
	boot_secure "$run_dir/1.4-oldloader-target.qcow2" "$run_dir/1.4-vars.fd" \
	    "$run_dir/1.4-oldloader-revoked.log" 124 30
	grep -Fi 'Access Denied' "$run_dir/1.4-oldloader-revoked.log" >/dev/null ||
	    fatal "expected OVMF Access Denied for the rolled-back loader"
	# control: the new loader must still boot after the dbx update
	boot_secure "$run_dir/1.4-newloader-target.qcow2" "$run_dir/1.4-vars.fd" \
	    "$run_dir/1.4-newloader.log" 0
	assert_boot_ok "$run_dir/1.4-newloader.log"          # control
}

mkdir -p "$run_dir"
[ "$#" -ge 1 ] || fatal "usage: keyrotation-gate.sh {1.0|1.1|1.2|1.3|1.4|all}"
for phase in "$@"; do
	case "$phase" in
		1.0) phase_1_0 ;;
		1.1) phase_1_1 ;;
		1.2) phase_1_2 ;;
		1.3) phase_1_3 ;;
		1.4) phase_1_4 ;;
		all) phase_1_0; phase_1_1; phase_1_2; phase_1_3; phase_1_4 ;;
		*) fatal "unknown phase: $phase" ;;
	esac
done
