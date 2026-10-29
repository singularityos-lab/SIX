#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

root=$(CDPATH='' cd -- "$(dirname "$0")/../.." && pwd)
lab_root=${SIX_LAB_ROOT:-$root/..}
obj_root=$lab_root/six-obj
run_id=${1:-candidate-final1}
provenance=${SIX_PROVENANCE_MODE:-candidate}
amd64_run=${SIX_AMD64_KERNEL_RUN:-allblocksv2disc1}
arm64_run=${SIX_ARM64_KERNEL_RUN:-sealarm1}
mts_run=${SIX_MTS_EVIDENCE_RUN:-candidate-mts1}
resources_run=${SIX_RESOURCE_EVIDENCE_RUN:-candidate-resources1}
sxi_run=${SIX_SXI_EVIDENCE_RUN:-candidate-sxi15}
root_trust_run=${SIX_ROOT_TRUST_RUN:-runtime-gate-v2}

case "$run_id" in
	''|.|..|*[!A-Za-z0-9._-]*)
		echo "invalid run ID: $run_id" >&2
		exit 2
		;;
esac
case "$provenance" in
	candidate|main)
		;;
	*)
		echo "SIX_PROVENANCE_MODE must be candidate or main" >&2
		exit 2
		;;
esac

for command_name in awk cmp cut date df file find git grep mkdir mktemp python3 \
    readelf rm sed sha256sum sort stat strings timeout tr wc; do
	command -v "$command_name" >/dev/null 2>&1 || {
		echo "missing command: $command_name" >&2
		exit 1
	}
done

run_root=$obj_root/final-gate
run_dir=$run_root/$run_id
free_floor_gib=${SIX_FREE_FLOOR_GIB:-20}
case "$free_floor_gib" in
	''|*[!0-9]*)
		echo "invalid free-space floor: $free_floor_gib" >&2
		exit 2
		;;
esac
minimum_kb=$((free_floor_gib * 1024 * 1024))
available_kb=$(df -Pk "$obj_root" | awk 'NR == 2 { print $4 }')
if [ "$available_kb" -lt "$minimum_kb" ]; then
	echo "the SIX final gate requires ${free_floor_gib} GiB free" >&2
	exit 1
fi
if [ -e "$run_dir" ]; then
	echo "final gate run already exists: $run_dir" >&2
	exit 1
fi
mkdir -p "$run_root"
mkdir "$run_dir"

work=$(mktemp -d "${TMPDIR:-/tmp}/six-kernel-final.XXXXXX")
cleanup()
{
	rm -rf "$work"
}
trap cleanup EXIT HUP INT TERM

manifest_value()
{
	manifest=$1
	key=$2
	count=$(awk -F= -v key="$key" '$1 == key { count++ }
	    END { print count + 0 }' "$manifest")
	if [ "$count" -ne 1 ]; then
		echo "expected one $key in $manifest" >&2
		exit 1
	fi
	sed -n "s/^${key}=//p" "$manifest"
}

require_positive_uint64()
{
	python3 - "$1" <<'PY'
import sys

value = int(sys.argv[1], 10)
if value <= 0 or value > (1 << 64) - 1:
    raise SystemExit("value is outside the positive uint64 range")
PY
}

require_line()
{
	line=$1
	path=$2
	test "$(grep -Fxc "$line" "$path")" = 1 || {
		echo "missing exact gate marker in $path: $line" >&2
		exit 1
	}
}

source_commit=$(git -C "$root" rev-parse HEAD)
source_tree=$(git -C "$root" rev-parse 'HEAD^{tree}')
git -C "$root" status --porcelain --untracked-files=normal > \
    "$run_dir/source.status"
git -C "$root" diff --binary HEAD > "$run_dir/source.diff"
git -C "$root" ls-files --others --exclude-standard | LC_ALL=C sort > \
    "$run_dir/untracked.list"
while IFS= read -r relative; do
	[ -z "$relative" ] && continue
	test -f "$root/$relative" || {
		echo "unsupported untracked source object: $relative" >&2
		exit 1
	}
	sha256sum "$root/$relative"
done < "$run_dir/untracked.list" > "$run_dir/untracked.sha256"
source_state=dirty
if [ ! -s "$run_dir/source.status" ]; then
	source_state=clean
fi
if [ "$provenance" = main ] && [ "$source_state" != clean ]; then
	echo "main provenance requires a clean source tree" >&2
	exit 1
fi
source_state_sha256=$(
	sha256sum "$run_dir/source.status" "$run_dir/source.diff" \
	    "$run_dir/untracked.sha256" | sha256sum | awk '{ print $1 }'
)

validate_kernel()
{
	machine=$1
	run=$2
	arch_pattern=$3
	root_dir=$obj_root/$machine/$run
	manifest=$root_dir/six-kernel-build.manifest
	stage=$root_dir/stage/boot/SIX
	kernel=$stage/kernel

	for artifact in "$manifest" "$kernel" "$stage/linker.hints"; do
		test -f "$artifact" || {
			echo "missing production kernel artifact: $artifact" >&2
			exit 1
		}
	done
	test "$(manifest_value "$manifest" source_commit)" = "$source_commit"
	test "$(manifest_value "$manifest" source_tree)" = "$source_tree"
	test "$(manifest_value "$manifest" machine)" = "$machine"
	test "$(manifest_value "$manifest" kernconf)" = SIX
	test "$(manifest_value "$manifest" stage)" = 1
	test "$(manifest_value "$manifest" root_anchor_enabled)" = 1
	test "$(manifest_value "$manifest" root_anchor_sha256)" != none
	test "$(manifest_value "$manifest" root_anchor_json_sha256)" != none
	test "$(manifest_value "$manifest" root_payload_sha256)" != none
	root_sequence=$(manifest_value "$manifest" root_anchor_sequence)
	test "$root_sequence" != none
	require_positive_uint64 "$root_sequence"
	if [ "$provenance" = main ]; then
		test "$(manifest_value "$manifest" source_dirty)" = 0
	fi
	kernel_sha256=$(sha256sum "$kernel" | awk '{ print $1 }')
	test "$kernel_sha256" = \
	    "$(manifest_value "$manifest" kernel_sha256)"
	test "$kernel_sha256" = \
	    "$(manifest_value "$manifest" stage_kernel_sha256)"
	module_count=$(find "$stage" -type f -name '*.ko' | wc -l | tr -d ' ')
	test "$module_count" = "$(manifest_value "$manifest" module_count)"
	test "$module_count" = \
	    "$(manifest_value "$manifest" stage_module_count)"
	file "$kernel" | grep -F "$arch_pattern" >/dev/null
	if readelf -W -l "$kernel" | awk '$1 == "LOAD" && $0 ~ /RWE/ {
	    found = 1 } END { exit !found }'; then
		echo "production kernel contains an RWX load segment: $machine" >&2
		exit 1
	fi
	if strings "$kernel" | grep -Eq \
	    'SIX_[A-Z0-9_]*(_DBG|_FAIL|_KERNEL_OK)|SIX_S[0-9]_[A-Z0-9_]*_OK|SIX_AUTHORITY_RACE_OK|SIX_EFFECT_GUARD_OK|SIX_SXI_LAUNCH_OK'; then
		echo "development marker present in production kernel: $machine" >&2
		exit 1
	fi
	printf '%s\t%s\t%s\t%s\t%s\n' "$machine" "$kernel_sha256" \
	    "$module_count" "$(stat -c '%s' "$kernel")" "$root_sequence" >> \
	    "$run_dir/kernels.tsv"
}

: > "$run_dir/kernels.tsv"
validate_kernel amd64 "$amd64_run" 'x86-64'
validate_kernel arm64 "$arm64_run" 'ARM aarch64'
test "$(cut -f5 "$run_dir/kernels.tsv" | sort -u | wc -l | tr -d ' ')" = 1

for config in "$root/sys/amd64/conf/SIX" "$root/sys/arm64/conf/SIX"; do
	for option in SIX SIX_MTS MAC_SIX MAC_VERIEXEC MAC_VERIEXEC_SHA256 \
	    GEOM_VERITY SIX_TPM; do
		test "$(grep -Ec "^options[[:space:]]+$option$" "$config")" = 1
	done
	test "$(grep -Ec '^device[[:space:]]+mac_veriexec_parser$' "$config")" = 1
	test "$(grep -Ec '^device[[:space:]]+tpm$' "$config")" = 1
	if grep -q 'SIX_DEVELOPMENT_NATIVE' "$config"; then
		echo "development option present in production config: $config" >&2
		exit 1
	fi
done
grep -Eq '^options[[:space:]]+COMPAT_LINUX$' "$root/sys/amd64/conf/SIX" || {
	echo "amd64 production config does not include the Linux personality" >&2
	exit 1
}
grep -Fq 'linux_six_fetch_syscall_args' \
    "$root/sys/arm64/linux/linux_sysvec.c" || {
	echo "arm64 Linux personality does not enter the SIX policy" >&2
	exit 1
}
grep -Fq 'six_linux_policy.c' "$root/sys/modules/linux64/Makefile" || {
	echo "linux64 module does not carry the SIX policy" >&2
	exit 1
}

# Native resource access is typed. Ambient BSD-shaped entry points remain
# forbidden even after the USH/MTS resource slices are enabled.
if grep -Eq 'int[[:space:]]+six_(open|socket|connect|ioctl|mmap|mount)[[:space:]]*\(' \
    "$root/sys/six/syscalls.master"; then
	echo "ambient resource operation exposed by the native syscall table" >&2
	exit 1
fi
for object in FILE STATE CONNECTION LISTENER PORTAL_REQUEST PORTAL_RESPONSE \
    DEVICE DISPLAY RESOLUTION MEMORY THREAD CHANNEL_SEND CHANNEL_RECEIVE; do
	grep -Eq "^#define[[:space:]]+SIX_OBJECT_${object}[[:space:]]" \
	    "$root/sys/sys/six_abi.h" || {
		echo "missing typed native object: $object" >&2
		exit 1
	}
done
for syscall in six_file_read six_file_write six_state_freeze \
    six_connection_send six_listener_accept six_portal_response_collect \
    six_device_control six_broker_resolution_import six_memory_map \
    six_thread_create six_channel_send_handle six_antirollback_commit; do
	grep -Eq "int[[:space:]]+${syscall}[[:space:]]*\(" \
	    "$root/sys/six/syscalls.master" || {
		echo "missing typed native syscall: $syscall" >&2
		exit 1
	}
done

mts_dir=$obj_root/images/amd64/$mts_run
mts_evidence=$mts_dir/evidence.manifest
mts_log=$mts_dir/measured-boot-mts/positive.normalized.log
resources_dir=${SIX_RESOURCE_EVIDENCE_DIR:-$obj_root/images/amd64/$resources_run}
resources_evidence=$resources_dir/evidence.manifest
resources_log=$resources_dir/measured-boot-resources/positive.normalized.log
resources_measured=$resources_dir/measured-boot-resources/evidence.manifest
sxi_dir=$obj_root/images/amd64/$sxi_run
sxi_evidence=$sxi_dir/evidence.manifest
sxi_measured=$sxi_dir/measured-boot-sxi/evidence.manifest
sxi_log=$sxi_dir/measured-boot-sxi/positive.normalized.log
root_trust_dir=$obj_root/root-trust-gate/$root_trust_run
root_trust_evidence=$root_trust_dir/evidence.manifest
root_trust_positive=$root_trust_dir/positive.normalized.log
root_trust_tampered=$root_trust_dir/tampered.normalized.log

for artifact in "$mts_evidence" "$mts_log" "$sxi_evidence" "$sxi_log" \
    "$sxi_measured" "$sxi_dir/sxi-launch/target.qcow2" \
    "$resources_evidence" "$resources_log" "$resources_measured" \
    "$resources_dir/inputs/native-root" \
    "$root_trust_evidence" "$root_trust_positive" \
    "$root_trust_tampered"; do
	test -f "$artifact" || {
		echo "missing retained runtime evidence: $artifact" >&2
		exit 1
	}
done
for evidence in "$mts_evidence" "$sxi_evidence" "$root_trust_evidence" \
    "$resources_evidence"; do
	test "$(manifest_value "$evidence" source_commit)" = "$source_commit"
	test "$(manifest_value "$evidence" source_tree)" = "$source_tree"
done
root_trust_sequence=$(manifest_value "$root_trust_evidence" release_sequence)
test "$root_trust_sequence" = \
    "$(manifest_value "$obj_root/amd64/$amd64_run/six-kernel-build.manifest" root_anchor_sequence)"
test "$root_trust_sequence" = \
    "$(manifest_value "$obj_root/arm64/$arm64_run/six-kernel-build.manifest" root_anchor_sequence)"
test "$(manifest_value "$root_trust_evidence" positive_log_sha256)" = \
    "$(sha256sum "$root_trust_positive" | awk '{ print $1 }')"
test "$(manifest_value "$root_trust_evidence" tampered_log_sha256)" = \
    "$(sha256sum "$root_trust_tampered" | awk '{ print $1 }')"

require_line 'SIX_MTS_PAGER_KERNEL_OK pager=registered object=swap page=resident migration=checked' "$mts_log"
require_line 'SIX_MTS_PAGER_METADATA_OK admission=bounded lifetime=last-reference stale=denied revoked=denied shadow=checked wait=denied page_node=accounted page_abort=checked radix=reserved object_bucket=accounted swap_constructor=checked swap_reserve=denied swap_io_record=checked pager_identity=checked swap_copy_pin=checked coalesce_transition=checked' "$mts_log"
require_line 'SIX_S2_DOMAIN_KERNEL_OK charge=1 budget=1 stale=1 unauthorized=3 transfer=1 exit_release=1' "$mts_log"
require_line 'SIX_EFFECT_GUARD_OK domain_revoke=1 active_drain=1 new_ops=denied post_return=denied' "$mts_log"
require_line 'SIX_AUTHORITY_RACE_OK close_reuse=1 revoke_drain=1 restrict_consume=1 derive_revoke=2' "$mts_log"
require_line 'SIX_S7_DMA_OK iommu=required quiesce=1 unmap=1 reset=1 quarantine=device,domain mediated=1' "$mts_log"
require_line 'SIX_S7_DMA_IDENTITY_OK domain=1 generation=1 context=1 stale_cleanup=1 overflow=1 refs=1' "$mts_log"
require_line 'SIX_S7_DMA_DOMAIN_OK backends=2 unrelated=1 admission=closed failure=retained' "$mts_log"
require_line 'SIX_S7_DMA_EPOCH_OK drain=1 admission=closed publish=after_drain failure=retained' "$mts_log"
require_line 'SIX_MAC_QUARANTINE_OK active_guards=2 admission=closed epoch_reopen=denied dead=preserved' "$mts_log"
require_line 'SIX_S7_DETACH_OK lookup=closed dma=drained failure=retained repeat=denied' "$mts_log"
require_line 'SIX_S7_SUBJECT_OK guard=live context=bound lineage=checked mediated_map=denied refs=returned' "$mts_log"
require_line 'SIX_S7_ASSIGN_OK activation=before_publish identity=exact failure=drained quarantine=retained' "$mts_log"
require_line 'SIX_S8_PORTAL_OK identity=kernel nonce=kernel one_shot=1 rights=subset scope=bound stale=denied cross_domain=denied audit=sanitized' "$mts_log"
test "$(manifest_value "$mts_evidence" device_dma_lifecycle)" = mock-backend-passed
test "$(manifest_value "$mts_evidence" portal_authority)" = passed
require_line 'SIX_NATIVE_ROOT_OK generation=2 authority=handles identity=preserved power=capability personality=six_sysent' "$mts_log"
require_line 'SIX_TPM_LAUNCH_GATE_OK policy=7,8,9,10,11 cap=8-12' "$mts_log"
require_line 'All buffers synced.' "$mts_log"

test "$(manifest_value "$resources_evidence" certification_scope)" = \
    kernel-native-resource-runtime
test "$(manifest_value "$resources_evidence" source_status)" = clean
test "$(manifest_value "$resources_evidence" native_resources_sha256)" = \
    "$(sha256sum "$resources_dir/inputs/native-root" | awk '{ print $1 }')"
test "$(manifest_value "$resources_evidence" positive_log_sha256)" = \
    "$(sha256sum "$resources_log" | awk '{ print $1 }')"
test "$(manifest_value "$resources_evidence" measured_boot_manifest_sha256)" = \
    "$(sha256sum "$resources_measured" | awk '{ print $1 }')"
for check in syscall5 clock_random_timer_wait channel_transfer_revocation \
    memory_wxorx_thread_join; do
	test "$(manifest_value "$resources_evidence" "$check")" = passed
done
require_line 'SIX_NATIVE_ROOT_OK generation=1 authority=handles identity=preserved power=capability personality=six_sysent' "$resources_log"
require_line 'SIX_TPM_LAUNCH_GATE_OK policy=7,8,9,10,11 cap=8-12' "$resources_log"
require_line 'All buffers synced.' "$resources_log"

test "$(manifest_value "$sxi_evidence" certification_scope)" = kernel-sxi-launch
test "$(manifest_value "$sxi_evidence" source_status)" = clean
test "$(manifest_value "$sxi_measured" source_run)" = "$sxi_dir"
test "$(manifest_value "$sxi_measured" target_mode)" = sxi-launch
test "$(manifest_value "$sxi_measured" target_sha256)" = \
    "$(sha256sum "$sxi_dir/sxi-launch/target.qcow2" | awk '{ print $1 }')"
test "$(manifest_value "$sxi_measured" positive_log_sha256)" = \
    "$(sha256sum "$sxi_log" | awk '{ print $1 }')"
for pair in native_sxi_launch:native-sxi-launch native_sxi_entry:native-sxi-entry \
    sxi_admission:sxi-admission sxi_manifest:sxi-manifest sxi_publisher:sxi-publisher; do
	key=${pair%%:*}
	name=${pair#*:}
	test "$(manifest_value "$sxi_evidence" "${key}_sha256")" = \
	    "$(sha256sum "$sxi_dir/inputs/$name" | awk '{ print $1 }')"
done
require_line 'SIX_SXI_LAUNCH_OK generation=2 authority=none confinement=managed-native-sxi image=admitted' "$sxi_log"
require_line 'SIX_NATIVE_ATOM_OK generation=2 clones=2 waits=2 failures=1 power=capability personality=six_sysent' "$sxi_log"
require_line 'All buffers synced.' "$sxi_log"

grep -F 'SIX_NATIVE_ROOT_OK generation=2 authority=handles identity=preserved power=capability personality=six_sysent' \
    "$root_trust_positive" >/dev/null
grep -E 'verity.*(mismatch|failed)|root hash.*mismatch' \
    "$root_trust_tampered" >/dev/null
if grep -Eq 'SIX_NATIVE_ROOT_OK|SIX_TPM_LAUNCH_GATE_OK' \
    "$root_trust_tampered"; then
	echo "tampered root reached the native launch gate" >&2
	exit 1
fi

for positive in "$mts_log" "$sxi_log" "$root_trust_positive" "$resources_log"; do
	if grep -Eiq 'panic:|Fatal trap|init: not found|SIX_[A-Z0-9_]*_FAIL' \
	    "$positive"; then
		echo "failure marker in positive runtime evidence: $positive" >&2
		exit 1
	fi
done

start_ns=$(date +%s%N)
"$root/tools/six/build-mts-pager-tests.sh" "$work/mts-pager" >/dev/null
timeout 30 "$work/mts-pager" > "$run_dir/mts-pager.log"
pager_ns=$(($(date +%s%N) - start_ns))
require_line 'SIX_MTS_PAGER_OK checks=148 p1a=1 p1b=1 p1c=1 p2a=1 p2b=1 p2c=1 p2d=1 p2e=1 p2f=1 p2g=1 p2h=1 p2i=1 p3a=1 p3b=1 p4a=1 p4b=1 p4c=1 leaked=0' "$run_dir/mts-pager.log"

start_ns=$(date +%s%N)
"$root/tools/six/build-mts-domain-tests.sh" "$work/mts-domain" >/dev/null
timeout 30 "$work/mts-domain" > "$run_dir/mts-domain.log"
domain_ns=$(($(date +%s%N) - start_ns))
require_line 'SIX_S2_DOMAIN_OK checks=3894 control=1 stale=1 epoch_precheck=1 epoch=1 request_race=1 budget=1 release_races=1 bidirectional_churn=1 teardown=1 rollback=1 reuse=1 successor_single_use=1 successor_race=1 leaked=0' "$run_dir/mts-domain.log"
python3 -B "$root/tools/six/check-mts-reservation.py" "$root" > \
    "$run_dir/mts-reservation.log"

final_status=$work/final.status
git -C "$root" status --porcelain --untracked-files=normal > "$final_status"
cmp -s "$run_dir/source.status" "$final_status" || {
	echo "source status changed during final gate" >&2
	exit 1
}
available_kb=$(df -Pk "$obj_root" | awk 'NR == 2 { print $4 }')
if [ "$available_kb" -lt "$minimum_kb" ]; then
	echo "the SIX final gate crossed the ${free_floor_gib} GiB free-space floor" >&2
	exit 1
fi

sha256sum "$mts_evidence" "$sxi_evidence" "$sxi_measured" "$root_trust_evidence" \
    "$resources_evidence" "$resources_measured" "$resources_log" \
    "$mts_log" "$sxi_log" "$root_trust_positive" \
    "$root_trust_tampered" > "$run_dir/runtime-evidence.sha256"
{
	printf 'certification=%s\n' \
	    "$([ "$provenance" = main ] && printf kernel-final-main || printf kernel-final-candidate)"
	printf '%s\n' 'certification_scope=six-kernel-enabled-surface'
	printf 'source_commit=%s\n' "$source_commit"
	printf 'source_tree=%s\n' "$source_tree"
	printf 'source_state=%s\n' "$source_state"
	printf 'source_state_sha256=%s\n' "$source_state_sha256"
	printf '%s\n' 'architectures=amd64,arm64'
	printf '%s\n' 'production_configs=passed'
	printf '%s\n' 'production_development_markers=absent'
	printf '%s\n' 'production_rwx_segments=absent'
	printf '%s\n' 'native_ambient_resource_syscalls=absent'
	printf '%s\n' \
	    'native_resource_surfaces=file,state,ipc,network,device,portal:typed'
	printf '%s\n' 'native_memory_threads_channels_clock_random_timer=passed'
	printf '%s\n' 'tpm_root_trust_g_verity=passed'
	printf 'root_anchor_sequence=%s\n' "$root_trust_sequence"
	printf '%s\n' 'sxi_launch=passed'
	printf '%s\n' 'ush_mts_core_runtime=passed'
	printf 'mts_pager_gate_ns=%s\n' "$pager_ns"
	printf 'mts_domain_gate_ns=%s\n' "$domain_ns"
	printf 'runtime_evidence_sha256=%s\n' \
	    "$(sha256sum "$run_dir/runtime-evidence.sha256" | awk '{ print $1 }')"
	printf 'free_kb_after=%s\n' "$available_kb"
} > "$run_dir/evidence.manifest"

sha256sum "$run_dir/evidence.manifest" "$run_dir/kernels.tsv" \
    "$run_dir/source.status" "$run_dir/source.diff" \
    "$run_dir/untracked.sha256" "$run_dir/mts-pager.log" \
    "$run_dir/mts-domain.log" "$run_dir/mts-reservation.log"
printf 'SIX_KERNEL_FINAL_GATE_OK provenance=%s architectures=2 hardening=passed runtime=passed resources=typed\n' \
    "$provenance"
