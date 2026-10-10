#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/six-mts-domain.XXXXXX")
cleanup()
{
	rm -rf "$work"
}
trap cleanup EXIT HUP INT TERM

repeats=${SIX_MTS_REPEATS:-25}
case "$repeats" in
	''|*[!0-9]*|0)
		echo "invalid repeat count: $repeats" >&2
		exit 2
		;;
esac

expected='SIX_S2_DOMAIN_OK checks=3894 control=1 stale=1 '
expected="${expected}epoch_precheck=1 epoch=1 "
expected="${expected}request_race=1 budget=1 release_races=1 bidirectional_churn=1 teardown=1 "
expected="${expected}rollback=1 reuse=1 "
expected="${expected}successor_single_use=1 "
expected="${expected}successor_race=1 leaked=0"

run_suite()
{
	binary=$1
	label=$2
	attempt=0
	while [ "$attempt" -lt "$repeats" ]; do
		attempt=$((attempt + 1))
		output=$("$binary")
		if [ "$output" != "$expected" ]; then
			echo "$label run $attempt: $output" >&2
			exit 1
		fi
	done
	printf '%s\n' "$output"
	printf 'SIX_S2_SUITE_OK mode=%s runs=%s\n' "$label" "$repeats"
}

"$root/tools/six/build-mts-domain-tests.sh" "$work/plain" >/dev/null
run_suite "$work/plain" plain

SIX_MTS_SANITIZE=1 "$root/tools/six/build-mts-domain-tests.sh" \
    "$work/sanitized" >/dev/null
ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=1:halt_on_error=1} \
UBSAN_OPTIONS=${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1} \
    run_suite "$work/sanitized" address-undefined

SIX_MTS_SANITIZE=2 "$root/tools/six/build-mts-domain-tests.sh" \
    "$work/threaded" >/dev/null
TSAN_OPTIONS=${TSAN_OPTIONS:-halt_on_error=1} \
    run_suite "$work/threaded" thread

mutant=$work/six-domain-race-revert.c
python3 -B - "$root/sys/security/mac_six/six_domain.c" "$mutant" <<'PY'
import pathlib
import sys

source = pathlib.Path(sys.argv[1]).read_text(encoding="ascii")
old = """\tmtx_assert(&domain->sdm_lock, MA_OWNED);
\tstate = atomic_load_acq_int(&request->sdr_state);
\tif (state != SIX_DOMAIN_REQUEST_PENDING)
\t\treturn (state == SIX_DOMAIN_REQUEST_RETIRING ||
\t\t    state == SIX_DOMAIN_REQUEST_RETIRED ? EALREADY : EINVAL);
\tif (request->sdr_domain != domain)
\t\treturn (EINVAL);
\tatomic_store_rel_int(&request->sdr_state,
\t    SIX_DOMAIN_REQUEST_RETIRING);
\treturn (0);
"""
new = """\t(void)domain;
\tif (atomic_cmpset_acq_int(&request->sdr_state,
\t    SIX_DOMAIN_REQUEST_PENDING, SIX_DOMAIN_REQUEST_RETIRING)) {
\t\tusleep(1000);
\t\treturn (0);
\t}
\tstate = atomic_load_acq_int(&request->sdr_state);
\treturn (state == SIX_DOMAIN_REQUEST_RETIRING ||
\t    state == SIX_DOMAIN_REQUEST_RETIRED ? EALREADY : EINVAL);
"""
if source.count(old) != 1:
    raise SystemExit("request claim mutation anchor mismatch")
source = source.replace(old, new)
old = """\tmtx_lock(&domain->sdm_lock);
\terror = six_domain_request_claim(domain, request);
\tif (error != 0) {
\t\tmtx_unlock(&domain->sdm_lock);
\t\treturn (error);
\t}
"""
new = """\terror = six_domain_request_claim(domain, request);
\tif (error != 0)
\t\treturn (error);
\tmtx_lock(&domain->sdm_lock);
"""
if source.count(old) != 1:
    raise SystemExit("request caller mutation anchor mismatch")
source = source.replace(old, new)
old = """\tmtx_lock(&domain->sdm_lock);
\tif (domain->sdm_epoch_retiring) {
\t\tmtx_unlock(&domain->sdm_lock);
\t\treturn (EAGAIN);
\t}
\terror = six_domain_request_claim(domain, request);
\tif (error != 0) {
\t\tmtx_unlock(&domain->sdm_lock);
\t\treturn (error);
\t}
"""
new = """\terror = six_domain_request_claim(domain, request);
\tif (error != 0)
\t\treturn (error);
\tmtx_lock(&domain->sdm_lock);
\tif (domain->sdm_epoch_retiring) {
\t\tmtx_unlock(&domain->sdm_lock);
\t\treturn (EAGAIN);
\t}
"""
if source.count(old) != 1:
    raise SystemExit("request completion mutation anchor mismatch")
pathlib.Path(sys.argv[2]).write_text(source.replace(old, new), encoding="ascii")
PY
SIX_MTS_DOMAIN_SOURCE=$mutant "$root/tools/six/build-mts-domain-tests.sh" \
    "$work/race-revert" >/dev/null
set +e
"$work/race-revert" >"$work/race-revert.out" 2>"$work/race-revert.err"
mutant_status=$?
set -e
mutant_output=$(cat "$work/race-revert.out")
if [ "$mutant_status" -eq 0 ] && [ "$mutant_output" = "$expected" ]; then
	echo "MTS request race test accepted load/store mutation" >&2
	exit 1
fi
if [ "$mutant_status" -eq 0 ] || ! grep -Eq \
    'KASSERT|SIX_S2_CHECK_FAIL' "$work/race-revert.out" \
    "$work/race-revert.err"; then
	echo "MTS request race mutation failed outside the race assertion" >&2
	exit 1
fi
printf 'SIX_S2_MUTATION_OK race_revert=1 status=%s\n' "$mutant_status"

mutant=$work/six-domain-precheck-mutation.c
python3 -B - "$root/sys/security/mac_six/six_domain.c" "$mutant" <<'PY'
import pathlib
import sys

source = pathlib.Path(sys.argv[1]).read_text(encoding="ascii")
old = """\telse
\t\terror = mac_six_grant_set_epoch_check(domain->sdm_grant_set,
\t\t    policy_epoch);
"""
new = """\telse
\t\terror = mac_six_grant_set_advance_epoch(domain->sdm_grant_set,
\t\t    policy_epoch);
"""
if source.count(old) != 1:
    raise SystemExit("epoch precheck mutation anchor mismatch")
pathlib.Path(sys.argv[2]).write_text(source.replace(old, new), encoding="ascii")
PY
SIX_MTS_DOMAIN_SOURCE=$mutant "$root/tools/six/build-mts-domain-tests.sh" \
    "$work/precheck-mutation" >/dev/null
set +e
"$work/precheck-mutation" >"$work/precheck-mutation.out" \
    2>"$work/precheck-mutation.err"
mutant_status=$?
set -e
if [ "$mutant_status" -eq 0 ] || ! grep -Fq 'SIX_S2_CHECK_FAIL' \
    "$work/precheck-mutation.err"; then
	echo "MTS epoch precheck mutation escaped the purity assertion" >&2
	exit 1
fi
printf 'SIX_S2_MUTATION_OK epoch_precheck_purity=1 status=%s\n' \
    "$mutant_status"

# The host suite above races the six_domain.c primitives.  These checks cover
# the six_handle.c side of the MTS domain-control integration -- the exec-commit
# charge and controller transfer, and the policy-epoch carry-forward -- which no
# booted-kernel run exercises here.  A regression there fails this gate instead
# of waiting for a KVM run.
handle_source=$root/sys/six/six_handle.c
integration_checker=$root/tools/six/check-handle-domain-integration.py

python3 -B "$integration_checker" "$handle_source"

# Prove the integration checker discriminates: each mutation reintroduces one of
# the defects the findings are about and must be rejected.  The anchor must
# occur exactly once, so a mutation that no longer applies fails loudly instead
# of silently proving nothing.
prove_integration_mutation()
{
	name=$1
	mutant=$work/six_handle.$name.c
	python3 -B - "$handle_source" "$mutant" "$name" <<'PY'
import pathlib
import sys

source = pathlib.Path(sys.argv[1]).read_text(encoding="ascii")
mutations = {
    "epoch_promote": (
        "\t\ttable->sht_policy_epoch =\n"
        "\t\t    transition->stt_previous->sht_policy_epoch;",
        "\t\ttable->sht_policy_epoch =\n"
        "\t\t    six_domain_policy_epoch(table->sht_domain_control);",
    ),
    "fence_drop": (
        "\t    six_domain_policy_epoch(table->sht_domain_control) !=\n"
        "\t    table->sht_policy_epoch)\n"
        "\t\treturn (ESTALE);",
        "\t    six_domain_policy_epoch(table->sht_domain_control) !=\n"
        "\t    table->sht_policy_epoch)\n"
        "\t\t(void)0;",
    ),
    "charge_copy": (
        "\tnext->sht_domain_charge = previous->sht_domain_charge;\n"
        "\tprevious->sht_domain_charge = NULL;",
        "\tnext->sht_domain_charge = previous->sht_domain_charge;",
    ),
    "controller_copy": (
        "\t\tprevious->sht_domain_controller_held = false;\n",
        "",
    ),
}
old, new = mutations[sys.argv[3]]
if source.count(old) != 1:
    raise SystemExit("integration mutation anchor mismatch: " + sys.argv[3])
pathlib.Path(sys.argv[2]).write_text(source.replace(old, new), encoding="ascii")
PY
	if python3 -B "$integration_checker" "$mutant" >/dev/null 2>&1; then
		echo "integration checker accepted the $name mutant" >&2
		exit 1
	fi
	printf 'SIX_S2_INTEGRATION_MUTATION_OK %s=rejected\n' "$name"
}

for name in epoch_promote fence_drop charge_copy controller_copy; do
	prove_integration_mutation "$name"
done

# Bring the six_handle.c integration under the object gate for both targets, so
# the integration is compile-covered by the S2 gate itself rather than only
# out-of-band.
if [ "${SIX_MTS_HOST_ONLY:-0}" != 1 ]; then
	for machine in amd64 arm64; do
		"$root/tools/six/build-kernel-objects.sh" "$machine" \
		    "$handle_source"
	done
fi
