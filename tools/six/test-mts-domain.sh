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

expected='SIX_S2_DOMAIN_OK checks=3855 control=1 stale=1 '
expected="${expected}epoch_precheck=1 epoch=1 "
expected="${expected}request_race=1 budget=1 release_races=1 teardown=1 "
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
old = """\tif (atomic_cmpset_acq_int(&request->sdr_state,
\t    SIX_DOMAIN_REQUEST_PENDING, SIX_DOMAIN_REQUEST_RETIRING))
\t\treturn (0);
"""
new = """\tif (atomic_load_acq_int(&request->sdr_state) ==
\t    SIX_DOMAIN_REQUEST_PENDING) {
\t\tusleep(1000);
\t\tatomic_store_rel_int(&request->sdr_state,
\t\t    SIX_DOMAIN_REQUEST_RETIRING);
\t\treturn (0);
\t}
"""
if source.count(old) != 1:
    raise SystemExit("request claim mutation anchor mismatch")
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
