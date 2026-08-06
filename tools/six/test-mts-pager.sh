#!/bin/sh
# SPDX-License-Identifier: MPL-2.0
set -eu

#
# Driver for the SIX MTS pager proving suite.
#
# 1. Builds and runs the suite in plain, address+undefined, and thread modes,
#    repeating each to shake out scheduling-dependent escapes (R1/R2).
# 2. Runs the lock-coverage checker: every sm_lock holder in six_mts_pager.c
#    must be raced by a named worker (R5).
# 3. Runs the mutation gates: each negative control mutates the REAL pager
#    source, and the mutant MUST fail for the expected reason (R3/R4).  The
#    lock-removal mutants are required to fail in BOTH plain and thread mode.
#

root=$(CDPATH= cd -- "$(dirname "$0")/../.." && pwd)
work=$(mktemp -d "${TMPDIR:-/tmp}/six-mts-pager.XXXXXX")
cleanup()
{
	rm -rf "$work"
}
trap cleanup EXIT HUP INT TERM

repeats=${SIX_MTS_REPEATS:-8}
case "$repeats" in
	''|*[!0-9]*|0)
		echo "invalid repeat count: $repeats" >&2
		exit 2
		;;
esac

pager=$root/sys/vm/six_mts_pager.c
test_src=$root/tools/six/mts/six-mts-pager-test.c
build=$root/tools/six/build-mts-pager-tests.sh
coverage=$root/tools/six/check-mts-lock-coverage.py

expected='SIX_MTS_PAGER_OK checks=53 p1a=1 p1b=1 p1c=1 p2a=1 p2b=1 p2c=1 '
expected="${expected}p3a=1 p3b=1 p4a=1 p4b=1 leaked=0"

run_env()
{
	# $1 = sanitize level; remaining args = command
	sanitize=$1
	shift
	case "$sanitize" in
	1)
		ASAN_OPTIONS=${ASAN_OPTIONS:-detect_leaks=1:halt_on_error=1} \
		UBSAN_OPTIONS=${UBSAN_OPTIONS:-halt_on_error=1:print_stacktrace=1} \
		    "$@"
		;;
	2)
		TSAN_OPTIONS=${TSAN_OPTIONS:-halt_on_error=1} "$@"
		;;
	*)
		"$@"
		;;
	esac
}

run_suite()
{
	# $1 = sanitize level, $2 = label
	sanitize=$1
	label=$2
	binary=$work/suite-$label
	SIX_MTS_SANITIZE=$sanitize "$build" "$binary" >/dev/null
	attempt=0
	while [ "$attempt" -lt "$repeats" ]; do
		attempt=$((attempt + 1))
		output=$(run_env "$sanitize" "$binary")
		if [ "$output" != "$expected" ]; then
			echo "$label run $attempt: $output" >&2
			exit 1
		fi
	done
	printf '%s\n' "$output"
	printf 'SIX_MTS_SUITE_OK mode=%s runs=%s\n' "$label" "$repeats"
}

run_suite 0 plain
run_suite 1 address-undefined
run_suite 2 thread

# ---- R5: mechanical lock coverage --------------------------------------
if ! python3 -B "$coverage" "$pager" "$test_src"; then
	echo "lock-coverage check failed" >&2
	exit 1
fi

# ---- R3/R4: mutation gates ---------------------------------------------
#
# gate_mutant LABEL MUTANT_SRC SANITIZE TOKEN
#   builds the mutant, runs it, and requires a non-zero exit whose output
#   contains TOKEN.  A mutant that passes, or dies for another reason, fails
#   the gate.
#
gate_mutant()
{
	label=$1
	mutant=$2
	sanitize=$3
	token=$4
	binary=$work/mutant-$label-$sanitize
	SIX_MTS_SANITIZE=$sanitize SIX_MTS_PAGER_SOURCE=$mutant \
	    "$build" "$binary" >/dev/null
	set +e
	run_env "$sanitize" "$binary" >"$binary.out" 2>"$binary.err"
	status=$?
	set -e
	if [ "$status" -eq 0 ]; then
		echo "MUTANT $label (sanitize=$sanitize) did not fail" >&2
		exit 1
	fi
	if ! grep -Fq "$token" "$binary.out" "$binary.err"; then
		echo "MUTANT $label (sanitize=$sanitize) failed without token" \
		    "$token" >&2
		exit 1
	fi
	printf 'SIX_MTS_MUTATION_OK %s sanitize=%s status=%s\n' \
	    "$label" "$sanitize" "$status"
}

# P1-N1: drop the lock around the charge INCREMENT (keep the ownership assert,
# which then fires -- the R6 defence).  Must fail in plain AND thread.
mutant=$work/p1-n1.c
python3 -B - "$pager" "$mutant" <<'PY'
import pathlib, sys
src = pathlib.Path(sys.argv[1]).read_text(encoding="ascii")
old = """\t\tmtx_lock(&sc->sm_lock);
\t\tmtx_assert(&sc->sm_lock, MA_OWNED);
\t\tSLIST_INSERT_HEAD(&sc->sm_charges, node, scn_link);
\t\tsc->sm_charged += PAGE_SIZE;
\t\tmtx_unlock(&sc->sm_lock);
"""
new = """\t\tmtx_assert(&sc->sm_lock, MA_OWNED);
\t\tSLIST_INSERT_HEAD(&sc->sm_charges, node, scn_link);
\t\tsc->sm_charged += PAGE_SIZE;
"""
if src.count(old) != 1:
    raise SystemExit("P1-N1 anchor count != 1")
pathlib.Path(sys.argv[2]).write_text(src.replace(old, new), encoding="ascii")
PY
gate_mutant p1-n1 "$mutant" 0 SIX_MTS_CHECK_FAIL
gate_mutant p1-n1 "$mutant" 2 SIX_MTS_CHECK_FAIL

# P1-N2: drop the lock around the uncharge DECREMENT (the mutation that escaped
# 40/40 before).  Keep the assert; must fail in plain AND thread.
mutant=$work/p1-n2.c
python3 -B - "$pager" "$mutant" <<'PY'
import pathlib, sys
src = pathlib.Path(sys.argv[1]).read_text(encoding="ascii")
old = """\t\tmtx_lock(&sc->sm_lock);
\t\tmtx_assert(&sc->sm_lock, MA_OWNED);
\t\tnode = SLIST_FIRST(&sc->sm_charges);
\t\tif (node == NULL) {
\t\t\tmtx_unlock(&sc->sm_lock);
\t\t\tbreak;
\t\t}
\t\tSLIST_REMOVE_HEAD(&sc->sm_charges, scn_link);
\t\tsc->sm_charged -= PAGE_SIZE;
\t\tmtx_unlock(&sc->sm_lock);
"""
new = """\t\tmtx_assert(&sc->sm_lock, MA_OWNED);
\t\tnode = SLIST_FIRST(&sc->sm_charges);
\t\tif (node == NULL) {
\t\t\tbreak;
\t\t}
\t\tSLIST_REMOVE_HEAD(&sc->sm_charges, scn_link);
\t\tsc->sm_charged -= PAGE_SIZE;
"""
if src.count(old) != 1:
    raise SystemExit("P1-N2 anchor count != 1")
pathlib.Path(sys.argv[2]).write_text(src.replace(old, new), encoding="ascii")
PY
gate_mutant p1-n2 "$mutant" 0 SIX_MTS_CHECK_FAIL
gate_mutant p1-n2 "$mutant" 2 SIX_MTS_CHECK_FAIL

# P1-N3: replace the accumulating += with =, so the total stops accumulating.
mutant=$work/p1-n3.c
python3 -B - "$pager" "$mutant" <<'PY'
import pathlib, sys
src = pathlib.Path(sys.argv[1]).read_text(encoding="ascii")
old = "\t\tsc->sm_charged += PAGE_SIZE;\n"
new = "\t\tsc->sm_charged = PAGE_SIZE;\n"
if src.count(old) != 1:
    raise SystemExit("P1-N3 anchor count != 1")
pathlib.Path(sys.argv[2]).write_text(src.replace(old, new), encoding="ascii")
PY
gate_mutant p1-n3 "$mutant" 0 SIX_MTS_CHECK_FAIL

# P1-N4: make page_removed a no-op (drop the uncharge), a leak the zero-final
# assertion catches.
mutant=$work/p1-n4.c
python3 -B - "$pager" "$mutant" <<'PY'
import pathlib, sys
src = pathlib.Path(sys.argv[1]).read_text(encoding="ascii")
old = "\t\tsix_mts_uncharge(sc, 1);\n"
new = "\t\t(void)m;\n"
if src.count(old) != 1:
    raise SystemExit("P1-N4 anchor count != 1")
pathlib.Path(sys.argv[2]).write_text(src.replace(old, new), encoding="ascii")
PY
gate_mutant p1-n4 "$mutant" 0 SIX_MTS_CHECK_FAIL

# P1-N5: freespace uncharges a fixed 1 instead of the swap-freed count.
mutant=$work/p1-n5.c
python3 -B - "$pager" "$mutant" <<'PY'
import pathlib, sys
src = pathlib.Path(sys.argv[1]).read_text(encoding="ascii")
old = "\tsix_mts_uncharge(sc, (u_int)freed);\n"
new = "\tsix_mts_uncharge(sc, 1);\n"
if src.count(old) != 1:
    raise SystemExit("P1-N5 anchor count != 1")
pathlib.Path(sys.argv[2]).write_text(src.replace(old, new), encoding="ascii")
PY
gate_mutant p1-n5 "$mutant" 0 SIX_MTS_CHECK_FAIL

# P2-N1: admit unconditionally.
mutant=$work/p2-n1.c
python3 -B - "$pager" "$mutant" <<'PY'
import pathlib, sys
src = pathlib.Path(sys.argv[1]).read_text(encoding="ascii")
old = """\tif (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] + PAGE_SIZE >
\t    status.sds_limit[SIX_DOMAIN_CHARGE_MEMORY])
\t\treturn (FALSE);
"""
new = "\t(void)status;\n"
if src.count(old) != 1:
    raise SystemExit("P2-N1 anchor count != 1")
pathlib.Path(sys.argv[2]).write_text(src.replace(old, new), encoding="ascii")
PY
gate_mutant p2-n1 "$mutant" 0 SIX_MTS_CHECK_FAIL

# P2-N2: flip the boundary > to >=, so the exact-K page is wrongly vetoed.
mutant=$work/p2-n2.c
python3 -B - "$pager" "$mutant" <<'PY'
import pathlib, sys
src = pathlib.Path(sys.argv[1]).read_text(encoding="ascii")
old = "\tif (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] + PAGE_SIZE >\n"
new = "\tif (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] + PAGE_SIZE >=\n"
if src.count(old) != 1:
    raise SystemExit("P2-N2 anchor count != 1")
pathlib.Path(sys.argv[2]).write_text(src.replace(old, new), encoding="ascii")
PY
gate_mutant p2-n2 "$mutant" 0 SIX_MTS_CHECK_FAIL

# P2-N3: drop the double-count guard in page_inserted.
mutant=$work/p2-n3.c
python3 -B - "$pager" "$mutant" <<'PY'
import pathlib, sys
src = pathlib.Path(sys.argv[1]).read_text(encoding="ascii")
old = """\tif (!vm_pager_has_page(object, m->pindex, NULL, NULL))
\t\tsix_mts_charge(sc, 1);
"""
new = "\tsix_mts_charge(sc, 1);\n"
if src.count(old) != 1:
    raise SystemExit("P2-N3 anchor count != 1")
pathlib.Path(sys.argv[2]).write_text(src.replace(old, new), encoding="ascii")
PY
gate_mutant p2-n3 "$mutant" 0 SIX_MTS_CHECK_FAIL

printf 'SIX_MTS_PAGER_SUITE_OK repeats=%s\n' "$repeats"
