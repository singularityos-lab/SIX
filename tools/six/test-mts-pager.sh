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
migrate=$root/sys/vm/six_mts_migrate.c
test_src=$root/tools/six/mts/six-mts-pager-test.c
build=$root/tools/six/build-mts-pager-tests.sh
coverage=$root/tools/six/check-mts-lock-coverage.py
reservation=$root/tools/six/check-mts-reservation.py

expected='SIX_MTS_PAGER_OK checks=148 p1a=1 p1b=1 p1c=1 p2a=1 p2b=1 p2c=1 p2d=1 p2e=1 p2f=1 p2g=1 p2h=1 p2i=1 '
expected="${expected}p3a=1 p3b=1 p4a=1 p4b=1 p4c=1 leaked=0"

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
python3 -B "$reservation" "$root"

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

#
# gate_migrate_mutant LABEL MUTANT_SRC SANITIZE TOKEN
#   as gate_mutant, but mutates the Phase 4 migration source (six_mts_migrate.c)
#   rather than the pager source.  The modelled vm_page primitives enforce the
#   migration's ordering contract, so an ordering mutation aborts with TOKEN.
#
gate_migrate_mutant()
{
	label=$1
	mutant=$2
	sanitize=$3
	token=$4
	binary=$work/mutant-$label-$sanitize
	SIX_MTS_SANITIZE=$sanitize SIX_MTS_MIGRATE_SOURCE=$mutant \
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
old = """\tmtx_lock(&sc->sm_lock);
\tmtx_assert(&sc->sm_lock, MA_OWNED);
\tsc->sm_charged += PAGE_SIZE;
\tif (reserve) {
\t\tSLIST_INSERT_HEAD(&sc->sm_pending, node, scn_link);
\t\tsc->sm_reserved++;
\t} else {
\t\tSLIST_INSERT_HEAD(&sc->sm_charges, node, scn_link);
\t}
\tmtx_unlock(&sc->sm_lock);
"""
new = """\tmtx_assert(&sc->sm_lock, MA_OWNED);
\tsc->sm_charged += PAGE_SIZE;
\tif (reserve) {
\t\tSLIST_INSERT_HEAD(&sc->sm_pending, node, scn_link);
\t\tsc->sm_reserved++;
\t} else {
\t\tSLIST_INSERT_HEAD(&sc->sm_charges, node, scn_link);
\t}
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
"""
new = """\t\tmtx_assert(&sc->sm_lock, MA_OWNED);
\t\tnode = SLIST_FIRST(&sc->sm_charges);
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
old = "\tsc->sm_charged += PAGE_SIZE;\n"
new = "\tsc->sm_charged = PAGE_SIZE;\n"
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
old = "\tsix_mts_uncharge(sc, 1);\n"
new = "\t(void)m;\n"
if src.count(old) != 1:
    raise SystemExit("P1-N4 anchor count != 1")
pathlib.Path(sys.argv[2]).write_text(src.replace(old, new), encoding="ascii")
PY
gate_mutant p1-n4 "$mutant" 0 SIX_MTS_CHECK_FAIL

# P1-N5: freeing swap must not release a resident memory charge.
mutant=$work/p1-n5.c
python3 -B - "$pager" "$mutant" <<'PY'
import pathlib, sys
src = pathlib.Path(sys.argv[1]).read_text(encoding="ascii")
old = "\tswap_pager_freespace(object, start, size, NULL);\n"
new = old + "\tsix_mts_uncharge(object->un_pager.swp.swp_priv, 1);\n"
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
old = """\tif (status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] >
\t    status.sds_limit[SIX_DOMAIN_CHARGE_MEMORY] ||
\t    charge_size > status.sds_limit[SIX_DOMAIN_CHARGE_MEMORY] -
\t    status.sds_used[SIX_DOMAIN_CHARGE_MEMORY])
\t\treturn (FALSE);
"""
new = "\t(void)status;\n\t(void)charge_size;\n"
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
old = "\t    charge_size > status.sds_limit[SIX_DOMAIN_CHARGE_MEMORY] -\n"
new = "\t    charge_size >= status.sds_limit[SIX_DOMAIN_CHARGE_MEMORY] -\n"
if src.count(old) != 1:
    raise SystemExit("P2-N2 anchor count != 1")
pathlib.Path(sys.argv[2]).write_text(src.replace(old, new), encoding="ascii")
PY
gate_mutant p2-n2 "$mutant" 0 SIX_MTS_CHECK_FAIL

# P2-N4: omit list-node metadata from the resident-page reservation.
mutant=$work/p2-n4.c
python3 -B - "$pager" "$mutant" <<'PY'
import pathlib, sys
src = pathlib.Path(sys.argv[1]).read_text(encoding="ascii")
old = "\treturn (PAGE_SIZE + malloc_size(sizeof(struct six_mts_charge_node)) +\n\t    pctrie_node_size());\n"
new = "\treturn (PAGE_SIZE);\n"
if src.count(old) != 1:
    raise SystemExit("P2-N4 anchor count != 1")
pathlib.Path(sys.argv[2]).write_text(src.replace(old, new), encoding="ascii")
PY
gate_mutant p2-n4 "$mutant" 0 SIX_MTS_CHECK_FAIL

# P2-N10: omit the live radix-node reserve without changing the page/list cost.
mutant=$work/p2-radix-cost.c
python3 -B - "$pager" "$mutant" <<'PY'
import pathlib, sys
src = pathlib.Path(sys.argv[1]).read_text(encoding="ascii")
old = "\t    pctrie_node_size());\n"
new = "\t    0);\n"
if src.count(old) != 1:
    raise SystemExit("P2 radix cost anchor count != 1")
pathlib.Path(sys.argv[2]).write_text(src.replace(old, new), encoding="ascii")
PY
gate_mutant p2-radix-cost "$mutant" 0 'P2g: admission includes a live radix-node reserve'

# P2-N7: retire the effect before the VM publishes the admitted page.
mutant=$work/p2-publication.c
python3 -B - "$pager" "$mutant" <<'PY'
import pathlib, sys
src = pathlib.Path(sys.argv[1]).read_text(encoding="ascii")
old = "\tif (reserve)\n\t\tnode->scn_effect = effect;\n"
new = "\tsix_domain_effect_exit(&effect);\n"
if src.count(old) != 1:
    raise SystemExit("P2 publication effect anchor count != 1")
pathlib.Path(sys.argv[2]).write_text(src.replace(old, new), encoding="ascii")
PY
gate_mutant p2-publication "$mutant" 0 'P2h: unpublished page retains one domain effect'

# P2-N8: discard a cancelled node without refunding its charge or guard.
mutant=$work/p2-abort.c
python3 -B - "$pager" "$mutant" <<'PY'
import pathlib, sys
src = pathlib.Path(sys.argv[1]).read_text(encoding="ascii")
old = """\tsc->sm_reserved--;
\tsc->sm_charged -= PAGE_SIZE;
\tmtx_unlock(&sc->sm_lock);
\tsix_mts_charge_node_free(node);
"""
new = old.replace("\tsix_mts_charge_node_free(node);\n", "\t(void)node;\n")
if src.count(old) != 1:
    raise SystemExit("P2 abort refund anchor count != 1")
pathlib.Path(sys.argv[2]).write_text(src.replace(old, new), encoding="ascii")
PY
gate_mutant p2-abort "$mutant" 0 'P2i: abort refunds quota and retires its guard'

# P2-N9: remove cancellation's leaf mutex; retain the ownership assertion.
mutant=$work/p2-abort-lock.c
python3 -B - "$pager" "$mutant" <<'PY'
import pathlib, sys
src = pathlib.Path(sys.argv[1]).read_text(encoding="ascii")
old = """\tmtx_lock(&sc->sm_lock);
\tmtx_assert(&sc->sm_lock, MA_OWNED);
\tnode = SLIST_FIRST(&sc->sm_pending);
"""
new = old.replace("\tmtx_lock(&sc->sm_lock);\n", "")
if src.count(old) != 1:
    raise SystemExit("P2 abort lock anchor count != 1")
pathlib.Path(sys.argv[2]).write_text(src.replace(old, new), encoding="ascii")
PY
gate_mutant p2-abort-lock "$mutant" 0 SIX_MTS_CHECK_FAIL
gate_mutant p2-abort-lock "$mutant" 2 SIX_MTS_CHECK_FAIL

# P2-N3: wrongly exempt swap-backed pages from resident reservations.
mutant=$work/p2-n3.c
python3 -B - "$pager" "$mutant" <<'PY'
import pathlib, sys
src = pathlib.Path(sys.argv[1]).read_text(encoding="ascii")
old = "\treturn (six_mts_charge_one(sc, M_NOWAIT, true));\n"
new = """\tif (vm_pager_has_page(object, pindex, NULL, NULL))
\t\treturn (TRUE);
""" + old
if src.count(old) != 1:
    raise SystemExit("P2-N3 anchor count != 1")
pathlib.Path(sys.argv[2]).write_text(src.replace(old, new), encoding="ascii")
PY
gate_mutant p2-n3 "$mutant" 0 'page inserted without a MEMORY reservation'

# P2-N6: restore the allocation-time bound after object growth.
mutant=$work/p2-growth.c
python3 -B - "$pager" "$mutant" <<'PY'
import pathlib, sys
src = pathlib.Path(sys.argv[1]).read_text(encoding="ascii")
old = "\tif (sc == NULL || pindex >= object->size)\n"
new = "\tif (sc == NULL || pindex >= sc->sm_size)\n"
if src.count(old) != 2:
    raise SystemExit("P2 growth bound anchor count != 2")
pathlib.Path(sys.argv[2]).write_text(src.replace(old, new), encoding="ascii")
PY
gate_mutant p2-growth "$mutant" 1 'P2f: coalesced extension'

# P2-N4/N5: remove either transfer mutex; ownership checks must reject both.
for side in first second; do
	mutant=$work/p2-transfer-$side.c
	python3 -B - "$pager" "$mutant" "$side" <<'PY'
import pathlib, sys
src = pathlib.Path(sys.argv[1]).read_text(encoding="ascii")
side = sys.argv[3]
old = f"\tmtx_lock(&{side}->sm_lock);\n"
if src.count(old) != 1:
    raise SystemExit("transfer lock mutation anchor mismatch")
pathlib.Path(sys.argv[2]).write_text(src.replace(old, ""), encoding="ascii")
PY
	gate_mutant p2-transfer-$side "$mutant" 0 SIX_MTS_CHECK_FAIL
	gate_mutant p2-transfer-$side "$mutant" 2 SIX_MTS_CHECK_FAIL
done

# P4-N1: drop the exclusive-busy acquire before the page is read.  The modelled
# pmap_copy_page() refuses to read a page that is not exclusively busied.
mutant=$work/p4-n1.c
python3 -B - "$migrate" "$mutant" <<'PY'
import pathlib, sys
src = pathlib.Path(sys.argv[1]).read_text(encoding="ascii")
old = "\tif (vm_page_tryxbusy(m) == 0)\n\t\treturn (EBUSY);\n"
new = "\t(void)m;\n"
if src.count(old) != 1:
    raise SystemExit("P4-N1 anchor count != 1")
pathlib.Path(sys.argv[2]).write_text(src.replace(old, new), encoding="ascii")
PY
gate_migrate_mutant p4-n1 "$mutant" 0 "source page not exclusively busied"

# P4-N2: skip pmap_remove_all, leaving a stale mapping the copy must not see.
mutant=$work/p4-n2.c
python3 -B - "$migrate" "$mutant" <<'PY'
import pathlib, sys
src = pathlib.Path(sys.argv[1]).read_text(encoding="ascii")
old = """\tif (object->ref_count != 0 && !vm_page_try_remove_all(m)) {
\t\tvm_page_xunbusy(m);
\t\tvm_page_free(m_new);
\t\treturn (EBUSY);
\t}
"""
new = "\t/* P4-N2 mutation: pmap_remove_all skipped */\n"
if src.count(old) != 1:
    raise SystemExit("P4-N2 anchor count != 1")
pathlib.Path(sys.argv[2]).write_text(src.replace(old, new), encoding="ascii")
PY
gate_migrate_mutant p4-n2 "$mutant" 0 "source page still has"

# P4-N3: publish the destination before its contents are copied.
mutant=$work/p4-n3.c
python3 -B - "$migrate" "$mutant" <<'PY'
import pathlib, sys
src = pathlib.Path(sys.argv[1]).read_text(encoding="ascii")
old = "\tpmap_copy_page(m, m_new);\n"
new = "\t/* P4-N3 mutation: copy elided before publish */\n"
if src.count(old) != 1:
    raise SystemExit("P4-N3 anchor count != 1")
pathlib.Path(sys.argv[2]).write_text(src.replace(old, new), encoding="ascii")
PY
gate_migrate_mutant p4-n3 "$mutant" 0 "published before its contents were copied"

printf 'SIX_MTS_PAGER_SUITE_OK repeats=%s\n' "$repeats"
