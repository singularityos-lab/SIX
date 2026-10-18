#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

import pathlib
import sys


ROOT = pathlib.Path(sys.argv[1]).resolve()


def read(relative):
    return (ROOT / relative).read_text(encoding="ascii")


def function(source, name):
    marker = "\n" + name + "("
    start = source.find(marker)
    if start == -1:
        raise SystemExit(f"missing function: {name}")
    brace = source.find("{", start)
    depth = 0
    for index in range(brace, len(source)):
        if source[index] == "{":
            depth += 1
        elif source[index] == "}":
            depth -= 1
            if depth == 0:
                return source[brace:index + 1]
    raise SystemExit(f"unterminated function: {name}")


def require(source, marker, label):
    if marker not in source:
        raise SystemExit(f"missing {label}: {marker}")


pager_h = read("sys/vm/vm_pager.h")
pager_c = read("sys/vm/vm_pager.c")
page_c = read("sys/vm/vm_page.c")
mts_c = read("sys/vm/six_mts_pager.c")

dispatch = function(pager_h, "vm_pager_page_insert_pre")
require(dispatch, "method != NULL ? method(object, pindex) : TRUE",
        "optional pager reservation default")
require(pager_c, "FIX(page_insert_pre);", "dynamic pager inheritance")
require(pager_c, "FIX(page_insert_abort);", "dynamic pager abort inheritance")
require(mts_c, ".pgo_page_insert_pre = six_mts_page_reserve",
        "MTS reservation callback")
require(mts_c, ".pgo_page_insert_abort = six_mts_page_abort",
        "MTS cancellation callback")
abort_dispatch = function(pager_h, "vm_pager_page_insert_abort")
require(abort_dispatch, "if (method != NULL)", "optional abort default")

insert = function(page_c, "vm_page_insert_lookup")
radix = insert.find("error = vm_radix_insert")
reserve = insert.find("vm_pager_page_insert_pre")
publish = insert.find("vm_page_insert_radixdone")
notify = insert.find("vm_pager_page_inserted")
if min(radix, reserve, publish, notify) == -1 or not (
        reserve < radix < publish < notify):
    raise SystemExit("fresh page reservation is not before radix allocation")
identity = insert.find("m->object = object")
if identity == -1 or not reserve < identity < radix:
    raise SystemExit("refused admission changes the page identity")
rollback = insert[radix:publish]
require(rollback, "vm_pager_page_insert_abort(object, pindex)",
        "fresh page reservation rollback")
require(rollback, "m->object = NULL", "fresh page object rollback")
require(rollback, "m->ref_count &= ~VPRC_OBJREF",
        "fresh page reference rollback")
if not rollback.index("m->ref_count &= ~VPRC_OBJREF") < rollback.index(
        "vm_pager_page_insert_abort(") < rollback.index("return (ENOMEM)"):
    raise SystemExit("radix failure returns before cancellation")

rename = function(page_c, "vm_page_iter_rename")
reserve = rename.find("vm_pager_page_insert_pre")
remove = rename.find("vm_radix_iter_remove")
publish = rename.find("vm_page_insert_radixdone")
if min(reserve, remove, publish) == -1 or not reserve < remove < publish:
    raise SystemExit("renamed page reservation is not before source removal")
require(rename[reserve:remove], "vm_radix_remove",
        "renamed page destination rollback")

reserve_fn = function(mts_c, "six_mts_page_reserve")
require(reserve_fn, "M_NOWAIT", "nonblocking MTS reservation")
require(reserve_fn, "SIX_DOMAIN_ACTIVE", "live domain reservation check")
require(reserve_fn, "sds_generation", "generation reservation check")
require(reserve_fn, "SIX_MTS_SOFTC_MANAGED", "managed fail-closed check")

inserted = function(mts_c, "six_mts_page_inserted")
require(inserted, "sm_reserved--", "reservation consumption")
for forbidden in ("M_WAITOK", "malloc(", "six_domain_charge_acquire"):
    if forbidden in inserted:
        raise SystemExit(f"fallible page publication callback: {forbidden}")
aborted = function(mts_c, "six_mts_page_abort")
for marker in ("SLIST_FIRST(&sc->sm_pending)", "sm_reserved--",
               "sm_charged -= PAGE_SIZE", "six_mts_charge_node_free(node)"):
    require(aborted, marker, "pending reservation cancellation")
if not aborted.index("mtx_unlock(&sc->sm_lock)") < aborted.index(
        "six_mts_charge_node_free(node)"):
    raise SystemExit("page cancellation frees quota under the pager lock")
for forbidden in ("M_WAITOK", "malloc(", "six_domain_effect_enter("):
    if forbidden in aborted:
        raise SystemExit(f"fallible page cancellation callback: {forbidden}")

allocate = function(mts_c, "six_mts_pager_alloc")
require(allocate, "managed = mac_six_cred_is_managed(cred)",
        "managed allocation detection")
require(allocate, "if (managed && domain == NULL)\n\t\t\treturn (NULL)",
        "managed COW fail-closed gate")
require(allocate, "six_handle_domain_borrow_epoch(curproc,",
        "legacy allocation domain binding")
require(allocate, "policy_epoch = subject.mst_policy_epoch",
        "credential allocation saved epoch")
require(allocate, "mac_six_effect_guard_enter(six_domain_grant_set(domain)",
        "implicit allocation MAC publication guard")
anonymous = function(mts_c, "six_mts_object_alloc_anon")
require(anonymous, "allocation.sma_domain = domain",
        "anonymous allocation explicit domain")
require(anonymous, "allocation.sma_generation = generation",
        "anonymous allocation explicit generation")
require(anonymous, "domain == NULL || generation == 0",
        "anonymous allocation missing binding denial")

print("SIX_MTS_RESERVATION_SOURCE_OK fresh_rollback=1 rename_rollback=1 "
      "optional=1 nowait=1 fail_closed=1 cow_managed=bound "
      "publish_fallible=0 reserve_before_radix=1 abort=1")
