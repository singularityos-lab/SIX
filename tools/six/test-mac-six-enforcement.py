#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SOURCE = (ROOT / "sys/security/mac_six/mac_six.c").read_text()
HEADER = (ROOT / "sys/security/mac_six/mac_six.h").read_text()

options = (ROOT / "sys/conf/options").read_text().splitlines()
for name, header in (
    ("SIX", "opt_global.h"),
    ("SIX_MTS", "opt_six.h"),
    ("SIX_TPM", "opt_six.h"),
    ("SIX_DEVELOPMENT_NATIVE", "opt_six.h"),
):
    rows = [line.split() for line in options if line.split()[:1] == [name]]
    if rows != [[name, header]]:
        raise SystemExit(f"inconsistent SIX kernel option header: {name}")
for path, include in (
    ("sys/conf/kern.pre.mk", "-include opt_global.h"),
    ("sys/conf/kmod.mk", "-include ${KERNBUILDDIR}/opt_global.h"),
):
    if include not in (ROOT / path).read_text():
        raise SystemExit(f"missing shared SIX kernel option header: {path}")


def function(name: str, source: str = SOURCE) -> str:
    marker = f"\n{name}("
    start = source.find(marker)
    if start < 0:
        raise SystemExit(f"missing function: {name}")
    brace = source.find("{", start)
    depth = 0
    for offset in range(brace, len(source)):
        if source[offset] == "{":
            depth += 1
        elif source[offset] == "}":
            depth -= 1
            if depth == 0:
                return source[start : offset + 1]
    raise SystemExit(f"unterminated function: {name}")


bind = function("mac_six_cred_bind")
enter = bind.find("mac_six_effect_guard_enter(")
pause = bind.find("mac_six_bind_test_pause(")
publish = bind.find("mac_six_cred_bind_impl(")
leave = bind.find("mac_six_effect_guard_exit(")
if min(enter, pause, publish, leave) < 0 or not enter < pause < publish < leave:
    raise SystemExit("unguarded context publication")

bind_impl = function("mac_six_cred_bind_impl")
if "mac_six_effect_guard_check(" not in bind_impl:
    raise SystemExit("context publication does not validate its guard")

domain_bind = function("mac_six_cred_bind_domain")
for expected in (
    "domain == NULL", "six_domain_grant_set(domain)",
    "if (guard == NULL)", "guard = &local_guard",
    "confinement_flags, guard, domain)",
    "mac_six_effect_guard_exit(&local_guard)",
):
    if expected not in domain_bind:
        raise SystemExit(f"missing domain binding boundary: {expected}")
if "mac_six_effect_guard_exit(guard)" in domain_bind:
    raise SystemExit("domain binding retires a caller-owned guard")

context_alloc = function("mac_six_context_alloc")
reserve = context_alloc.index("six_domain_charge_try_acquire(")
allocate = context_alloc.index("context = malloc(")
if not reserve < allocate:
    raise SystemExit("context allocation precedes memory admission")
if "six_domain_charge_release(memory)" not in function("mac_six_context_drop"):
    raise SystemExit("context teardown does not release memory admission")

for name in ("mac_six_procdesc_tag_alloc", "mac_six_procdesc_grant_alloc"):
    allocator = function(name)
    if "owner == NULL" not in allocator or "generation == 0" not in allocator:
        raise SystemExit(f"missing procdesc accounting identity: {name}")
    if not allocator.index("six_domain_charge_try_acquire(owner,") < allocator.index(
        "malloc("
    ):
        raise SystemExit(f"procdesc allocation precedes admission: {name}")
    if "M_WAITOK" in allocator:
        raise SystemExit(f"procdesc admission may sleep under a lock: {name}")
for name in ("mac_six_procdesc_tag_drop", "mac_six_procdesc_grant_drop"):
    if "six_domain_charge_release(memory)" not in function(name):
        raise SystemExit(f"missing procdesc quota release: {name}")
process_tests = function("mac_six_process_selftest")
if "mac_six_procdesc_accounting_selftest(first, owner)" not in process_tests:
    raise SystemExit("procdesc accounting fixture is not wired into its gate")
procdesc_tests = function("mac_six_procdesc_accounting_selftest")
for expected in (
    "generation + 1", "!= EDQUOT", "!= ESTALE",
    "status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != memory",
    "mac_six_procdesc_grant_drop(grant)",
    "six_domain_controller_release(&controller)",
):
    if expected not in procdesc_tests:
        raise SystemExit(f"missing procdesc accounting case: {expected}")

domain_lookup = function("mac_six_cred_domain")
if "if (context->msc_domain == NULL)\n\t\treturn (EAUTH);" not in domain_lookup:
    raise SystemExit("managed credential accepts a missing domain")

resource_source = (ROOT / "sys/security/mac_six/six_resource.c").read_text()
cache_alloc = function("six_resource_tag_alloc_cache", resource_source)
for expected in (
    "six_domain_effect_enter(domain", "six_domain_cache_owner_hold(domain)",
    "six_resource_tag_alloc_domain(key, owner",
    "six_domain_drop(owner)", "six_domain_effect_exit(&effect)",
):
    if expected not in cache_alloc:
        raise SystemExit(f"missing cache-tag ownership boundary: {expected}")

prepare = function("mac_six_vnode_resource_prepare")
if "six_resource_tag_alloc_cache(" not in prepare:
    raise SystemExit("vnode preparation does not reserve its cache tag")
if "MAC_SIX_SLOT_SET(" in prepare or "vn_extattr_set(" in prepare:
    raise SystemExit("vnode preparation publishes a label")

persist = function("mac_six_vnode_resource_persist")
write = persist.index("vn_extattr_set(")
publish = persist.index("MAC_SIX_SLOT_SET(vp->v_label, tag)")
if not write < publish:
    raise SystemExit("persistent tag is published before the write")
if "six_resource_tag_alloc" in persist or "malloc(" in persist:
    raise SystemExit("persistent tag commit allocates metadata")
if "MAC_SIX_RESOURCE_SLOT(vp->v_label) != tag" not in persist:
    raise SystemExit("persistent tag commit accepts a different cached tag")

handle_source = (ROOT / "sys/six/six_handle.c").read_text()
identity = function("six_identity_alloc_domain", handle_source)
if "six_object_alloc_domain(table, &object)" not in identity or "malloc(" in identity:
    raise SystemExit("identity metadata bypasses its domain admission")
owned_set = function("mac_six_grant_set_alloc_owned")
if not owned_set.index("six_domain_charge_try_acquire(") < owned_set.index(
    "grant_set = mac_six_grant_set_alloc("
):
    raise SystemExit("owned grant set is allocated before supervisor admission")
if "sizeof(*grant_set), owner_generation, &memory" not in owned_set:
    raise SystemExit("grant-set metadata uses the target generation as its payer")
set_drop = function("mac_six_grant_set_drop")
if not set_drop.index("free(grant_set,") < set_drop.index(
    "six_domain_charge_release(memory)"
):
    raise SystemExit("grant-set quota is released before its last reference")
for name in ("six_domain_publish", "sys_six_developer_ticket_create"):
    publisher = function(name, handle_source)
    if "six_identity_alloc_domain(" not in publisher or (
        "mac_six_grant_set_alloc_owned(" not in publisher
    ):
        raise SystemExit(f"missing independent domain metadata charges: {name}")
    if "sizeof(*launch) + sizeof(struct six_object)" in publisher:
        raise SystemExit(f"domain identity storage is charged twice: {name}")
bootstrap_objects = function("six_handle_bootstrap_metadata_charge", handle_source)
for field in (
    "sht_image_object", "sht_principal_object", "sht_domain_object", "sht_power_object",
):
    if field not in bootstrap_objects:
        raise SystemExit(f"missing bootstrap metadata reservation: {field}")
onexec = function("six_handle_onexec", handle_source)
domain = onexec.index("six_handle_domain_bootstrap(table)")
metadata = onexec.index("six_handle_bootstrap_metadata_charge(table)")
publish = onexec.index("six_handle_install_object(")
if not domain < metadata < publish:
    raise SystemExit("bootstrap metadata is published without its memory reservation")

for name in (
    "six_image_alloc", "six_seal_alloc", "six_compat_ticket_alloc",
    "six_event_alloc", "six_task_alloc",
):
    constructor = function(name, handle_source)
    if "six_object_alloc_domain(table, &object)" not in constructor:
        raise SystemExit(f"missing metadata admission: {name}")
    if "malloc(" in constructor:
        raise SystemExit(f"unaccounted metadata allocation: {name}")
for name in (
    "six_event_create_value", "six_image_seal_value",
    "sys_six_compat_image_admit", "sys_six_compat_ticket_create",
    "sys_six_developer_image_admit", "sys_six_developer_ticket_create",
    "sys_six_portal_request_create", "six_portal_test_request",
):
    creator = function(name, handle_source)
    if "six_handle_install_object(table, object," not in creator:
        raise SystemExit(f"missing handle admission: {name}")
    if "six_object_drop(object)" not in creator:
        raise SystemExit(f"missing staged object cleanup: {name}")
    if "six_grant_alloc_root(" in creator:
        raise SystemExit(f"unaccounted root grant: {name}")

for name in ("six_task_fork", "sys_six_developer_spawn"):
    creator = function(name, handle_source)
    allocate = creator.index("six_task_alloc(")
    reserve = creator.index("six_handle_grant_alloc(")
    fork = creator.index("fork1(td, &fr)")
    if not allocate < reserve < fork:
        raise SystemExit(f"task publication precedes metadata admission: {name}")
    if "six_grant_alloc_root(" in creator:
        raise SystemExit(f"unaccounted task root grant: {name}")

thread_alloc = function("six_thread_state_alloc", handle_source)
if not thread_alloc.index("six_domain_charge_try_acquire(") < thread_alloc.index(
    "state = malloc("
):
    raise SystemExit("thread-state allocation precedes its own memory admission")
if "state->sts_memory_charge = memory" not in thread_alloc:
    raise SystemExit("thread-state memory belongs to its handle rather than its record")
thread_drop = function("six_thread_state_drop", handle_source)
if not thread_drop.index("free(state,") < thread_drop.index(
    "six_domain_charge_release(memory_charge)"
):
    raise SystemExit("thread-state memory is released before its last reference")
thread_dtor = function("six_thread_dtor", handle_source)
if "sts_memory_charge" in thread_dtor:
    raise SystemExit("thread exit releases memory still retained by a joiner")
thread_create = function("sys_six_thread_create", handle_source)
reserve = thread_create.index("six_thread_state_alloc(")
retain = thread_create.index("six_thread_state_hold(state)")
publish = thread_create.index("six_handle_install_locked(")
initialize = thread_create.index("thread_create(td,")
release = thread_create.index("six_thread_state_drop(state)")
if not reserve < retain < publish < initialize < release:
    raise SystemExit("thread initialization does not retain its published state")
if "sizeof(*state) + sizeof(*object)" in thread_create:
    raise SystemExit("thread state is charged twice")
thread_tests = function("six_thread_state_accounting_tests", handle_source)
for expected in (
    "admit_error != EDQUOT", "thread.td_six_thread = state",
    "six_handle_install_object(table, object, SIX_RIGHTS_THREAD,",
    "six_handle_close_value(table, &handle)",
    "six_thread_dtor(NULL, &thread)", "!state->sts_exited",
    "status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != sizeof(*state)",
    "status.sds_used[SIX_DOMAIN_CHARGE_TASK] != 0",
):
    if expected not in thread_tests:
        raise SystemExit(f"missing thread-state lifetime case: {expected}")
if "six_thread_state_accounting_tests()" not in function(
    "six_handle_authority_race_main", handle_source
):
    raise SystemExit("thread-state accounting fixture is not wired into its gate")

transition_alloc = function("six_task_transition_alloc", handle_source)
table_alloc = function("six_handle_table_alloc_domain", handle_source)
if not table_alloc.index("six_domain_charge_try_acquire(") < table_alloc.index(
    "table = six_handle_table_alloc_common("
):
    raise SystemExit("handle-table storage precedes domain admission")
if "six_domain_grant_set(domain)" not in table_alloc:
    raise SystemExit("bound handle table constructs an unrelated grant set")
table_drop = function("six_handle_table_drop", handle_source)
if not table_drop.index("free(table,") < table_drop.index(
    "six_domain_charge_release(memory)"
):
    raise SystemExit("handle-table quota is released before its last reference")
for name in ("six_handle_onexec", "six_handle_table_clone", "sys_six_domain_launch"):
    if "six_handle_table_alloc_domain(" not in function(name, handle_source):
        raise SystemExit(f"missing bound handle-table admission: {name}")
bootstrap_domain = function("six_handle_domain_bootstrap", handle_source)
if "&table->sht_memory_charge" not in bootstrap_domain:
    raise SystemExit("bootstrap handle table is never charged after domain creation")
if not transition_alloc.index("six_domain_charge_try_acquire(") < transition_alloc.index(
    "transition = malloc("
) or "exec_map_entry_size" not in transition_alloc:
    raise SystemExit("task transition precedes its record and argument admission")
if "kind != SIX_TASK_TRANSITION_REPLACE" not in transition_alloc or (
    "kind != SIX_TASK_TRANSITION_COMPAT" not in transition_alloc
):
    raise SystemExit("managed transition admission accepts bootstrap")
transition_drop = function("six_task_transition_free", handle_source)
if not transition_drop.index("free(transition,") < transition_drop.index(
    "six_domain_charge_release(memory)"
):
    raise SystemExit("task transition releases quota before its storage")
replace = function("sys_six_task_replace", handle_source)
if not replace.index("six_task_transition_alloc(") < replace.index("exec_alloc_args("):
    raise SystemExit("replacement arguments bypass admission")
ticket_consume = function("six_compat_ticket_consume", handle_source)
precheck = ticket_consume.index("six_compat_ticket_validate(table, ticket, false)")
reserve = ticket_consume.index("six_task_transition_alloc(")
mark = ticket_consume.index("six_compat_ticket_validate_and_mark(")
transfer = ticket_consume.index("transition->stt_previous = table")
if not precheck < reserve < mark < transfer:
    raise SystemExit("compatibility ticket is consumed before transition admission")
if "six_task_transition_free(transition)" not in ticket_consume:
    raise SystemExit("failed compatibility recheck retains transition quota")
if "ticket->so_ticket_task_generation + 1" not in ticket_consume:
    raise SystemExit("compatibility generation is not taken from the bound ticket")
ticket_validate = function("six_compat_ticket_validate", handle_source)
if "if (consume)\n\t\t\tticket->so_ticket_consumed = true;" not in ticket_validate:
    raise SystemExit("compatibility precheck consumes the ticket")
onexec = function("six_handle_onexec", handle_source)
bootstrap = onexec.index("six_handle_domain_bootstrap(table)")
charge = onexec.index("&transition->stt_memory_charge", bootstrap)
if not bootstrap < charge < onexec.index("six_handle_install_object("):
    raise SystemExit("bootstrap transition is published without its domain charge")
transition_tests = function("six_task_transition_accounting_tests", handle_source)
for expected in (
    "admit_error != EINVAL", "admit_error != EDQUOT", "memory - 1",
    "status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != memory",
    "status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != 0",
    "six_handle_table_drop(table)", "six_task_transition_free(transition)",
    "admit_error != EAUTH", "admit_error != ESTALE", "sizeof(*table) - 1",
    "status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != sizeof(*table)",
    "refcount_acquire(&table->sht_refs)",
):
    if expected not in transition_tests:
        raise SystemExit(f"missing transition quota case: {expected}")
if "six_task_transition_accounting_tests()" not in function(
    "six_handle_authority_race_main", handle_source
):
    raise SystemExit("transition accounting fixture is not wired into its gate")

start_alloc = function("six_developer_start_alloc", handle_source)
reserve = start_alloc.index("six_domain_charge_try_acquire(")
allocate = start_alloc.index("start = malloc(")
if not reserve < allocate or "exec_map_entry_size" not in start_alloc:
    raise SystemExit("developer start does not admit its exec argument storage")
start_drop = function("six_developer_start_drop", handle_source)
if not start_drop.index("exec_free_args(") < start_drop.index(
    "six_domain_charge_release(memory)"
):
    raise SystemExit("developer start releases quota before its arguments")
args = function("six_developer_args", handle_source)
if not args.index("six_domain_charge_try_acquire(") < args.index("strings = malloc("):
    raise SystemExit("developer strings precede metadata admission")
if "six_domain_charge_release(memory)" not in args:
    raise SystemExit("developer strings do not release metadata admission")
spawn = function("sys_six_developer_spawn", handle_source)
if not spawn.index("six_developer_spawn_desc_check(") < spawn.index(
    "six_developer_start_alloc("
):
    raise SystemExit("developer metadata admission precedes descriptor validation")

response_alloc = function("six_portal_response_alloc", handle_source)
if "six_object_alloc_domain(table, &response)" not in response_alloc:
    raise SystemExit("portal response storage bypasses metadata admission")
complete = function("six_portal_complete_table", handle_source)
precheck = complete.index("six_portal_completion_check_locked(")
reserve = complete.index("six_portal_response_alloc(")
recheck = complete.index("six_portal_completion_check_locked(", precheck + 1)
consume = complete.index("six_domain_request_complete(")
publish = complete.index("request->so_portal_response = response")
if not precheck < reserve < recheck < consume < publish:
    raise SystemExit("portal completion consumes its nonce before admission")

collect = function("six_portal_collect_value", handle_source)
for expected in (
    "six_domain_charge_domain(handles) != table->sht_domain_control",
    "six_domain_charge_class(handles) != SIX_DOMAIN_CHARGE_HANDLE",
    "six_domain_charge_amount(handles) != 1",
    "six_domain_charge_try_acquire(table->sht_domain_control,",
    "six_domain_charge_ref(handles)",
    "response_grant->sg_handle_charge = handles",
    "response_grant->sg_memory_charge = memory",
):
    if expected not in collect:
        raise SystemExit(f"missing portal replacement admission: {expected}")
if "SIX_DOMAIN_CHARGE_HANDLE, 1" in collect:
    raise SystemExit("portal collection charges a second handle slot")

portal_tests = function("six_portal_kernel_tests", handle_source)
if "six_portal_accounting_tests(table, rights, scope)" not in portal_tests:
    raise SystemExit("portal accounting fixture is not wired into its gate")
accounting_tests = function("six_portal_accounting_tests", handle_source)
for expected in (
    "SIX_DOMAIN_CHARGE_MEMORY, 0", "SIX_DOMAIN_CHARGE_HANDLE, 0",
    "SIX_DOMAIN_CHARGE_REQUEST, 0", "SIX_DOMAIN_CHARGE_HANDLE, 1",
    "six_handle_pin(table, &request, &retained)",
    "response.sh_slot != request.sh_slot", "six_grant_drop(retained)",
    "status.sds_pending_requests != 0",
):
    if expected not in accounting_tests:
        raise SystemExit(f"missing portal accounting case: {expected}")

onexec = function("six_handle_onexec", handle_source)
bootstrap = onexec.index("six_image_alloc_bootstrap(imgp->vp)")
bootstrap_branch = onexec.rfind(
    "transition->stt_kind == SIX_TASK_TRANSITION_BOOTSTRAP", 0, bootstrap
)
if bootstrap_branch < 0 or "six_image_alloc(transition->stt_previous" not in onexec:
    raise SystemExit("replacement uses an unaccounted bootstrap image")

state_alloc = function("six_state_alloc", handle_source)
if "mac_six_vnode_resource_prepare(" not in state_alloc:
    raise SystemExit("STATE allocation does not prepare its tag")
if "mac_six_vnode_resource_persist(" in state_alloc:
    raise SystemExit("STATE allocation writes before all reservations")

admit = function("sys_six_state_admit", handle_source)
stages = [admit.index(step) for step in (
    "six_state_alloc(", "six_handle_grant_alloc(",
    "six_handle_reserve_locked(", "mac_six_vnode_resource_persist(",
    "six_handle_publish_locked(", "VOP_UNLOCK(", "copyout(",
)]
if stages != sorted(stages):
    raise SystemExit("STATE admission publishes before staging or persistence")
for expected in (
    "if (reserved)", "she_reserved = false", "six_grant_drop(grant)",
    "six_object_drop(object)", "six_handle_close_value(table, &state)",
):
    if expected not in admit:
        raise SystemExit(f"missing STATE admission cleanup: {expected}")

state_activate = function("sys_six_state_activate", handle_source)
for expected in (
    "so_sxi_policy_epoch != table->sht_policy_epoch",
    "six_sxi_trust_epoch_valid(", "SIX_SXI_ENTRY_READONLY",
):
    if expected not in state_activate:
        raise SystemExit(f"missing STATE image validation: {expected}")
if not state_activate.index("six_sxi_image_policy_check(") < (
    state_activate.index("record->ssr_phase = SIX_STATE_PHASE_ACTIVE")
):
    raise SystemExit("STATE activation validates its image after publication")
for name in ("sys_six_state_freeze", "sys_six_state_activate"):
    state_change = function(name, handle_source)
    if not state_change.index("copyout(&receipt,") < (
        state_change.index("sx_xunlock(&record->ssr_lock)")
    ) < state_change.index("six_resource_guard_exit(&resource_guard)"):
        raise SystemExit(f"STATE receipt escapes its lifecycle guard: {name}")

state_grant = function("sys_six_state_grant", handle_source)
stages = [state_grant.index(step) for step in (
    "six_handle_context_verify(target_table, cred)",
    "mac_six_effect_guard_enter(target_table->sht_grant_set,",
    "six_state_child_alloc(", "six_handle_install_locked(target_table,",
    "copyout(&handle,", "six_handle_close_value(target_table, &handle)",
    "mac_six_effect_guard_exit(&target_effect)",
    "sx_sunlock(&record->ssr_lock)",
)]
if stages != sorted(stages):
    raise SystemExit("STATE target handoff escapes its guards")
for expected in (
    "target.stt_proc->p_ucred != cred", "so_sxi_policy_epoch !=",
    "six_sxi_trust_epoch_valid(target_image->so_sxi_trust_epoch)",
):
    if expected not in state_grant:
        raise SystemExit(f"missing STATE target check: {expected}")

state_hash = function("six_state_hash_locked", handle_source)
if not state_hash.index("six_domain_charge_try_acquire(") < (
    state_hash.index("malloc(PAGE_SIZE,")
) < state_hash.index("free(buffer,") < state_hash.rindex(
    "six_domain_charge_release(memory)"
):
    raise SystemExit("STATE hashing bypasses its scratch memory admission")
if "M_WAITOK" in state_hash or "return (ENOMEM)" not in state_hash:
    raise SystemExit("STATE scratch allocation is not bounded and nonblocking")

reserve_slot = function("six_handle_reserve_locked", handle_source)
if "!entry->she_reserved" not in reserve_slot:
    raise SystemExit("handle allocator reuses an admission reservation")
validate = function("six_handle_validate_locked", handle_source)
if "if (entry->she_grant == NULL)" not in validate:
    raise SystemExit("handle lookup exposes an unpublished reservation")
publish_slot = function("six_handle_publish_locked", handle_source)
if "malloc(" in publish_slot or "six_domain_charge" in publish_slot:
    raise SystemExit("handle publication performs late admission")

bind_pause = function("mac_six_bind_test_pause")
for expected in ("mbtg_reached = true", "while (!gate->mbtg_release)"):
    if expected not in bind_pause:
        raise SystemExit(f"missing bind pause synchronization: {expected}")

revoke_wait = function("mac_six_bind_test_wait_revoking")
for expected in (
    "state == MAC_SIX_GRANT_SET_REVOKING",
    "active_effects == 1",
    "!mac_six_bind_test_done(revoke_work)",
):
    if expected not in revoke_wait:
        raise SystemExit(f"missing revoke wait assertion: {expected}")

worker = function("mac_six_bind_test_worker")
for expected in ("mac_six_cred_bind(", "mac_six_grant_set_revoke("):
    if expected not in worker:
        raise SystemExit(f"missing concurrent worker operation: {expected}")

selftest = function("mac_six_effect_guard_selftest")
for expected in (
    "domain_generation + 1",
    "policy_epoch + 1",
    "mac_six_bind_test_gate_init(",
    "MAC_SIX_BIND_TEST_BIND",
    "MAC_SIX_BIND_TEST_REVOKE",
    "mac_six_bind_test_wait_revoking(",
    "MAC_SIX_GRANT_SET_DEAD",
    "active_effects != 0",
    "!= ECANCELED",
    "mac_six_cred_match(",
):
    if expected not in selftest:
        raise SystemExit(f"missing negative coverage: {expected}")

kernel_selftest = function("mac_six_selftest")
if "error = mac_six_effect_guard_selftest();" not in kernel_selftest:
    raise SystemExit("effect guard self-test is disconnected")

selftest_main = function("mac_six_selftest_main")
marker = "SIX_MAC_EFFECT_GUARD_OK bind-race=1"
if marker not in selftest_main:
    raise SystemExit("effect guard runtime marker is disconnected")

contract = "mac_six_cred_bind() holds a guard until context publication completes."
if contract not in HEADER:
    raise SystemExit("missing context publication lifecycle contract")

runner = (ROOT / "tools/six/build-native-abi-tests.sh").read_text()
if "python3 \"$mac_six_source_gate\"" not in runner:
    raise SystemExit("source gate is not connected to the native ABI builder")

runtime_runner = (ROOT / "tools/six/run-native-abi-image.sh").read_text()
for expected in (
    "mac_effect_marker='SIX_MAC_EFFECT_GUARD_OK bind-race=1 '",
    "stale-generation=1 stale-epoch=1",
    "revoking=1 revoked=1 drain=1",
    'grep -Fx "$mac_effect_marker" "$normalized"',
):
    if expected not in runtime_runner:
        raise SystemExit(f"runtime marker is not gated: {expected}")

developer_bind = function("mac_six_developer_bind")
for expected in (
    "cred == issuer",
    "cred->cr_ref == 1 && cred->cr_users == 0",
    "old_context != mac_six_context_get(issuer)",
    "child_grants == issuer_grants",
    "MAC_SIX_CONTEXT_NATIVE | MAC_SIX_CONTEXT_LAUNCH_ROOT",
    "principal_id == token.mst_principal_id",
    "uid == 0 || gid == 0",
    "mac_six_effect_guard_enter(issuer_grants",
    "six_domain_effect_enter(domain",
    "mac_six_effect_guard_enter(child_grants",
    "change_svuid(cred, uid)",
    "crsetgroups_and_egid(cred, 0, NULL, gid)",
    "change_svgid(cred, gid)",
    "MAC_SIX_CONTEXT_COMPAT | MAC_SIX_CONTEXT_DEVELOPER",
):
    if expected not in developer_bind:
        raise SystemExit(f"missing developer admission boundary: {expected}")

publish = developer_bind.index("MAC_SIX_SLOT_SET(cred->cr_label, context)")
if not developer_bind.index("mac_six_effect_guard_enter(child_grants") < publish:
    raise SystemExit("unguarded developer context publication")
if not publish < developer_bind.index("mac_six_effect_guard_exit(&child_guard)"):
    raise SystemExit("developer context guard retired before publication")

for name in (
    "mac_six_cred_check_relabel", "mac_six_cred_check_setcred",
    "mac_six_cred_check_setegid", "mac_six_cred_check_seteuid",
    "mac_six_cred_check_setgid", "mac_six_cred_check_setgroups",
    "mac_six_cred_check_setregid", "mac_six_cred_check_setresgid",
    "mac_six_cred_check_setresuid", "mac_six_cred_check_setreuid",
    "mac_six_cred_check_setuid", "mac_six_priv_check",
):
    if "mac_six_cred_locked(" not in function(name):
        raise SystemExit(f"developer credentials are mutable through {name}")

fork_source = (ROOT / "sys/kern/kern_fork.c").read_text()
descriptor_source = (ROOT / "sys/kern/kern_descrip.c").read_text()
event_source = (ROOT / "sys/kern/kern_event.c").read_text()
receipt_copyout = function("kqueue_receipt_copyout", event_source)
for expected in (
    "kqueue_allocation_bind(td->td_proc, td->td_ucred",
    "six_domain_charge_domain(kq->kq_memory)",
    "kq->kq_generation, kq->kq_policy_epoch",
    "kqueue_allocation_exit(&queue)", "kqueue_allocation_exit(&caller)",
    "return (error)",
):
    if expected not in receipt_copyout:
        raise SystemExit(f"missing receipt delivery admission: {expected}")
if not receipt_copyout.index("kqueue_allocation_enter(") < (
    receipt_copyout.index("error = k_ops->k_copyout(")
) < receipt_copyout.index("kqueue_allocation_exit(&queue)"):
    raise SystemExit("receipt delivery is outside its admission effects")
queue_kevent = function("kqueue_kevent", event_source)
if not queue_kevent.index("nchanges < 0 || nevents < 0") < (
    queue_kevent.index("k_ops->k_copyin(")
) < queue_kevent.index("kqueue_register("):
    raise SystemExit("invalid event counts can apply queue changes")
receipt = queue_kevent[queue_kevent.index("error = kqueue_receipt_copyout("):]
if not receipt.index("if (error != 0)") < receipt.index("return (error)") < (
    receipt.index("nerrors++")
):
    raise SystemExit("failed receipt copyout advances its delivered count")
if "(void)k_ops->k_copyout(" in queue_kevent:
    raise SystemExit("receipt delivery discards its copyout error")
descriptor_copy = function("fdcopy", descriptor_source)
if descriptor_copy.count("error = ops->fo_fork(") != 2:
    raise SystemExit("descriptor fork passes discard copy errors")
for expected in (
    "*newfdpp = NULL", "error == EOPNOTSUPP",
    "fdescfree_fds(curthread, newfdp, false)", "return (error)",
):
    if expected not in descriptor_copy:
        raise SystemExit(f"missing descriptor copy rollback: {expected}")
descriptor_unshare = function("fdunshare", descriptor_source)
if not descriptor_unshare.index("if (error != 0)") < descriptor_unshare.index(
    "fdescfree(td)"
):
    raise SystemExit("failed descriptor unshare drops the original table")
descriptor_free = function("fdescfree_fds", descriptor_source)
if "if (close)" not in descriptor_free or "fdrop(fp, td)" not in descriptor_free:
    raise SystemExit("staged descriptor rollback may release caller record locks")
child_prepare = function("do_fork", fork_source)
if not child_prepare.index("error = fdcopy(") < child_prepare.index(
    "p2->p_pid = fork_findpid("
) < child_prepare.index("LIST_INSERT_HEAD(&allproc"):
    raise SystemExit("fallible descriptor copy follows child publication")
for name in ("kqueue_fork_copy_knote", "kqueue_fork_copy_list", "kqueue_fork_copy"):
    if "return (error)" not in function(name, event_source):
        raise SystemExit(f"kqueue copy discards an operational error: {name}")
note_copy = function("kqueue_fork_copy_knote", event_source)
if not note_copy.index("fhold(kn1->kn_fp)") < note_copy.index("fop->f_copy("):
    raise SystemExit("filter copy precedes its file hold")
queue_close = function("kqueue_close", event_source)
if "kqueue_release(kq->kq_forksrc, 0)" not in queue_close:
    raise SystemExit("unpopulated copied queue retains its source")
scan_enter = function("kqueue_scan_enter", event_source)
for expected in (
    "kqueue_allocation_enter(wait->caller, wait->generation",
    "wait->policy_epoch, &admission->caller)",
    "kq->kq_generation, kq->kq_policy_epoch",
    "knote_allocation_enter(kn, &admission->notes[slot])",
):
    if expected not in scan_enter:
        raise SystemExit(f"missing event delivery admission: {expected}")
scan = function("kqueue_scan", event_source)
if not scan.index("kqueue_scan_enter(") < scan.index(
    "if ((kn->kn_flags & EV_ONESHOT)"
):
    raise SystemExit("oneshot event snapshot precedes admission")
if "TAILQ_INSERT_HEAD(&kq->kq_head, kn, kn_tqe)" not in scan:
    raise SystemExit("event admission denial consumes its ready note")
retry = scan[scan.index("retry:"):scan.index("TAILQ_INSERT_TAIL")]
if not retry.index("kqueue_scan_exit(&admission)") < retry.index("msleep_sbt("):
    raise SystemExit("event delivery effects cross an empty-queue wait")
if not retry.index("kqueue_scan_exit(&admission)") < (
    retry.index("kqueue_scan_wait_prepare(&wait)")
) < retry.index("kqueue_scan_wait_check(&wait, kq)") < (
    retry.index("six_waiter_sleep_sbt(&wait.waiter, asbt, rsbt, true)")
):
    raise SystemExit("queue wait clears notification after authority sampling")
wait_init = function("kqueue_scan_wait_init", event_source)
for expected in (
    "wait->caller = allocation.ka_domain", "six_domain_hold(wait->caller)",
    "wait->generation = allocation.ka_generation",
    "wait->policy_epoch = allocation.ka_policy_epoch",
    "six_wait_link(&wait->links[0], &wait->waiter, kq)",
    "six_wait_link_authority(&wait->links[1], &wait->waiter)",
):
    if expected not in wait_init:
        raise SystemExit(f"missing original queue wait authority: {expected}")
wait_check = function("kqueue_scan_wait_check", event_source)
for expected in (
    "KQ_NOTOWNED(kq)", "kqueue_allocation_enter(wait->caller, wait->generation",
    "kq->kq_generation, kq->kq_policy_epoch", "kqueue_allocation_exit(&queue)",
    "kqueue_allocation_exit(&caller)",
):
    if expected not in wait_check:
        raise SystemExit(f"missing queue wait guard boundary: {expected}")
wait_destroy = function("kqueue_scan_wait_destroy", event_source)
if not wait_destroy.index("six_wait_unlink(&wait->links[0])") < (
    wait_destroy.index("six_waiter_destroy(")
) < wait_destroy.index("six_domain_drop(wait->caller)"):
    raise SystemExit("queue wait destroys storage before unlinking notifications")
if "kqueue_scan_wait_destroy(&wait)" not in scan[scan.index("done_nl:"):]:
    raise SystemExit("queue scan leaves a stack-backed wait link published")
wait_note = function("kqueue_scan_wait_note", event_source)
if not wait_note.index("kn_enter_flux(kn)") < (
    wait_note.index("kn->kn_status |= KN_SCAN")
) < wait_note.index("KQ_UNLOCK(kq)") < (
    wait_note.index("knote_authority_retired(kn)")
) < wait_note.index("KQ_LOCK(kq)") < (
    wait_note.index("kn_leave_flux(kn)")
):
    raise SystemExit("queue wait samples binding liveness without its flux pin")
for expected in ("*next = SLIST_NEXT(kn, kn_link)", "KQ_FLUXWAIT",
    "KN_DISABLED", "ECANCELED"):
    if expected not in wait_note:
        raise SystemExit(f"missing retired-note wait boundary: {expected}")
for forbidden in ("f_event(", "f_six_enter(", "malloc(", "k_copyout("):
    if forbidden in wait_note:
        raise SystemExit(f"retirement preflight changes readiness: {forbidden}")
wait_notes = function("kqueue_scan_wait_notes", event_source)
for expected in ("kq->kq_knlistsize", "kq->kq_knhashmask",
    "pending ? EAGAIN : 0", "else if (error != 0)"):
    if expected not in wait_notes:
        raise SystemExit(f"missing complete wait-note traversal: {expected}")
for name in ("knote_attach", "knote_drop_detached", "kqueue_register"):
    if "KQ_SIX_CHANGED(kq)" not in function(name, event_source):
        raise SystemExit(f"queue membership change does not invalidate preflight: {name}")
leave_flux = function("kn_leave_flux", event_source)
if "KQ_FLUX_WAKEUP(kn->kn_kq)" not in leave_flux or (
    "if (kn->kn_influx == 0)" in leave_flux
):
    raise SystemExit("drop waiter cannot wake when the flux count falls to one")
wait_source = (ROOT / "sys/six/six_wait.c").read_text()
notify = function("six_wait_notify_impl", wait_source)
if "sw_authority_notified = true" not in notify or "if (authority)" not in notify:
    raise SystemExit("flux notifications invalidate every completed authority preflight")
prepare = function("six_waiter_prepare_authority", wait_source)
if not prepare.index("authority = waiter->sw_authority_notified") < (
    prepare.index("waiter->sw_authority_notified = false")
) < prepare.index("waiter->sw_notified = false"):
    raise SystemExit("queue preflight loses an authority notification")
wait_prepare = function("kqueue_scan_wait_prepare", event_source)
if "six_waiter_prepare_authority(" not in wait_prepare or (
    "wait->notes_checked = false" not in wait_prepare
):
    raise SystemExit("authority changes do not invalidate cached wait preflight")
for expected in ("!wait.notes_checked", "wait.notes_checked = error == 0",
    "six_waiter_sleep_sbt(&wait.waiter, 0, 0, false)"):
    if expected not in scan:
        raise SystemExit(f"missing queue sleep behavior: {expected}")
if "six_wait_notify_authority(&six_authority_key)" not in function(
    "six_wait_authority_notify", wait_source
):
    raise SystemExit("authority retirement waits for a deferred worker to wake readers")
for expected in ("if (nkev != 0)", "if (admission.active)",
    "kqueue_scan_exit(&admission)"):
    if expected not in scan[:scan.index('msleep(kq,')]:
        raise SystemExit(f"missing event flux-wait boundary: {expected}")
final = scan[scan.index("done_nl:"):]
if not final.index("k_ops->k_copyout(") < final.index(
    "kqueue_scan_exit(&admission)"
):
    raise SystemExit("final event delivery admission ends before copyout")
if "kn->kn_fop->f_six_enter(kn, td," not in scan_enter:
    raise SystemExit("event delivery omits typed resource admission")
scan_exit = function("kqueue_scan_exit", event_source)
if not scan_exit.index("kqueue_delivery_exit(") < scan_exit.index(
    "kqueue_allocation_exit(&admission->notes[i])"
):
    raise SystemExit("event domain effects end before resource delivery guards")
delivery_exit = function("kqueue_delivery_exit", event_source)
for expected in ("delivery->sed_release(delivery->sed_arg)",
    "six_resource_guard_exit(&delivery->sed_resource)",
    "memset(delivery, 0, sizeof(*delivery))"):
    if expected not in delivery_exit:
        raise SystemExit(f"missing buffered event disposal: {expected}")
vfs_source = (ROOT / "sys/kern/vfs_subr.c").read_text()
vfs_enter = function("vfs_watch_enter_rights", vfs_source)
for expected in (
    "ASSERT_VOP_LOCKED(watch->vw_vp", "mac_six_cred_managed(cred)",
    "mac_six_vnode_resource_hold(watch->vw_vp, watch->vw_class",
    "tag != watch->vw_tag", "six_resource_guard_enter(tag, watch->vw_grant",
    "rights, guard)",
):
    if expected not in vfs_enter:
        raise SystemExit(f"missing original vnode watch admission: {expected}")
if "six_resource_guard_lookup(" in vfs_enter:
    raise SystemExit("vnode watch resumes with a replacement grant")
if "vfs_watch_enter_rights(watch, cred, watch->vw_rights, guard)" not in function(
    "vfs_watch_enter", vfs_source
):
    raise SystemExit("vnode event sampling changes its admitted rights")
vfs_alloc = function("vfs_watch_alloc", vfs_source)
for expected in (
    "vfs_watch_enter(source, cred, guard)", "tag = source->vw_tag",
    "watch->vw_grant = guard->srg_grant", "kn->kn_generation, &memory",
    "six_domain_charge_domain(kn->kn_memory)", "mflags = M_NOWAIT",
    "six_resource_grant_hold(watch->vw_grant)", "*watchp = NULL",
):
    if expected not in vfs_alloc:
        raise SystemExit(f"missing vnode binding construction boundary: {expected}")
if not vfs_alloc.index("six_domain_charge_try_acquire(") < (
    vfs_alloc.index("watch = malloc(")
):
    raise SystemExit("vnode binding storage precedes MEMORY admission")
vfs_drop = function("vfs_watch_drop", vfs_source)
if not vfs_drop.index("free(watch, M_VNODEPOLL)") < vfs_drop.index(
    "six_domain_charge_release(memory)"
):
    raise SystemExit("vnode binding refunds its storage before freeing it")
vfs_register = function("vfs_kqfilter", vfs_source)
if not vfs_register.index("vfs_watch_alloc(") < (
    vfs_register.index("kn->kn_hook = watch")
) < vfs_register.index("knlist_add(knl, kn, 1)") < (
    vfs_register.index("six_resource_guard_exit(&guard)")
):
    raise SystemExit("vnode registration leaves admission before publication")
vfs_delivery = function("filt_vfsenter", vfs_source)
if "vfs_watch_enter(watch, td->td_ucred, &delivery->sed_resource)" not in (
    vfs_delivery
):
    raise SystemExit("vnode delivery borrows registration credentials")
if vfs_source.count(".f_six_enter = filt_vfsenter") != 3:
    raise SystemExit("vnode resource delivery does not cover all standard filters")
if vfs_source.count(".f_six_retired = filt_vfsretired") != 3:
    raise SystemExit("vnode original grant retirement cannot wake an empty queue")
vfs_retired = function("filt_vfsretired", vfs_source)
for expected in ("six_resource_tag_revoked(watch->vw_tag)",
    "six_resource_grant_revoked(watch->vw_grant)"):
    if expected not in vfs_retired:
        raise SystemExit(f"missing vnode retirement identity: {expected}")
for name in ("filt_vfsread", "filt_vfswrite", "filt_vfsvnode"):
    sample = function(name, vfs_source)
    if "vfs_watch_cred(watch)" not in sample or "vfs_watch_enter(" not in sample:
        raise SystemExit(f"vnode sampling borrows producer authority: {name}")
    if "six_resource_guard_exit(&guard)" not in sample:
        raise SystemExit(f"vnode sample retains its resource effect: {name}")
vfs_copy = function("filt_vfscopy", vfs_source)
if "vfs_watch_alloc(kn, vp, cred, source, &guard, &watch)" not in vfs_copy:
    raise SystemExit("copied vnode filter has no independent original-grant binding")
if "vfs_watch_drop(source)" in vfs_copy:
    raise SystemExit("failed vnode filter copy drops the borrowed parent binding")
mq_source = (ROOT / "sys/kern/uipc_mqueue.c").read_text()
mq_resume = function("mqueue_admission_resume", mq_source)
if "six_resource_guard_lookup(" in mq_resume or (
    "admission->ma_grant, admission->ma_cred, admission->ma_rights" not in mq_resume
):
    raise SystemExit("paused MQ binding can select a replacement grant")
mq_bind = function("mqueue_admission_bind", mq_source)
for expected in (
    "admission->ma_grant = admission->ma_resource.srg_grant",
    "six_resource_grant_hold(admission->ma_grant)",
):
    if expected not in mq_bind:
        raise SystemExit(f"missing original MQ grant binding: {expected}")
if "six_resource_grant_drop(admission->ma_grant)" not in function(
    "mqueue_admission_exit", mq_source
):
    raise SystemExit("MQ admission retains its original grant after disposal")
mq_delivery = function("mqueue_binding_enter", mq_source)
for expected in ("admission->ma_grant", "cred, admission->ma_rights, guard",
    "mac_six_cred_managed(cred) ? EACCES : 0"):
    if expected not in mq_delivery:
        raise SystemExit(f"missing MQ event consumer boundary: {expected}")
if mq_source.count(".f_six_enter = filt_mqenter") != 2 or (
    ".f_six_enter = filt_mqfsenter" not in mq_source
):
    raise SystemExit("MQ event delivery hook is not wired to every MQ filter")
if mq_source.count(".f_six_retired = filt_mqretired") != 2 or (
    ".f_six_retired = filt_mqfsretired" not in mq_source
):
    raise SystemExit("MQ retirement hook is not wired to every MQ filter")
mq_retired = function("mqueue_admission_retired", mq_source)
for expected in ("six_resource_grant_revoked(admission->ma_grant)",
    "six_resource_tag_revoked(admission->ma_tag)", "!status.sds_epoch_retiring",
    "admission->ma_policy_epoch", "mac_six_grant_set_subject_retired("):
    if expected not in mq_retired:
        raise SystemExit(f"missing original MQ wait authority: {expected}")
mqfs_prepare = function("mqfs_watch_prepare", mq_source)
if "six_resource_grant_hold(admission.ma_grant)" not in mqfs_prepare:
    raise SystemExit("directory metadata watch does not retain its original grant")
mq_copy = function("mqueue_admission_copy_bind", mq_source)
if "admission->ma_grant = source->ma_grant" not in mq_copy or (
    "mqueue_binding_enter(source, cred, &admission->ma_resource)" not in mq_copy
):
    raise SystemExit("copied MQ watch selects a different resource grant")
for name in ("filt_mqenter", "filt_mqfsenter"):
    if "td->td_ucred,\n\t    &delivery->sed_resource" not in function(name, mq_source):
        raise SystemExit(f"MQ event hook ignores the actual consumer: {name}")
for name in ("filt_mqcopy", "filt_mqfscopy"):
    if "&old->mw_admission" not in function(name, mq_source):
        raise SystemExit(f"copied MQ filter loses the original grant: {name}")
if "tag != source->ma_tag" not in mqfs_prepare or (
    "source->ma_tag != mq->mq_tag" not in function("mqueue_watch_alloc", mq_source)
):
    raise SystemExit("copied MQ watch does not check its current resource tag")
inotify_source = (ROOT / "sys/kern/vfs_inotify.c").read_text()
inotify_retired = function("filt_inotifyretired", inotify_source)
for expected in ("inotify_authority_retired(&watch->authority)",
    "inotify_authority_retired(&sc->authority)"):
    if expected not in inotify_retired:
        raise SystemExit(f"missing inotify instance wait authority: {expected}")
if "snapshot" in inotify_retired.replace(
    "/* Revoked records are pruned separately; a mixed snapshot stays usable. */", ""
):
    raise SystemExit("one retired record cancels the whole inotify queue")
if ".f_six_retired = filt_inotifyretired" not in inotify_source:
    raise SystemExit("inotify instance retirement cannot wake an empty queue")
snapshot_alloc = function("inotify_snapshot_alloc", inotify_source)
if not snapshot_alloc.index("inotify_memory_acquire(") < snapshot_alloc.index(
    "snapshot = malloc("
):
    raise SystemExit("inotify readiness allocation precedes quota admission")
for expected in (
    "M_NOWAIT | M_ZERO", "inotify_record_enter(rec, &effect)",
    "record->binding = rec->binding", "record->object_grant = rec->object_grant",
    "refcount_acquire(&record->binding->refs)",
    "if (record->object_tag != NULL)", "if (record->object_grant != NULL)",
    "inotify_effect_exit(&effect)", "INTPTR_MAX - snapshot->bytes",
):
    if expected not in snapshot_alloc:
        raise SystemExit(f"missing inotify readiness dependency: {expected}")
if "six_resource_guard_lookup(" in snapshot_alloc:
    raise SystemExit("inotify readiness snapshot selects a replacement grant")
snapshot_drop = function("inotify_snapshot_drop", inotify_source)
if not snapshot_drop.index("free(snapshot, M_INOTIFY)") < snapshot_drop.index(
    "six_domain_charge_release(memory)"
):
    raise SystemExit("inotify readiness quota ends before its allocation")
if "inotify_snapshot_drop(watch->snapshot)" not in function(
    "inotify_knote_free", inotify_source
):
    raise SystemExit("inotify knote destruction retains its readiness snapshot")
snapshot_copy = function("filt_inotifycopy", inotify_source)
for expected in ("watch->snapshot = source->snapshot",
    "watch->snapshot_error = source->snapshot_error",
    "refcount_acquire(&watch->snapshot->refs)"):
    if expected not in snapshot_copy:
        raise SystemExit(f"copied inotify knote loses readiness: {expected}")
snapshot_event = function("filt_inotifyevent", inotify_source)
if "inotify_snapshot_alloc(sc, &watch->authority, &snapshot)" not in snapshot_event:
    raise SystemExit("inotify readiness snapshots are not sampled by the filter")
for expected in ("watch->snapshot_error = error", "kn->kn_flags |= EV_ERROR",
    "kn->kn_data = error", "kn->kn_flags &= ~EV_ERROR"):
    if expected not in snapshot_event:
        raise SystemExit(f"missing inotify snapshot allocation error: {expected}")
inotify_delivery = function("inotify_delivery_prepare", inotify_source)
for expected in (
    "inotify_actor_check(&watch->authority, td->td_proc, td->td_ucred)",
    "inotify_operation_enter(sc, td->td_proc, td->td_ucred",
    "if (sample && (kn->kn_flags & EV_ONESHOT) == 0)",
    "event = kn->kn_kevent", "refcount_acquire(&snapshot->refs)",
    "event.data > 0", "inotify_memory_acquire(&watch->authority, size, &memory)",
    "prepared->snapshot = snapshot", "prepared->registration = registration",
    "prepared->operation = operation", "six_domain_hold(prepared->registrant)",
    "six_domain_hold(prepared->instance)", "record->binding->grant, td->td_ucred",
    "record->object_grant, td->td_ucred", "delivery->sed_event.data = bytes",
    "delivery->sed_release = inotify_delivery_exit",
    "delivery->sed_rearm = inotify_delivery_rearm",
):
    if expected not in inotify_delivery:
        raise SystemExit(f"missing inotify event delivery boundary: {expected}")
if "six_resource_guard_lookup(" in inotify_delivery:
    raise SystemExit("inotify delivery selects a replacement record grant")
if not inotify_delivery.index("inotify_memory_acquire(") < inotify_delivery.index(
    "prepared = malloc("
):
    raise SystemExit("inotify delivery storage precedes quota admission")
inotify_exit = function("inotify_delivery_exit", inotify_source)
if not inotify_exit.index("inotify_effect_exit(&delivery->records[i])") < (
    inotify_exit.index("inotify_snapshot_drop(delivery->snapshot)")
):
    raise SystemExit("inotify delivery drops dependencies before their effects")
if not inotify_exit.index("free(delivery, M_INOTIFY)") < inotify_exit.index(
    "six_domain_charge_release(memory)"
):
    raise SystemExit("inotify delivery refunds storage before freeing it")
for name in ("inotify_enqueue", "inotify_dequeue", "inotify_retire_pending"):
    if "sc->pending_sequence++" not in function(name, inotify_source):
        raise SystemExit(f"inotify readiness change has no sequence update: {name}")
rearm = function("inotify_delivery_rearm", inotify_source)
for expected in ("mtx_assert(&sc->lock, MA_OWNED)",
    "sc->pending_sequence == delivery->sequence", "filt_inotifyevent(kn, 0)"):
    if expected not in rearm:
        raise SystemExit(f"missing deferred inotify activation: {expected}")
if ".f_six_enter = filt_inotifyenter" not in inotify_source:
    raise SystemExit("inotify resource delivery is not wired to its filter")
if "inotify_delivery_prepare(kn, td, delivery, true)" not in function(
    "filt_inotifyenter", inotify_source
):
    raise SystemExit("inotify event delivery no longer samples ordinary readiness")
if "sample && (kn->kn_flags & EV_ONESHOT) == 0" not in inotify_delivery:
    raise SystemExit("inotify diagnostics can resample pending readiness")
if "inotify_delivery_prepare(kn, td, delivery, false)" not in function(
    "filt_inotifydump_enter", inotify_source
) or ".f_six_dump_enter = filt_inotifydump_enter" not in inotify_source:
    raise SystemExit("inotify diagnostic projection is not wired without sampling")
dump_context = function("kqueue_report_context_init", event_source)
for expected in (
    "kqueue_allocation_bind(td->td_proc, td->td_ucred",
    "&context->caller", "cred = crhold(p->p_ucred)",
    "mac_six_process_check(td->td_ucred, cred)",
    "kqueue_allocation_bind(p, cred, NULL, &context->target)", "crfree(cred)",
):
    if expected not in dump_context:
        raise SystemExit(f"missing diagnostic process authority: {expected}")
dump = function("kern_proc_kqueue_report_one", event_source)
for expected in (
    "if (kn_in_flux(kn))", "return (EAGAIN)", "kn->kn_status |= KN_SCAN",
    "knote_allocation_enter(kn, &note)", "error = EACCES",
    "f_six_dump_enter(kn, context->td, &delivery)",
    "kin.knt_event = delivery.sed_event", "error = sbuf_error(s)",
    "kqueue_delivery_exit(&delivery)", "kqueue_allocation_exit(&note)",
    "kn->kn_status &= ~KN_SCAN",
):
    if expected not in dump:
        raise SystemExit(f"missing diagnostic record admission: {expected}")
if not dump.index("kn_list_lock(kn)") < dump.index(
    "memcpy(&kin.knt_event"
) < dump.index("kn_list_unlock(knl)"):
    raise SystemExit("diagnostic event snapshot ignores its provider list lock")
if not dump.index("error = kn->kn_fop->f_userdump(") < (
    dump.index("if (error != 0)", dump.index("error = kn->kn_fop->f_userdump("))
) < dump.index("sbuf_bcat(") < dump.index("error = sbuf_drain(s)") < (
    dump.index("kqueue_delivery_exit(&delivery)")
) < dump.index("kqueue_allocation_exit(&note)"):
    raise SystemExit("diagnostic data escapes denial or leaves admission before drain")
if "(void)kn->kn_fop->f_userdump" in dump:
    raise SystemExit("diagnostic provider denial is discarded")
queue_dump = function("kern_proc_kqueue_report", event_source)
if not queue_dump.index("kqueue_allocation_enter(") < (
    queue_dump.index("kern_proc_kqueue_report_one(")
) < queue_dump.index("kqueue_allocation_exit(&queue)", queue_dump.index("out:")):
    raise SystemExit("diagnostic queue lifetime is outside its saved admission")
for name in ("kern_proc_kqueues_out1", "sysctl_kern_proc_kqueue_one"):
    entry = function(name, event_source)
    if "kqueue_report_context_init(" not in entry or (
        "kqueue_report_context_exit(&context)" not in entry
    ):
        raise SystemExit(f"diagnostic entry leaks partial process admission: {name}")
for name in ("kern_proc_kqueues_out1_cb", "sysctl_kern_proc_kqueue_one"):
    entry = function(name, event_source)
    if "kqueue_acquire(fp, &kq)" not in entry or "kqueue_release(kq, 0)" not in entry:
        raise SystemExit(f"diagnostic entry uses an unheld queue: {name}")
core_dump = function("kern_proc_kqueues_out", event_source)
if "sbuf_set_drain(s, kqueue_report_drain, &sink)" not in core_dump or (
    "char buffer[128]" not in core_dump
) or "SBUF_AUTOEXTEND" in core_dump or "sbuf_data(s)" in core_dump:
    raise SystemExit("core diagnostic records outlive their individual admission")
core_drain = function("kqueue_report_drain", event_source)
for expected in ("MIN((size_t)len, sink->remaining)", "sink->remaining -= take",
    "return (-sbuf_error(sink->target))"):
    if expected not in core_drain:
        raise SystemExit(f"missing bounded diagnostic sink: {expected}")
sysctl_dump = function("sysctl_kern_proc_kqueue", event_source)
if "sbuf_new_for_sysctl(&sm, buffer, sizeof(buffer), req)" not in sysctl_dump:
    raise SystemExit("sysctl diagnostic buffer has no bounded stack storage")
if vfs_source.count(".f_six_dump_enter = filt_vfsdump_enter") != 3:
    raise SystemExit("standard vnode diagnostics omit original-grant admission")
vfs_dump_enter = function("filt_vfsdump_enter", vfs_source)
for expected in ("MAC_SIX_RESOURCE_STAT", "SIX_RIGHT_FILE_STAT",
    "vfs_watch_enter_rights(watch, td->td_ucred, rights",
    "&delivery->sed_resource"):
    if expected not in vfs_dump_enter:
        raise SystemExit(f"missing vnode diagnostic authority: {expected}")
vfs_dump = function("filt_vfsdump", vfs_source)
if not vfs_dump.index("mac_vnode_check_stat(") < vfs_dump.index("VOP_GETATTR("):
    raise SystemExit("vnode diagnostic attributes precede actual-caller MAC checking")
for expected in ("vn_fullpath_buf(vp, path, &fullpath, &pathlen)",
    "memmove(path, fullpath, pathlen)", "memset(path + pathlen, 0,",
    "memset(path, 0,"):
    if expected not in vfs_dump:
        raise SystemExit(f"missing bounded vnode diagnostic pathname: {expected}")
if "vn_fullpath(" in vfs_dump or "free(" in vfs_dump:
    raise SystemExit("vnode diagnostic pathname allocates per-record scratch")
cache_source = (ROOT / "sys/kern/vfs_cache.c").read_text()
path_buf = function("vn_fullpath_up_to_pwd_vnode_buf", cache_source)
for expected in ("*buflen < 2", "*buflen = MAXPATHLEN",
    "vn_fullpath_any_smr(", "if (error < 0)", "pwd_hold(curthread)",
    "vn_fullpath_any(", "pwd_drop(pwd)"):
    if expected not in path_buf:
        raise SystemExit(f"missing caller-buffer fullpath behavior: {expected}")
if "malloc(" in path_buf or "free(" in path_buf:
    raise SystemExit("caller-buffer fullpath allocates pathname scratch")
for name in ("vn_fullpath_up_to_pwd_vnode", "vn_fullpath_buf"):
    if "vn_fullpath_up_to_pwd_vnode_buf(" not in function(name, cache_source):
        raise SystemExit(f"fullpath entry bypasses the shared resolver: {name}")
if mq_source.count(".f_six_dump_enter = filt_mqenter") != 2 or (
    ".f_six_dump_enter = filt_mqfsenter" not in mq_source
):
    raise SystemExit("MQ diagnostics bypass original resource grants")
for expected in ("delivery->sed_prepared ? delivery->sed_ready",
    "*kevp = delivery->sed_event", "delivery->sed_rearm(kn, delivery->sed_arg)",
    "&& (!rearm || (kn->kn_flags & EV_DISPATCH) != 0)"):
    if expected not in scan:
        raise SystemExit(f"missing prepared event delivery path: {expected}")
fork = function("fork1", fork_source)
reserve = fork.index("six_domain_charge_acquire(developer_domain")
allocate = fork.index("newproc = uma_zalloc")
publish = fork.index("do_fork(td, fr, newproc")
if not reserve < allocate < publish:
    raise SystemExit("developer child is published before task admission")
for expected in (
    "vmspace_fork_six(p1->p_vmspace, &mem_charged,\n\t\t\t    developer_domain",
    "six_domain_charge_release(task_charge)",
    "six_domain_effect_exit(&developer_effect)",
    "six_domain_drop(developer_domain)",
):
    if expected not in fork:
        raise SystemExit(f"missing developer fork lifecycle: {expected}")
if "p2->p_six_task_charge = task_charge" not in function("do_fork", fork_source):
    raise SystemExit("developer task charge is not retained until reap")

vm_source = (ROOT / "sys/vm/vm_map.c").read_text()
for name in ("mac_six_vnode_map_check", "mac_six_vnode_mapping_enter"):
    mapping = function(name)
    for expected in (
        "key.srk_class != SIX_RESOURCE_STATE",
        "key.srk_class == SIX_RESOURCE_STATE && (prot & PROT_EXEC) != 0",
        "key.srk_class == SIX_RESOURCE_FILE &&\n\t    mac_six_subject_token",
    ):
        if expected not in mapping:
            raise SystemExit(f"missing typed STATE mapping boundary: {name}")
ceiling = function("six_resource_grant_map_protection", resource_source)
for expected in (
    "case SIX_RESOURCE_STATE:", "case SIX_RESOURCE_DEVICE:",
    "case SIX_RESOURCE_MEMORY:", "case SIX_RESOURCE_IPC:",
    "(grant->srg_rights & map) == 0", "return (ENOTCAPABLE)",
):
    if expected not in ceiling:
        raise SystemExit(f"missing mapping protection ceiling: {expected}")
typed_find = function("vm_map_find_six_locked", vm_source)
stages = [typed_find.index(step) for step in (
    "six_resource_grant_map_protection(", "(prot & ~allowed) != 0",
    "max &= allowed", "vm_map_find_locked(",
)]
if stages != sorted(stages):
    raise SystemExit("typed VM entry is published before its protection ceiling")
protect = function("vm_map_protect_impl", vm_source)
stages = []
for step in (
    "six_resource_mapping_guard_enter(entry->six_resource_grant,",
    "old_prot = entry->protection", "vm_fault_copy_entry(",
    "pmap_protect(",
):
    position = protect.find(step, stages[-1] if stages else 0)
    if position < 0:
        raise SystemExit("typed mprotect escapes its entry effect guard")
    stages.append(position)
stages.append(protect.rindex("six_resource_guard_exit(&resource_guard)"))
if stages != sorted(stages):
    raise SystemExit("typed mprotect escapes its entry effect guard")
for expected in (
    "rv = vm_fault_copy_entry(", "entry->protection = old_prot",
    "entry->max_protection = old_maxprot",
):
    if expected not in protect:
        raise SystemExit(f"missing wired protection failure cleanup: {expected}")
fault_source = (ROOT / "sys/vm/vm_fault.c").read_text()
wired_copy = function("vm_fault_copy_entry", fault_source)
for expected in (
    "six_domain_effect_enter(dst_map->six_domain,",
    "vm_object_allocate_anon_six(", "if (dst_object == NULL)",
    "if (managed && upgrade)", "SIZE_MAX / sizeof(*copies)",
    "six_domain_charge_try_acquire(dst_map->six_domain,",
    "copies = malloc(copy_size, M_TEMP, M_NOWAIT)",
    "copies[dst_pindex].source = src_m",
    "copies[dst_pindex].destination = dst_m",
    "VM_ALLOC_NOWAIT : VM_ALLOC_WAITFAIL",
    "if (copies == NULL && src_object == dst_object &&",
    "for (i = 0, vaddr = dst_entry->start; i < dst_pindex;",
    "if (managed) {\n\t\t\t\t\tVM_OBJECT_RUNLOCK(object);",
    "goto failed", "six_domain_charge_release(copy_charge)",
    "if (copies[i].source != dst_m)\n\t\t\t\tvm_page_free(dst_m)",
    "six_domain_effect_exit(&effect)", "return (rv)",
):
    if expected not in wired_copy:
        raise SystemExit(f"missing fallible wired copy boundary: {expected}")
if not wired_copy.index("six_domain_charge_try_acquire(") < wired_copy.index(
    "copies = malloc("
) < wired_copy.index("copies[dst_pindex].source") < wired_copy.index(
    "for (i = 0, vaddr = dst_entry->start; i < dst_pindex;"
):
    raise SystemExit("wired copy commits before staging and metadata admission")
if "return (vm_fault_copy_entry(" not in function("vm_map_copy_entry", vm_source):
    raise SystemExit("wired fork copy discards its VM error")
copy_fork = function("vmspace_fork_impl", vm_source)
for expected in (
    "error = vm_map_copy_entry(", "new_entry->eflags &= ~MAP_ENTRY_VN_EXEC",
    "if (error != 0)\n\t\t\tgoto out",
):
    if expected not in copy_fork:
        raise SystemExit(f"missing partial wired fork failure cleanup: {expected}")
object_source = (ROOT / "sys/vm/vm_object.c").read_text()
pager_source = (ROOT / "sys/vm/six_mts_pager.c").read_text()
pager_alloc = function("six_mts_pager_alloc", pager_source)
for expected in (
    "six_domain_effect_enter(domain, generation,",
    "six_domain_charge_try_acquire(domain,",
    "sizeof(*object) + malloc_size(sizeof(*sc))",
    "mflags = domain != NULL ? M_NOWAIT : M_WAITOK",
    "object->six_memory_charge = memory",
    "object->un_pager.swp.swp_priv = NULL",
    "allocation->sma_anonymous", "vm_object_set_flag(object, OBJ_ANON)",
    "if (object == NULL)", "if (sc == NULL)",
    "six_domain_charge_release(memory)", "vm_object_deallocate(object)",
    "six_domain_effect_exit(&effect)", "six_domain_drop(domain)",
):
    if expected not in pager_alloc:
        raise SystemExit(f"missing pager metadata admission boundary: {expected}")
if not pager_alloc.index("six_domain_charge_try_acquire(") < pager_alloc.index(
    "vm_object_allocate_dyn_flags("
) < pager_alloc.index("sc = malloc(") < pager_alloc.index(
    "object->un_pager.swp.swp_priv = sc"
):
    raise SystemExit("pager metadata is allocated or published before admission")
if not pager_alloc.index("vm_object_set_flag(object, OBJ_ANON)") < pager_alloc.index(
    "swap_pager_init_object("
):
    raise SystemExit("partial anonymous pager cleanup may unlink an unregistered object")
dyn_alloc = function("vm_object_allocate_dyn_flags", object_source)
if "uma_zalloc(obj_zone, mflags)" not in dyn_alloc or "if (object == NULL)" not in dyn_alloc:
    raise SystemExit("dynamic object allocation discards non-waiting failure")
object_destroy = function("vm_object_destroy", object_source)
if not object_destroy.index("memory = object->six_memory_charge") < (
    object_destroy.index("uma_zfree(obj_zone, object)")
) < object_destroy.index("six_domain_charge_release(memory)"):
    raise SystemExit("VM object metadata quota is refunded before final destruction")
if "object->six_memory_charge = NULL" not in function("_vm_object_allocate", object_source):
    raise SystemExit("a reused VM object retains metadata ownership")
deallocate = function("vm_object_deallocate", object_source)
if '"shadowed non-anonymous object %p"' not in deallocate or (
    "object->flags & (OBJ_ANON | OBJ_SWAP)" not in deallocate
):
    raise SystemExit("dynamic anonymous objects cannot drain their backing reference")
metadata_test = function("six_mts_pager_metadata_test", pager_source)
for expected in (
    "memory - 1", "six_mts_object_alloc_domain(PAGE_SIZE, domain, 2, 0, NULL)",
    "VM_ALLOC_NORMAL | VM_ALLOC_NOWAIT", "vm_object_reference(object)",
    "status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != memory",
    "status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != 0",
    "six_domain_quarantine(domain)", "status.sds_active_effects != 0",
    "error != KERN_RESOURCE_SHORTAGE || shadow != object",
    "offset != PAGE_SIZE", "memory * 2", "vm_object_deallocate(shadow)",
    "vm_page_alloc_iter_err(object, 0, VM_ALLOC_WAITOK",
    "page_error != EDQUOT", "vm_page_grab(object, 0, VM_ALLOC_WAITOK)",
    "page_error != VM_PAGER_ERROR",
    "memory + PAGE_SIZE", "memory + six_mts_page_charge_size()",
    "six_mts_charged(object->un_pager.swp.swp_priv) != PAGE_SIZE",
    "vm_pager_page_insert_pre(object, 0)", "vm_pager_page_insert_abort(object, 0)",
    "status.sds_active_effects != 1", "object->resident_page_count != 0",
    "memory + PAGE_SIZE + malloc_size(sizeof(struct six_mts_charge_node))",
    "malloc_size(sizeof(struct six_mts_softc))",
    "swap_pager_mts_metadata_test(object, &controller, &swap_metadata)",
    "memory + swap_metadata",
):
    if expected not in metadata_test:
        raise SystemExit(f"missing pager metadata fixture: {expected}")
page_charge = function("six_mts_charge_one", pager_source)
if page_charge.count("SIX_DOMAIN_CHARGE_MEMORY, six_mts_page_charge_size()") != 2:
    raise SystemExit("a resident page can omit its list-node quota")
if not page_charge.index("six_domain_charge_try_acquire(") < page_charge.index(
    "node = malloc("
):
    raise SystemExit("pager list-node allocation precedes admission")
if not page_charge.index("six_domain_effect_enter(") < page_charge.index(
    "six_domain_charge_try_acquire("
) < page_charge.index("node->scn_effect = effect") < page_charge.index(
    "SLIST_INSERT_HEAD(&sc->sm_pending"
):
    raise SystemExit("page reservation lacks a publication effect")
published = function("six_mts_page_inserted", pager_source)
if not published.index("effect = node->scn_effect") < published.index(
    "memset(&node->scn_effect"
) < published.index("SLIST_INSERT_HEAD(&sc->sm_charges") < published.index(
    "mtx_unlock(&sc->sm_lock)"
) < published.index("six_domain_effect_exit(&effect)"):
    raise SystemExit("page publication releases its effect before ownership handoff")
transfer_charge = function("six_mts_page_transfer", pager_source)
for expected in (
    "SLIST_FIRST(&old_sc->sm_charges)",
    "SLIST_INSERT_HEAD(&new_sc->sm_pending, node, scn_link)",
):
    if expected not in transfer_charge:
        raise SystemExit(f"missing resident transfer boundary: {expected}")
if "six_domain_effect_enter(" in transfer_charge or (
    "six_domain_charge_try_acquire(" in transfer_charge
):
    raise SystemExit("existing page transfer requires fresh domain admission")
if "malloc_size(sizeof(struct six_mts_charge_node))" not in function(
    "six_mts_page_charge_size", pager_source
):
    raise SystemExit("pager list-node quota ignores its allocation bucket")
if "pctrie_node_size()" not in function("six_mts_page_charge_size", pager_source):
    raise SystemExit("pager reservation omits live radix-node capacity")
uncharge = function("six_mts_uncharge", pager_source)
for expected in (
    "npages == SIX_MTS_UNCHARGE_ALL", "SLIST_FIRST(&sc->sm_pending)",
    "sc->sm_reserved--", "six_mts_charge_node_free(node)",
):
    if expected not in uncharge:
        raise SystemExit(f"missing pending page cancellation: {expected}")
node_free = function("six_mts_charge_node_free", pager_source)
if not node_free.index("charge = node->scn_charge") < node_free.index(
    "free(node, M_SIX_MTS)"
) < node_free.index("six_domain_charge_release(charge)") < node_free.index(
    "atomic_subtract_64(&six_mts_total_charged"
) < node_free.index("six_domain_effect_exit(&effect)"):
    raise SystemExit("pager list-node quota is released before node destruction")
if "six_mts_pager_metadata_test()" not in function("six_mts_pager_runtime_test", pager_source):
    raise SystemExit("pager metadata fixture is not wired to the kernel gate")
page_source = (ROOT / "sys/vm/vm_page.c").read_text()
insert = function("vm_page_insert_lookup", page_source)
for expected in ("return (ENOMEM)", "return (EDQUOT)",
                 "vm_pager_page_insert_abort(object, pindex)"):
    if expected not in insert:
        raise SystemExit(f"missing page insertion failure classification: {expected}")
if not insert.index("vm_pager_page_insert_pre(") < insert.index(
    "m->object = object"
) < insert.index("vm_radix_iter_insert(") < insert.index(
    "vm_pager_page_insert_abort("
) < insert.index("vm_page_insert_radixdone("):
    raise SystemExit("fresh page admission or cancellation crosses radix publication")
allocation = function("vm_page_alloc_iter_err", page_source)
if not allocation.index("*errorp == EDQUOT") < allocation.index(
    "vm_domainset_iter_page(&di, object, &domain, pages)"
):
    raise SystemExit("pager refusal enters the global domain wait path")
domain_allocation = function("vm_page_alloc_domain_iter_impl", page_source)
for expected in (
    "*errorp = EDQUOT", "error = vm_page_iter_insert(", "*errorp = error",
    "error == ENOMEM", "*errorp = 0",
):
    if expected not in domain_allocation:
        raise SystemExit(f"missing allocation failure propagation: {expected}")
fault_allocation = function("vm_fault_allocate", fault_source)
if not fault_allocation.index("vm_pager_can_alloc_page(") < fault_allocation.index(
    "vm_page_count_severe_set("
) or not fault_allocation.index("error == EDQUOT") < fault_allocation.index(
    "vm_fault_allocate_oom("
):
    raise SystemExit("pager refusal can start global page-fault OOM recovery")
for name in ("vm_page_grab_iter", "vm_page_grab_valid_iter", "vm_page_grab_pages"):
    caller = function(name, page_source)
    if "vm_page_alloc_iter_err(" not in caller or "error == EDQUOT" not in caller:
        raise SystemExit(f"page grabbing discards pager refusal: {name}")
zero_partial = function("vm_page_grab_zero_partial", page_source)
for expected in (
    "vm_page_alloc_iter_err(", "m == NULL && error == EDQUOT",
    "return (ENOMEM)",
):
    if expected not in zero_partial:
        raise SystemExit(f"partial zero retries a pager refusal: {expected}")
swap_source = (ROOT / "sys/vm/swap_pager.c").read_text()
pager_identity = function("six_mts_is_object", pager_source)
for expected in (
    "object == NULL", "object->flags & OBJ_SIX_MTS",
    "six_mts_pager_type == -1", "object->type != six_mts_pager_type",
    "#ifndef SIX_MTS_HOST_HARNESS",
):
    if expected not in pager_identity:
        raise SystemExit(f"missing native pager identity boundary: {expected}")
for name, source in (
    ("six_mts_object_domain", pager_source),
    ("swp_pager_mts_meta_prepare", swap_source),
    ("swp_pager_mts_io_begin", swap_source),
):
    body = function(name, source)
    if not body.index("six_mts_is_object(object)") < body.index(
        "object->un_pager.swp.swp_priv"
    ):
        raise SystemExit(f"foreign pager private state is read as MTS: {name}")
identity_test = function("swp_pager_mts_identity_test", swap_source)
for expected in (
    "vm_object_allocate(OBJT_SWAP, 1)",
    "vm_object_set_flag(legacy, OBJ_SIX_MTS)",
    "legacy->un_pager.swp.swp_priv = (void *)(uintptr_t)1",
    "six_mts_is_object(legacy)",
    "six_mts_object_domain(legacy, NULL, NULL)",
    "six_mts_object_compatible(legacy, object)",
    "six_mts_page_transfer(legacy, object)",
    "swp_pager_mts_io_begin(legacy, true, &io)",
    "swp_pager_mts_meta_prepare(&blks, legacy, 0, &sb)",
    "swap_pager_copy_prepare(legacy, object, 0, &plan) != EINVAL",
    "legacy->un_pager.swp.swp_priv = NULL",
):
    if expected not in identity_test:
        raise SystemExit(f"missing aliased pager identity fixture: {expected}")
swap_metadata_free = function("swp_pager_swblk_free", swap_source)
if not swap_metadata_free.index("memory = sb->six_memory") < (
    swap_metadata_free.index("uma_zfree(swblk_zone, sb)")
) < swap_metadata_free.index("six_domain_charge_release(memory)"):
    raise SystemExit("swap metadata quota is refunded before item release")
if swap_source.count("uma_zfree(swblk_zone, sb)") != 1:
    raise SystemExit("a swap metadata release bypasses persistent ownership")
swap_prepare = function("swp_pager_mts_meta_prepare", swap_source)
for expected in (
    "VM_OBJECT_ASSERT_WLOCKED(object)", "pindex >= object->size",
    "six_domain_charge_domain(sb->six_memory) != sc->sm_domain",
    "sizeof(*sb) + pctrie_node_size()", "sb->six_memory = memory",
    "swp_pager_swblk_free(sb)", "six_domain_charge_release(memory)",
    "return (ENOMEM)", "sb->d[i] = SWAPBLK_NONE",
):
    if expected not in swap_prepare:
        raise SystemExit(f"missing swap metadata constructor boundary: {expected}")
if not swap_prepare.index("six_domain_effect_enter(") < (
    swap_prepare.index("six_domain_charge_try_acquire(")
) < swap_prepare.index("uma_zalloc(swblk_zone, M_NOWAIT") < (
    swap_prepare.index("error = swblk_iter_insert(blks, sb)")
) < swap_prepare.rindex("six_domain_effect_exit(&effect)"):
    raise SystemExit("swap metadata is allocated or published before admission")
swap_metadata_test = function("swap_pager_mts_metadata_test", swap_source)
for expected in (
    "before + cost - 1", "error != EDQUOT", "before + cost",
    "same != sb", "object->resident_page_count != 0",
    "six_mts_charged(sc) != 0", "status.sds_active_effects != 0",
    "swp_pager_meta_free(object, 0, object->size, NULL)",
    "restore_error = six_domain_set_limit(controller,",
    "*retainedp = cost",
    "error = swap_pager_reserve(object, 0, 1)", "error != -1",
    "swp_pager_mts_io_begin(object, true, &io)", "before + io_cost",
    "swp_pager_mts_io_begin(object, false, &io)",
    "const u_short transitions[] = { OBJ_SPLIT, OBJ_DEAD }",
    "error != EBUSY", "vm_object_clear_flag(object, OBJ_SPLIT | OBJ_DEAD)",
    "status.sds_active_effects != 1", "swp_pager_mts_io_finish(io)",
    "swp_pager_mts_identity_test(object)", "plan.head = sb",
    "sb->six_copy = &plan", "swap_pager_freespace(object, 0, object->size, NULL)",
    "swblk_lookup(object, 0) != sb", "swap_pager_copy_finish(object, &plan)",
):
    if expected not in swap_metadata_test:
        raise SystemExit(f"missing swap constructor primitive fixture: {expected}")
if "sb->six_memory = NULL" not in function("swp_pager_meta_build", swap_source):
    raise SystemExit("legacy metadata allocation retains a reused charge pointer")
swap_reserve = function("swap_pager_reserve", swap_source)
for expected in (
    "start > object->size || size > object->size - start",
    "size != 0 && six_mts_is_object(object)",
    "sc->sm_domain != NULL", "six_domain_effect_enter(",
    "swp_pager_mts_reserve_prepare(object, start, size,",
    "swp_pager_mts_reserve_finish(object, staged)",
    "six_domain_effect_exit(&effect)", "refused:",
):
    if expected not in swap_reserve:
        raise SystemExit(f"missing explicit swap reservation admission: {expected}")
if not swap_reserve.index("six_domain_effect_enter(") < (
    swap_reserve.index("swp_pager_mts_reserve_prepare(")
) < swap_reserve.index("swp_pager_getswapspace(&n)") < (
    swap_reserve.index("swp_pager_meta_build(")
):
    raise SystemExit("explicit swap reservation changes backing before admission")
swap_stage = function("swp_pager_mts_reserve_prepare", swap_source)
for expected in (
    "VM_OBJECT_ASSERT_WLOCKED(object)",
    "count <= object->size - start", "if (!existing)",
    "sb->six_next = *stagedp", "*stagedp = sb",
    "SWAP_META_PAGES - (start + i) % SWAP_META_PAGES",
):
    if expected not in swap_stage:
        raise SystemExit(f"missing swap metadata staging boundary: {expected}")
swap_finish = function("swp_pager_mts_reserve_finish", swap_source)
if not swap_finish.index("next = staged->six_next") < (
    swap_finish.index("staged->six_next = NULL")
) < swap_finish.index("swp_pager_free_empty_swblk(object, staged)"):
    raise SystemExit("swap metadata staging follows released record storage")
reserve_failure = swap_reserve[
    swap_reserve.index("if (blk == SWAPBLK_NONE)") :
    swap_reserve.index("for (j = 0; j < n; ++j)")
]
if not reserve_failure.index("swp_pager_freeswapspace(&range)") < (
    reserve_failure.index("swp_pager_meta_free(object, start, i, NULL)")
) < reserve_failure.index("VM_OBJECT_WUNLOCK(object)") < (
    reserve_failure.index("return (-1)")
):
    raise SystemExit("failed swap reservation leaks replaced backing blocks")
if not reserve_failure.index("swp_pager_mts_reserve_finish(object, staged)") < (
    reserve_failure.index("swp_pager_meta_free(object, start, i, NULL)")
) < reserve_failure.index("six_domain_effect_exit(&effect)"):
    raise SystemExit("swap reservation prefix cleanup leaves dangling staging")
swap_io_begin = function("swp_pager_mts_io_begin", swap_source)
for expected in (
    "VM_OBJECT_ASSERT_WLOCKED(object)", "*iop = NULL",
    "sc->sm_domain == NULL", "malloc_size(sizeof(*io))",
    "io->effect = effect", "io->memory = memory",
    "six_domain_charge_release(memory)", "return (writing ? ENOMEM : 0)",
    "writing && (object->flags & (OBJ_SPLIT | OBJ_DEAD))", "return (EBUSY)",
):
    if expected not in swap_io_begin:
        raise SystemExit(f"missing pageout I/O admission: {expected}")
if not swap_io_begin.index("six_domain_effect_enter(") < (
    swap_io_begin.index("six_domain_charge_try_acquire(")
) < swap_io_begin.index("io = malloc(sizeof(*io), M_VMPGDATA, M_NOWAIT)"):
    raise SystemExit("pageout I/O record allocation precedes quota admission")
for body in (swap_reserve, swap_io_begin):
    if not body.index("object->flags & (OBJ_SPLIT | OBJ_DEAD)") < body.index(
        "six_domain_effect_enter("
    ):
        raise SystemExit("swap source accepts new assignments during transfer")
copy_prepare = function("swap_pager_copy_prepare", swap_source)
for expected in (
    "memset(plan, 0, sizeof(*plan))", "srcobject == dstobject",
    "dstobject->flags & (OBJ_SPLIT | OBJ_DEAD)",
    "six_mts_object_compatible(srcobject, dstobject)",
    "srcobject->flags & (OBJ_SPLIT | OBJ_DEAD)",
    "MIN(dstobject->size, srcobject->size - offset)",
    "sb->d[i] == SWAPBLK_NONE", "swp_pager_mts_meta_prepare(",
    "dst->six_copy == plan", "dst->six_copy != NULL", "error = EBUSY",
    "dst->six_copy = plan", "dst->six_next = plan->head",
    "plan->head = dst", "swap_pager_copy_finish(dstobject, plan)",
):
    if expected not in copy_prepare:
        raise SystemExit(f"missing copy metadata admission boundary: {expected}")
if not copy_prepare.index("six_domain_effect_enter(") < (
    copy_prepare.index("swp_pager_mts_meta_prepare(")
) < copy_prepare.index("dst->six_copy = plan"):
    raise SystemExit("swap copy pins metadata without admission")
copy_finish = function("swap_pager_copy_finish", swap_source)
reserved_copy_test = function("swap_pager_mts_copy_test", swap_source)
for expected in (
    "sx_slock(&swdev_syscall_lock)", "swap_pager_nswapdev() == 0",
    "error = ENXIO", "original[SWAP_META_PAGES + 2]",
    "swap_pager_reserve(src, 0, count)", "original[i] == SWAPBLK_NONE",
    "before + cost", "swap_pager_copy_prepare(src, dst, 1, &plan)",
    "error != EDQUOT", "plan.head != NULL", "plan.effect.sde_active",
    "swap_pager_swapped_pages(src) != count", "!swblk_is_empty(dst)",
    "swp_pager_meta_lookup(&srcblks, i) != original[i]",
    "swap_pager_reserve(dst, count - 2, 1)",
    "swap_pager_freespace(dst, 0, count - 2, NULL)",
    "swap_pager_reserve(src, 0, 1)", "error != -1",
    "six_domain_set_limit(controller, SIX_DOMAIN_CHARGE_MEMORY, 0)",
    "swap_pager_copy(src, dst, 1, 0)", "kept : original[i + 1]",
    "sb->six_copy != &plan", "six_domain_charge_domain(sb->six_memory) != domain",
    "swap_pager_swapped_pages(src) != 1", "swap_pager_swapped_pages(dst) != count - 1",
    "src->resident_page_count != 0 || dst->resident_page_count != 0",
    "swap_pager_copy_finish(dst, &plan)", "vm_object_clear_flag(src, OBJ_SPLIT)",
    "vm_object_deallocate(dst)", "vm_object_deallocate(src)",
    "sx_sunlock(&swdev_syscall_lock)", "status.sds_active_effects != 0",
    "status.sds_used[SIX_DOMAIN_CHARGE_MEMORY] != baseline",
):
    if expected not in reserved_copy_test:
        raise SystemExit(f"missing reserved-backing copy fixture: {expected}")
copy_cleanup = reserved_copy_test[reserved_copy_test.index("out:"):]
if not copy_cleanup.index("swap_pager_copy_finish(dst, &plan)") < (
    copy_cleanup.index("vm_object_deallocate(dst)")
) < copy_cleanup.index("vm_object_deallocate(src)") < (
    copy_cleanup.index("sx_sunlock(&swdev_syscall_lock)")
):
    raise SystemExit("reserved copy fixture resumes swapoff before cleanup")
copy_trigger = function("six_mts_sysctl_swap_copy_test", pager_source)
for expected in (
    "priv_check(req->td, PRIV_SWAPON)", "req->newptr == NULL",
    "trigger != 1", "!sx_try_xlock(&six_mts_swap_test_sx)",
    "six_mts_swap_test_generation == UINT64_MAX",
    "++six_mts_swap_test_generation", "1024 * 1024",
    "swap_pager_mts_copy_test(domain, &controller)",
    "six_domain_controller_release(&controller)", "six_domain_drop(domain)",
    "mac_six_grant_set_drop(grants)", "if (error == 0)",
    "SIX_MTS_SWAP_COPY_OK",
):
    if expected not in copy_trigger:
        raise SystemExit(f"missing development-only swap fixture trigger: {expected}")
if not copy_trigger.index("priv_check(req->td, PRIV_SWAPON)") < (
    copy_trigger.index("sysctl_handle_int(")
) < copy_trigger.index("swap_pager_mts_copy_test(domain, &controller)") < (
    copy_trigger.index("SIX_MTS_SWAP_COPY_OK")
):
    raise SystemExit("swap fixture bypasses authority or reports success early")
if not copy_finish.index("next = sb->six_next") < (
    copy_finish.index("sb->six_copy = NULL")
) < copy_finish.index("swp_pager_free_empty_swblk(object, sb)") < (
    copy_finish.index("six_domain_effect_exit(&plan->effect)")
):
    raise SystemExit("swap copy retires its guard before metadata cleanup")
for name in (
    "swp_pager_free_empty_swblk", "swp_pager_meta_build",
    "swp_pager_meta_transfer", "swp_pager_meta_free", "swap_pager_swapoff_object",
):
    if "!swp_pager_swblk_pinned(sb)" not in function(name, swap_source):
        raise SystemExit(f"swap metadata removal discards a copy pin: {name}")
for name in ("swp_pager_mts_meta_prepare", "swp_pager_meta_build"):
    if "sb->six_copy = NULL" not in function(name, swap_source):
        raise SystemExit(f"swap constructor retains an old copy owner: {name}")
swap_io_finish = function("swp_pager_mts_io_finish", swap_source)
if not swap_io_finish.index("six_domain_hold(domain)") < (
    swap_io_finish.index("free(io, M_VMPGDATA)")
) < swap_io_finish.index("six_domain_charge_release(memory)") < (
    swap_io_finish.index("six_domain_effect_exit(&effect)")
) < swap_io_finish.index("six_domain_drop(domain)"):
    raise SystemExit("pageout I/O completion loses its domain or quota lifetime")
swap_putpages = function("swap_pager_putpages", swap_source)
if not swap_putpages.index("swp_pager_mts_io_begin(object, true, &io)") < (
    swap_putpages.index("swp_pager_mts_meta_prepare(&blks, object,")
) < swap_putpages.index("vm_page_aflag_clear(mreq, PGA_SWAP_FREE)") < (
    swap_putpages.index("swp_pager_meta_build(")
) < swap_putpages.index("mreq->oflags |= VPO_SWAPINPROG") < (
    swap_putpages.index("bp->b_fsprivate2 = io")
) < swap_putpages.index("swp_pager_strategy(bp)"):
    raise SystemExit("pageout publishes backing or I/O before metadata admission")
putpages_refusal = swap_putpages[
    swap_putpages.index("if (error != 0) {") :
    swap_putpages.index("for (j = 0; j < n; ++j)")
]
if not putpages_refusal.index("swp_pager_mts_reserve_finish(object, staged)") < (
    putpages_refusal.index("swp_pager_freeswapspace(&unused)")
) < putpages_refusal.index("swp_pager_mts_io_finish(io)") < (
    putpages_refusal.index("goto failed")
):
    raise SystemExit("pageout refusal retires the guard before cleanup")
putpages_failure = swap_putpages[swap_putpages.index("failed:") :]
if not putpages_failure.index("if (async)") < (
    putpages_failure.index("++nsw_wcount_async")
) < putpages_failure.index("rtvals[i + j] = VM_PAGER_FAIL"):
    raise SystemExit("pageout failure refunds an unowned async credit")
swap_iodone = function("swp_pager_async_iodone", swap_source)
if not swap_iodone.index("io = bp->b_fsprivate2") < (
    swap_iodone.index("bp->b_fsprivate2 = NULL")
) < swap_iodone.index("vm_object_pip_wakeupn(") < (
    swap_iodone.index("uma_zfree(")
) < swap_iodone.index("swp_pager_mts_io_finish(io)"):
    raise SystemExit("pageout completion retires its guard before I/O cleanup")
swap_read = function("swap_pager_getpages_locked", swap_source)
for expected in (
    "swp_pager_mts_io_begin(object, false, &io)", "*errorp = 0",
    "*errorp = error", "uma_zfree(swrbuf_zone, bp)",
    "return (VM_PAGER_ERROR)", "bp->b_fsprivate2 = io",
):
    if expected not in swap_read:
        raise SystemExit(f"missing pagein I/O admission: {expected}")
if not swap_read.index("swp_pager_haspage_iter(") < (
    swap_read.index("swp_pager_mts_io_begin(object, false, &io)")
) < swap_read.index("vm_object_prepare_buf_pages(") < (
    swap_read.index("m->oflags |= VPO_SWAPINPROG")
) < swap_read.index("vm_object_pip_add(") < (
    swap_read.index("bp->b_fsprivate2 = io")
) < swap_read.index("swp_pager_strategy(bp)"):
    raise SystemExit("pagein allocates or publishes before I/O admission")
read_refusal = swap_read[swap_read.index("if (error != 0) {"):]
read_refusal = read_refusal[:read_refusal.index("#endif")]
if not read_refusal.index("*errorp = error") < (
    read_refusal.index("VM_OBJECT_WUNLOCK(object)")
) < read_refusal.index("uma_zfree(swrbuf_zone, bp)") < (
    read_refusal.index("return (VM_PAGER_ERROR)")
):
    raise SystemExit("pagein refusal permits zero fill or leaks the buffer")
swapoff_object = function("swap_pager_swapoff_object", swap_source)
for expected in (
    "vm_page_alloc_iter_err(", "m == NULL && page_error == EDQUOT",
    "error = ENOMEM", "goto out;", "swp_pager_freeswapspace(&range)",
    "return (error)",
):
    if expected not in swapoff_object:
        raise SystemExit(f"swapoff loses pager refusal or freed ranges: {expected}")
read_denial = swapoff_object[swapoff_object.index("if (page_error != 0) {"):]
read_denial = read_denial[:read_denial.index("if (rv != VM_PAGER_OK)")]
for expected in (
    "*bp = NULL", "VM_OBJECT_WLOCK(object)", "vm_page_none_valid(m)",
    "vm_page_free_invalid(m)", "vm_page_xunbusy(m)",
    "vm_object_pip_wakeupn(object, 1)",
    "error = page_error == EDQUOT ? ENOMEM : page_error", "goto out",
):
    if expected not in read_denial:
        raise SystemExit(f"swapoff pagein refusal loses cleanup: {expected}")
if "uma_zalloc(" in read_denial or "panic(" in read_denial:
    raise SystemExit("swapoff pagein refusal waits for a buffer or panics")
if not read_denial.index("vm_page_free_invalid(m)") < (
    read_denial.index("vm_object_pip_wakeupn(object, 1)")
) < read_denial.index("goto out"):
    raise SystemExit("swapoff pagein refusal retires PIP before page cleanup")
swapoff = function("swap_pager_swapoff", swap_source)
if "if (bp != NULL)" not in swapoff:
    raise SystemExit("swapoff frees a consumed buffer after pagein refusal")
failure = swapoff[swapoff.index("if (error != 0)") : swapoff.index("next_obj:")]
for expected in (
    "VM_OBJECT_WUNLOCK(object)", "uma_zfree(swrbuf_zone, bp)", "return (error)",
):
    if expected not in failure:
        raise SystemExit(f"failed swapoff retains scan ownership: {expected}")
swapoff_one = function("swapoff_one", swap_source)
if not swapoff_one.index("error = swap_pager_swapoff(sp)") < swapoff_one.index(
    "return (error)", swapoff_one.index("error = swap_pager_swapoff(sp)")
) < swapoff_one.index("sp->sw_close(curthread, sp)"):
    raise SystemExit("failed swapoff closes unread backing")
if "if ((sp->sw_flags & SW_DRAINING) == 0)" not in swapoff_one or (
    "sp->sw_flags |= SW_CLOSING | SW_DRAINING" not in swapoff_one
):
    raise SystemExit("retrying failed swapoff removes device capacity twice")
for expected in ("nswapdev_draining++", "nswapdev_draining--"):
    if expected not in swapoff_one:
        raise SystemExit(f"swapoff loses withdrawn-device accounting: {expected}")
if "nswapdev - nswapdev_draining" not in function("swap_pager_status", swap_source):
    raise SystemExit("swap usage subtracts labels for already withdrawn devices")
contiguous = function("vm_page_alloc_contig", page_source)
if not contiguous.index("error == EDQUOT") < contiguous.index(
    "vm_domainset_iter_page(&di, object, &domain, NULL)"
):
    raise SystemExit("contiguous pager refusal enters the global wait path")
contiguous_domain = function("vm_page_alloc_contig_domain_impl", page_source)
for expected in (
    "*errorp = EDQUOT", "m->busy_lock = VPB_CURTHREAD_EXCLUSIVE",
    "error = vm_page_iter_insert(", "*errorp = error", "error == ENOMEM",
    "vm_page_busy_downgrade(m)", "vm_page_xunbusy(m)",
):
    if expected not in contiguous_domain:
        raise SystemExit(f"missing contiguous failure boundary: {expected}")
if not contiguous_domain.index("vm_page_remove_xbusy(m)") < contiguous_domain.index(
    "vm_wire_sub(npages)"
) < contiguous_domain.index("vm_page_free_toq(m)"):
    raise SystemExit("contiguous failure frees pages before removing the inserted prefix")
anon = function("vm_object_allocate_anon_impl", object_source)
if "managed anonymous object allocation failed" in anon:
    raise SystemExit("managed anonymous allocation still asserts on denial")
shadow = function("vm_object_shadow_impl", object_source)
for expected in (
    "source_domain == domain && source_generation == generation",
    "six_domain_drop(source_domain)", "if (result == NULL)",
    "return (KERN_RESOURCE_SHORTAGE)", "return (KERN_SUCCESS)",
):
    if expected not in shadow:
        raise SystemExit(f"missing fallible shadow ownership boundary: {expected}")
if not shadow.index("if (result == NULL)") < shadow.index(
    "result->backing_object_offset = *offset"
) < shadow.index("*object = result"):
    raise SystemExit("shadow consumes its inputs before allocation succeeds")
split = function("vm_object_split", object_source)
if not split.index("swap_pager_copy_prepare(orig_object, new_object,") < (
    split.index("vm_page_iter_limit_init(&pages, orig_object,")
) < split.index("vm_page_iter_rename(") < split.index("swap_pager_copy(") < (
    split.index("entry->object.vm_object = new_object")
) < split.index("swap_pager_copy_finish(new_object, &copy_plan)"):
    raise SystemExit("split mutates resident ownership before swap admission")
split_refusal = split[split.index("if (swap_pager_copy_prepare(") : split.index(
    "vm_page_iter_limit_init(&pages, orig_object,"
)]
for expected in (
    "vm_object_clear_flag(orig_object, OBJ_SPLIT)",
    "VM_OBJECT_WUNLOCK(new_object)", "VM_OBJECT_WUNLOCK(orig_object)",
    "vm_object_deallocate(new_object)", "VM_OBJECT_WLOCK(orig_object)", "return;",
):
    if expected not in split_refusal:
        raise SystemExit(f"missing split preflight refusal cleanup: {expected}")
collapse = function("vm_object_collapse", object_source)
collapse_after_wait = collapse[collapse.index(
    "backing_object = vm_object_backing_collapse_wait(object)"
) : collapse.index("KASSERT(object->ref_count > 0")]
if "object->flags & OBJ_SPLIT" not in collapse_after_wait:
    raise SystemExit("collapse forgets source stability after releasing its lock")
split_after_wait = split[split.index(
    "vm_object_collapse_wait(orig_object)"
) : split.index("VM_OBJECT_WLOCK(new_object)")]
for expected in ("orig_object->flags & OBJ_SPLIT", "vm_object_deallocate(new_object)"):
    if expected not in split_after_wait:
        raise SystemExit(f"split forgets transition admission after wait: {expected}")
if not collapse.index("swap_pager_copy_prepare(backing_object, object,") < (
    collapse.index("vm_object_collapse_scan(object)")
) < collapse.index("swap_pager_copy(") < (
    collapse.index("vm_object_backing_transfer(object, backing_object)")
) < collapse.index("swap_pager_copy_finish(object, &copy_plan)"):
    raise SystemExit("collapse moves pages or backing before swap admission")
for expected in (
    "object->flags & OBJ_SPLIT", "backing_object->flags & OBJ_SPLIT",
    "vm_object_clear_flag(backing_object, OBJ_DEAD)",
    "vm_object_pip_wakeup(backing_object)", "vm_object_pip_wakeup(object)",
):
    if expected not in collapse:
        raise SystemExit(f"missing collapse transfer serialization: {expected}")
failure = split[split.index("if (new_object == NULL)") : split.index(
    "vm_object_collapse_wait(orig_object)"
)]
for expected in (
    "swap_release_by_cred(ptoa(size), cred)", "crfree(cred)",
    "VM_OBJECT_WLOCK(orig_object)", "return;",
):
    if expected not in failure:
        raise SystemExit(f"missing optional split admission rollback: {expected}")
entry_back = function("vm_map_entry_back", vm_source)
if not entry_back.index("if (object == NULL)") < entry_back.index(
    "entry->object.vm_object = object"
) < entry_back.index("entry->cred = NULL"):
    raise SystemExit("backing denial consumes entry ownership")
if "return (vm_map_entry_back(map, entry))" not in function(
    "vm_map_entry_charge_object", vm_source
):
    raise SystemExit("entry charging discards allocation failure")
if "vm_map_entry_charge_object(map, entry) != KERN_SUCCESS" not in function(
    "vm_map_entry_clone", vm_source
):
    raise SystemExit("clipping clones an entry without backing admission")
for name in ("vm_map_grow_locked", "vm_map_remap_keep_prepare", "vm_map_remap"):
    caller = function(name, vm_source)
    if "vm_map_entry_charge_object(" not in caller or "vm_mmap_to_errno(" not in caller:
        raise SystemExit(f"missing remap backing error propagation: {name}")
mmap_source = (ROOT / "sys/vm/vm_mmap.c").read_text()
errno_conversion = function("vm_mmap_to_errno", mmap_source)
if "case KERN_RESOURCE_SHORTAGE:\n\t\terror = ENOMEM;" not in errno_conversion:
    raise SystemExit("VM admission shortage is reported as an invalid argument")
lookup = function("vm_map_lookup", vm_source)
for expected in (
    "rv = vm_object_shadow_six(", "rv = vm_object_shadow(",
    "if (rv != KERN_SUCCESS)", "if (entry->object.vm_object == NULL) {",
    "return (KERN_RESOURCE_SHORTAGE)",
):
    if expected not in lookup:
        raise SystemExit(f"missing lookup ownership failure boundary: {expected}")
for expected in (
    "error = vm_map_entry_back(old_map, old_entry)",
    "error = vm_object_shadow_six(", "error = vm_object_shadow(",
    "if (error != KERN_SUCCESS) {\n\t\t\t\t\tvm_object_deallocate(object);",
):
    if expected not in copy_fork:
        raise SystemExit(f"missing shared fork ownership rollback: {expected}")
coalesce = function("vm_object_coalesce", object_source)
coalesce_call = coalesce.index("vm_object_collapse(prev_object)")
coalesce_charge = coalesce.index("Account for the charge.")
for body in (coalesce[:coalesce_call], coalesce[coalesce_call:coalesce_charge]):
    if "bound && (prev_object->flags &" not in body or (
        "OBJ_SPLIT | OBJ_COLLAPSING | OBJ_DEAD"
    ) not in body:
        raise SystemExit("bound coalesce does not preserve a prepared copy extent")
if not coalesce.index("six_mts_object_domain(prev_object, NULL, NULL)") < (
    coalesce.index("bound = domain != NULL")
) < coalesce.index("six_domain_drop(domain)") < coalesce_call:
    raise SystemExit("coalesce loses pager domain ownership before classification")
transition_test = function("six_mts_pager_transition_test", pager_source)
for expected in (
    "OBJ_SPLIT, OBJ_COLLAPSING, OBJ_DEAD", "vm_object_set_flag(object, transitions[i])",
    "vm_object_coalesce(object, 0, ptoa(size), PAGE_SIZE,",
    "coalesced || object->size != size", "object->backing_object != NULL",
    "object->flags & transitions[i]", "vm_object_clear_flag(object, transitions[i])",
    "!coalesced || object->size != size + 1",
):
    if expected not in transition_test:
        raise SystemExit(f"missing native coalesce transition fixture: {expected}")
if "error = six_mts_pager_transition_test(object)" not in function(
    "six_mts_pager_metadata_test", pager_source
):
    raise SystemExit("coalesce transition fixture is disconnected")
for expected in ("OBJCO_NO_REMOVE", "next_pindex < prev_object->size"):
    if expected not in coalesce:
        raise SystemExit(f"missing backing-preserving coalesce boundary: {expected}")
if not coalesce.index("OBJCO_NO_REMOVE") < coalesce.index(
    "Account for the charge."
) < coalesce.index("vm_object_page_remove("):
    raise SystemExit("coalesce preservation check follows charge or page removal")
if "OBJCO_NO_REMOVE" not in function("vm_map_grow_locked", vm_source):
    raise SystemExit("remap growth permits removal of a relocated fragment")
if "prev_entry->remap_id == 0" not in function("vm_map_insert1", vm_source):
    raise SystemExit("anonymous insertion loses its lineage coalesce fence")
linux_memory = (ROOT / "tools/six/native-abi/linux-memory.c").read_text()
if "result = linux_memory_coalesce_probe();" not in linux_memory:
    raise SystemExit("relocated-backing coalesce fixture is disconnected")
vm_alloc = function("vmspace_alloc", vm_source)
if not vm_alloc.index("refcount_init(&vm->vm_refcnt, 1)") < vm_alloc.index(
    "TAILQ_INSERT_TAIL(&six_vmspaces, vm, vm_six_link)"
):
    raise SystemExit("vmspace registry publishes before initialization")
vm_free = function("vmspace_dofree", vm_source)
if not vm_free.index("TAILQ_REMOVE(&six_vmspaces") < vm_free.index(
    "vm_map_remove(&vm->vm_map"
):
    raise SystemExit("vmspace teardown precedes registry removal")
mapping_revoke = function("vmspace_six_revoke_mappings", vm_source)
for expected in (
    "TAILQ_LAST(&six_vmspaces", "vmspace_six_next(NULL, last)",
    "vm_map_wait_busy(map)", "vm_map_entry_remove(map, entry)",
    "vmspace_six_scan_drop(vm)", "vmspace_six_scan_drop(last)",
    "six_resource_grant_has_tag(", "six_resource_grant_descends(",
):
    if expected not in mapping_revoke:
        raise SystemExit(f"missing unpublished-map revocation path: {expected}")
for forbidden in ("allproc", "mallocarray(", "vm_map_delete("):
    if forbidden in mapping_revoke:
        raise SystemExit(f"revocation still uses publication or clipping: {forbidden}")
tag_drain = function("six_resource_tag_revoke_drain", resource_source)
if not tag_drain.index("SIX_RESOURCE_DEAD") < tag_drain.index(
    "mtx_unlock(&tag->srt_lock)"
) < tag_drain.index("six_resource_tag_revoke_mappings(tag)"):
    raise SystemExit("tag revocation lacks unlocked mapping teardown after drain")
for name, call in (
    ("six_resource_grant_revoke_mappings", "vmspace_six_revoke_mappings(grant, NULL)"),
    ("six_resource_tag_revoke_mappings", "vmspace_six_revoke_mappings(NULL, tag)"),
):
    if call not in function(name, vm_source):
        raise SystemExit(f"mapping revocation is disconnected: {name}")
entry_remove = function("vm_map_entry_remove", vm_source)
if not entry_remove.index("pmap_map_delete_prepare(") < entry_remove.index(
    "vm_map_entry_unwire("
) < entry_remove.index("pmap_map_delete(") < entry_remove.index(
    "vm_map_entry_delete("
):
    raise SystemExit("entry removal loses staged wire and pmap teardown order")
vm_fork = function("vmspace_fork_impl", vm_source)
for expected in (
    "vm_map_busy(old_map)", "vm_map_busy(new_map)",
    "six_resource_mapping_guard_enter(",
    "six_resource_guard_exit(&resource_guard)",
    "swap_reserve_force(*fork_charge - initial_charge)",
    "*fork_charge = initial_charge", "vm_map_unbusy(old_map)",
    "vm_map_unbusy(new_map)",
):
    if expected not in vm_fork:
        raise SystemExit(f"missing fork revocation handoff: {expected}")
if not vm_fork.index("six_resource_mapping_guard_enter(") < vm_fork.index(
    "switch (inh)"
) < vm_fork.index("six_resource_guard_exit(&resource_guard)"):
    raise SystemExit("fork copies mappings outside their resource guard")
zero_fork = vm_fork.split("case VM_INHERIT_ZERO:", 1)[1].split("break;", 1)[0]
if "MAP_ENTRY_SPLIT_BOUNDARY_MASK | MAP_ENTRY_SIX_RESOURCE" not in zero_fork:
    raise SystemExit("zero inheritance retains resource provenance without its grant")
if fork.count("vmspace_fork_complete(p1->p_vmspace, vm2)") != 2:
    raise SystemExit("fork lacks a swap success or failure completion")
unshare = function("vmspace_unshare", vm_source)
if unshare.count("vmspace_fork_complete(oldvmspace, newvmspace)") != 2:
    raise SystemExit("unshare lacks a swap success or failure completion")
mapping_guard = function("six_resource_mapping_guard_enter", resource_source)
for expected in (
    "SIX_RIGHT_FILE_MAP", "SIX_RIGHT_DEVICE_MAP", "SIX_RIGHT_MEMORY_MAP",
    "case SIX_RESOURCE_IPC:", "MAC_SIX_RESOURCE_MAP",
    "six_resource_guard_enter(tag, grant, subject, rights, guard)",
):
    if expected not in mapping_guard:
        raise SystemExit(f"missing typed mapping inheritance admission: {expected}")

mapping_test = function("mac_six_mapping_selftest")
for expected in (
    "SIX_RESOURCE_MEMORY", "vmspace_alloc(PAGE_SIZE, 16 * PAGE_SIZE, pmap_pinit)",
    "vmspace_six_bind(first, domain, generation)",
    "vmspace_six_bind(second, domain, generation)",
    "mac_six_mapping_test_map(first, owner, grant",
    "mac_six_mapping_test_map(second, owner, child",
    "mac_six_mapping_test_map(second, owner, sibling",
    "six_resource_grant_revoke_drain(grant)",
    "second->vm_map.nentries != 1", "entry->six_resource_grant != sibling",
    "six_resource_tag_revoke_drain(tag)", "second->vm_map.nentries != 0",
    "rv != ENOTCAPABLE", "rv != ECANCELED",
    "vm_fault(&first->vm_map, PAGE_SIZE,",
    "vm_fault(&second->vm_map, PAGE_SIZE,",
    "vm_map_wire(&first->vm_map, PAGE_SIZE,",
    "VM_MAP_WIRE_NOHOLES | VM_MAP_WIRE_WRITE",
    "pmap_wired_count(vmspace_pmap(first)) != 1",
    "pmap_wired_count(vmspace_pmap(first)) != 0",
    "pmap_extract(vmspace_pmap(first), PAGE_SIZE) == 0",
    "pmap_extract(vmspace_pmap(first), PAGE_SIZE) != 0",
    "pmap_extract(vmspace_pmap(second), PAGE_SIZE) == 0",
    "pmap_extract(vmspace_pmap(second), PAGE_SIZE) != 0",
    "vmspace_free(first)", "vmspace_free(second)",
    "initial.sds_used[SIX_DOMAIN_CHARGE_MEMORY]",
):
    if expected not in mapping_test:
        raise SystemExit(f"missing unpublished-map fixture case: {expected}")
for resident in ("false", "true"):
    if f"mac_six_mapping_selftest(owner_domain, owner, {resident})" not in function(
        "mac_six_resource_selftest"
    ):
        raise SystemExit(f"unpublished-map fixture is not called: resident={resident}")
mapping_marker = (
    "SIX_RESOURCE_MAPPING_OK hidden=2 unfaulted=3 "
    "descendants=1 tag=1 no_map=1 quota=1"
)
root_runner = (ROOT / "tools/six/run-native-root-image.sh").read_text()
if f"'{mapping_marker}'" not in root_runner:
    raise SystemExit("unpublished-map runtime marker is not gated")
mapping_pte_marker = (
    "SIX_RESOURCE_MAPPING_PTE_OK hidden=2 resident=2 wired=1 quota=1"
)
if f"'{mapping_pte_marker}'" not in root_runner:
    raise SystemExit("resident-map runtime marker is not gated")

handle_source = (ROOT / "sys/six/six_handle.c").read_text()
device_source = (ROOT / "sys/six/six_device.c").read_text()
domain_source = (ROOT / "sys/security/mac_six/six_domain.c").read_text()
epoch_advance = function("mac_six_grant_set_advance_epoch")
if not epoch_advance.index(
    "grant_set->mgs_state = MAC_SIX_GRANT_SET_REVOKING"
) < epoch_advance.index("prepare(arg)") < epoch_advance.index(
    "six_resource_grant_set_revoke("
) < epoch_advance.index("grant_set->mgs_policy_epoch = policy_epoch") < (
    epoch_advance.index("grant_set->mgs_state = MAC_SIX_GRANT_SET_ACTIVE")
):
    raise SystemExit("policy epoch releases backing before DMA preparation")
for expected in (
    "grant_set->mgs_epoch_retiring = true",
    "grant_set->mgs_epoch_retiring = false", "cv_broadcast(",
    "if (error == 0)",
):
    if expected not in epoch_advance:
        raise SystemExit(f"missing policy epoch retirement boundary: {expected}")
if not epoch_advance.index("prepare(arg)") < epoch_advance.index(
    "if (error == 0 && grant_set->mgs_quarantined)"
) < epoch_advance.index("six_resource_grant_set_revoke(") < (
    epoch_advance.rindex(
        "if (error == 0 && grant_set->mgs_quarantined)"
    )
) < epoch_advance.index("grant_set->mgs_policy_epoch = policy_epoch"):
    raise SystemExit("policy epoch can reopen a quarantined grant set")
quarantine = function("mac_six_grant_set_quarantine")
for expected in (
    "grant_set->mgs_quarantined = true",
    "grant_set->mgs_state != MAC_SIX_GRANT_SET_DEAD",
    "grant_set->mgs_state = MAC_SIX_GRANT_SET_REVOKING",
    "cv_broadcast(", "six_wait_notify(grant_set)",
):
    if expected not in quarantine:
        raise SystemExit(f"missing MAC quarantine boundary: {expected}")
for forbidden in ("cv_wait(", "six_resource_grant_set_revoke("):
    if forbidden in quarantine:
        raise SystemExit(f"quarantine waits or frees backing: {forbidden}")
domain_quarantine = function("six_domain_quarantine", domain_source)
if not domain_quarantine.index("mtx_unlock(&domain->sdm_lock)") < (
    domain_quarantine.index("mac_six_grant_set_quarantine(domain->sdm_grant_set)")
):
    raise SystemExit("domain quarantine does not close MAC outside its lock")
quarantine_test = function("mac_six_quarantine_selftest")
for expected in (
    "mac_six_effect_guard_enter(grant_set, 41, 1, &guard)",
    "six_domain_effect_enter(domain, 41, 1, &effect)",
    "active_effects != 1", "status.sds_active_effects != 1",
    "&rejected_guard)", "&rejected_effect)",
    "mac_six_quarantine_epoch_prepare, grant_set",
    "mac_six_grant_set_policy_epoch(grant_set) != 1",
    "state != MAC_SIX_GRANT_SET_DEAD",
):
    if expected not in quarantine_test:
        raise SystemExit(f"missing quarantine fixture: {expected}")
if "mac_six_quarantine_selftest()" not in function("mac_six_selftest_main"):
    raise SystemExit("MAC quarantine fixture is disconnected")
quarantine_marker = (
    "SIX_MAC_QUARANTINE_OK active_guards=2 admission=closed "
    "epoch_reopen=denied dead=preserved"
)
final_runner = (ROOT / "tools/six/run-kernel-final-gate.sh").read_text()
for runner in (root_runner, final_runner):
    if f"'{quarantine_marker}'" not in runner:
        raise SystemExit("MAC quarantine runtime marker is not gated")
domain_epoch = function("six_domain_advance_epoch", domain_source)
for expected in (
    "policy_epoch, six_domain_devices_revoke, domain",
    "domain->sdm_state == SIX_DOMAIN_ACTIVE",
    "mac_six_grant_set_retire(domain->sdm_grant_set)",
    "six_domain_quarantine(domain)",
):
    if expected not in domain_epoch:
        raise SystemExit(f"missing domain epoch DMA boundary: {expected}")
if "six_device_domain_revoke(" not in function(
    "six_domain_devices_revoke", domain_source
):
    raise SystemExit("domain epoch DMA preparation is disconnected")
domain_teardown = function("six_domain_teardown", domain_source)
if not domain_teardown.index("mac_six_grant_set_retire(") < domain_teardown.index(
    "six_device_domain_revoke("
) < domain_teardown.index("release(release_arg)") < domain_teardown.index(
    "mac_six_grant_set_revoke("
) < domain_teardown.index("domain->sdm_state = SIX_DOMAIN_DEAD"):
    raise SystemExit("domain teardown releases resources before DMA drains")
retire = function("mac_six_grant_set_retire")
for expected in (
    "MAC_SIX_GRANT_SET_REVOKING", "cv_wait(",
    "while (grant_set->mgs_epoch_retiring)",
):
    if expected not in retire:
        raise SystemExit(f"missing early grant retirement: {expected}")
if "six_resource_grant_set_revoke(" in retire or (
    "grant_set->mgs_state = MAC_SIX_GRANT_SET_DEAD" in retire
):
    raise SystemExit("grant retirement releases resource backing")
set_revoke = function("mac_six_grant_set_revoke")
if not set_revoke.index("while (grant_set->mgs_revoke_active)") < (
    set_revoke.index("grant_set->mgs_revoke_active = true")
) < set_revoke.index("six_resource_grant_set_revoke(") < set_revoke.index(
    "grant_set->mgs_state = MAC_SIX_GRANT_SET_DEAD"
) < set_revoke.index("grant_set->mgs_revoke_active = false"):
    raise SystemExit("grant-set revoke completes before backing cleanup")
device_scan = function("six_device_domain_revoke", device_source)
for expected in (
    "status.sds_state != SIX_DOMAIN_REVOKING",
    "status.sds_state != SIX_DOMAIN_ACTIVE", "!status.sds_epoch_retiring",
    "grant_state == MAC_SIX_GRANT_SET_ACTIVE", "active_effects != 0",
    "status.sds_active_effects != 0", "ceiling = six_device_instance_sequence",
    "backend->sdb_domain == domain", "backend->sdb_sequence > ceiling",
    "ceiling = backend->sdb_sequence - 1", "refcount_acquire(&backend->sdb_refs)",
    "six_device_backend_drop(match)", "error != ESTALE && result == 0",
):
    if expected not in device_scan:
        raise SystemExit(f"missing domain DMA teardown boundary: {expected}")
if "malloc(" in device_scan:
    raise SystemExit("domain DMA teardown allocates a snapshot")
if not device_scan.index("mtx_unlock(&six_device_registry_lock)",
    device_scan.index("if (match != NULL)")) < device_scan.index(
    "six_device_backend_revoke(match,"
):
    raise SystemExit("driver teardown holds the registry lock")
device_begin = function("six_device_dma_context_begin", device_source)
for expected in (
    "*contextp = 0", "backend->sdb_context_sequence == UINT64_MAX",
    "six_domain_hold(domain)", "backend->sdb_domain = domain",
    "backend->sdb_context = ++backend->sdb_context_sequence",
    "backend->sdb_ops.sdbo_assign == NULL", "backend->sdb_revoking = true",
    "six_domain_id(domain), domain_generation, context",
    "six_device_assignment_revoke(backend, domain,",
    "*contextp = context",
):
    if expected not in device_begin:
        raise SystemExit(f"missing DMA assignment identity: {expected}")
if not device_begin.index("six_domain_effect_enter(") < device_begin.index(
    "backend->sdb_domain = domain"
) < device_begin.index("six_domain_effect_exit(&effect)"):
    raise SystemExit("DMA assignment crosses domain teardown admission")
if not device_begin.index("backend->sdb_revoking = true") < (
    device_begin.index("mtx_unlock(&backend->sdb_lock)")
) < device_begin.index("sdbo_assign(") < device_begin.index(
    "*contextp = context"
) < device_begin.index("six_domain_effect_exit(&effect)"):
    raise SystemExit("DMA context is published before driver assignment")
if "ops->sdbo_assign == NULL" not in function(
    "six_device_backend_register_impl", device_source
):
    raise SystemExit("DMA registration accepts an unimplemented assignment")
device_revoke = function("six_device_backend_revoke", device_source)
assignment_revoke = function("six_device_assignment_revoke", device_source)
operation_enter = function("six_device_operation_enter", device_source)
for expected in (
    "!guard->srg_active", "!guard->srg_domain_guard.meg_active",
    "rights & ~guard->srg_rights", "six_resource_grant_has_tag(",
    "key.srk_scope != backend->sdb_class",
    "key.srk_object != (uint64_t)(uintptr_t)backend->sdb_device",
    "backend->sdb_context != context", "backend->sdb_resource_grant == NULL",
    "six_domain_grant_set(backend->sdb_domain)",
    "six_domain_generation(backend->sdb_domain)",
    "SIX_DEVICE_BACKEND_MEDIATED_COPY", "rights & SIX_RIGHT_DEVICE_MAP",
    "backend->sdb_active_operations == ~0U", "six_resource_grant_hold(root)",
    "six_resource_grant_descends(guard->srg_grant, root)",
    "six_device_operation_exit(backend)", "six_resource_grant_drop(root)",
):
    if expected not in operation_enter:
        raise SystemExit(f"missing callback authority boundary: {expected}")
if not operation_enter.index("six_resource_tag_key(") < operation_enter.index(
    "mtx_lock(&backend->sdb_lock)"
) < operation_enter.index("backend->sdb_active_operations++") < (
    operation_enter.index("mtx_unlock(&backend->sdb_lock)")
) < operation_enter.index("six_resource_grant_descends("):
    raise SystemExit("callback lineage check nests resource and backend locks")
if "backend->sdb_active_operations != 0" not in device_begin:
    raise SystemExit("DMA assignment crosses an active callback")
for suffix, right in (
    ("read", "READ"), ("write", "WRITE"), ("control", "IOCTL"),
    ("poll", "POLL"), ("map", "MAP"),
):
    operation = function(f"six_device_backend_{suffix}", device_source)
    if "six_device_operation_enter(backend, binding, guard, context," not in operation:
        raise SystemExit(f"callback does not consume caller authority: {suffix}")
    if f"SIX_RIGHT_DEVICE_{right}" not in operation:
        raise SystemExit(f"callback does not require operation rights: {suffix}")
    if not operation.index("six_device_operation_enter(") < operation.index(
        f"sdbo_{suffix}("
    ) < operation.index("six_device_operation_exit("):
        raise SystemExit(f"callback escapes its operation pin: {suffix}")
for name in (
    "six_device_io_value", "sys_six_device_control", "sys_six_device_poll",
    "sys_six_device_map",
):
    if "&guard, object->so_device_context," not in function(name, handle_source):
        raise SystemExit(f"native callback loses its guard/context: {name}")
map_callback = function("six_device_backend_map", device_source)
for expected in (
    "protection & ~SIX_MEMORY_PROT_ALL", "protection & SIX_MEMORY_PROT_EXEC",
    "rights |= SIX_RIGHT_DEVICE_READ", "rights |= SIX_RIGHT_DEVICE_WRITE",
    "if (context != 0)", "six_domain_charge_try_acquire(domain,",
    "SIX_DOMAIN_CHARGE_MEMORY, sizeof(*mapping)", "M_NOWAIT | M_ZERO",
    "mapping != NULL && *objectp != NULL", "vm_object_reference(*objectp)",
    "mapping->sdm_object = *objectp", "backend->sdb_context == context",
    "LIST_INSERT_HEAD(&backend->sdb_mappings, mapping, sdm_link)",
    "six_device_mapping_drop(mapping)",
):
    if expected not in map_callback:
        raise SystemExit(f"missing device map rights boundary: {expected}")
if not map_callback.index("six_domain_charge_try_acquire(") < (
    map_callback.index("malloc(sizeof(*mapping)")
) < map_callback.index("sdbo_map(") < map_callback.index(
    "vm_object_reference(*objectp)"
) < map_callback.index("vm_object_deallocate(*objectp)") < (
    map_callback.index("six_device_operation_exit(")
):
    raise SystemExit("DMA map backing ownership is admitted after the callback")
mapping_release = function("six_device_mappings_release", device_source)
mapping_drop = function("six_device_mapping_drop", device_source)
if not mapping_release.index("LIST_REMOVE(mapping, sdm_link)") < (
    mapping_release.index("mtx_unlock(&backend->sdb_lock)")
) < mapping_release.index("six_device_mapping_drop(mapping)"):
    raise SystemExit("DMA backing release holds the backend mutex")
for expected in ("vm_object_deallocate(mapping->sdm_object)",
                 "free(mapping, M_SIX_DEVICE)",
                 "six_domain_charge_release(memory)"):
    if expected not in mapping_drop:
        raise SystemExit(f"missing DMA mapping reference cleanup: {expected}")
for name in ("six_device_backend_unregister", "six_device_backend_detach",
             "six_device_dma_context_begin", "six_device_backend_drop"):
    if "LIST_EMPTY(&backend->sdb_mappings)" not in function(name, device_source):
        raise SystemExit(f"DMA mappings can survive ownership removal: {name}")
subject_tests = function("six_device_subject_selftest", device_source)
for expected in (
    "mac_six_cred_bind_domain(", "six_resource_grant_alloc_domain(",
    "six_resource_guard_enter(", "six_device_dma_context_bind(",
    "rv != EBUSY", "!= EALREADY", "context + 1", "successor <= context",
    "tag, child, peer", "tag, sibling, owner", "tag, foreign, cross",
    "wrong_tag, wrong, owner", "SIX_DEVICE_BACKEND_MEDIATED_COPY",
    "rv != EOVERFLOW", "state.sdt_read_calls != 3",
    "status.sds_references != initial.sds_references",
    "initial.sds_used[SIX_DOMAIN_CHARGE_MEMORY]",
):
    if expected not in subject_tests:
        raise SystemExit(f"missing guarded mock callback case: {expected}")
if "six_device_subject_selftest()" not in function(
    "six_device_selftest", device_source
):
    raise SystemExit("guarded mock callback fixture is disconnected")
subject_marker = (
    "SIX_S7_SUBJECT_OK guard=live context=bound lineage=checked "
    "mediated_map=denied refs=returned"
)
for runner in (root_runner, final_runner):
    if f"'{subject_marker}'" not in runner:
        raise SystemExit("guarded callback runtime marker is not gated")
assignment_tests = function("six_device_assignment_selftest", device_source)
for expected in (
    "ops.sdbo_assign = NULL", "EOPNOTSUPP || backend != NULL",
    "state.sdt_assign_output = &context", "state.sdt_assign_error = EOPNOTSUPP",
    "context <= failed_context", "state.sdt_assign_checks != 3",
    "state.sdt_unmap_error = EIO", "state.sdt_reset_calls != 1",
    "status.sds_references != initial.sds_references + 1",
    "status.sds_state != SIX_DOMAIN_REVOKING",
    "six_device_backend_unregister(backend) != EBUSY",
):
    if expected not in assignment_tests:
        raise SystemExit(f"missing mock assignment failure case: {expected}")
assignment_callback = function("six_device_test_assign", device_source)
for expected in ("six_device_backend_hold(", "error != ENXIO",
                 "six_device_backend_identity(",
                 "*state->sdt_assign_output != 0"):
    if expected not in assignment_callback:
        raise SystemExit(f"assignment fixture misses closed publication: {expected}")
if "six_device_assignment_selftest()" not in function(
    "six_device_selftest", device_source
):
    raise SystemExit("assignment activation fixture is disconnected")
assignment_marker = (
    "SIX_S7_ASSIGN_OK activation=before_publish identity=exact "
    "failure=drained quarantine=retained"
)
for runner in (root_runner, final_runner):
    if f"'{assignment_marker}'" not in runner:
        raise SystemExit("assignment activation runtime marker is not gated")
binding_alloc = function("six_device_binding_alloc", device_source)
for expected in (
    "*bindingp = NULL", "!guard->srg_active",
    "guard->srg_domain_guard.meg_grant_set != six_domain_grant_set(domain)",
    "guard->srg_rights & SIX_RIGHT_DEVICE_DMA", "six_domain_effect_enter(",
    "six_domain_charge_try_acquire(", "M_NOWAIT | M_ZERO",
    "key.srk_object != (uint64_t)(uintptr_t)backend->sdb_device",
    "refcount_acquire(&backend->sdb_refs)", "six_resource_grant_hold(",
    "backend->sdb_resource_grant == binding->sdbi_grant",
    "backend->sdb_map_bindings == ~0U", "backend->sdb_dma_contexts != 0",
    "cursor->sdbi_grant == binding->sdbi_grant",
    "refcount_acquire(&binding->sdbi_refs)", "LIST_INSERT_HEAD(",
    "backend->sdb_map_bindings++", "six_device_binding_drop(binding)",
    "six_domain_effect_exit(&effect)",
):
    if expected not in binding_alloc:
        raise SystemExit(f"missing non-DMA binding boundary: {expected}")
if not binding_alloc.index("six_domain_effect_enter(") < binding_alloc.index(
    "six_domain_charge_try_acquire("
) < binding_alloc.index("malloc(") < binding_alloc.index(
    "LIST_INSERT_HEAD("
) < binding_alloc.index("six_domain_effect_exit("):
    raise SystemExit("non-DMA binding is published before quota/effect admission")
binding_revoke = function("six_device_binding_revoke", device_source)
if not binding_revoke.index("while (binding->sdbi_revoking)") < (
    binding_revoke.index("binding->sdbi_revoking = true")
) < binding_revoke.index("mtx_unlock(&backend->sdb_lock)",
    binding_revoke.index("binding->sdbi_revoking = true")) < (
    binding_revoke.index("six_resource_grant_retire(")
) < binding_revoke.index("six_resource_grant_revoke_drain(") < (
    binding_revoke.index("LIST_REMOVE(")
) < binding_revoke.index("backend->sdb_map_bindings--") < (
    binding_revoke.index("six_device_binding_drop(")
):
    raise SystemExit("non-DMA ownership returns before CPU mapping drain")
binding_drop = function("six_device_binding_drop", device_source)
for expected in (
    "!binding->sdbi_registered && !binding->sdbi_revoking",
    "six_resource_grant_drop(grant)", "six_domain_charge_release(memory)",
    "six_device_backend_drop(backend)",
):
    if expected not in binding_drop:
        raise SystemExit(f"missing binding lifetime release: {expected}")
for expected in (
    "binding->sdbi_backend != backend", "!binding->sdbi_registered",
    "binding->sdbi_revoking", "rights & ~binding->sdbi_rights",
    "six_domain_charge_domain(binding->sdbi_memory)", "binding->sdbi_grant",
):
    if expected not in operation_enter:
        raise SystemExit(f"callback bypasses its non-DMA binding: {expected}")
if "backend->sdb_map_bindings != 0" not in device_begin:
    raise SystemExit("DMA assignment crosses non-DMA MAP authority")
binding_scan = function("six_device_bindings_revoke", device_source)
for expected in (
    "six_domain_charge_domain(binding->sdbi_memory) == domain",
    "binding->sdbi_generation == generation",
    "refcount_acquire(&binding->sdbi_refs)",
    "six_device_binding_revoke(binding)", "six_device_binding_drop(binding)",
):
    if expected not in binding_scan:
        raise SystemExit(f"missing binding teardown scan: {expected}")
if "malloc(" in binding_scan or not binding_scan.index(
    "mtx_unlock(&backend->sdb_lock)"
) < binding_scan.index("six_device_binding_revoke("):
    raise SystemExit("binding scan allocates or drains under backend lock")
if "six_device_bindings_revoke(match, domain, generation)" not in device_scan:
    raise SystemExit("domain teardown omits non-DMA bindings")
if "six_device_binding_domain_match(" not in device_scan:
    raise SystemExit("domain scan selects DMA assignments only")
device_bind = function("six_device_dma_context_bind", device_source)
for expected in (
    "!guard->srg_active", "!guard->srg_domain_guard.meg_active",
    "guard->srg_rights & SIX_RIGHT_DEVICE_DMA",
    "meg_grant_set != six_domain_grant_set(domain)",
    "key.srk_object != (uint64_t)(uintptr_t)backend->sdb_device",
    "backend->sdb_context != context", "six_resource_grant_has_tag(",
    "six_resource_grant_hold(guard->srg_grant)",
    "backend->sdb_resource_grant = guard->srg_grant",
):
    if expected not in device_bind:
        raise SystemExit(f"missing DMA resource binding boundary: {expected}")
if not assignment_revoke.index("six_resource_grant_retire(resource_grant)") < (
    assignment_revoke.index("sdbo_quiesce(")
) < assignment_revoke.index("sdbo_unmap(") < assignment_revoke.index(
    "six_resource_grant_revoke_drain(resource_grant)"
) < assignment_revoke.index("six_device_mappings_release(backend)") < (
    assignment_revoke.index("backend->sdb_resource_grant = NULL")
) < (
    assignment_revoke.index("backend->sdb_revoking = false")
):
    raise SystemExit("DMA context reopens before resource mapping teardown")
if (
    "resource_grant != NULL)\n\t\tsix_resource_grant_revoke_drain(resource_grant);"
    not in assignment_revoke
    or "if (error == 0 && resource_grant != NULL)\n\t\tsix_resource_grant_revoke_drain("
    in assignment_revoke
    or "if (error == 0)\n\t\tsix_device_mappings_release(backend);"
    not in assignment_revoke
    or "if (error == 0 && resource_grant != NULL)\n\t\tsix_resource_grant_drop(resource_grant);"
    not in assignment_revoke
):
    raise SystemExit("failed DMA teardown retains CPU authority or drops backing")
resource_retire = function("six_resource_grant_retire", resource_source)
for expected in ("grant->srg_revoked = true", "cv_wait("):
    if expected not in resource_retire:
        raise SystemExit(f"missing resource effect retirement: {expected}")
if "six_resource_grant_revoke_mappings(" in resource_retire:
    raise SystemExit("resource retirement removes backing before DMA drain")
handle_revoke = function("six_handle_revoke_value", handle_source)
if not handle_revoke.index("grant->sg_revoked = true") < handle_revoke.index(
    "sx_xunlock(&authority->sa_lock)"
) < handle_revoke.index("six_resource_grant_retire(") < handle_revoke.index(
    "six_device_backend_revoke("
):
    raise SystemExit("root device revoke holds authority across DMA callbacks")
object_drop = function("six_object_drop", handle_source)
for expected in (
    "six_resource_grant_retire(object->so_resource_grant)",
    "resource_drain = error == 0 || error == ESTALE",
    "object->so_type != SIX_OBJECT_SXI_IMAGE && resource_drain",
):
    if expected not in object_drop:
        raise SystemExit(f"DMA finalizer bypasses backend-owned retirement: {expected}")
for expected in (
    "backend->sdb_domain != domain",
    "backend->sdb_domain_generation != domain_generation",
    "backend->sdb_context != context", "return (ESTALE)",
):
    if expected not in device_revoke:
        raise SystemExit(f"missing DMA revocation identity: {expected}")
if not device_revoke.index("backend->sdb_context != context") < device_revoke.index(
    "backend->sdb_revoking = true"
) < device_revoke.index("six_device_assignment_revoke("):
    raise SystemExit("DMA revocation touches a different assignment")
for expected in (
    "owner = backend->sdb_domain", "six_domain_drop(owner)",
    "backend->sdb_revoking && backend->sdb_active_operations == 0",
    "six_domain_id(domain), domain_generation, context",
):
    if expected not in assignment_revoke:
        raise SystemExit(f"missing exclusive DMA teardown boundary: {expected}")
if "six_device_dma_context_end(" in device_source:
    raise SystemExit("DMA context can retire without hardware teardown")
for name in ("six_object_drop", "six_handle_revoke_value"):
    if "so_device_context" not in function(name, handle_source):
        raise SystemExit(f"device cleanup loses assignment identity: {name}")
device_import = function("six_device_handle_import", handle_source)
if not device_import.index("six_device_binding_alloc(") < device_import.index(
    "object->so_device_binding = device_binding"
) < device_import.index("six_handle_install_object("):
    raise SystemExit("non-DMA native object is published before binding")
if "six_device_binding_revoke(device_binding)" not in device_import or (
    "six_device_binding_drop(device_binding)" not in device_import
):
    raise SystemExit("failed native import retains its binding")
for name in ("six_object_drop", "six_handle_revoke_value"):
    if "six_device_binding_revoke(" not in function(name, handle_source):
        raise SystemExit(f"native revocation omits non-DMA binding: {name}")
if not device_import.index("six_resource_guard_enter(") < device_import.index(
    "six_device_dma_context_bind("
) < device_import.index("six_resource_guard_exit(&resource_guard)") < (
    device_import.index("six_handle_install_object(")
):
    raise SystemExit("native device publication precedes DMA grant binding")
for expected in (
    "&context)", "object->so_device_context = context",
    "table->sht_domain_generation,\n\t\t    context)",
):
    if expected not in device_import:
        raise SystemExit(f"device import loses assignment identity: {expected}")
device_tests = function("six_device_identity_selftest", device_source)
registration = function("six_device_backend_register", device_source)
if "ops, arg, backendp, true)" not in registration:
    raise SystemExit("production registration does not pin its cdev")
registration_impl = function("six_device_backend_register_impl", device_source)
if not registration_impl.index("dev_ref(device)") < registration_impl.index(
    "LIST_INSERT_HEAD("
) < registration_impl.index("fail:") < registration_impl.index("dev_rel(device)"):
    raise SystemExit("cdev registration reference is not balanced")
backend_drop = function("six_device_backend_drop", device_source)
if "backend->sdb_device_held" not in backend_drop or (
    "dev_rel(device)" not in backend_drop
):
    raise SystemExit("final backend reference loses its cdev pin")
for name in (
    "six_device_backend_hold", "six_device_backend_identity",
    "six_device_dma_context_begin", "six_device_dma_context_bind",
    "six_device_operation_enter",
):
    if "backend->sdb_detaching" not in function(name, device_source):
        raise SystemExit(f"detach leaves admissions open: {name}")
detach = function("six_device_backend_detach", device_source)
if not detach.index("six_device_bindings_revoke(backend, NULL, 0)") < (
    detach.index("six_device_backend_revoke(")
) < detach.index("LIST_REMOVE(backend, sdb_link)"):
    raise SystemExit("detach removes backend before non-DMA mapping drain")
if "!LIST_EMPTY(&backend->sdb_bindings)" not in function(
    "six_device_backend_unregister", device_source
):
    raise SystemExit("unregister removes a backend with live bindings")
for expected in (
    "while (backend->sdb_detach_active)",
    "backend->sdb_detaching = true", "backend->sdb_detach_active = true",
    "backend->sdb_active_operations != 0 || backend->sdb_revoking",
    "six_domain_hold(domain)", "generation, context)",
    "backend->sdb_resource_grant != NULL", "if (error == 0)",
    "LIST_REMOVE(backend, sdb_link)", "cv_broadcast(",
    "six_domain_drop(domain)", "six_device_backend_drop(backend)",
):
    if expected not in detach:
        raise SystemExit(f"missing detach lifetime boundary: {expected}")
if not detach.index("backend->sdb_detaching = true") < detach.index(
    "while (backend->sdb_active_operations"
) < detach.index("six_device_backend_revoke(") < detach.index(
    "mtx_lock(&six_device_registry_lock)"
) < detach.index("LIST_REMOVE(") < detach.index(
    "mtx_unlock(&six_device_registry_lock)"
) < detach.index("six_domain_drop(domain)"):
    raise SystemExit("detach waits or calls hardware under registry lock")
if "backend->sdb_detaching = false" in detach:
    raise SystemExit("detach failure reopens backend admissions")
if "cv_broadcast(&backend->sdb_drain)" not in assignment_revoke:
    raise SystemExit("revoke completion does not wake detach waiters")
detach_tests = function("six_device_detach_selftest", device_source)
for expected in (
    "six_device_backend_detach(backend)", "!= EALREADY", "!= EIO",
    "six_device_backend_unregister(backend) != EBUSY",
    "status.sds_references != initial.sds_references + 1",
    "state.sdt_quiesce_calls != 1", "state.sdt_reset_calls != 1",
):
    if expected not in detach_tests:
        raise SystemExit(f"missing mock detach case: {expected}")
if "six_device_detach_selftest()" not in function(
    "six_device_selftest", device_source
):
    raise SystemExit("mock detach fixture is disconnected")
detach_marker = (
    "SIX_S7_DETACH_OK lookup=closed dma=drained "
    "failure=retained repeat=denied"
)
for runner in (root_runner, final_runner):
    if f"'{detach_marker}'" not in runner:
        raise SystemExit("mock detach runtime marker is not gated")
for expected in (
    "generation + 1", "first + 1", "second <= first", "third <= second",
    "!= ESTALE", "!= EBUSY", "error != EOVERFLOW", "probe != 0",
    "status.sds_references != initial.sds_references",
):
    if expected not in device_tests:
        raise SystemExit(f"missing DMA identity fixture case: {expected}")
device_main = function("six_device_selftest", device_source)
if "six_device_epoch_selftest()" not in device_main:
    raise SystemExit("DMA epoch fixture is disconnected")
device_epoch_tests = function("six_device_epoch_selftest", device_source)
for expected in (
    "six_domain_advance_epoch(&controller, 2)",
    "six_domain_advance_epoch(&controller, 3) != EIO",
    "status.sds_policy_epoch != 2", "status.sds_epoch_retiring",
    "state.sdt_epoch_checks != 2", "state.sdt_reset_calls != 1",
    "status.sds_references != initial.sds_references + 1",
    "six_domain_teardown(&controller) != EIO", "next <= context",
):
    if expected not in device_epoch_tests:
        raise SystemExit(f"missing DMA epoch fixture case: {expected}")
device_epoch_marker = (
    "SIX_S7_DMA_EPOCH_OK drain=1 admission=closed "
    "publish=after_drain failure=retained"
)
for path in ("run-native-root-image.sh", "run-kernel-final-gate.sh"):
    if f"'{device_epoch_marker}'" not in (ROOT / "tools/six" / path).read_text():
        raise SystemExit(f"DMA epoch runtime marker is not gated: {path}")
if "six_device_identity_selftest(backend, domain, failed_domain," not in device_main:
    raise SystemExit("DMA identity fixture is disconnected")
device_marker = (
    "SIX_S7_DMA_IDENTITY_OK domain=1 generation=1 context=1 "
    "stale_cleanup=1 overflow=1 refs=1"
)
for path in ("run-native-root-image.sh", "run-kernel-final-gate.sh"):
    if f"'{device_marker}'" not in (ROOT / "tools/six" / path).read_text():
        raise SystemExit(f"DMA identity runtime marker is not gated: {path}")
device_domain_tests = function("six_device_domain_selftest", device_source)
for expected in (
    "six_domain_teardown(&controller)", "extra_state.sdt_unmap_calls != 1",
    "unrelated_state.sdt_unmap_calls != 0", "status.sds_state != SIX_DOMAIN_DEAD",
    "status.sds_references != initial.sds_references", "!= EBUSY",
    "ECANCELED || probe != 0",
):
    if expected not in device_domain_tests:
        raise SystemExit(f"missing domain DMA fixture case: {expected}")
if "six_device_domain_selftest(backend, domain, failed_domain," not in device_main:
    raise SystemExit("domain DMA fixture is disconnected")
device_domain_marker = (
    "SIX_S7_DMA_DOMAIN_OK backends=2 unrelated=1 "
    "admission=closed failure=retained"
)
for path in ("run-native-root-image.sh", "run-kernel-final-gate.sh"):
    if f"'{device_domain_marker}'" not in (ROOT / "tools/six" / path).read_text():
        raise SystemExit(f"domain DMA runtime marker is not gated: {path}")
endpoint_query = function("sys_six_network_endpoint_query", handle_source)
for expected in (
    "SIX_RIGHT_NETWORK_ENDPOINT", "MAC_SIX_RESOURCE_STAT, &resource_guard",
    "consumed.sch_object->so_resource_tag",
    "consumed.sch_object->so_resource_grant, td->td_ucred",
):
    if expected not in endpoint_query:
        raise SystemExit(f"missing endpoint query resource boundary: {expected}")
if not endpoint_query.index("six_resource_guard_enter(") < endpoint_query.index(
    "endpoint = consumed.sch_object->so_endpoint"
) < endpoint_query.index("copyout(") < endpoint_query.index(
    "six_resource_guard_exit(&resource_guard)"
):
    raise SystemExit("endpoint policy is copied outside its resource guard")
if "vmspace_six_bind(" not in function("six_handle_compat_onexec", handle_source):
    raise SystemExit("developer exec loses accounting before mapping text")
for name in ("six_handle_exec_activate", "six_handle_exec_check"):
    if "mac_six_developer_exec(" not in function(name, handle_source):
        raise SystemExit(f"developer native reentry is not checked in {name}")
if "mac_six_developer_selftest();" not in selftest_main:
    raise SystemExit("developer context selftest is disconnected")
if "SIX_DEVELOPER_CONTEXT_OK opt_in=1 grants=separate" not in selftest_main:
    raise SystemExit("developer context runtime marker is disconnected")
if 'grep -Fx "$developer_marker" "$normalized"' not in runtime_runner:
    raise SystemExit("developer context runtime marker is not gated")

print("SIX_MAC_SOURCE_GATE_OK bind-race=1 stale=2 revoke=2 developer=bound")
