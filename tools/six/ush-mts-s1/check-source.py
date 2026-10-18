#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

import pathlib
import sys


ROOT = pathlib.Path(sys.argv[1]).resolve()


def read(path):
    return (ROOT / path).read_text(encoding="utf-8")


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
                return source[brace : index + 1]
    raise SystemExit(f"unterminated function: {name}")


def require(source, marker, label):
    if marker not in source:
        raise SystemExit(f"missing {label}: {marker}")


def normalized(source):
    return " ".join(source.split())


def require_normalized(source, marker, label):
    require(normalized(source), normalized(marker), label)


mac = read("sys/security/mac_six/mac_six.c")
procdesc = read("sys/kern/sys_procdesc.c")
procdesc_header = read("sys/sys/procdesc.h")
signal = read("sys/kern/kern_sig.c")
wait = read("sys/kern/kern_exit.c")
procctl = read("sys/kern/kern_procctl.c")
handle = read("sys/six/six_handle.c")
fork = read("sys/kern/kern_fork.c")
abi = read("sys/sys/six_abi.h")

for hook in (
    ".mpo_cred_check_visible = mac_six_cred_check_visible",
    ".mpo_proc_check_debug = mac_six_proc_check_debug",
    ".mpo_proc_check_sched = mac_six_proc_check_sched",
    ".mpo_proc_check_signal = mac_six_proc_check_signal",
    ".mpo_proc_check_wait = mac_six_proc_check_wait",
):
    require(mac, hook, "MAC process hook")

for name in (
    "mac_six_cred_check_visible",
    "mac_six_proc_check_debug",
    "mac_six_proc_check_sched",
    "mac_six_proc_check_signal",
):
    require(function(mac, name), "mac_six_process_check", name)

wait_hook = function(mac, "mac_six_proc_check_wait")
wait_check = function(mac, "mac_six_process_check_wait")
require(wait_hook, "mac_six_process_check_wait", "wait hook core")
require(wait_check, "mac_six_process_check", "wait domain check")
require(wait_check, "if (final_reap)", "final reap exception")
reaper_check = wait_hook.find("p->p_reaper == curproc")
domain_check = wait_hook.find("mac_six_process_check_wait")
if reaper_check == -1 or domain_check == -1 or reaper_check > domain_check:
    raise SystemExit("designated reaper is not admitted before domain checks")
for marker in (
    "sx_assert(&proctree_lock, SA_LOCKED)",
    "p->p_pptr == curproc",
    "p->p_procdesc == NULL",
    "p->p_state == PRS_ZOMBIE",
):
    require(wait_hook, marker, "detached zombie reaper boundary")
require_normalized(
    wait_hook,
    "final_reap = p->p_reaper == curproc && p->p_pptr == curproc && "
    "p->p_procdesc == NULL && p->p_state == PRS_ZOMBIE;",
    "detached zombie reaper predicate",
)
for name in (
    "mac_six_cred_check_visible",
    "mac_six_proc_check_debug",
    "mac_six_proc_check_sched",
    "mac_six_proc_check_signal",
):
    if "p_reaper" in function(mac, name):
        raise SystemExit(f"reaper exemption escaped the wait hook: {name}")

direct_wait = function(wait, "proc_to_reap")
require(direct_wait, "p->p_procdesc->pd_six_managed",
        "managed direct-wait filter")
for marker in (
    "#ifdef SIX",
    "idtype == P_ALL",
    "idtype == P_PID",
    "p->p_pptr == td->td_proc",
    "(p->p_flag & P_TRACED) != 0",
):
    require(direct_wait, marker, "managed ptrace wait exception")
require_normalized(
    direct_wait,
    "!((idtype == P_ALL || idtype == P_PID) && "
    "p->p_pptr == td->td_proc && (p->p_flag & P_TRACED) != 0)",
    "managed ptrace wait predicate",
)
filter_pos = direct_wait.find("p->p_procdesc->pd_six_managed")
canwait_pos = direct_wait.find("p_canwait(td, p)")
if filter_pos == -1 or canwait_pos == -1 or filter_pos > canwait_pos:
    raise SystemExit("managed direct-wait filter follows authorization")

observable = function(procctl, "reap_six_observable")
require(observable, "P_SIX_TRANSITION", "transition enumeration filter")
require(observable, "mac_six_cred_is_managed",
        "managed enumeration filter")
for name in ("reap_status", "reap_getpids"):
    body = function(procctl, name)
    require(body, "#ifdef SIX", f"{name} SIX isolation")
    require(body, "#else", f"{name} non-SIX compatibility")
    require(body, "reap_six_observable(p2)",
            f"{name} descendant visibility")
    require(body, "PROC_LOCK(p2)", f"{name} credential lock")
    require(body, "PROC_UNLOCK(p2)", f"{name} credential unlock")
status = function(procctl, "reap_status")
require(status, "PROC_UNLOCK(p)", "reap_status target unlock")
require(status, "PROC_LOCK(p)", "reap_status target relock")
require(status, "&reap->p_children", "reap_status direct child preference")
require_normalized(
    status,
    "if (!LIST_EMPTY(&reap->p_reaplist)) { PROC_UNLOCK(p);",
    "reap_status baseline list gate",
)
require_normalized(
    status,
    "visible = p2->p_reaper == reap && reap_six_observable(p2);",
    "reap_status tracked child preference",
)
if status.count("reap_six_observable(p2)") != 2:
    raise SystemExit("reap_status visibility checks are incomplete")
getpids = function(procctl, "reap_getpids")
if getpids.count("reap_six_observable(p2)") != 2:
    raise SystemExit("reap_getpids visibility checks are incomplete")
require_normalized(
    getpids,
    "PROC_LOCK(p2); if (reap_six_observable(p2)) n++; PROC_UNLOCK(p2);",
    "reap_getpids count filter",
)
require_normalized(
    getpids,
    "if (!reap_six_observable(p2)) { PROC_UNLOCK(p2); continue; }",
    "reap_getpids copy filter",
)

prot = read("sys/kern/kern_prot.c")

# Reaper-directed kill (procctl(2) REAPER_KILL) must authorize every target
# through the signal path that carries the SIX domain check.  The
# REAPER_KILL_CHILDREN case goes through p_cansignal(); the REAPER_KILL_SUBTREE
# case reaches reap_kill_proc_locked(), which authorizes through cr_cansignal().
# Both funnel into cr_cansignal(), which denies signals to shadowed or
# transitioning tasks and consults mac_six_proc_check_signal() through
# mac_proc_check_signal().  Neither reaper path may signal before authorizing.
reap_locked = function(procctl, "reap_kill_proc_locked")
require(reap_locked, "cr_cansignal(w->cr, w->target, w->rk->rk_sig)",
        "reaper subtree kill authorization")
require_normalized(
    reap_locked,
    "if (!reap_six_observable(w->target)) return;",
    "reaper subtree hidden-result suppression",
)
hidden = reap_locked.find("if (!reap_six_observable(w->target))")
failure_pid = reap_locked.find("w->rk->rk_fpid = w->target->p_pid")
failure_error = reap_locked.find("*w->error = error")
if min(hidden, failure_pid, failure_error) == -1 or not (
        hidden < failure_pid < failure_error):
    raise SystemExit("reaper subtree exposes hidden failure state")
if (reap_locked.find("cr_cansignal(w->cr, w->target") >
        reap_locked.find("pksignal(w->target")):
    raise SystemExit("reaper subtree kill signals before authorization")
reap_kids = function(procctl, "reap_kill_children")
require(reap_kids, "p_cansignal(td, p2, rk->rk_sig)",
        "reaper children kill authorization")
require_normalized(
    reap_kids,
    "if (reap_six_observable(p2) && *error == ESRCH) { "
    "rk->rk_fpid = p2->p_pid; *error = error1; }",
    "reaper child hidden-result suppression",
)
if reap_kids.find("p_cansignal(td, p2") > reap_kids.find("pksignal(p2"):
    raise SystemExit("reaper children kill signals before authorization")
cansignal = function(prot, "cr_cansignal")
require(cansignal, "mac_proc_check_signal(cred, proc, signum)",
        "cr_cansignal MAC signal dispatch")
require_normalized(
    cansignal,
    "if ((proc->p_flag & P_SIX_TRANSITION) != 0 || "
    "(proc->p_ucred->cr_flags & CRED_FLAG_SIX_SHADOW) != 0) "
    "return (EPERM);",
    "cr_cansignal SIX shadow and transition denial",
)
pcansignal = function(prot, "p_cansignal")
require(pcansignal, "return (cr_cansignal(td->td_ucred, p, signum));",
        "p_cansignal shared authorization core")
if pcansignal.count("mac_proc_check_signal(td->td_ucred, p, signum)") != 2:
    raise SystemExit("p_cansignal special cases bypass MAC signal checks")
require_normalized(
    pcansignal,
    "if (signum == SIGCONT && td->td_proc->p_session == p->p_session) { "
    "#ifdef MAC return (mac_proc_check_signal(td->td_ucred, p, signum));",
    "same-session SIGCONT MAC check",
)
require_normalized(
    pcansignal,
    "signum < SIGTHR + 4 && td->td_proc->p_leader == p->p_leader) { "
    "#ifdef MAC return (mac_proc_check_signal(td->td_ucred, p, signum));",
    "same-leader SIGTHR MAC check",
)
require_normalized(
    pcansignal,
    "if ((p->p_flag & P_SIX_TRANSITION) != 0 || "
    "(p->p_ucred->cr_flags & CRED_FLAG_SIX_SHADOW) != 0) "
    "return (EPERM);",
    "p_cansignal SIX shadow and transition denial",
)

checks = (
    (procdesc, "kern_pdgetpid", "MAC_SIX_PROCDESC_OBSERVE"),
    (procdesc, "procdesc_poll", "MAC_SIX_PROCDESC_OBSERVE"),
    (procdesc, "procdesc_kqfilter", "MAC_SIX_PROCDESC_OBSERVE"),
    (procdesc, "procdesc_stat", "MAC_SIX_PROCDESC_OBSERVE"),
    (wait, "kern_pdwait_file", "MAC_SIX_PROCDESC_OBSERVE"),
)
for source, name, right in checks:
    body = function(source, name)
    require(body, "procdesc_six_guard_enter", name)
    require(body, right, name)
    require(body, "mac_six_procdesc_guard_exit", name)

for source, name in (
    (procdesc, "kern_pdgetpid"),
    (procdesc, "procdesc_poll"),
    (procdesc, "procdesc_kqfilter"),
    (procdesc, "procdesc_stat"),
):
    require(function(source, name), "NULL, MAC_SIX_PROCDESC_",
            f"{name} exact-grant denial")

find = function(procdesc, "procdesc_find")
require(find, "procdesc_six_guard_enter", "procdesc_find guard")
require(find, "MAC_SIX_PROCDESC_CONTROL", "procdesc_find control right")
pdkill = function(signal, "sys_pdkill")
require(pdkill, "procdesc_find", "pdkill procdesc lookup")
require(pdkill, "&p, NULL", "pdkill exact-grant denial")
require(pdkill, "mac_six_procdesc_guard_exit", "pdkill effect guard")

close = function(procdesc, "procdesc_close")
require(close, "procdesc_six_close_guard_enter", "procdesc close guard")
require(close, "if (!control)", "internal cleanup mode")
require(close, "procdesc_six_cleanup(pd)", "internal cleanup dispatch")
denied_start = close.find("if (error != 0)")
denied_end = close.find("\n\t}\n#endif", denied_start)
if denied_start == -1 or denied_end == -1:
    raise SystemExit("missing denied close branch")
denied_close = close[denied_start:denied_end]
require(denied_close, "procdesc_six_cleanup(pd)",
        "denied system cleanup")
revoke_begin = denied_close.find("mac_six_procdesc_tag_revoke_begin")
revoke_drain = denied_close.find("mac_six_procdesc_tag_revoke_drain")
cleanup_call = denied_close.find("procdesc_six_cleanup(pd)")
if (revoke_begin == -1 or revoke_drain == -1 or cleanup_call == -1 or
        not revoke_begin < revoke_drain < cleanup_call):
    raise SystemExit("tagged denied close is not terminal before cleanup")
for forbidden in ("proc_reap", "proc_reparent", "kern_psignal",
                  "p->p_procdesc = NULL", "pd->pd_proc = NULL",
                  "pd->pd_pid = -1"):
    if forbidden in denied_close:
        raise SystemExit(f"denied close changes target lifecycle: {forbidden}")

close_wrapper = function(procdesc, "procdesc_six_close_guard_enter")
require(close_wrapper, "mac_six_procdesc_close_guard_enter_mode",
        "close mode bridge")
require(close_wrapper, "pd->pd_six_tag == NULL", "ordinary procdesc path")
require(close_wrapper, "*controlp = !pd->pd_six_managed",
        "managed callerless control denial")
require(procdesc_header, "pd_six_managed", "immutable procdesc provenance")
procdesc_new = function(procdesc, "procdesc_new")
require(procdesc_new,
        "pd->pd_six_managed = mac_six_cred_is_managed(p->p_ucred)",
        "procdesc target provenance capture")
if procdesc.count("pd_six_managed =") != 1:
    raise SystemExit("procdesc target provenance is mutable")
onexec = function(handle, "six_handle_onexec_pre")
require(onexec, "p->p_procdesc != NULL && !supervised_task",
        "unmanaged procdesc transition denial")
require(onexec, "inherited_cpu_timer || inherited_procdesc",
        "procdesc transition gate")
cleanup = function(procdesc, "procdesc_six_cleanup")
for marker, label in (
    ("p->p_state == PRS_ZOMBIE", "dead target selection"),
    ("proc_reap(curthread, p, NULL, 0)", "zombie reap"),
    ("PDF_CLOSED", "zombie close"),
    ("pd->pd_proc = NULL", "live procdesc detach"),
    ("p->p_procdesc = NULL", "live process detach"),
    ("pd->pd_pid = -1", "process-owned PID lifetime"),
    ("proc_reparent(p, p->p_reaper, true)", "live reaper handoff"),
    ("procdesc_free(pd)", "procdesc reference drain"),
):
    require(cleanup, marker, label)
if cleanup.find("pd->pd_pid = -1") > cleanup.find("procdesc_free(pd)"):
    raise SystemExit("procdesc releases a live PID before ownership transfer")
if cleanup.count("procdesc_free(pd)") != 2:
    raise SystemExit("cleanup does not release both procdesc references")
for forbidden in ("kern_psignal", "SIGKILL", "PDF_SIX_UNOWNED"):
    if forbidden in cleanup:
        raise SystemExit(f"cleanup changes live target lifecycle: {forbidden}")

require(function(handle, "sys_six_task_clone"), "six_task_fork(",
        "native clone enters the shared fork helper")
require(function(handle, "sys_six_domain_launch"), "six_task_fork(",
        "domain clone enters the shared fork helper")
clone = function(handle, "six_task_fork")
require(clone, "fr.fr_pd_fp = &task_file", "direct procdesc output")
for forbidden in ("fr.fr_pd_fd", "fget(td, pd_fd", "fdclose(td"):
    if forbidden in clone:
        raise SystemExit(f"task clone exposes raw procdesc: {forbidden}")
require(function(fork, "fork1"), "falloc_noinstall(td, &fp_procdesc)",
        "uninstalled procdesc allocation")
require(fork, "*fr->fr_pd_fp = fp_procdesc",
        "direct procdesc ownership transfer")
bind_pos = clone.find("six_task_procdesc_bind(task_grant, child)")
hold_pos = clone.find("six_grant_hold(task_grant)")
install_pos = clone.find("six_handle_install_locked(parent_table, task_grant")
if (bind_pos == -1 or hold_pos == -1 or install_pos == -1 or
        not bind_pos < hold_pos < install_pos):
    raise SystemExit("task procdesc is not bound before handle publication")
bind = function(handle, "six_task_procdesc_bind")
require(bind, "sx_assert(&grant->sg_authority->sa_lock, SA_XLOCKED)",
        "authority-serialized procdesc bind")
require(bind, "six_grant_lineage_live(grant)",
        "bind lineage validation")
install = function(handle, "six_handle_install_locked")
require(install, "grant->sg_procdesc_root && grant->sg_parent == NULL",
        "pre-bound root installation")
require(install, "six_grant_lineage_live(grant)",
        "publication lineage validation")
require(clone, "mac_six_procdesc_grant_revoke_begin",
        "unpublished bind rollback")
schedule_pos = clone.find("six_task_schedule(child)")
local_drop_pos = clone.find("six_grant_drop(task_grant)", schedule_pos)
if schedule_pos == -1 or local_drop_pos == -1:
    raise SystemExit("task clone does not retain a local grant through publish")

fill_kinfo = function(procdesc, "procdesc_fill_kinfo")
require(fill_kinfo, "pd_six_tag != NULL", "kinfo tagged denial")
require(fill_kinfo, "return (EAUTH)", "kinfo denial result")
compare = function(procdesc, "procdesc_cmp")
require(compare, "pd_six_tag != NULL", "comparison tagged denial")
require(compare, "return (3)", "comparison incomparable result")
attach = function(procdesc, "procdesc_six_attach")
require(attach, "KNLIST_EMPTY", "tag attach event invariant")
kq_event = function(procdesc, "procdesc_kqops_event")
require(kq_event, "pd_six_tag != NULL", "tagged event denial")
require(kq_event, "kn->kn_data = EAUTH", "tagged event error")

wait_body = function(wait, "kern_pdwait_file")
if wait_body.find("mac_six_procdesc_guard_exit") > wait_body.find("sx_sleep"):
    raise SystemExit("pdwait sleeps while its procdesc guard is active")

unregister = function(mac, "mac_six_procdesc_grant_unregister_begin")
require(unregister, "mpt_grant_refs == 0", "last-grant close transition")
require(unregister, "grant->mpg_rights & MAC_SIX_PROCDESC_CONTROL",
        "close control ownership")
enter = function(mac, "mac_six_procdesc_guard_enter_impl")
require(enter, "!internal && !native_close && subject == NULL",
        "null subject denial")
require_normalized(enter,
    "native_close = close_td != NULL && tag->mpt_close_thread == close_td && "
    "tag->mpt_close_native;", "native close thread binding")
require_normalized(enter,
    "allowed = close_td != NULL && tag->mpt_close_thread == close_td && "
    "tag->mpt_close_native == native_close;", "close consume-time binding")
require(enter, "grant != NULL", "exact procdesc grant")
require(enter, "grant->mpg_registered", "installed procdesc grant")
require(enter, "cursor = cursor->mpg_parent", "grant lineage")
require(enter, "mpt_close_thread == close_td", "close thread binding")
require(enter, "*close_controlp = tag->mpt_close_control",
        "close mode transfer")
require(enter, "mpt_revoked = true", "terminal close transition")
require(enter, "mpt_close_active = true", "active close transition")
require(enter, "guard->mpg_close = true", "close guard binding")
arm_close = function(mac, "mac_six_procdesc_close_arm_impl")
require(function(mac, "mac_six_procdesc_close_arm"),
        "mac_six_procdesc_close_arm_impl(tag, td, false)",
        "compatibility close provenance")
require(function(mac, "mac_six_procdesc_close_arm_native"),
        "mac_six_procdesc_close_arm_impl(tag, td, true)",
        "native close provenance")
require(arm_close, "mpt_grant_refs != 0", "grant-free close arm")
require(arm_close, "mpt_close_active", "active close arm denial")
require(arm_close, "mpt_close_control", "control cleanup distinction")
grant_alloc = function(mac, "mac_six_procdesc_grant_alloc")
require(grant_alloc, "mpt_close_thread != NULL", "armed grant denial")
require(grant_alloc, "mpt_close_active", "active grant denial")
require(grant_alloc, "M_NOWAIT | M_ZERO", "nonblocking grant allocation")
if "M_WAITOK" in grant_alloc:
    raise SystemExit("procdesc grant allocation may sleep under a table lock")
tag_alloc = function(mac, "mac_six_procdesc_tag_alloc")
require(tag_alloc, "M_NOWAIT | M_ZERO", "nonblocking tag allocation")
require(tag_alloc, "*tagp = NULL", "tag allocation output initialization")
require(tag_alloc, "return (ENOMEM)", "tag allocation ENOMEM result")
if "M_WAITOK" in tag_alloc:
    raise SystemExit("procdesc tag allocation may sleep under a process lock")
bind = function(handle, "six_task_procdesc_bind")
require(bind, "mac_six_procdesc_tag_alloc(p->p_ucred, owner,",
        "tag allocation result bridge")
require(bind, "owner = six_domain_charge_domain(grant->sg_memory_charge)",
        "supervisor-funded procdesc metadata")
for allocator in (tag_alloc, grant_alloc):
    require(allocator, "six_domain_charge_try_acquire(owner,",
            "procdesc metadata admission")
    if allocator.find("six_domain_charge_try_acquire(") > allocator.find("malloc("):
        raise SystemExit("procdesc metadata is allocated before admission")
for name in ("mac_six_procdesc_tag_drop", "mac_six_procdesc_grant_drop"):
    require(function(mac, name), "six_domain_charge_release(memory)",
            "procdesc metadata release")
require(bind, "return (error)", "tag allocation error propagation")
guard_exit = function(mac, "mac_six_procdesc_guard_exit")
require(guard_exit, "guard->mpg_close", "close guard exit")
require(guard_exit, "mpt_close_active = false", "active close release")
require(function(mac, "mac_six_procdesc_guard_enter_impl"),
        "mac_six_cred_managed(subject) ? EAUTH : 0",
        "managed untagged denial")
guard_zero = enter.find("memset(guard, 0, sizeof(*guard))")
rights_check = enter.find("if (rights == 0")
if guard_zero == -1 or rights_check == -1 or guard_zero > rights_check:
    raise SystemExit("procdesc guard is not initialized before rights denial")

clone = function(handle, "six_task_fork")
authority_lock = clone.find("sx_xlock(&task_grant->sg_authority->sa_lock)",
                            clone.find("six_grant_hold(task_grant)"))
publish = clone.find("six_handle_install_locked(parent_table, task_grant")
authority_unlock = clone.find(
    "sx_xunlock(&task_grant->sg_authority->sa_lock)", publish)
if (authority_lock == -1 or publish == -1 or authority_unlock == -1 or not (
        authority_lock < publish < authority_unlock)):
    raise SystemExit("task publication is not authority serialized")

object_drop = function(handle, "six_object_drop")
arm = object_drop.find("mac_six_procdesc_close_arm")
drop = object_drop.find("fdrop(task_file, curthread)")
disarm = object_drop.find("mac_six_procdesc_close_disarm", drop)
if arm == -1 or drop == -1 or disarm == -1 or not arm < drop < disarm:
    raise SystemExit("task procdesc close is not scoped to its object drop")

wait_helper = function(wait, "kern_pdwait_file")
require(wait_helper, "six_grant, MAC_SIX_PROCDESC_OBSERVE",
        "task wait exact grant")
require(function(handle, "sys_six_task_wait"),
        "sch_grant->sg_procdesc_grant", "task wait grant bridge")

revoke = function(handle, "six_handle_revoke_value")
begin = revoke.find("mac_six_procdesc_tag_revoke_begin")
unlock = revoke.find("sx_xunlock")
drain = revoke.find("mac_six_procdesc_tag_revoke_drain")
if begin == -1 or unlock == -1 or drain == -1 or not begin < unlock < drain:
    raise SystemExit("procdesc revoke does not mark before unlock and drain after")

rights = function(handle, "six_task_procdesc_rights")
require(rights, "SIX_RIGHT_TASK_WAIT", "observe right mapping")
require(rights, "SIX_RIGHT_REVOKE", "control right mapping")
for forbidden in (
    "SIX_FEATURE_PROCDESC",
    "SIX_OBJECT_PROCDESC",
    "SIX_RIGHT_PROCDESC",
):
    if forbidden in abi:
        raise SystemExit(f"unexpected public process-control ABI: {forbidden}")

print("SIX_S1_PROCESS_SOURCE_OK hooks=5 effects=8 rights=2 exact_grant=1 close_arm=1 close_modes=2 terminal_close=1 zombie_drain=1 reaper_handoff=1 reaper_wait=1 ptrace_wait=1 reaper_visibility=1 pid_lifetime=1 noinstall=1 bind_before_publish=1 local_ref=1 reaper_kill=1 signal_fastpaths=2 rk_result_hidden=1")
print("SIX_S1_PROCESS_SOURCE_NEGATIVE_OK generic_denials=8 null_subject=1 close_lifecycle=2 denied_cleanup=1 ordinary_close=1 managed_untagged=1 callerless_control=0 arm_grant_race=2 bind_revoke_race=0 close_drain=1 raw_fd=0 drain_lock=1 sleeping_alloc=0")
