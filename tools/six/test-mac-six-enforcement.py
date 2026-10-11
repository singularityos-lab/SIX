#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SOURCE = (ROOT / "sys/security/mac_six/mac_six.c").read_text()
HEADER = (ROOT / "sys/security/mac_six/mac_six.h").read_text()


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

handle_source = (ROOT / "sys/six/six_handle.c").read_text()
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
