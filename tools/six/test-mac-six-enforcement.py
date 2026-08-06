#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
SOURCE = (ROOT / "sys/security/mac_six/mac_six.c").read_text()
HEADER = (ROOT / "sys/security/mac_six/mac_six.h").read_text()


def function(name: str) -> str:
    marker = f"\n{name}("
    start = SOURCE.find(marker)
    if start < 0:
        raise SystemExit(f"missing function: {name}")
    brace = SOURCE.find("{", start)
    depth = 0
    for offset in range(brace, len(SOURCE)):
        if SOURCE[offset] == "{":
            depth += 1
        elif SOURCE[offset] == "}":
            depth -= 1
            if depth == 0:
                return SOURCE[start : offset + 1]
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

print("SIX_MAC_SOURCE_GATE_OK bind-race=1 stale=2 revoke=2")
