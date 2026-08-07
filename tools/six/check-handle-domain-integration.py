#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Assert the MTS domain-control integration invariants in six_handle.c.

The S2 host harness races the six_domain.c primitives, but nothing exercises or
asserts the six_handle.c side of the integration: the exec-commit charge and
controller transfer, and the policy-epoch carry-forward.  A booted kernel is
what would normally catch a regression there; this gate stands in for the parts
of that coverage that are decidable from the source, so a regression fails a
host gate instead of waiting for a KVM run.

It parses six_handle.c into function bodies and checks four properties:

  epoch_copy      the exec replacement branch of six_handle_onexec copies the
                  previous table's sht_policy_epoch and never adopts the live
                  controller epoch (six_domain_policy_epoch).  Adopting the live
                  epoch is the silent promotion the design forbids.

  epoch_fence     six_handle_context_verify still returns ESTALE when the
                  controller epoch has advanced past the table's epoch.  This is
                  the fence that keeps a stale-epoch task out.

  charge_move     six_handle_domain_transfer moves the task charge: it assigns
                  it to the replacement and clears the previous holder, so the
                  domain is never left double charged.

  controller_move six_handle_domain_transfer clears the previous controller-held
                  flag when it moves the controller, so the domain is never left
                  with two controllers.

Usage: check-handle-domain-integration.py sys/six/six_handle.c
"""

import re
import sys

COMMENT = re.compile(r"/\*.*?\*/", re.S)
LINE_COMMENT = re.compile(r"//[^\n]*")
STRING = re.compile(r'"(?:\\.|[^"\\])*"')
CHARLIT = re.compile(r"'(?:\\.|[^'\\])*'")
DEFINITION = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*\(", re.M)


def strip_noise(text):
    """Blank comments and literals, keeping newlines so offsets stay put."""

    def blank(match):
        return "".join("\n" if c == "\n" else " " for c in match.group(0))

    for pattern in (COMMENT, LINE_COMMENT, STRING, CHARLIT):
        text = pattern.sub(blank, text)
    return text


def functions(text):
    """Map each top-level function definition to its body text.

    The tree writes the name at column zero and the opening and closing braces
    at column zero, so a function body is what sits between those braces.
    """
    bodies = {}
    lines = text.split("\n")
    starts = {}
    for match in DEFINITION.finditer(text):
        starts[text.count("\n", 0, match.start())] = match.group(1)
    index = 0
    while index < len(lines):
        name = starts.get(index)
        if name is None:
            index += 1
            continue
        open_at = index
        while open_at < len(lines) and lines[open_at] != "{":
            if lines[open_at].endswith(";"):
                break
            open_at += 1
        if open_at >= len(lines) or lines[open_at] != "{":
            index += 1
            continue
        close_at = open_at + 1
        while close_at < len(lines) and lines[close_at] != "}":
            close_at += 1
        bodies[name] = "\n".join(lines[open_at : close_at + 1])
        index = close_at + 1
    return bodies


def normalize(body):
    return re.sub(r"\s+", " ", body).strip()


def main(argv):
    if len(argv) != 2:
        sys.stderr.write("usage: %s sys/six/six_handle.c\n" % argv[0])
        return 2

    bodies = functions(strip_noise(open(argv[1], encoding="ascii").read()))
    required = (
        "six_handle_onexec",
        "six_handle_context_verify",
        "six_handle_domain_transfer",
    )
    failures = []
    for name in required:
        if name not in bodies:
            failures.append("%s is not defined in %s" % (name, argv[1]))
    if failures:
        for failure in failures:
            sys.stderr.write("SIX_S2_INTEGRATION_FAIL %s\n" % failure)
        return 1

    onexec = normalize(bodies["six_handle_onexec"])
    verify = normalize(bodies["six_handle_context_verify"])
    transfer = normalize(bodies["six_handle_domain_transfer"])

    epoch_copy = (
        "sht_policy_epoch = transition->stt_previous->sht_policy_epoch"
        in onexec
    )
    if not epoch_copy:
        failures.append(
            "six_handle_onexec does not carry the previous table's "
            "sht_policy_epoch forward on replacement"
        )
    if "sht_policy_epoch = six_domain_policy_epoch" in onexec:
        epoch_copy = False
        failures.append(
            "six_handle_onexec adopts the live controller epoch "
            "(six_domain_policy_epoch), silently promoting a bound task"
        )

    epoch_fence = (
        "six_domain_policy_epoch(" in verify and "return (ESTALE)" in verify
    )
    if not epoch_fence:
        failures.append(
            "six_handle_context_verify no longer fences an advanced epoch "
            "with ESTALE"
        )

    charge_move = (
        "next->sht_domain_charge = previous->sht_domain_charge" in transfer
        and "previous->sht_domain_charge = NULL" in transfer
    )
    if not charge_move:
        failures.append(
            "six_handle_domain_transfer does not move the task charge "
            "(previous holder is not cleared), so the domain can be double "
            "charged"
        )

    controller_move = (
        "previous->sht_domain_controller_held = false" in transfer
    )
    if not controller_move:
        failures.append(
            "six_handle_domain_transfer does not clear the previous "
            "controller-held flag, so the domain can hold two controllers"
        )

    if failures:
        for failure in failures:
            sys.stderr.write("SIX_S2_INTEGRATION_FAIL %s\n" % failure)
        return 1

    sys.stdout.write(
        "SIX_S2_INTEGRATION_OK epoch_copy=%d epoch_fence=%d charge_move=%d "
        "controller_move=%d\n"
        % (epoch_copy, epoch_fence, charge_move, controller_move)
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
