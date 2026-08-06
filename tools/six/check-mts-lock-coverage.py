#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0
"""Refuse an MTS pager lock that nothing puts in a race.

A test suite can look thorough and still have a structural blind spot: a
function only ever called from the thread that owns the test is never raced, so
a mutation that removes the lock inside it passes every mode.  The suite says
nothing about that lock, and nothing in the suite says so.  That is exactly the
blind spot that let a lock removal pass 40/40 on the MTS domain.

This closes it by construction.  It reads six_mts_pager.c, finds every function
that takes sm_lock, and reads six-mts-pager-test.c for the markers that say how
each is raced:

    SIX_MTS_RACED(function, "which tests race it")
    SIX_MTS_RACE_WAIVED(function, "why racing it is not a thing")

A RACED marker is not taken on trust: the function has to be reachable, through
the test's own call graph, from a routine the test hands to pthread_create.  A
lock-taking function that is neither reachable from a raced marker nor waived
fails the build, so adding a locked path means deciding how it is raced.  Stale
markers -- for functions that no longer exist or no longer take the lock --
fail too.

Usage: check-mts-lock-coverage.py SOURCE TEST
"""

import re
import sys

LOCK = "mtx_lock(&"

COMMENT = re.compile(r"/\*.*?\*/", re.S)
LINE_COMMENT = re.compile(r"//[^\n]*")
STRING = re.compile(r'"(?:\\.|[^"\\])*"')
CHARLIT = re.compile(r"'(?:\\.|[^'\\])*'")
IDENTIFIER = re.compile(r"\b([A-Za-z_][A-Za-z0-9_]*)\s*\(")
DEFINITION = re.compile(r"^([A-Za-z_][A-Za-z0-9_]*)\s*\(", re.M)
MARKER = re.compile(
    r"^SIX_MTS_(RACED|RACE_WAIVED)\(\s*([A-Za-z_][A-Za-z0-9_]*)\s*,", re.M
)
PTHREAD_CREATE = re.compile(
    r"pthread_create\s*\(\s*[^,]+,\s*[^,]+,\s*([A-Za-z_][A-Za-z0-9_]*)\s*,", re.S
)


def strip_noise(text):
    """Blank out comments and literals, keeping the byte offsets intact."""

    def blank(match):
        return "".join("\n" if c == "\n" else " " for c in match.group(0))

    for pattern in (COMMENT, LINE_COMMENT, STRING, CHARLIT):
        text = pattern.sub(blank, text)
    return text


def functions(text):
    """Map every top-level function definition to its body."""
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


def calls(bodies):
    """Edges of the call graph, restricted to functions defined in the file."""
    graph = {}
    for name, body in bodies.items():
        graph[name] = {
            callee
            for callee in IDENTIFIER.findall(body)
            if callee in bodies and callee != name
        }
    return graph


def reachable(graph, roots):
    seen = set()
    pending = [root for root in roots if root in graph]
    while pending:
        name = pending.pop()
        if name in seen:
            continue
        seen.add(name)
        pending.extend(graph.get(name, ()))
    return seen


def test_reaches(test_bodies, test_graph, source_names):
    """Source functions each test worker can reach, keyed by worker."""
    coverage = {}
    for worker in set(PTHREAD_CREATE.findall("\n".join(test_bodies.values()))):
        if worker not in test_bodies:
            continue
        touched = set()
        for name in reachable(test_graph, [worker]):
            touched.update(
                callee
                for callee in IDENTIFIER.findall(test_bodies[name])
                if callee in source_names
            )
        coverage[worker] = touched
    return coverage


def main(argv):
    if len(argv) != 3:
        sys.stderr.write("usage: %s SOURCE TEST\n" % argv[0])
        return 2

    source_text = strip_noise(open(argv[1], encoding="ascii").read())
    raw_test = open(argv[2], encoding="ascii").read()
    test_text = strip_noise(raw_test)

    source_bodies = functions(source_text)
    if not source_bodies:
        sys.stderr.write("no function definitions found in %s\n" % argv[1])
        return 1
    source_graph = calls(source_bodies)
    locked = {name for name, body in source_bodies.items() if LOCK in body}
    if not locked:
        sys.stderr.write("no sm_lock acquisitions found in %s\n" % argv[1])
        return 1

    raced = []
    waived = []
    for kind, name in MARKER.findall(raw_test):
        (raced if kind == "RACED" else waived).append(name)

    test_bodies = functions(test_text)
    test_graph = calls(test_bodies)
    coverage = test_reaches(test_bodies, test_graph, set(source_bodies))
    threaded = set()
    for touched in coverage.values():
        threaded.update(touched)

    failures = []

    for name in raced:
        if name not in source_bodies:
            failures.append(
                "SIX_MTS_RACED(%s) names no function in %s" % (name, argv[1])
            )
        elif name not in threaded:
            failures.append(
                "SIX_MTS_RACED(%s) is not called from any thread this test "
                "starts, so nothing races it" % name
            )

    covered = reachable(source_graph, [n for n in raced if n in source_bodies])

    for name in waived:
        if name not in source_bodies:
            failures.append(
                "SIX_MTS_RACE_WAIVED(%s) names no function in %s"
                % (name, argv[1])
            )
        elif name not in locked and name not in reachable(
            source_graph, [name]
        ) & locked:
            failures.append(
                "SIX_MTS_RACE_WAIVED(%s) takes no lock, so the waiver is "
                "stale" % name
            )
        elif name in covered:
            failures.append(
                "SIX_MTS_RACE_WAIVED(%s) is reachable from a raced function, "
                "so the waiver is stale" % name
            )

    for name in sorted(locked):
        if name in covered or name in waived:
            continue
        failures.append(
            "%s takes sm_lock and no test races it: declare it with "
            "SIX_MTS_RACED or justify it with SIX_MTS_RACE_WAIVED" % name
        )

    if failures:
        for failure in failures:
            sys.stderr.write("SIX_MTS_LOCK_COVERAGE_FAIL %s\n" % failure)
        return 1

    sys.stdout.write(
        "SIX_MTS_LOCK_COVERAGE_OK locked=%d raced=%d waived=%d workers=%d\n"
        % (len(locked), len(raced), len(waived), len(coverage))
    )
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
