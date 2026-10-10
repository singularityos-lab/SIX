#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

import pathlib
import shutil
import subprocess
import sys
import tempfile


FILES = (
    "sys/security/mac_six/mac_six.c",
    "sys/kern/sys_procdesc.c",
    "sys/sys/procdesc.h",
    "sys/kern/kern_sig.c",
    "sys/kern/kern_exit.c",
    "sys/kern/kern_procctl.c",
    "sys/six/six_handle.c",
    "sys/kern/kern_fork.c",
    "sys/sys/six_abi.h",
    "sys/kern/kern_prot.c",
)

MUTATIONS = (
    (
        "sys/security/mac_six/mac_six.c",
        "tag->mpt_close_thread == close_td && tag->mpt_close_native;",
        "tag->mpt_close_thread != close_td && tag->mpt_close_native;",
    ),
    (
        "sys/security/mac_six/mac_six.c",
        "tag->mpt_close_native == native_close;",
        "tag->mpt_close_native != native_close;",
    ),
    (
        "sys/kern/kern_procctl.c",
        "if (!LIST_EMPTY(&reap->p_reaplist)) {\n\t\tPROC_UNLOCK(p);",
        "if (LIST_EMPTY(&reap->p_reaplist)) {\n\t\tPROC_UNLOCK(p);",
    ),
    (
        "sys/kern/kern_procctl.c",
        "visible = p2->p_reaper == reap &&\n"
        "\t\t\t    reap_six_observable(p2);",
        "visible = p2->p_reaper != reap &&\n"
        "\t\t\t    reap_six_observable(p2);",
    ),
    (
        "sys/kern/kern_procctl.c",
        "if (reap_six_observable(p2))\n\t\t\tn++;",
        "if (!reap_six_observable(p2))\n\t\t\tn++;",
    ),
    (
        "sys/kern/kern_procctl.c",
        "if (!reap_six_observable(p2)) {",
        "if (reap_six_observable(p2)) {",
    ),
    (
        "sys/kern/kern_exit.c",
        "idtype == P_ALL || idtype == P_PID",
        "idtype == P_ALL || idtype == P_PGID",
    ),
    (
        "sys/kern/kern_exit.c",
        "p->p_pptr == td->td_proc &&\n\t    (p->p_flag & P_TRACED) != 0",
        "p->p_pptr == td->td_proc ||\n\t    (p->p_flag & P_TRACED) != 0",
    ),
    (
        "sys/security/mac_six/mac_six.c",
        "p->p_reaper == curproc && p->p_pptr == curproc",
        "p->p_reaper == curproc || p->p_pptr == curproc",
    ),
    (
        "sys/security/mac_six/mac_six.c",
        "p->p_pptr == curproc &&\n\t    p->p_procdesc == NULL",
        "p->p_pptr == curproc ||\n\t    p->p_procdesc == NULL",
    ),
    (
        "sys/security/mac_six/mac_six.c",
        "p->p_procdesc == NULL && p->p_state == PRS_ZOMBIE",
        "p->p_procdesc == NULL || p->p_state == PRS_ZOMBIE",
    ),
    (
        "sys/kern/kern_procctl.c",
        "error = cr_cansignal(w->cr, w->target, w->rk->rk_sig);",
        "error = 0;",
    ),
    (
        "sys/kern/kern_procctl.c",
        "error1 = p_cansignal(td, p2, rk->rk_sig);",
        "error1 = 0;",
    ),
    (
        "sys/kern/kern_prot.c",
        "(proc->p_flag & P_SIX_TRANSITION) != 0 ||",
        "(proc->p_flag & P_SIX_TRANSITION) == 0 ||",
    ),
    (
        "sys/kern/kern_prot.c",
        "if (signum == SIGCONT && td->td_proc->p_session == p->p_session) {\n"
        "#ifdef MAC\n"
        "\t\treturn (mac_proc_check_signal(td->td_ucred, p, signum));",
        "if (signum == SIGCONT && td->td_proc->p_session == p->p_session) {\n"
        "#ifdef MAC\n"
        "\t\treturn (0);",
    ),
    (
        "sys/kern/kern_prot.c",
        "signum < SIGTHR + 4 && td->td_proc->p_leader == p->p_leader) {\n"
        "#ifdef MAC\n"
        "\t\treturn (mac_proc_check_signal(td->td_ucred, p, signum));",
        "signum < SIGTHR + 4 && td->td_proc->p_leader == p->p_leader) {\n"
        "#ifdef MAC\n"
        "\t\treturn (0);",
    ),
    (
        "sys/kern/kern_procctl.c",
        "if (!reap_six_observable(w->target))\n"
        "\t\t\treturn;",
        "if (false)\n"
        "\t\t\treturn;",
    ),
    (
        "sys/kern/kern_procctl.c",
        "if (reap_six_observable(p2) && *error == ESRCH) {",
        "if (*error == ESRCH) {",
    ),
)


def run(checker, root):
    return subprocess.run(
        [sys.executable, "-B", checker, root],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
        check=False,
    )


def main(argv):
    if len(argv) != 2:
        print(f"usage: {argv[0]} source-root", file=sys.stderr)
        return 2
    source = pathlib.Path(argv[1]).resolve()
    checker = source / "tools/six/ush-mts-s1/check-source.py"
    with tempfile.TemporaryDirectory(prefix="six-s1-checker.") as name:
        root = pathlib.Path(name)
        originals = {}
        for relative in FILES:
            destination = root / relative
            destination.parent.mkdir(parents=True, exist_ok=True)
            shutil.copyfile(source / relative, destination)
            originals[relative] = destination.read_text(encoding="utf-8")
        baseline = run(checker, root)
        if baseline.returncode != 0:
            print(baseline.stderr, end="", file=sys.stderr)
            return 1
        for relative, before, after in MUTATIONS:
            path = root / relative
            original = originals[relative]
            if original.count(before) != 1:
                print(f"mutation target count: {relative}", file=sys.stderr)
                return 1
            path.write_text(original.replace(before, after), encoding="utf-8")
            result = run(checker, root)
            if result.returncode == 0:
                print(f"mutation accepted: {relative}", file=sys.stderr)
                return 1
            path.write_text(original, encoding="utf-8")
    print(f"SIX_S1_SOURCE_CHECKER_OK mutations={len(MUTATIONS)}")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
