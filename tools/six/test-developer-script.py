#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

import os
from pathlib import Path
import subprocess
import tempfile


root = Path(__file__).resolve().parents[2]
source = (root / "sys/six/six_handle.c").read_text()
start = source.index("\nsix_handle_exec_check(")
end = source.index("\n}\n", start) + 3
body = "int" + source[start:end]
exec_source = (root / "sys/kern/kern_exec.c").read_text()
assert exec_source.index("six_handle_exec_check(imgp, imgp->sysent)") < exec_source.index(
    "if (imgp->interpreted) {") < exec_source.index("goto interpret;")
elf = (root / "sys/kern/imgact_elf.c").read_text()
assert "six_handle_exec_activate(imgp, sv, interp != NULL)" in elf
assert "imgp->interpreted = 0;" in elf

prelude = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stddef.h>
#define EAUTH 80
#define EACCES 13
#define ENXIO 6
#define EPROTONOSUPPORT 43
#define IMGACT_SHELL 1
#define SV_ABI_MASK 255
#define SV_ABI_SIX 1
#define SIX_TASK_TRANSITION_COMPAT 2
struct sysentvec { int sv_flags; };
struct proc { const struct sysentvec *p_sysent; void *p_vmspace; };
struct cred { bool developer, managed, revoked; };
struct thread { struct cred *td_ucred; struct proc *td_proc; };
struct args { void (*exec_data_free)(void *); void *exec_data; };
struct image_params {
    struct args *args;
    void *vp;
    int interpreted;
    bool credential_setid;
    struct proc *proc;
};
struct six_developer_start {
    bool sds_activated;
    void *sds_vp;
    uint32_t sds_personality;
};
struct table { void *sht_domain_control; uint64_t sht_domain_generation; };
struct six_task_transition {
    bool valid, stt_activated;
    int stt_kind;
    uint32_t stt_personality;
    struct table *stt_next;
};
static struct thread *curthread;
static int vnode_error, vnode_calls, bind_calls;
static void six_developer_exec_free(void *p) { (void)p; }
static void six_task_transition_free(void *p) { (void)p; }
static uint32_t six_compat_personality(const struct sysentvec *sv)
{ return sv == NULL || sv->sv_flags == SV_ABI_SIX ? 0 : sv->sv_flags; }
static bool mac_six_cred_managed(const struct cred *c) { return c->managed; }
static bool mac_six_cred_developer(const struct cred *c) { return c->developer; }
static int mac_six_developer_exec(const struct cred *c, uint32_t p, bool setid)
{ return c->developer && (c->revoked || setid || (p != 2 && p != 3)) ? EAUTH : 0; }
static int six_developer_vnode_exec_check(struct thread *td, void *vp)
{ assert(td == curthread && vp != NULL); vnode_calls++; return vnode_error; }
static bool six_task_transition_valid(const struct six_task_transition *t)
{ return t != NULL && t->valid; }
static bool six_mts_available(void) { return true; }
static void vmspace_six_bind(void *vm, void *domain, uint64_t generation)
{ (void)vm; (void)domain; (void)generation; bind_calls++; }
'''
cases = r'''
int main(void)
{
    struct sysentvec bsd = { 2 }, linux_sv = { 3 }, native = { 1 };
    struct proc proc = { &bsd, NULL };
    struct cred cred = { true, false, false };
    struct thread td = { &cred, &proc };
    struct args args = { NULL, NULL };
    struct image_params img = { &args, &proc, IMGACT_SHELL, false, &proc };
    struct six_developer_start entry = { true, &proc, 2 };
    struct table table = { NULL, 1 };
    struct six_task_transition transition = { true, true, 2, 2, &table };
    curthread = &td;
    assert(six_handle_exec_check(&img, NULL) == 0 && vnode_calls == 1);
    proc.p_sysent = &linux_sv;
    assert(six_handle_exec_check(&img, NULL) == 0 && vnode_calls == 2);
    vnode_error = EACCES;
    assert(six_handle_exec_check(&img, NULL) == EACCES && vnode_calls == 3);
    vnode_error = 0;
    cred.revoked = true;
    assert(six_handle_exec_check(&img, NULL) == EAUTH && vnode_calls == 3);
    cred.revoked = false;
    img.credential_setid = true;
    assert(six_handle_exec_check(&img, NULL) == EAUTH && vnode_calls == 3);
    img.credential_setid = false;
    proc.p_sysent = &native;
    assert(six_handle_exec_check(&img, NULL) == EAUTH && vnode_calls == 3);
    proc.p_sysent = &bsd;
    cred.managed = true;
    assert(six_handle_exec_check(&img, NULL) == EAUTH && vnode_calls == 3);
    cred.managed = false;
    img.interpreted = 2;
    assert(six_handle_exec_check(&img, NULL) == EAUTH && vnode_calls == 3);
    img.interpreted = IMGACT_SHELL | 2;
    assert(six_handle_exec_check(&img, NULL) == EAUTH && vnode_calls == 3);
    img.interpreted = 0;
    assert(six_handle_exec_check(&img, NULL) == EAUTH && vnode_calls == 3);
    assert(six_handle_exec_check(&img, &bsd) == 0 && vnode_calls == 3);
    assert(six_handle_exec_check(&img, &linux_sv) == 0 && vnode_calls == 3);
    assert(six_handle_exec_check(&img, &native) == EAUTH && vnode_calls == 3);
    img.interpreted = IMGACT_SHELL;
    args.exec_data_free = six_developer_exec_free;
    args.exec_data = &entry;
    assert(six_handle_exec_check(&img, NULL) == EAUTH && vnode_calls == 3);
    assert(six_handle_exec_check(&img, &bsd) == EAUTH && vnode_calls == 3);
    img.interpreted = 0;
    assert(six_handle_exec_check(&img, &bsd) == 0);
    args.exec_data_free = six_task_transition_free;
    args.exec_data = &transition;
    img.interpreted = IMGACT_SHELL;
    assert(six_handle_exec_check(&img, NULL) == EAUTH && bind_calls == 0);
    assert(six_handle_exec_check(&img, &bsd) == EAUTH && bind_calls == 0);
    img.interpreted = 0;
    assert(six_handle_exec_check(&img, &bsd) == 0 && bind_calls == 1);
    assert(six_handle_exec_check(&img, &linux_sv) == EPROTONOSUPPORT && bind_calls == 1);
    puts("SIX_DEVELOPER_SCRIPT_HOST_OK cases=20 scope=extracted-check-mocked-policy");
    return 0;
}
'''
with tempfile.TemporaryDirectory(prefix="six-script-") as temporary:
    work = Path(temporary)
    unit = work / "check.c"
    unit.write_text(prelude + body + cases, encoding="ascii")
    program = work / "check"
    subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra",
                    "-Werror", str(unit), "-o", str(program)], check=True)
    subprocess.run([str(program)], check=True)
