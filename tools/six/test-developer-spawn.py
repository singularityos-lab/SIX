#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

from pathlib import Path


ROOT = Path(__file__).resolve().parents[2]
HANDLE = (ROOT / "sys/six/six_handle.c").read_text()
EXEC = (ROOT / "sys/kern/kern_exec.c").read_text()


def function(name: str, source: str = HANDLE) -> str:
    start = source.index(f"\n{name}(")
    brace = source.index("{", start)
    depth = 0
    for offset in range(brace, len(source)):
        if source[offset] == "{":
            depth += 1
        elif source[offset] == "}":
            depth -= 1
            if depth == 0:
                return source[start:offset + 1]
    raise SystemExit(f"unterminated function: {name}")


def require(body: str, *values: str) -> None:
    for value in values:
        if value not in body:
            raise SystemExit(f"missing developer boundary: {value}")


issuer = function("six_developer_issuer_check")
require(issuer, "six_compat_issuer_check(table)",
        "sht_domain_controller_held", "SIX_RIGHT_DEVELOPER_SPAWN")
admit = function("sys_six_developer_image_admit")
if not admit.index("six_developer_issuer_check") < admit.index(
        "mac_six_effect_guard_enter") < admit.index("NDINIT(") < admit.index(
        "six_developer_image_policy_check") < admit.index(
        "six_handle_install_object") < admit.rindex("mac_six_effect_guard_exit"):
    raise SystemExit("developer admission occurs outside its issuer guard")
policy = function("six_developer_image_policy_check")
require(policy, "MNT_RDONLY", "MNT_NOEXEC", "v_writecount", "S_ISUID | S_ISGID",
        "IO_NOMACCHECK", "FINGERPRINT_VALID", "VERIEXEC_STATE_ENFORCE",
        "VERIEXEC_STATE_LOCKED", "VERIEXEC_SIX_DEVELOPER_IMAGE",
        "VERIEXEC_SIX_LAUNCH_ROOT | VERIEXEC_SIX_COMPAT_IMAGE")
require(function("six_developer_vnode_exec_check"),
        "mac_six_cred_developer(td->td_ucred)",
        "six_developer_image_policy_check(td, vp, &attr,",
        "vp->v_writecount < 0", "error == 0 ? 0 : EACCES")
mapping = function("vm_mmap_vnode",
                   (ROOT / "sys/vm/vm_mmap.c").read_text())
require(mapping, "six_developer_vnode_exec_check(td, vp)",
        "*maxprotp & VM_PROT_EXECUTE", "prot & VM_PROT_EXECUTE",
        "*maxprotp &= ~VM_PROT_EXECUTE")
if not mapping.index("vget(vp, LK_SHARED)") < mapping.index(
        "six_developer_vnode_exec_check") < mapping.index("vm_pager_allocate"):
    raise SystemExit("developer executable mapping is not checked under vnode lock")
mac = (ROOT / "sys/security/mac_six/mac_six.c").read_text()
require(function("mac_six_developer_bind", mac),
        "crsetgroups_and_egid(cred, 0, NULL, gid)")
require(function("mac_six_cred_developer", mac), "cred->cr_ngroups != 0",
        "cred->cr_gid == 0", "cred->cr_rgid != cred->cr_gid",
        "cred->cr_svgid != cred->cr_gid")
desc = function("six_developer_ticket_desc_check")
require(desc, "sdd_flags != SIX_DEVELOPER_UNCONFINED", "sdd_uid == 0",
        "sdd_gid == 0", "sdd_reserved != 0", "sdd_limits[class] == 0",
        "sdd_expected_generation != table->sht_task_generation",
        "SIX_PERSONALITY_BSD", "SIX_PERSONALITY_LINUX")
create = function("sys_six_developer_ticket_create")
require(create, "SIX_OBJECT_DEVELOPER_IMAGE", "six_domain_create(",
        "mac_six_grant_set_alloc_owned(table->sht_domain_control,",
        "six_identity_id()",
        "SIX_OBJECT_DEVELOPER_TICKET", "p_six_handles != table",
        "LIST_INSERT_HEAD", "six_launch_domain_free(launch)")
mark = function("six_developer_ticket_mark")
require(mark, "so_ticket_consumed", "EALREADY", "ESTALE",
        "SIX_OBJECT_DEVELOPER_IMAGE", "launch->sld_image->sg_authority->sa_object",
        "so_ticket_principal != table->sht_principal_object",
        "so_ticket_domain != table->sht_domain_object",
        "so_ticket_grant_set != table->sht_grant_set",
        "so_ticket_task_generation != table->sht_task_generation",
        "so_ticket_domain_generation != table->sht_domain_generation",
        "so_ticket_policy_epoch != table->sht_policy_epoch",
        "six_domain_policy_epoch(launch->sld_domain)",
        "so_ticket_confinement_flags & SIX_DEVELOPER_UNCONFINED) == 0")
args = function("six_developer_args")
require(function("six_developer_spawn_desc_check"),
        "sds_argc > SIX_DEVELOPER_VECTOR_MAX",
        "sds_envc > SIX_DEVELOPER_VECTOR_MAX",
        "sds_strings_size > SIX_DEVELOPER_STRINGS_MAX")
require(args, "six_developer_spawn_desc_check(desc)",
        "copyin(", "memchr(entry, '\\0', end - entry)", "entry != end",
        "exec_args_add_arg", "exec_args_add_env")
if not args.index("six_developer_spawn_desc_check(desc)") < args.index("copyin("):
    raise SystemExit("developer argument bounds follow the user copy")
if not args.index("six_domain_charge_try_acquire(") < args.index("malloc(") or (
        "six_domain_charge_release(memory)" not in args):
    raise SystemExit("developer argument strings escape domain memory accounting")
spawn = function("sys_six_developer_spawn")
require(spawn, "six_developer_args(table, start, &desc)", "six_developer_ticket_mark",
        "six_domain_effect_enter", "mac_six_effect_guard_enter",
        "mac_six_developer_bind", "SIX_DOMAIN_CHARGE_TASK",
        "RFCFDG | RFPROC | RFSTOPPED | RFPROCDESC",
        "fr.fr_six_domain = effect.sde_domain", "cpu_fork_kthread_handler",
        "p_six_handles == NULL", "proc_set_cred_enforce_proc_lim",
        "six_task_procdesc_bind", "while (!start->sds_complete)",
        "start->sds_abort = error != 0", "start->sds_released = true")
if not spawn.index("SIX_DOMAIN_CHARGE_TASK") < spawn.index("fork1(") < spawn.index(
        "cpu_fork_kthread_handler") < spawn.index("six_task_schedule") < spawn.index(
        "while (!start->sds_complete)") < spawn.index("six_handle_install_locked"):
    raise SystemExit("developer task can escape its startup handshake")
if "SIX_RIGHT_TASK_SEND" in spawn or "SIX_RIGHT_TASK_IMPORT" in spawn:
    raise SystemExit("developer task descriptor can import application grants")
start = function("six_developer_start")
require(start, "kern_execve", "exec_cleanup", "start->sds_error",
        "while (!start->sds_released)", "exit1(td, 127, 0)")
require(function("six_handle_exec_abort"), "sds_complete = true",
        "sds_abort = true", "cv_broadcast", "six_developer_start_drop")
fatal = EXEC.index("if (error && imgp->vmspace_destroyed)")
if not EXEC.index("exec_free_args(args)") < fatal < EXEC.index(
        "six_handle_exec_abort(six_exec_cookie, error)", fatal) < EXEC.index(
        "exit1(td, 0, SIGABRT)", fatal):
    raise SystemExit("fatal exec can strand the developer issuer")
for name in ("six_handle_exec_activate", "six_handle_exec_check"):
    body = function(name)
    require(body, "six_developer_exec_free", "start->sds_vp",
            "start->sds_personality", "mac_six_developer_exec")
require(function("six_object_drop"), "SIX_OBJECT_DEVELOPER_IMAGE",
        "SIX_OBJECT_DEVELOPER_TICKET", "six_launch_domain_free")
require(function("six_handle_table_clone"), "sht_kernel_launch_root = false")
if "SIX_RIGHT_DEVELOPER_SPAWN" in function("six_handle_table_clone"):
    raise SystemExit("managed clone inherits developer entry authority")
wait = function("sys_six_task_wait")
require(wait, "i < slot.sws_link_count")
if wait.count("slot.sws_link_count++") != 4 or "nitems(slot.sws_links)" in wait:
    raise SystemExit("task wait removes unregistered subscriptions")

print("SIX_DEVELOPER_SOURCE_OK issuer=root ticket=separate spawn=stopped "
      "arguments=bounded fatal_exec=reported native=denied")
