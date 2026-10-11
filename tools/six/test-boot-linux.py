#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

from pathlib import Path
import os
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
HANDLE = (ROOT / "sys/six/six_handle.c").read_text()
BOOT = (ROOT / "sys/six/six_boot.c").read_text()
FDESC = (ROOT / "sys/fs/fdescfs/fdesc_vfsops.c").read_text()


def function(name: str, source: str) -> str:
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
            raise SystemExit(f"missing Linux boot boundary: {value}")


entry = function("sys_six_boot_linux_prepare", HANDLE)
require(entry, "uap->size != sizeof(desc)", "desc.sbl_flags != 0",
        "jailed(td->td_ucred)", "six_developer_issuer_check(table)",
        "six_domain_effect_enter", "mac_six_effect_guard_enter",
        "desc.sbl_expected_generation != table->sht_task_generation",
        "p_six_handles != table", "P_WEXIT | P_SIX_TRANSITION",
        "six_handle_context_verify", "mac_six_effect_guard_exit",
        "six_domain_effect_exit", "six_handle_table_drop")
if not entry.index("six_developer_issuer_check") < entry.index(
        "mac_six_effect_guard_enter") < entry.index(
        "six_boot_linux_mounts") < entry.index("mac_six_effect_guard_exit"):
    raise SystemExit("Linux boot service escapes its issuer guards")
if any(value in entry for value in ("crdup(", "crfree(", "proc_set_cred")):
    raise SystemExit("Linux boot service replaces issuer credentials")

require(BOOT, '"/compat/linux/proc", "linprocfs", NULL, MNT_RDONLY | MNT_EMPTYDIR',
        '"/compat/linux/sys", "linsysfs", NULL, MNT_RDONLY | MNT_EMPTYDIR',
        '"/dev/fd", "fdescfs", NULL, MNT_RDONLY',
        '"/dev/shm", "tmpfs", "67108864", 0',
        '"/tmp", "tmpfs", "268435456", MNT_EMPTYDIR',
        '"/compat/linux/dev/fd", "fdescfs", NULL, MNT_RDONLY | MNT_EMPTYDIR',
        '"/compat/linux/dev/shm", "tmpfs", "67108864", MNT_EMPTYDIR')
point = function("six_boot_mountpoint", BOOT)
require(point, "NOFOLLOW | LOCKLEAF", "attr.va_uid != 0", "vp->v_type != VDIR",
        "rootvnode->v_mount", '"devfs"', '"/dev"', "MNT_RDONLY",
        "device && end >= 4",
        "attr.va_mode & 022", "vp->v_mountedhere != NULL", "VV_ROOT")
worker = function("six_boot_mount_worker", BOOT)
require(worker, "P_KPROC", "cr_uid != 0", "mac_six_cred_managed",
        "six_boot_failed", "six_boot_ready", "vfs_byname",
        "vfs_unref_vfsconf", '"inodes", "16384"', '"mode", "1777"',
        "MNT_NOSUID | MNT_NOEXEC | MNT_NOCOVER", "dounmount(mp, 0, curthread)",
        "bcmp(&mp->mnt_stat.f_fsid", "six_boot_failed = true")
require(worker, "six_boot_loopback(false)", "six_boot_loopback(true)")
loopback = function("six_boot_loopback", BOOT)
require(loopback, 'ifunit_ref("lo0")', "IFF_LOOPBACK", "IFT_LOOP",
        "CURVNET_SET_QUIET(TD_TO_VNET(curthread))", "CURVNET_RESTORE()",
        "INADDR_LOOPBACK", "IN_LOOPBACK_MASK_DFLT", "NET_EPOCH_ENTER(et)",
        "NET_EPOCH_EXIT(et)", "ifa->ifa_ifp != ifp", "!initialize",
        "in_control(NULL, SIOCAIFADDR, &request, ifp, curthread)",
        "ifhwioctl(SIOCSIFFLAGS, ifp, (caddr_t)&flags,",
        "flags.ifr_flagshigh", "if_rele(ifp)", "EAFNOSUPPORT")
if worker.index("vfs_byname") > worker.index("kernel_mount(args"):
    raise SystemExit("Linux boot service mounts before retaining VFS types")
graph = function("six_boot_graph_check", BOOT)
require(graph, "request->principal != six_boot_principal",
        "request->domain != six_boot_domain",
        "request->generation != six_boot_generation",
        "request->epoch != six_boot_epoch", "mp == six_boot_mounts[i]",
        "MNTK_UNMOUNT", "mp->mnt_vnodecovered == vp", "vfs_ref(mp)",
        "vfs_rel(mp)", "MNT_RDONLY | MNT_NOSUID | MNT_NOEXEC")
shutdown = function("six_boot_shutdown", BOOT)
require(shutdown, "vrele(six_boot_covered[i])", "six_boot_failed = true")
if "dounmount" in shutdown or "vfs_rel" in shutdown:
    raise SystemExit("shutdown holds a mount reference or unmounts foreign storage")
dispatch = function("six_boot_linux_mounts", BOOT)
require(dispatch, "guard->meg_active", "guard->meg_grant_set == NULL",
        "taskqueue_enqueue(taskqueue_thread", "taskqueue_drain(taskqueue_thread")
require(function("fdesc_statfs", FDESC),
        "sbp->f_flags = mp->mnt_flag & MNT_VISFLAGMASK;")

image = (ROOT / "tools/six/run-native-root-image.sh").read_text()
start = image.index('if [ "$boot_linux" -eq 1 ]; then\n\treadelf -sW')
preload = image[start:image.index("\nfi\n", start) + 4]
modules = ("linprocfs", "linsysfs", "fdescfs", "tmpfs")
for builtin, missing, expected in (("tmpfs", None, 0),
                                  (None, None, 0),
                                  (None, "tmpfs", 1)):
    with tempfile.TemporaryDirectory(prefix="six-vfs-input-") as temporary:
        inputs = Path(temporary)
        stage = inputs / "boot/SIX"
        stage.mkdir(parents=True)
        config = inputs / "boot/loader.conf.local"
        config.touch()
        for module in modules:
            if module != builtin and module != missing:
                (stage / f"{module}.ko").touch()
        symbols = f"1: 0 0 OBJECT LOCAL DEFAULT 1 {builtin}_vfsconf"
        script = ("set -eu\nboot_linux=1\n"
                  f"readelf() {{ printf '%s\\n' '{symbols}'; }}\n" + preload)
        env = dict(os.environ, inputs=str(inputs))
        result = subprocess.run(["sh", "-c", script], env=env,
                                text=True, capture_output=True)
        if result.returncode != expected:
            raise SystemExit(f"VFS preload result: {result.stderr}")
        if expected == 0:
            loaded = config.read_text().splitlines()
            wanted = [f'{module}_load="YES"' for module in modules
                      if module != builtin]
            if loaded != wanted:
                raise SystemExit("VFS preload duplicates a builtin or omits a module")

with tempfile.TemporaryDirectory(prefix="six-vfs-input-") as temporary:
    result = subprocess.run(["sh", "-c", "set -eu\nboot_linux=1\n"
                             "readelf() { return 9; }\n" + preload],
                            env=dict(os.environ, inputs=temporary),
                            capture_output=True)
    if result.returncode != 9:
        raise SystemExit("VFS preload ignores a failed kernel symbol inventory")

print("SIX_BOOT_LINUX_SOURCE_OK issuer=guarded paths=fixed mounts=bounded "
      "credentials=retained cleanup=owned proof=source-only")
print("SIX_BOOT_LINUX_INPUT_OK builtin=skipped modules=required failure=closed "
      "proof=host-mocked")
