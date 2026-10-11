#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

from pathlib import Path
import os
import re
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
loader = (ROOT / "tools/six/root-trust/loader.conf.local").read_text()
producer = (ROOT / "tools/six/root-trust/provision-gate-data.sh").read_text()
driver = (ROOT / "tools/six/run-root-trust-image.sh").read_text()
manifest_copy = ('cp "$signed_launch/six.manifest" "$signed_launch/six.manifest.sig" \\\n'
                 '    "$signed_launch/six.manifest.certs" "$boot/"')


def check(config, data, image):
    settings = {}
    for line in config.splitlines():
        match = re.fullmatch(r'([a-zA-Z0-9_.]+)="([^"\n]*)"', line)
        if not match or match[1] in settings:
            return False
        settings[match[1]] = match[2]
    if settings.get("vfs.root.mountfrom") != "ufs:/dev/gpt/six-root.six":
        return False
    if settings.get("vfs.root.mountfrom.options") != "ro":
        return False
    for key, value in (
            ("six_launch_manifest_load", "YES"),
            ("six_launch_manifest_name", "/boot/six.manifest"),
            ("six_launch_manifest_type", "pass_manifest"),
            ("boot_serial", "YES"), ("console", "comconsole"),
            ("comconsole_speed", "115200"), ("autoboot_delay", "-1")):
        if settings.get(key) != value:
            return False
    if "vfs.six.development_root_rw" in settings or ".mount.conf" in data:
        return False
    copy = 'cp "$root/tools/six/root-trust/loader.conf.local" "$boot/loader.conf.local"'
    signing = '"$root/tools/six/sign-boot-manifest.sh"'
    if image.count("SIX_TPM_POSITIVE_PCR_MODE=unseal-proof") != 1:
        return False
    return (image.count(copy) == 1 and image.count(manifest_copy) == 1 and
            image.index(copy) < image.index(signing) and
            image.index(manifest_copy) < image.index(signing))


if not check(loader, producer, driver):
    raise SystemExit("production root does not mount the verified provider directly")
mutants = (
    (loader.replace("six-root.six", "six-root"), producer, driver),
    (loader.replace('options="ro"', 'options="rw"'), producer, driver),
    (loader + 'vfs.six.development_root_rw="1"\n', producer, driver),
    (loader + 'vfs.root.mountfrom="ufs:/dev/gpt/six-root"\n', producer, driver),
    (loader, producer + '\nprintf "%s\\n" "ufs:/dev/gpt/six-root.six ro" > "$root/.mount.conf"\n', driver),
    (loader, producer, driver.replace('cp "$root/tools/six/root-trust/loader.conf.local"',
                                     'cp "$root/tools/six/native-root/loader.conf.local"')),
    (loader, producer, driver.replace(manifest_copy, "")),
    (loader, producer, driver.replace("SIX_TPM_POSITIVE_PCR_MODE=unseal-proof", "")),
)
for config, data, image in mutants:
    if check(config, data, image):
        raise SystemExit("unsafe root layout mutation accepted")
for key in ("six_launch_manifest_load", "six_launch_manifest_name",
            "six_launch_manifest_type", "boot_serial", "console",
            "comconsole_speed", "autoboot_delay"):
    config = "\n".join(line for line in loader.splitlines()
                       if not line.startswith(key + "="))
    if check(config, producer, driver):
        raise SystemExit("incomplete root loader config accepted")
with tempfile.TemporaryDirectory(prefix="six-root-layout-") as temporary:
    work = Path(temporary)
    signed = work / "signed"
    boot = work / "boot"
    signed.mkdir()
    boot.mkdir()
    for name in ("six.manifest", "six.manifest.sig", "six.manifest.certs"):
        (signed / name).write_bytes(name.encode() + b"\n")
    env = dict(os.environ, signed_launch=str(signed), boot=str(boot))
    subprocess.run(["sh", "-eu", "-c", manifest_copy], env=env, check=True)
    for file in signed.iterdir():
        if (boot / file.name).read_bytes() != file.read_bytes():
            raise SystemExit("boot launch inventory differs")
    (signed / "six.manifest.sig").unlink()
    result = subprocess.run(["sh", "-eu", "-c", manifest_copy], env=env,
                            capture_output=True)
    if result.returncode == 0:
        raise SystemExit("incomplete launch inventory copied")
print("SIX_ROOT_TRUST_LAYOUT_OK direct=1 readonly=1 recursive=denied launch_copy=exact serial=1 negatives=16 scope=source-copy-only")
