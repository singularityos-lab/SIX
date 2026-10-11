#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

from pathlib import Path
import os
import subprocess


ROOT = Path(__file__).resolve().parents[2]
source = (ROOT / "tools/six/root-trust/provision-final-image.sh").read_text()
start = source.index("root_sectors=")
end = source.index("\n/sbin/newfs_msdos", start)
block = source[start:end].replace("/sbin/gpart", "gpart")
block = block.replace("/usr/sbin/diskinfo", "diskinfo")
mock = r'''
gpart()
{
    case "$1" in
    create) return ;;
    esac
    shift
    alignment=1
    sectors=0
    label=
    while [ "$#" -gt 1 ]; do
        case "$1" in
        -a)
            case "$2" in
            1m) alignment=2048 ;;
            1) alignment=1 ;;
            *) exit 90 ;;
            esac
            ;;
        -s) sectors=$2 ;;
        -l) label=$2 ;;
        esac
        shift 2
    done
    if [ "$label" = six-root ]; then
        root_bytes=$((sectors / alignment * alignment * 512))
    fi
}
diskinfo()
{
    test "$1" = /dev/gpt/six-root
    printf '%s 512 %s\n' "$1" "${reported_bytes:-$root_bytes}"
}
'''
sizes = (512, 1048576, 536871424, 541106688, 542113792)
for size in sizes:
    env = dict(os.environ, root_payload_size=str(size), target="vtbd1")
    result = subprocess.run(["sh", "-eu", "-c", mock + block], env=env,
                            capture_output=True, text=True)
    if result.returncode:
        raise SystemExit(f"partition size rejected: {size}: {result.stderr}")
    for wrong in (size - 512, size + 512):
        bad_env = dict(env, reported_bytes=str(wrong))
        result = subprocess.run(["sh", "-eu", "-c", mock + block],
                                env=bad_env, capture_output=True, text=True)
        if result.returncode == 0:
            raise SystemExit(f"wrong partition size accepted: {size}: {wrong}")

old = block.replace('gpart add -a 1 -s "$root_sectors"',
                    'gpart add -a 1m -s "$root_sectors"')
if old == block:
    raise SystemExit("partition alignment mutation was not applied")
env = dict(os.environ, root_payload_size="541106688", target="vtbd1")
result = subprocess.run(["sh", "-eu", "-c", mock + old], env=env,
                        capture_output=True, text=True)
if result.returncode == 0:
    raise SystemExit("rounded partition size was accepted")
print("SIX_ROOT_TRUST_PARTITION_OK sizes=5 negatives=11 scope=mocked-geometry")
