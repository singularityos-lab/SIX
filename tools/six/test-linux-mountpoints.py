#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

import os
from pathlib import Path
import subprocess
import tempfile


source = (Path(__file__).resolve().parent /
          "native-root/provision-image.sh").read_text()
function = "prepare_linux_mountpoint()\n{" + source.split(
    "prepare_linux_mountpoint()\n{", 1)[1].split("\n}", 1)[0] + "\n}\n"
script = "set -eu\n" + function + '''
root=$1
runtime_inventory_sha256=$2
prepare_linux_mountpoint "$3"
'''
names = (".X11-unix", ".XIM-unix", ".ICE-unix", ".font-unix")

with tempfile.TemporaryDirectory(dir=os.environ["TMPDIR"]) as work:
    root = Path(work)

    def run(case, expected, complete="pinned", directory="tmp"):
        result = subprocess.run(["sh", "-c", script, "test", str(case),
                                 complete, directory], capture_output=True)
        assert (result.returncode == 0) == expected, result.stderr

    case = root / "empty-xorg"
    for name in names:
        (case / "tmp" / name).mkdir(parents=True)
    run(case, True)
    assert list((case / "tmp").iterdir()) == []

    case = root / "occupied-xorg"
    (case / "tmp/.X11-unix").mkdir(parents=True)
    data = case / "tmp/.X11-unix/X0"
    data.write_bytes(b"preserve socket data")
    run(case, False)
    assert data.read_bytes() == b"preserve socket data"

    outside = root / "outside"
    outside.mkdir()
    for name, target in (("linked-xorg", outside),
                         ("dangling-xorg", root / "absent")):
        case = root / name
        (case / "tmp").mkdir(parents=True)
        (case / "tmp/.X11-unix").symlink_to(target)
        run(case, False)
        assert (case / "tmp/.X11-unix").is_symlink()
    assert list(outside.iterdir()) == []

    case = root / "linked-mountpoint"
    case.mkdir()
    (case / "tmp").symlink_to(outside)
    run(case, False)
    assert (case / "tmp").is_symlink()

    for name, entry in (("other-entry", "retained"),
                        ("xorg-file", ".X11-unix")):
        case = root / name
        (case / "tmp").mkdir(parents=True)
        data = case / "tmp" / entry
        data.write_bytes(b"preserve file")
        run(case, False)
        assert data.read_bytes() == b"preserve file"

    case = root / "incomplete-runtime"
    (case / "tmp/.X11-unix").mkdir(parents=True)
    run(case, False, complete="")
    assert (case / "tmp/.X11-unix").is_dir()

    for directory in ("tmp", "compat/linux/proc", "compat/linux/sys",
                      "compat/linux/dev/fd", "compat/linux/dev/shm"):
        case = root / directory.replace("/", "-")
        run(case, True, directory=directory)
        assert (case / directory).is_dir()

    for leaf in ("fd", "shm"):
        directory = f"compat/linux/dev/{leaf}"
        case = root / f"linux-{leaf}-occupied"
        (case / directory).mkdir(parents=True)
        data = case / directory / "preserved"
        data.write_bytes(b"preserve input")
        run(case, False, directory=directory)
        assert data.read_bytes() == b"preserve input"

        case = root / f"linux-{leaf}-linked"
        (case / "compat/linux/dev").mkdir(parents=True)
        (case / directory).symlink_to(outside)
        run(case, False, directory=directory)
        assert (case / directory).is_symlink()

        case = root / f"linux-{leaf}-linked-parent"
        (case / "compat/linux").mkdir(parents=True)
        (case / "compat/linux/dev").symlink_to(outside)
        run(case, False, directory=directory)
        assert not (outside / leaf).exists()
    assert list(outside.iterdir()) == []

print("SIX_LINUX_MOUNTPOINTS_OK positive=6 negative=13 scope=host-shell")
