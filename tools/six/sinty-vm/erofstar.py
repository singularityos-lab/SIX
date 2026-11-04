# SPDX-License-Identifier: MPL-2.0
import json
import os
import sys
import tarfile

tree, owners_path, out = sys.argv[1:4]
with open(owners_path) as f:
    owners = json.load(f)
linux = "compat/linux/"


def own(info):
    ids = owners.get(info.name[len(linux):]) if info.name.startswith(linux) else None
    info.uid, info.gid = ids[:2] if ids else (0, 0)
    if ids and len(ids) == 5 and info.isreg() and \
            (info.size, int(info.mtime)) == (ids[3], ids[4]):
        info.mode = ids[2]
    info.uname = info.gname = ""
    return info


applied = 0
with tarfile.open(out, "w", format=tarfile.PAX_FORMAT) as tar:
    tar.addfile(own(tar.gettarinfo(tree, arcname=".")))
    for base, dirs, files in os.walk(tree):
        dirs.sort()
        rel = os.path.relpath(base, tree)
        entries = sorted(dirs) + sorted(files)
        for name in entries:
            full = os.path.join(base, name)
            arc = os.path.normpath(os.path.join(rel, name))
            info = own(tar.gettarinfo(full, arcname=arc))
            if (info.uid, info.gid) != (0, 0):
                applied += 1
            if info.isreg():
                with open(full, "rb") as f:
                    tar.addfile(info, f)
            else:
                tar.addfile(info)
        dirs[:] = [d for d in dirs if not os.path.islink(os.path.join(base, d))]
print(f"owners applied={applied} listed={len(owners)}")
