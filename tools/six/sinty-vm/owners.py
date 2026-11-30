# SPDX-License-Identifier: MPL-2.0
import json
import os
import stat
import sys


def uid(u):
    if u == 1001:
        return 0
    if u <= 1000:
        return u + 1
    return u


def gid(g):
    if g == 1002:
        return 0
    if g <= 1001:
        return g + 1
    return g


root = sys.argv[1]
owners = {}
for base, dirs, files in os.walk(root):
    for name in dirs + files:
        full = os.path.join(base, name)
        st = os.lstat(full)
        ids = (uid(st.st_uid), gid(st.st_gid))
        setid = stat.S_ISREG(st.st_mode) and st.st_mode & (stat.S_ISUID | stat.S_ISGID)
        if setid:
            owners[os.path.relpath(full, root)] = ids + (
                stat.S_IMODE(st.st_mode), st.st_size, int(st.st_mtime))
        elif ids != (0, 0):
            owners[os.path.relpath(full, root)] = ids
json.dump(owners, sys.stdout, sort_keys=True)
