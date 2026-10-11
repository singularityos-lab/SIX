#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

import os
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
source = (ROOT / "sys/kern/vfs_mountroot.c").read_text()
start = source.index("static void\nvfs_mountroot_conf0(")
body = source[start:source.index("\nstatic int\n", start)]
prefix = r'''
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <stdarg.h>
#include <string.h>
#define RB_ASKNAME 1
#define RB_DFLTROOT 2
#define RB_CDROM 4
#define ROOTDEVNAME "ufs:/dev/default"
struct sbuf { char text[4096]; size_t size; };
static int boothowto, test_anchor, root_mount_timeout = 3;
static const char *rootdevnames[2] = { "ufs:/dev/first", "ufs:/dev/second" };
bool six_root_anchor_configured(void) { return test_anchor != 0; }
void sbuf_cat(struct sbuf *b, const char *text) {
    b->size += snprintf(b->text + b->size, sizeof(b->text) - b->size, "%s", text);
}
void sbuf_printf(struct sbuf *b, const char *format, ...) {
    va_list args;
    va_start(args, format);
    b->size += vsnprintf(b->text + b->size, sizeof(b->text) - b->size, format, args);
    va_end(args);
}
char *kern_getenv(const char *name) {
    return strdup(strcmp(name, "vfs.root.mountfrom") == 0 ?
        "ufs:/dev/gpt/six-root.six" : "ro");
}
void freeenv(char *value) { free(value); }
#define M_TEMP 0
#define free(value, type) free(value)
int parse_token(char **input, char **token) {
    if (**input == 0) return 1;
    *token = strdup(*input);
    *input += strlen(*input);
    return 0;
}
'''
suffix = r'''
int main(void) {
    struct sbuf buffer;
    int anchor, flags, asks;
    for (anchor = 0; anchor != 2; anchor++) {
        test_anchor = anchor;
        for (flags = 0; flags != 16; flags++) {
            boothowto = flags;
            memset(&buffer, 0, sizeof(buffer));
            vfs_mountroot_conf0(&buffer);
            asks = strstr(buffer.text, ".ask\n") != NULL;
#ifdef GEOM_VERITY
            if (asks != !anchor) return 11;
#else
            if (!asks) return 12;
#endif
            if (!strstr(buffer.text, ".onfail panic\n") ||
                !strstr(buffer.text, "ufs:/dev/gpt/six-root.six ro\n")) return 13;
        }
    }
    return 0;
}
'''
cc = os.environ.get("SIX_HOST_CC", "cc")
with tempfile.TemporaryDirectory(prefix="six-root-prompt-") as temporary:
    work = Path(temporary)
    for geom in (False, True):
        file = work / "mount.c"
        output = work / "mount"
        file.write_text(prefix + body + suffix)
        flags = ["-DGEOM_VERITY"] if geom else []
        subprocess.run([cc, "-Wall", "-Wextra", "-Werror", *flags,
                        str(file), "-o", str(output)], check=True)
        subprocess.run([str(output)], check=True)
    for old, new in (("!anchored && (boothowto", "(boothowto"),
                     ("!anchored && !(boothowto", "!(boothowto")):
        file.write_text(prefix + body.replace(old, new) + suffix)
        subprocess.run([cc, "-DGEOM_VERITY", "-Wall", "-Wextra", "-Werror",
                        str(file), "-o", str(output)], check=True)
        if subprocess.run([str(output)]).returncode == 0:
            raise SystemExit("anchored root prompt mutation accepted")
print("SIX_ROOT_MOUNT_PROMPT_OK cases=64 negatives=2 scope=host-conf0-only")
