#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

import os
from pathlib import Path
import subprocess
import tempfile


ROOT = Path(__file__).resolve().parents[2]
SOURCE = (ROOT / "sys/security/mac_six/mac_six.c").read_text()


def function(name):
    start = SOURCE.index(f"\n{name}(")
    brace = SOURCE.index("{", start)
    depth = 0
    for offset in range(brace, len(SOURCE)):
        if SOURCE[offset] == "{":
            depth += 1
        elif SOURCE[offset] == "}":
            depth -= 1
            if depth == 0:
                return SOURCE[start:offset + 1]
    raise SystemExit(f"unterminated function: {name}")


prefix = r"""
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define __unused __attribute__((unused))
#define EPERM 1
#define CRED_FLAG_SIX_SHADOW 1
#define CRED_FLAG_SIX_DEVELOPER 2
#define MAC_SIX_CONTEXT_COMPAT 1
#define MAC_SIX_CONTEXT_DEVELOPER 2
#define MAC_SIX_CONTEXT_SYSTEM 4
#define SIX_PERSONALITY_BSD 2
#define SIX_PERSONALITY_LINUX 3
typedef unsigned int uid_t;
typedef unsigned int gid_t;
struct six_domain {
    uint64_t id, generation;
    void *grants;
};
struct mac_six_context {
    struct six_domain *msc_domain;
    unsigned int msc_confinement_flags, msc_personality;
    uint64_t msc_principal_id, msc_domain_id, msc_domain_generation;
    void *msc_grant_set;
};
struct ucred {
    unsigned int cr_flags;
    uid_t cr_uid, cr_ruid, cr_svuid;
    gid_t cr_gid, cr_rgid, cr_svgid;
    int cr_ngroups;
    struct mac_six_context *cr_label;
};
static struct mac_six_context *mac_six_context_get(const struct ucred *cred)
{ return cred == NULL ? NULL : cred->cr_label; }
static uint64_t six_domain_id(struct six_domain *domain)
{ return domain->id; }
static uint64_t six_domain_generation(struct six_domain *domain)
{ return domain->generation; }
static void *six_domain_grant_set(struct six_domain *domain)
{ return domain->grants; }
"""

test = r"""
int main(void)
{
    struct six_domain domain = { 7, 3, &domain };
    struct mac_six_context context = {
        &domain, 3, SIX_PERSONALITY_BSD, 9, 7, 3, &domain
    };
    struct ucred good = {
        CRED_FLAG_SIX_DEVELOPER, 1002, 1002, 1002, 68, 68, 68, 0, &context
    };
    struct ucred cred, before;
    struct mac_six_context label;
    unsigned int ids[] = { 0, 1, 68, 1002, 1003, UINT32_MAX };
    unsigned int state, index, count = 0;
    bool valid, plain;
    int uid_error, gid_error;

    for (state = 0; state < 18; state++) {
        cred = good;
        label = context;
        cred.cr_label = &label;
        valid = state <= 1;
        plain = state == 2;
        switch (state) {
        case 0: break;
        case 1: label.msc_personality = SIX_PERSONALITY_LINUX; break;
        case 2: cred.cr_flags = 0; cred.cr_label = NULL; break;
        case 3: cred.cr_flags |= CRED_FLAG_SIX_SHADOW; break;
        case 4: cred.cr_flags = CRED_FLAG_SIX_SHADOW; break;
        case 5: cred.cr_label = NULL; break;
        case 6: cred.cr_uid = cred.cr_ruid = cred.cr_svuid = 0; break;
        case 7: cred.cr_gid = cred.cr_rgid = cred.cr_svgid = 0; break;
        case 8: cred.cr_ruid++; break;
        case 9: cred.cr_svuid++; break;
        case 10: cred.cr_rgid++; break;
        case 11: cred.cr_svgid++; break;
        case 12: cred.cr_ngroups = 1; break;
        case 13: label.msc_domain_generation++; break;
        case 14: label.msc_domain_id++; break;
        case 15: label.msc_grant_set = NULL; break;
        case 16: label.msc_domain = NULL; break;
        case 17: label.msc_confinement_flags = MAC_SIX_CONTEXT_COMPAT; break;
        }
        before = cred;
        if (mac_six_cred_developer(&cred) != valid) return 10;
        for (index = 0; index < sizeof(ids) / sizeof(ids[0]); index++) {
            uid_error = plain || (valid && ids[index] == cred.cr_uid) ? 0 : EPERM;
            gid_error = plain || (valid && ids[index] == cred.cr_gid) ? 0 : EPERM;
            if (mac_six_cred_check_setuid(&cred, ids[index]) != uid_error ||
                mac_six_cred_check_setgid(&cred, ids[index]) != gid_error) {
                fprintf(stderr, "setid mismatch state=%u id=%u\n", state,
                    ids[index]);
                return 11;
            }
            if (memcmp(&cred, &before, sizeof(cred)) != 0) return 12;
            count += 2;
        }
    }
    printf("SIX_DEVELOPER_SETID_OK checks=%u scope=host-real-hooks\n", count);
    return 0;
}
"""

parts = [prefix]
for name, result in (
    ("mac_six_cred_developer", "bool"),
    ("mac_six_cred_system", "bool"),
    ("mac_six_cred_managed", "bool"),
    ("mac_six_cred_locked", "static bool"),
    ("mac_six_cred_check_setuid", "static int"),
    ("mac_six_cred_check_setgid", "static int"),
):
    parts.append(result + function(name))
parts.append(test)

with tempfile.TemporaryDirectory(prefix="six-setid-", dir=os.environ["TMPDIR"]) as tmp:
    source = Path(tmp) / "setid.c"
    output = Path(tmp) / "setid"
    source.write_text("\n".join(parts))
    subprocess.run([
        os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra", "-Werror",
        str(source), "-o", str(output),
    ], check=True)
    subprocess.run([str(output)], check=True)
