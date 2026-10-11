#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

import os
from pathlib import Path
import subprocess
import tempfile


root = Path(__file__).resolve().parents[2]
source = (root / "sys/six/six_boot.c").read_text()
start = source.index("\nsix_boot_loopback(")
end = source.index("\n}\n", start) + 3
body = "static int" + source[start:end]
prelude = r'''
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#define ENXIO 6
#define EAUTH 80
#define ESTALE 70
#define EAFNOSUPPORT 47
#define IFF_LOOPBACK 8
#define IFF_UP 1
#define IFT_LOOP 24
#define AF_INET 2
#define SIOCAIFADDR 1
#define SIOCSIFFLAGS 2
#define INADDR_LOOPBACK 0x7f000001U
#define IN_LOOPBACK_MASK_DFLT 0xff000000U
struct epoch_tracker { int active; };
struct in_addr { uint32_t s_addr; };
struct sockaddr_in { uint8_t sin_len, sin_family; struct in_addr sin_addr; };
struct sockaddr { uint8_t sa_len, sa_family; struct in_addr addr; };
struct in_aliasreq { char ifra_name[16]; struct sockaddr_in ifra_addr, ifra_mask; };
struct ifreq { char ifr_name[16]; short ifr_flags, ifr_flagshigh; };
struct ifnet { unsigned flags; int type; };
struct ifaddr { struct ifnet *ifa_ifp; };
typedef char *caddr_t;
static struct ifnet loop, other;
static struct ifaddr address;
static void *curthread = &loop;
static bool missing, present, no_add, no_up, lost;
static int entered, epoch, refs, adds, ups, add_error, up_error, lookups;
#define TD_TO_VNET(td) (td)
#define CURVNET_SET_QUIET(vnet) do { assert((vnet) == curthread); entered++; } while (0)
#define CURVNET_RESTORE() do { assert(entered == 1 && epoch == 0 && refs == 0); entered--; } while (0)
#define NET_EPOCH_ENTER(et) do { (et).active = 1; assert(epoch++ == 0); } while (0)
#define NET_EPOCH_EXIT(et) do { assert((et).active == 1 && epoch-- == 1); (et).active = 0; } while (0)
static uint32_t htonl(uint32_t value) { return __builtin_bswap32(value); }
static void strlcpy(char *dst, const char *src, size_t size)
{ assert(strlen(src) < size); strcpy(dst, src); }
static struct ifnet *ifunit_ref(const char *name)
{ assert(entered == 1 && strcmp(name, "lo0") == 0); if (missing) return NULL; refs++; return &loop; }
static void if_rele(struct ifnet *ifp)
{ assert(ifp == &loop && refs-- == 1); }
static unsigned if_getflags(struct ifnet *ifp) { return ifp->flags; }
static int if_gettype(struct ifnet *ifp) { return ifp->type; }
static struct ifaddr *ifa_ifwithaddr(const struct sockaddr *addr)
{
    assert(epoch == 1 && addr->sa_family == AF_INET);
    assert(addr->addr.s_addr == htonl(INADDR_LOOPBACK));
    lookups++;
    return present && !(lost && lookups > 1) ? &address : NULL;
}
static int in_control(void *so, unsigned cmd, void *data, struct ifnet *ifp, void *td)
{
    struct in_aliasreq *req = data;
    assert(so == NULL && cmd == SIOCAIFADDR && ifp == &loop && td == curthread);
    assert(epoch == 0 && refs == 1 && strcmp(req->ifra_name, "lo0") == 0);
    assert(req->ifra_addr.sin_len == sizeof(req->ifra_addr));
    assert(req->ifra_addr.sin_family == AF_INET && req->ifra_mask.sin_family == AF_INET);
    assert(req->ifra_addr.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
    assert(req->ifra_mask.sin_len == sizeof(req->ifra_mask));
    assert(req->ifra_mask.sin_addr.s_addr == htonl(IN_LOOPBACK_MASK_DFLT));
    adds++;
    if (add_error == 0 && !no_add) { present = true; address.ifa_ifp = ifp; }
    return add_error;
}
static int ifhwioctl(unsigned cmd, struct ifnet *ifp, caddr_t data, void *td)
{
    struct ifreq *req = (struct ifreq *)data;
    unsigned flags = (uint16_t)req->ifr_flags | ((uint32_t)(uint16_t)req->ifr_flagshigh << 16);
    assert(cmd == SIOCSIFFLAGS && ifp == &loop && td == curthread && epoch == 0);
    assert(strcmp(req->ifr_name, "lo0") == 0 && flags == (loop.flags | IFF_UP));
    ups++;
    if (up_error == 0 && !no_up) loop.flags = flags;
    return up_error;
}
static void reset(void)
{
    assert(entered == 0 && epoch == 0 && refs == 0);
    missing = present = no_add = no_up = lost = false;
    adds = ups = add_error = up_error = lookups = 0;
    loop.flags = IFF_LOOPBACK | 0x80000000U;
    loop.type = IFT_LOOP;
    address.ifa_ifp = &loop;
}
'''
cases = r'''
int main(void)
{
    reset(); missing = true;
    assert(six_boot_loopback(true) == ENXIO && adds == 0 && ups == 0);
    reset(); loop.flags = 0;
    assert(six_boot_loopback(true) == EAUTH && adds == 0 && ups == 0);
    reset(); loop.type = 0;
    assert(six_boot_loopback(true) == EAUTH && adds == 0 && ups == 0);
    reset(); present = true; address.ifa_ifp = &other;
    assert(six_boot_loopback(true) == EAUTH && adds == 0 && ups == 0);
    reset();
    assert(six_boot_loopback(false) == ESTALE && adds == 0 && ups == 0);
    reset(); present = true;
    assert(six_boot_loopback(false) == ESTALE && adds == 0 && ups == 0);
    reset(); present = true; loop.flags |= IFF_UP;
    assert(six_boot_loopback(false) == 0 && adds == 0 && ups == 0);
    reset(); present = true;
    assert(six_boot_loopback(true) == 0 && adds == 0 && ups == 1);
    reset(); present = true; loop.flags |= IFF_UP;
    assert(six_boot_loopback(true) == 0 && adds == 0 && ups == 0);
    reset();
    assert(six_boot_loopback(true) == 0 && adds == 1 && ups == 1);
    assert(loop.flags == (IFF_LOOPBACK | IFF_UP | 0x80000000U));
    assert(six_boot_loopback(false) == 0 && adds == 1 && ups == 1);
    reset(); add_error = 13;
    assert(six_boot_loopback(true) == 13 && adds == 1 && ups == 0);
    reset(); up_error = 13;
    assert(six_boot_loopback(true) == 13 && adds == 1 && ups == 1);
    reset(); no_add = true;
    assert(six_boot_loopback(true) == ESTALE);
    reset(); no_up = true;
    assert(six_boot_loopback(true) == ESTALE);
    reset(); present = true; loop.flags |= IFF_UP; lost = true;
    assert(six_boot_loopback(false) == ESTALE && adds == 0 && ups == 0);
    reset();
    puts("SIX_BOOT_LOOPBACK_HOST_OK cases=16 scope=extracted-helper-mocked-network");
    return 0;
}
'''
with tempfile.TemporaryDirectory(prefix="six-loopback-") as temporary:
    work = Path(temporary)
    unit = work / "check.c"
    unit.write_text(prelude + body + cases, encoding="ascii")
    program = work / "check"
    subprocess.run([os.environ.get("CC", "cc"), "-DINET", "-std=c11",
                    "-Wall", "-Wextra", "-Werror", str(unit), "-o", str(program)],
                   check=True)
    subprocess.run([str(program)], check=True)
    unit.write_text("#include <stdbool.h>\n#define EAFNOSUPPORT 47\n" + body +
                    "\nint main(void) { return six_boot_loopback(true) != EAFNOSUPPORT; }\n",
                    encoding="ascii")
    subprocess.run([os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra",
                    "-Werror", str(unit), "-o", str(program)], check=True)
    subprocess.run([str(program)], check=True)
