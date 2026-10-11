#!/usr/bin/env python3
# SPDX-License-Identifier: MPL-2.0

import os
from pathlib import Path
import subprocess
import tempfile


root = Path(__file__).resolve().parents[2]
source = (root / "sys/kern/sys_pipe.c").read_text()


def function(name, result):
    start = source.index("\n" + name + "(")
    end = source.index("\n}\n", start) + 3
    return result + source[start:end]


prelude = r'''
#define _DEFAULT_SOURCE
#include <assert.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdlib.h>
#include <stdio.h>
#include <string.h>
#include <errno.h>
#include <sys/types.h>
#include <sys/time.h>
#include <limits.h>
#undef PIPE_BUF
#define PIPE_BUF 512
#define PIPE_NODIRECT
#define _KERNEL
#define PAGE_SIZE 4096
typedef void *vm_page_t;
struct selinfo { int unused; };
struct mtx { int locked; };
struct thread;
#include "@PIPE_HEADER@"
#undef PIPE_LOCK
#undef PIPE_UNLOCK
#define PIPE_LOCK(p) do { assert(!(p)->pipe_pair->pp_mtx.locked); (p)->pipe_pair->pp_mtx.locked = 1; } while (0)
#define PIPE_UNLOCK(p) do { assert((p)->pipe_pair->pp_mtx.locked); (p)->pipe_pair->pp_mtx.locked = 0; } while (0)
#define KASSERT(c, msg) assert(c)
#define MPASS(c) assert(c)
#define MINPIPESIZE 8192
#define FREAD 1
#define FWRITE 2
#define FNONBLOCK 4
#define O_DIRECT 8
#define SV_ABI_LINUX 3
#define SV_PROC_ABI(p) ((p)->abi)
#define __predict_false(c) (c)
#define PRIBIO 0
#define PCATCH 0
#define PRIV_PIPEBUF 0
#define RLIMIT_PIPEBUF 0
#define VMFS_ANY_SPACE 0
#define VM_PROT_RW 0
#define KERN_SUCCESS 0
#define MA_OWNED 0
#define round_page(s) (((s) + 4095) & ~4095)
#define min(a, b) ((a) < (b) ? (a) : (b))
#define max(a, b) ((a) > (b) ? (a) : (b))
#define atomic_add_long(p, n) (*(p) += (n))
#define atomic_subtract_long(p, n) (*(p) -= (n))
#define atomic_load_int(p) (*(p))
#define atomic_load_short(p) (*(p))
typedef uintptr_t vm_offset_t;
struct proc { int abi; } process;
struct thread { struct proc *td_proc; struct { int ru_msgrcv, ru_msgsnd; } td_ru; } thread;
static struct thread *curthread = &thread;
struct ucred { int cr_ruidinfo; } cred;
struct file { int f_flag; struct pipe *f_data; };
struct uio { ssize_t uio_resid; char *data; bool writing; };
long maxpipekva = 1024 * 1024;
static long amountpipekva, charged;
static int pipebuf_reserv = 5, pipefragretry, pipeallocfail, piperesizefail;
static int piperesizeallowed = 1, alloc_error, fault, denied, sleep_error = EINTR;
static long quota = 1024 * 1024;
static void *pipe_map;
static int mtx_owned(struct mtx *m) { return m->locked; }
static long lim_cur(void *td, int limit) { (void)td; (void)limit; return quota; }
static int chgpipecnt(int owner, long n, long limit)
{
    (void)owner;
    if (n > 0 && charged + n > limit) return 0;
    charged += n; assert(charged >= 0); return 1;
}
static int priv_check(void *td, int privilege) { (void)td; (void)privilege; return EPERM; }
static uintptr_t vm_map_min(void *map) { (void)map; return 0; }
static void vm_map_lock(void *map) { (void)map; }
static void vm_map_unlock(void *map) { (void)map; }
static int vm_map_find_locked(void *map, void *obj, int offset, vm_offset_t *address,
    int size, int a, int b, int c, int d, int e)
{
    (void)map; (void)obj; (void)offset; (void)a; (void)b; (void)c; (void)d; (void)e;
    if (alloc_error) return alloc_error;
    *address = (uintptr_t)malloc(size); assert(*address); return 0;
}
static void vm_map_remove(void *map, vm_offset_t start, vm_offset_t end)
{ (void)map; assert(end > start); free((void *)start); }
static int ppsratecheck(void *last, void *count, int rate) { (void)last; (void)count; (void)rate; return 0; }
static int mac_pipe_check_read_enabled(void) { return 1; }
static int mac_pipe_check_read(void *cr, void *pp) { (void)cr; (void)pp; return denied; }
static int mac_pipe_check_write(void *cr, void *pp) { (void)cr; (void)pp; return denied; }
static void pipe_timestamp(void *time) { (void)time; }
static void wakeup(void *pipe) { (void)pipe; }
void pipeselwakeup(struct pipe *pipe) { (void)pipe; }
static int pipelock(struct pipe *pipe, bool catch)
{ (void)catch; assert(!(pipe->pipe_state & PIPE_LOCKFL)); pipe->pipe_state |= PIPE_LOCKFL; return 0; }
static void pipeunlock(struct pipe *pipe) { assert(pipe->pipe_state & PIPE_LOCKFL); pipe->pipe_state &= ~PIPE_LOCKFL; }
static int msleep(void *channel, void *mutex, int priority, const char *name, int timeout)
{ (void)channel; (void)mutex; (void)priority; (void)name; (void)timeout; return sleep_error; }
static int uiomove(char *buffer, int n, struct uio *uio)
{
    if (fault) return EFAULT;
    assert(n >= 0 && n <= uio->uio_resid);
    if (uio->writing) memcpy(buffer, uio->data, n); else memcpy(uio->data, buffer, n);
    uio->data += n; uio->uio_resid -= n; return 0;
}
#define PIPE_PEER(p) (((p)->pipe_type & PIPE_TYPE_NAMED) ? (p) : (p)->pipe_peer)
static void pipe_free_kmem(struct pipe *);
'''

tests = r'''
static struct pipepair pair;
static struct file reader, writer;
static char result[131072], input[131072];
static void create(bool linux_pipe)
{
    memset(&pair, 0, sizeof(pair)); pair.pp_owner = &cred;
    pair.pp_rpipe.pipe_pair = pair.pp_wpipe.pipe_pair = &pair;
    pair.pp_rpipe.pipe_peer = &pair.pp_wpipe; pair.pp_wpipe.pipe_peer = &pair.pp_rpipe;
    pair.pp_rpipe.pipe_present = pair.pp_wpipe.pipe_present = PIPE_ACTIVE;
    if (linux_pipe) pair.pp_rpipe.pipe_type = pair.pp_wpipe.pipe_type = PIPE_TYPE_LINUX;
    process.abi = linux_pipe ? SV_ABI_LINUX : 2; thread.td_proc = &process;
    reader = (struct file){ FREAD | FNONBLOCK, &pair.pp_rpipe };
    writer = (struct file){ FWRITE | FNONBLOCK, &pair.pp_wpipe };
    assert(pipespace_new(&pair.pp_rpipe, PIPE_SIZE) == 0);
}
static int write_data(char *data, int n, int *done)
{
    struct uio u = { n, data, true };
    int e = pipe_write(&writer, &u, &cred, 0, &thread);
    *done = n - u.uio_resid; return e;
}
static int read_data(int n, int *done)
{
    struct uio u = { n, result, false };
    int e = pipe_read(&reader, &u, &cred, 0, &thread);
    *done = n - u.uio_resid; return e;
}
static void put(char *data, int n) { int done; assert(write_data(data, n, &done) == 0 && done == n); }
static void get(char *expected, int n, int capacity)
{ int done; assert(read_data(capacity, &done) == 0 && done == n); assert(memcmp(result, expected, n) == 0); }
static void resize(int size)
{
    struct pipe *p = &pair.pp_rpipe;
    p->pipe_state |= PIPE_LOCKFL;
    assert(pipespace(p, size) == 0); p->pipe_state &= ~PIPE_LOCKFL;
    assert(charged == amountpipekva);
}
static void destroy(void)
{ pipe_free_kmem(&pair.pp_rpipe); assert(charged == 0 && amountpipekva == 0); }
int main(void)
{
    int done, i;
    create(true); writer.f_flag |= O_DIRECT;
    put("abcdef", 6); put("XY", 2);
    assert(charged == 3 * PIPE_SIZE);
    fault = 1; assert(read_data(1, &done) == EFAULT && done == 0);
    fault = 0; get("", 0, 0); put("", 0); get("ab", 2, 2); get("XY", 2, 8192);
    assert(read_data(1, &done) == EAGAIN && done == 0);
    memset(input, 'A', 4096); memset(input + 4096, 'B', 4096);
    put(input, 8192); get(input, 4096, 8192); get(input + 4096, 4096, 8192);
    put("packet", 6); writer.f_flag &= ~O_DIRECT; put("stream", 6);
    get("pac", 3, 3); get("stream", 6, 8192);
    put("head", 4); writer.f_flag |= O_DIRECT; put("tail", 4); get("headtail", 8, 8192);
#ifdef MAC
    denied = EACCES; assert(write_data(input, 1, &done) == EACCES);
    assert(read_data(1, &done) == EACCES); denied = 0;
#endif
    fault = 1; assert(write_data(input, 1, &done) == EFAULT && done == 0); fault = 0;
    assert(pair.pp_rpipe.pipe_buffer.cnt == 0);
    pair.pp_rpipe.pipe_state |= PIPE_EOF;
    assert(write_data(input, 1, &done) == EPIPE && done == 0); get("", 0, 1);
    destroy();

    /* Keep the ring nonempty while writes and packet markers wrap. */
    create(true); writer.f_flag |= O_DIRECT; piperesizeallowed = 0;
    for (i = 0; i < 3; i++) put(input, 4096);
    get(input, 4096, 8192); put(input, 4096); get(input, 4096, 8192);
    put(input, 4096); resize(BIG_PIPE_SIZE); resize(3 * 4096);
    assert(pair.pp_rpipe.pipe_buffer.in == 0);
    get(input, 4096, 8192); put(input, 4096);
    get(input, 4096, 8192); get(input, 4096, 8192); get(input, 4096, 8192);
    resize(SMALL_PIPE_SIZE); put("keep", 4); resize(BIG_PIPE_SIZE);
    get("ke", 2, 2); assert(read_data(1, &done) == EAGAIN);
    destroy();

    /* Initial metadata failure must retain the old stream and charge. */
    create(true); put("keep", 4); writer.f_flag |= O_DIRECT; alloc_error = 1;
    assert(write_data(input, 1, &done) == ENOMEM && done == 0);
    assert(pair.pp_rpipe.pipe_packets == NULL && !(pair.pp_rpipe.pipe_state & PIPE_PACKET));
    assert(charged == PIPE_SIZE); alloc_error = 0; get("keep", 4, 8192);
    quota = PIPE_SIZE; assert(write_data(input, 1, &done) == ENOMEM && done == 0);
    quota = 1024 * 1024; put("retry", 5); get("retry", 5, 8192); destroy();

    create(true); writer.f_flag |= O_DIRECT; resize(SMALL_PIPE_SIZE); put(input, 4096);
    assert(write_data("x", 1, &done) == EAGAIN && done == 0);
    writer.f_flag &= ~FNONBLOCK;
    assert(write_data("x", 1, &done) == EINTR && done == 0);
    get(input, 4096, 8192); destroy();

    create(false); writer.f_flag |= O_DIRECT; put("ab", 2); put("cd", 2);
    assert(pair.pp_rpipe.pipe_packets == NULL && charged == PIPE_SIZE);
    get("abcd", 4, 8192); destroy();

    create(false); pair.pp_rpipe.pipe_type |= PIPE_TYPE_NAMED;
    writer.f_data = &pair.pp_rpipe; process.abi = SV_ABI_LINUX;
    writer.f_flag |= O_DIRECT; put("named", 5); put("next", 4);
    get("na", 2, 2); get("next", 4, 8192); destroy();
    puts("native pipe backend: packets, wrap/resize, quota/fault/MAC/EOF/nonblock, BSD stream passed");
    return 0;
}
'''

body = "\n".join(function(name, result) for name, result in (
    ("pipespace_new", "static int"), ("pipespace", "static int"),
    ("pipe_read", "static int"), ("pipe_write", "static int"),
    ("pipe_free_kmem", "static void")))
with tempfile.TemporaryDirectory(prefix="six-packet-pipe-") as temporary:
    work = Path(temporary)
    path = work / "pipe.c"
    path.write_text(prelude.replace("@PIPE_HEADER@", str(root / "sys/sys/pipe.h")) + body + tests)
    for mac in (False, True):
        binary = work / ("pipe-mac" if mac else "pipe")
        command = [os.environ.get("CC", "cc"), "-std=c11", "-Wall", "-Wextra",
                   "-Werror", "-Wno-sign-compare", "-Wno-unused-parameter",
                   "-Wno-unused-function", "-fsanitize=address,undefined"]
        if mac:
            command.append("-DMAC")
        subprocess.run(command + [str(path), "-o", str(binary)], check=True)
        subprocess.run([str(binary)], check=True)
print("Scope: extracted native functions; mocked VM, locks, MAC and user copies, not a SIX guest")
