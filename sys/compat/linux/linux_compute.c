/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2026 Mirko Brombin
 *
 * Redistribution and use in source and binary forms, with or without
 * modification, are permitted provided that the following conditions
 * are met:
 * 1. Redistributions of source code must retain the above copyright
 *    notice, this list of conditions and the following disclaimer.
 * 2. Redistributions in binary form must reproduce the above copyright
 *    notice, this list of conditions and the following disclaimer in the
 *    documentation and/or other materials provided with the distribution.
 *
 * THIS SOFTWARE IS PROVIDED BY THE AUTHOR AND CONTRIBUTORS ``AS IS'' AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE
 * IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE
 * ARE DISCLAIMED.  IN NO EVENT SHALL THE AUTHOR OR CONTRIBUTORS BE LIABLE
 * FOR ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL
 * DAMAGES (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS
 * OR SERVICES; LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION)
 * HOWEVER CAUSED AND ON ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT
 * LIABILITY, OR TORT (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY
 * OUT OF THE USE OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF
 * SUCH DAMAGE.
 */

/*
 * Versioned memory ranges for Sinty Compute.  A process records the ranges a
 * computation read; a range's generation moves when the kernel discards or
 * replaces its pages, which tells the runtime a stored result may be stale.
 * Plain writes to resident pages do not move it, the runtime hashes for those.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/conf.h>
#include <sys/ioccom.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/module.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/sbuf.h>
#include <sys/stdatomic.h>
#include <sys/sysproto.h>

#include <vm/vm.h>
#include <vm/vm_param.h>
#include <vm/pmap.h>
#include <vm/vm_extern.h>
#include <vm/vm_map.h>
#include <vm/vm_object.h>

#include <machine/../linux/linux.h>
#include <machine/../linux/linux_proto.h>
#include <compat/linux/linux_compute.h>
#include <compat/linux/linux_ioctl.h>

#define	SC_ABI		1
#define	SC_MAX_RANGES	4096
#define	SC_STATE_ENABLED 0x100

struct sc_range {
	uint64_t	start;
	uint64_t	len;
	uint64_t	id;
};

struct sc_generation {
	uint64_t	id;
	uint64_t	generation;
};

struct sc_report {
	uint64_t	hits;
	uint64_t	misses;
	uint64_t	verified;
	uint64_t	mismatches;
	uint64_t	saved_ns;
	uint64_t	spent_ns;
};

#define	SC_IOC_ABI		_IOR(0xC5, 0, uint32_t)
#define	SC_IOC_STATE		_IOR(0xC5, 1, uint32_t)
#define	SC_IOC_ADD_RANGE	_IOWR(0xC5, 2, struct sc_range)
#define	SC_IOC_REMOVE_RANGE	_IOW(0xC5, 3, uint64_t)
#define	SC_IOC_GENERATION	_IOWR(0xC5, 4, struct sc_generation)
#define	SC_IOC_REPORT		_IOW(0xC5, 5, struct sc_report)

struct sc_tracked {
	LIST_ENTRY(sc_tracked)	link;
	uint64_t		id;
	vm_offset_t		start;
	vm_offset_t		end;
	uint64_t		generation;
	uint64_t		backing;
};

struct sc_context {
	struct sc_context	*next;
	struct vmspace		*vm;
	LIST_HEAD(, sc_tracked)	ranges;
	u_int			count;
	uint64_t		next_id;
};

static MALLOC_DEFINE(M_SC, "sinty_compute", "Sinty Compute ranges");
static struct mtx sc_mtx;
static struct cdev *sc_dev;
static bool sc_enabled;
static u_int sc_mode;
static uint64_t sc_counters[SC_COUNTER_MAX];
static u_int sc_contexts, sc_ranges;

static const char *const sc_mode_names[] = { "measure", "active", "verify" };

static void
sc_range_changed(vm_map_t map, vm_offset_t start, vm_offset_t end)
{
	struct sc_context *ctx;
	struct sc_tracked *t;

	mtx_lock(&sc_mtx);
	for (ctx = map->sc_contexts; ctx != NULL; ctx = ctx->next) {
		LIST_FOREACH(t, &ctx->ranges, link) {
			if (t->start < end && start < t->end) {
				t->generation++;
				atomic_add_64(
				    &sc_counters[SC_COUNTER_INVALIDATIONS], 1);
			}
		}
	}
	mtx_unlock(&sc_mtx);
}

/*
 * Pages of a file can go away with no map operation, for example on
 * truncation.  Those are seen on the next query through the object.
 */
static uint64_t
sc_backing(vm_map_t map, vm_offset_t start, vm_offset_t end)
{
	vm_map_entry_t entry;
	vm_object_t object;
	uint64_t sum;

	sum = 0;
	vm_map_lock_read(map);
	if (vm_map_lookup_entry(map, start, &entry) == 0)
		entry = vm_map_entry_succ(entry);
	for (; entry->start < end && entry != &map->header;
	    entry = vm_map_entry_succ(entry)) {
		if ((entry->eflags & MAP_ENTRY_IS_SUB_MAP) != 0)
			continue;
		object = entry->object.vm_object;
		if (object == NULL || (object->flags & OBJ_ANON) != 0)
			continue;
		sum = sum * 31 + (uintptr_t)object;
		sum = sum * 31 + object->size;
		sum = sum * 31 + object->generation;
	}
	vm_map_unlock_read(map);
	return (sum);
}

static void
sc_dtor(void *arg)
{
	struct sc_context *ctx, **pp;
	struct sc_tracked *t, *n;
	vm_map_t map;

	ctx = arg;
	map = &ctx->vm->vm_map;
	mtx_lock(&sc_mtx);
	for (pp = (struct sc_context **)&map->sc_contexts; *pp != NULL;
	    pp = &(*pp)->next) {
		if (*pp == ctx) {
			*pp = ctx->next;
			break;
		}
	}
	sc_contexts--;
	sc_ranges -= ctx->count;
	mtx_unlock(&sc_mtx);
	LIST_FOREACH_SAFE(t, &ctx->ranges, link, n)
		free(t, M_SC);
	vmspace_free(ctx->vm);
	free(ctx, M_SC);
}

static int
sc_open(struct cdev *dev, int oflags, int devtype, struct thread *td)
{
	struct sc_context *ctx;
	struct vmspace *vm;
	int error;

	vm = vmspace_acquire_ref(td->td_proc);
	if (vm == NULL)
		return (EINVAL);
	ctx = malloc(sizeof(*ctx), M_SC, M_WAITOK | M_ZERO);
	LIST_INIT(&ctx->ranges);
	ctx->next_id = 1;
	ctx->vm = vm;
	mtx_lock(&sc_mtx);
	ctx->next = vm->vm_map.sc_contexts;
	vm->vm_map.sc_contexts = ctx;
	sc_contexts++;
	mtx_unlock(&sc_mtx);
	error = devfs_set_cdevpriv(ctx, sc_dtor);
	if (error != 0)
		sc_dtor(ctx);
	return (error);
}

static struct sc_tracked *
sc_find(struct sc_context *ctx, uint64_t id)
{
	struct sc_tracked *t;

	LIST_FOREACH(t, &ctx->ranges, link) {
		if (t->id == id)
			return (t);
	}
	return (NULL);
}

static int
sc_add_range(struct sc_context *ctx, struct sc_range *r)
{
	struct sc_tracked *t;
	vm_offset_t end;

	end = r->start + r->len;
	if (r->len == 0 || end < r->start || end > VM_MAXUSER_ADDRESS)
		return (EINVAL);
	t = malloc(sizeof(*t), M_SC, M_WAITOK | M_ZERO);
	t->start = r->start;
	t->end = end;
	t->generation = 1;
	t->backing = sc_backing(&ctx->vm->vm_map, t->start, t->end);
	mtx_lock(&sc_mtx);
	if (ctx->count >= SC_MAX_RANGES) {
		mtx_unlock(&sc_mtx);
		free(t, M_SC);
		return (ENOSPC);
	}
	t->id = ctx->next_id++;
	LIST_INSERT_HEAD(&ctx->ranges, t, link);
	ctx->count++;
	sc_ranges++;
	r->id = t->id;
	mtx_unlock(&sc_mtx);
	return (0);
}

static int
sc_remove_range(struct sc_context *ctx, uint64_t id)
{
	struct sc_tracked *t;

	mtx_lock(&sc_mtx);
	t = sc_find(ctx, id);
	if (t == NULL) {
		mtx_unlock(&sc_mtx);
		return (ENOENT);
	}
	LIST_REMOVE(t, link);
	ctx->count--;
	sc_ranges--;
	mtx_unlock(&sc_mtx);
	free(t, M_SC);
	return (0);
}

static int
sc_query(struct sc_context *ctx, struct sc_generation *g)
{
	struct sc_tracked *t;
	vm_offset_t start, end;
	uint64_t backing;

	mtx_lock(&sc_mtx);
	t = sc_find(ctx, g->id);
	if (t == NULL) {
		mtx_unlock(&sc_mtx);
		return (ENOENT);
	}
	start = t->start;
	end = t->end;
	mtx_unlock(&sc_mtx);
	backing = sc_backing(&ctx->vm->vm_map, start, end);
	mtx_lock(&sc_mtx);
	t = sc_find(ctx, g->id);
	if (t == NULL) {
		mtx_unlock(&sc_mtx);
		return (ENOENT);
	}
	if (t->backing != backing) {
		t->backing = backing;
		t->generation++;
		atomic_add_64(&sc_counters[SC_COUNTER_INVALIDATIONS], 1);
	}
	g->generation = t->generation;
	mtx_unlock(&sc_mtx);
	return (0);
}

static int
sc_ioctl(struct cdev *dev, u_long cmd, caddr_t data, int fflag,
    struct thread *td)
{
	struct sc_context *ctx;
	struct sc_report *r;
	int error;

	error = devfs_get_cdevpriv((void **)&ctx);
	if (error != 0)
		return (error);
	if (td->td_proc->p_vmspace != ctx->vm)
		return (EBADF);
	switch (cmd) {
	case SC_IOC_ABI:
		*(uint32_t *)data = SC_ABI;
		return (0);
	case SC_IOC_STATE:
		*(uint32_t *)data = (sc_enabled ? SC_STATE_ENABLED : 0) |
		    sc_mode;
		return (0);
	case SC_IOC_ADD_RANGE:
		return (sc_add_range(ctx, (struct sc_range *)data));
	case SC_IOC_REMOVE_RANGE:
		return (sc_remove_range(ctx, *(uint64_t *)data));
	case SC_IOC_GENERATION:
		return (sc_query(ctx, (struct sc_generation *)data));
	case SC_IOC_REPORT:
		r = (struct sc_report *)data;
		atomic_add_64(&sc_counters[SC_COUNTER_HITS], r->hits);
		atomic_add_64(&sc_counters[SC_COUNTER_MISSES], r->misses);
		atomic_add_64(&sc_counters[SC_COUNTER_VERIFIED], r->verified);
		atomic_add_64(&sc_counters[SC_COUNTER_MISMATCHES],
		    r->mismatches);
		atomic_add_64(&sc_counters[SC_COUNTER_SAVED_NS], r->saved_ns);
		atomic_add_64(&sc_counters[SC_COUNTER_SPENT_NS], r->spent_ns);
		return (0);
	default:
		return (ENOTTY);
	}
}

static struct cdevsw sc_cdevsw = {
	.d_version =	D_VERSION,
	.d_name =	"sinty-compute",
	.d_open =	sc_open,
	.d_ioctl =	sc_ioctl,
};

static int
linux_ioctl_compute(struct thread *td, struct linux_ioctl_args *args)
{
	struct ioctl_args a;

	a.fd = args->fd;
	a.data = (caddr_t)args->arg;
	switch (args->cmd & 0xff) {
	case 0:
		a.com = SC_IOC_ABI;
		break;
	case 1:
		a.com = SC_IOC_STATE;
		break;
	case 2:
		a.com = SC_IOC_ADD_RANGE;
		break;
	case 3:
		a.com = SC_IOC_REMOVE_RANGE;
		break;
	case 4:
		a.com = SC_IOC_GENERATION;
		break;
	case 5:
		a.com = SC_IOC_REPORT;
		break;
	default:
		return (ENOIOCTL);
	}
	return (sys_ioctl(td, &a));
}

static struct linux_ioctl_handler sc_handler = {
	linux_ioctl_compute, 0xC500, 0xC5FF
};

void
linux_compute_show(struct sbuf *sb, enum linux_compute_attr attr)
{

	switch (attr) {
	case SC_ATTR_ENABLED:
		sbuf_printf(sb, "%d\n", sc_enabled ? 1 : 0);
		break;
	case SC_ATTR_MODE:
		sbuf_printf(sb, "%s\n", sc_mode_names[sc_mode]);
		break;
	case SC_ATTR_CONTEXTS:
		sbuf_printf(sb, "%u\n", sc_contexts);
		break;
	case SC_ATTR_RANGES:
		sbuf_printf(sb, "%u\n", sc_ranges);
		break;
	default:
		break;
	}
}

uint64_t
linux_compute_counter(enum linux_compute_counter which)
{

	return (atomic_load_acq_64(&sc_counters[which]));
}

int
linux_compute_store(enum linux_compute_attr attr, const char *buf)
{
	u_int i;

	switch (attr) {
	case SC_ATTR_ENABLED:
		if (buf[0] != '0' && buf[0] != '1')
			return (EINVAL);
		sc_enabled = buf[0] == '1';
		return (0);
	case SC_ATTR_MODE:
		for (i = 0; i < nitems(sc_mode_names); i++) {
			size_t n = strlen(sc_mode_names[i]);

			if (strncmp(buf, sc_mode_names[i], n) == 0 &&
			    (buf[n] == '\0' || buf[n] == '\n')) {
				sc_mode = i;
				return (0);
			}
		}
		return (EINVAL);
	case SC_ATTR_RESET:
		for (i = 0; i < SC_COUNTER_MAX; i++)
			atomic_store_rel_64(&sc_counters[i], 0);
		return (0);
	default:
		return (EINVAL);
	}
}

static void
sc_init(void *arg __unused)
{

	mtx_init(&sc_mtx, "sinty_compute", NULL, MTX_DEF);
	vm_map_range_changed = sc_range_changed;
	sc_dev = make_dev_credf(MAKEDEV_ETERNAL_KLD, &sc_cdevsw, 0, NULL,
	    UID_ROOT, GID_WHEEL, 0666, "sinty-compute");
	linux_ioctl_register_handler(&sc_handler);
}
SYSINIT(sinty_compute, SI_SUB_DRIVERS, SI_ORDER_ANY, sc_init, NULL);
