/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * Three I/O classes per disk: interactive work goes first, normal and
 * background work are limited in flight and cut back when a read or a
 * synchronous write misses its latency target.  Background always keeps a
 * minimum share. Weighted I/O can also run in the normal class alone.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/bio.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/queue.h>
#include <sys/refcount.h>
#include <sys/sbuf.h>
#include <sys/sysctl.h>
#include <sys/time.h>

#include <geom/geom.h>
#include <geom/geom_disk_sched.h>

#define	GDS_CLASSES		3
#define	GDS_FLOWS		64
#define	GDS_WEIGHT_DEFAULT	100
#define	GDS_WEIGHT_MAX		10000
#define	GDS_DEPTH		256
#define	GDS_MIN_BACKGROUND	1
#define	GDS_MIN_NORMAL		8
#define	GDS_CUT			(5 * SBT_1MS)
#define	GDS_RAMP		(50 * SBT_1MS)
#define	GDS_LAT_BUCKETS		24
#define	GDS_LAT_WINDOW		4096
#define	GDS_LAT_READ		0
#define	GDS_LAT_SYNC		1

static MALLOC_DEFINE(M_GDS, "disk_sched", "Disk I/O classes");

static const char *const gds_names[GDS_CLASSES] = {
	"interactive", "normal", "background",
};

struct g_io_group {
	struct g_io_group *parent;
	uintptr_t	id;
	u_int		refs;
	u_int		weight;
	u_int		depth;
	u_int		has_children;
};

struct g_io_group *
g_io_group_alloc(struct g_io_group *parent, uintptr_t id)
{
	struct g_io_group *group;

	group = malloc(sizeof(*group), M_GDS, M_WAITOK);
	group->parent = g_io_group_hold(parent);
	group->id = id;
	group->weight = GDS_WEIGHT_DEFAULT;
	group->depth = parent == NULL ? 1 : parent->depth + 1;
	group->has_children = 0;
	if (parent != NULL)
		atomic_store_int(&parent->has_children, 1);
	refcount_init(&group->refs, 1);
	return (group);
}

struct g_io_group *
g_io_group_hold(struct g_io_group *group)
{

	if (group != NULL)
		refcount_acquire(&group->refs);
	return (group);
}

void
g_io_group_release(struct g_io_group *group)
{
	struct g_io_group *parent;

	while (group != NULL && refcount_release(&group->refs)) {
		parent = group->parent;
		free(group, M_GDS);
		group = parent;
	}
}

void
g_io_group_set_weight(struct g_io_group *group, u_int weight)
{

	if (group != NULL)
		atomic_store_int(&group->weight, weight);
}

struct gds_flow {
	struct gds_flow	*parent;
	uintptr_t	group;
	uint64_t	generation;
	uint64_t	parent_generation;
	uint64_t	service;
	uint64_t	self_service;
	uint64_t	floor;
	sbintime_t	last_used;
	u_int		depth;
	u_int		pending;
	u_int		queued;
	u_int		self_queued;
};

struct g_disk_sched {
	LIST_ENTRY(g_disk_sched) link;
	struct mtx	lock;
	g_disk_sched_start_t *start;
	TAILQ_HEAD(, bio) queue[GDS_CLASSES];
	TAILQ_HEAD(, bio) deferred;
	struct bio	*barrier;
	u_int		queued[GDS_CLASSES];
	struct gds_flow	flows[GDS_CLASSES][GDS_FLOWS];
	uint64_t	flow_generation;
	u_int		inflight[GDS_CLASSES];
	uint64_t	ios[GDS_CLASSES];
	uint64_t	bytes[GDS_CLASSES];
	uint64_t	weighted_contended[GDS_CLASSES];
	u_int		max_depth;
	u_int		limit_normal;
	u_int		limit_background;
	u_int		credit;
	sbintime_t	last_cut;
	sbintime_t	last_ramp;
	sbintime_t	last_violation;
	uint64_t	violations;
	uint64_t	cuts;
	uint32_t	lat[2][GDS_LAT_BUCKETS];
	uint32_t	lat_count[2];
	bool		dispatching;
	bool		barrier_running;
};

static struct mtx gds_list_lock;
MTX_SYSINIT(gds_list, &gds_list_lock, "disk sched list", MTX_DEF);
static LIST_HEAD(, g_disk_sched) gds_list = LIST_HEAD_INITIALIZER(gds_list);
static int gds_enabled;
static u_int gds_read_target_us = 5000;
static u_int gds_sync_target_us = 20000;
static u_int gds_background_min = 10;

g_io_class_t *g_io_class_hook;

static int gds_weighted;
static u_int gds_max_depth = GDS_DEPTH;
SYSCTL_DECL(_kern_geom);
SYSCTL_UINT(_kern_geom, OID_AUTO, disk_queue_depth, CTLFLAG_RDTUN,
    &gds_max_depth, 0, "Maximum in-flight I/O per capped disk class");
SYSCTL_INT(_kern_geom, OID_AUTO, disk_weighted, CTLFLAG_RDTUN,
    &gds_weighted, 0, "Schedule disk I/O by cgroup weight");

struct g_disk_sched *
g_disk_sched_alloc(g_disk_sched_start_t *start)
{
	struct g_disk_sched *sd;
	int i;

	sd = malloc(sizeof(*sd), M_GDS, M_WAITOK | M_ZERO);
	mtx_init(&sd->lock, "disk sched", NULL, MTX_DEF);
	sd->start = start;
	sd->max_depth = MIN(MAX(gds_max_depth, 1), GDS_DEPTH);
	sd->limit_normal = sd->max_depth;
	sd->limit_background = sd->max_depth;
	TAILQ_INIT(&sd->deferred);
	for (i = 0; i < GDS_CLASSES; i++)
		TAILQ_INIT(&sd->queue[i]);
	mtx_lock(&gds_list_lock);
	LIST_INSERT_HEAD(&gds_list, sd, link);
	mtx_unlock(&gds_list_lock);
	return (sd);
}

void
g_disk_sched_free(struct g_disk_sched *sd)
{

	mtx_lock(&gds_list_lock);
	LIST_REMOVE(sd, link);
	mtx_unlock(&gds_list_lock);
	mtx_destroy(&sd->lock);
	free(sd, M_GDS);
}

static int
gds_pick(struct g_disk_sched *sd)
{
	u_int limit_background, limit_normal;
	bool background;

	if (gds_weighted != 0 && atomic_load_int(&gds_enabled) == 0) {
		limit_background = sd->max_depth;
		limit_normal = sd->max_depth;
	} else {
		limit_background = sd->limit_background;
		limit_normal = sd->limit_normal;
	}
	background = sd->queued[G_IO_BACKGROUND] > 0 &&
	    sd->inflight[G_IO_BACKGROUND] < limit_background;
	if (background && sd->credit * gds_background_min >=
	    100 - gds_background_min)
		return (G_IO_BACKGROUND);
	if (sd->queued[G_IO_INTERACTIVE] > 0)
		return (G_IO_INTERACTIVE);
	if (sd->queued[G_IO_NORMAL] > 0 &&
	    sd->inflight[G_IO_NORMAL] < limit_normal)
		return (G_IO_NORMAL);
	if (background && sd->inflight[G_IO_INTERACTIVE] == 0)
		return (G_IO_BACKGROUND);
	return (-1);
}

static struct gds_flow *
gds_flow_get(struct g_disk_sched *sd, const struct g_io_group *group,
    struct gds_flow *parent, int class)
{
	struct gds_flow *flow, *idle;
	u_int i;

	mtx_assert(&sd->lock, MA_OWNED);
	idle = NULL;
	for (i = 1; i < GDS_FLOWS; i++) {
		flow = &sd->flows[class][i];
		if (flow->group == group->id) {
			if (flow->parent == parent &&
			    flow->parent_generation == parent->generation)
				return (flow);
			KASSERT(flow->pending == 0, ("active I/O flow reparented"));
			idle = flow;
			break;
		}
		if (flow->pending == 0 &&
		    (idle == NULL || flow->last_used < idle->last_used))
			idle = flow;
	}
	if (idle == NULL)
		return (NULL);
	*idle = (struct gds_flow){
		.parent = parent,
		.group = group->id,
		.generation = ++sd->flow_generation,
		.parent_generation = parent->generation,
		.service = parent->floor,
		.depth = group->depth,
	};
	return (idle);
}

static void
gds_flow_enqueue(struct g_disk_sched *sd, struct bio *bp, int class)
{
	const struct g_io_group *group, *path[GDS_FLOWS - 1];
	struct gds_flow *flow, *next;
	sbintime_t now;
	u_int depth, i;

	group = bp->bio_iogroup;
	while (group != NULL && group->depth >= GDS_FLOWS)
		group = group->parent;
	depth = group == NULL ? 0 : group->depth;
	for (i = depth; i != 0; i--, group = group->parent)
		path[i - 1] = group;

	now = sbinuptime();
	flow = &sd->flows[class][0];
	flow->pending++;
	flow->queued++;
	/* Keep the outer slice when the fixed flow table fills. */
	for (i = 0; i < depth; i++) {
		next = gds_flow_get(sd, path[i], flow, class);
		if (next == NULL)
			break;
		if (next->queued++ == 0)
			next->service = MAX(next->service, flow->floor);
		next->pending++;
		next->last_used = now;
		flow = next;
	}
	if (flow->self_queued++ == 0)
		flow->self_service = MAX(flow->self_service, flow->floor);
	bp->bio_ioflow = flow;
}

static bool
gds_flow_before(struct gds_flow *a, struct gds_flow *b)
{
	struct gds_flow *a_child, *b_child;

	a_child = b_child = NULL;
	while (a->depth > b->depth) {
		a_child = a;
		a = a->parent;
	}
	while (b->depth > a->depth) {
		b_child = b;
		b = b->parent;
	}
	if (a == b) {
		if (a_child != NULL)
			return (a_child->service < b->self_service);
		if (b_child != NULL)
			return (a->self_service < b_child->service);
		return (false);
	}
	while (a->parent != b->parent) {
		a = a->parent;
		b = b->parent;
	}
	return (a->service < b->service);
}

static uint64_t
gds_flow_cost(const struct bio *bp, u_int weight, bool priority)
{
	uint64_t cost;
	u_int level;

	if (weight == 0 || weight > GDS_WEIGHT_MAX)
		weight = GDS_WEIGHT_DEFAULT;
	cost = (uint64_t)bp->bio_length * GDS_WEIGHT_DEFAULT / weight;
	level = bp->bio_iopriority;
	if (priority && level != 0 && level <= G_IO_BE_LEVELS)
		cost = cost * (G_IO_BE_LEVELS / 2) /
		    (G_IO_BE_LEVELS + 1 - level);
	return (MAX(cost, 1));
}

static void
gds_flow_dispatch(struct bio *bp)
{
	const struct g_io_group *group;
	struct gds_flow *flow;
	bool priority;

	flow = bp->bio_ioflow;
	group = bp->bio_iogroup;
	while (group != NULL && group->depth > flow->depth)
		group = group->parent;

	KASSERT(flow->self_queued != 0, ("disk I/O self queue underflow"));
	flow->self_queued--;
	flow->floor = MAX(flow->floor, flow->self_service);
	flow->self_service += gds_flow_cost(bp, GDS_WEIGHT_DEFAULT, true);
	for (; flow->parent != NULL; flow = flow->parent, group = group->parent) {
		KASSERT(group != NULL && flow->group == group->id,
		    ("disk I/O flow ancestry mismatch"));
		KASSERT(flow->queued != 0, ("disk I/O queue underflow"));
		flow->queued--;
		flow->parent->floor = MAX(flow->parent->floor, flow->service);
		/* Child priority must not change the slice's share at its parent. */
		priority = group == bp->bio_iogroup &&
		    atomic_load_int(&group->has_children) == 0;
		flow->service += gds_flow_cost(bp, atomic_load_int(&group->weight),
		    priority);
	}
	KASSERT(flow->queued != 0, ("root disk I/O queue underflow"));
	flow->queued--;
}

static struct bio *
gds_pick_bio(struct g_disk_sched *sd, int class)
{
	struct bio *bp, *pick;
	bool contended;

	pick = TAILQ_FIRST(&sd->queue[class]);
	if (gds_weighted == 0)
		return (pick);
	contended = false;
	for (bp = TAILQ_NEXT(pick, bio_queue); bp != NULL;
	    bp = TAILQ_NEXT(bp, bio_queue)) {
		if ((pick->bio_flags & BIO_ORDERED) != 0 ||
		    (bp->bio_flags & BIO_ORDERED) != 0)
			break;
		if (bp->bio_ioflow != pick->bio_ioflow) {
			contended = true;
			if (gds_flow_before(bp->bio_ioflow, pick->bio_ioflow))
				pick = bp;
		}
	}
	if (contended)
		sd->weighted_contended[class]++;
	gds_flow_dispatch(pick);
	return (pick);
}

static void
gds_queue_bio(struct g_disk_sched *sd, struct bio *bp)
{
	int class;

	if (bp->bio_cmd == BIO_FLUSH || (bp->bio_flags & BIO_ORDERED) != 0) {
		sd->barrier = bp;
		return;
	}
	class = bp->bio_ioclass < GDS_CLASSES ? bp->bio_ioclass : G_IO_NORMAL;
	if (gds_weighted != 0 && atomic_load_int(&gds_enabled) == 0)
		class = G_IO_NORMAL;
	bp->bio_ioclass = class;
	if (gds_weighted != 0)
		gds_flow_enqueue(sd, bp, class);
	TAILQ_INSERT_TAIL(&sd->queue[class], bp, bio_queue);
	sd->queued[class]++;
}

static bool
gds_busy(const struct g_disk_sched *sd)
{
	int i;

	for (i = 0; i < GDS_CLASSES; i++) {
		if (sd->queued[i] != 0 || sd->inflight[i] != 0)
			return (true);
	}
	return (false);
}

static void
gds_dispatch(struct g_disk_sched *sd)
{
	struct bio *bp;
	int class;

	mtx_lock(&sd->lock);
	/* A strategy routine may complete a request before returning. */
	if (sd->dispatching) {
		mtx_unlock(&sd->lock);
		return;
	}
	sd->dispatching = true;
	while (!sd->barrier_running) {
		class = gds_pick(sd);
		if (class >= 0) {
			bp = gds_pick_bio(sd, class);
			TAILQ_REMOVE(&sd->queue[class], bp, bio_queue);
			sd->queued[class]--;
			sd->inflight[class]++;
			sd->ios[class]++;
			sd->bytes[class] += bp->bio_length;
			sd->credit = class == G_IO_BACKGROUND ? 0 : sd->credit + 1;
		} else {
			if (sd->barrier == NULL || gds_busy(sd))
				break;
			bp = sd->barrier;
			sd->barrier_running = true;
		}
		bp->bio_sched_t0 = sbinuptime();
		mtx_unlock(&sd->lock);
		sd->start(bp);
		mtx_lock(&sd->lock);
	}
	sd->dispatching = false;
	mtx_unlock(&sd->lock);
}

bool
g_disk_sched_enqueue(struct g_disk_sched *sd, struct bio *bp)
{
	if (bp->bio_sched_t0 != 0)
		return (false);
	switch (bp->bio_cmd) {
	case BIO_READ:
	case BIO_WRITE:
	case BIO_DELETE:
	case BIO_FLUSH:
	case BIO_ZONE:
		break;
	default:
		return (false);
	}
	mtx_lock(&sd->lock);
	if (sd->barrier != NULL)
		TAILQ_INSERT_TAIL(&sd->deferred, bp, bio_queue);
	else if (gds_weighted != 0 || atomic_load_int(&gds_enabled) != 0 ||
	    gds_busy(sd))
		gds_queue_bio(sd, bp);
	else {
		mtx_unlock(&sd->lock);
		return (false);
	}
	mtx_unlock(&sd->lock);
	gds_dispatch(sd);
	return (true);
}

static void
gds_cut(struct g_disk_sched *sd, sbintime_t now)
{

	sd->violations++;
	sd->last_violation = now;
	if (now - sd->last_cut < GDS_CUT)
		return;
	sd->last_cut = now;
	sd->cuts++;
	if (sd->limit_background > GDS_MIN_BACKGROUND) {
		sd->limit_background = MAX(sd->limit_background / 2,
		    GDS_MIN_BACKGROUND);
		return;
	}
	if (sd->limit_normal > GDS_MIN_NORMAL)
		sd->limit_normal = MAX(sd->limit_normal / 2, GDS_MIN_NORMAL);
}

static void
gds_ramp(struct g_disk_sched *sd, sbintime_t now)
{

	if (now - sd->last_ramp < GDS_RAMP ||
	    now - sd->last_violation < GDS_RAMP)
		return;
	sd->last_ramp = now;
	sd->limit_normal = MIN(sd->max_depth, sd->limit_normal +
	    MAX(1, sd->limit_normal / 4));
	sd->limit_background = MIN(sd->max_depth, sd->limit_background +
	    MAX(1, sd->limit_background / 8));
}

static void
gds_lat_add(struct g_disk_sched *sd, int kind, sbintime_t took)
{
	uint64_t us;
	int b, i;

	us = took / SBT_1US;
	b = us == 0 ? 0 : flsll(us) - 1;
	if (b >= GDS_LAT_BUCKETS)
		b = GDS_LAT_BUCKETS - 1;
	sd->lat[kind][b]++;
	if (++sd->lat_count[kind] < GDS_LAT_WINDOW)
		return;
	sd->lat_count[kind] = 0;
	for (i = 0; i < GDS_LAT_BUCKETS; i++) {
		sd->lat[kind][i] /= 2;
		sd->lat_count[kind] += sd->lat[kind][i];
	}
}

static uint64_t
gds_lat_p99(const struct g_disk_sched *sd, int kind)
{
	uint64_t rank, seen, total;
	int b;

	total = 0;
	for (b = 0; b < GDS_LAT_BUCKETS; b++)
		total += sd->lat[kind][b];
	if (total == 0)
		return (0);
	rank = total - total / 100;
	seen = 0;
	for (b = 0; b < GDS_LAT_BUCKETS; b++) {
		if (sd->lat[kind][b] == 0)
			continue;
		if (seen + sd->lat[kind][b] >= rank)
			return ((1ULL << b) + (1ULL << b) * (rank - seen) /
			    sd->lat[kind][b]);
		seen += sd->lat[kind][b];
	}
	return (1ULL << GDS_LAT_BUCKETS);
}

void
g_disk_sched_done(struct g_disk_sched *sd, struct bio *bp, int error)
{
	struct gds_flow *flow;
	struct bio *next;
	sbintime_t elapsed, now, target;
	int class;

	if (bp->bio_sched_t0 == 0)
		return;
	now = sbinuptime();
	elapsed = now - bp->bio_sched_t0;
	bp->bio_sched_t0 = 0;
	mtx_lock(&sd->lock);
	if (bp == sd->barrier) {
		KASSERT(sd->barrier_running, ("undispatched disk barrier"));
		sd->barrier_running = false;
		sd->barrier = NULL;
		while (sd->barrier == NULL &&
		    (next = TAILQ_FIRST(&sd->deferred)) != NULL) {
			TAILQ_REMOVE(&sd->deferred, next, bio_queue);
			gds_queue_bio(sd, next);
		}
		mtx_unlock(&sd->lock);
		gds_dispatch(sd);
		return;
	}
	class = bp->bio_ioclass;
	KASSERT(class < GDS_CLASSES, ("invalid scheduled I/O class"));
	KASSERT(sd->inflight[class] != 0, ("disk I/O class underflow"));
	sd->inflight[class]--;
	if (gds_weighted != 0) {
		for (flow = bp->bio_ioflow; flow != NULL; flow = flow->parent) {
			KASSERT(flow->pending != 0, ("disk I/O flow underflow"));
			flow->pending--;
		}
		bp->bio_ioflow = NULL;
	}
	if (error == 0 && (bp->bio_cmd == BIO_READ ||
	    bp->bio_cmd == BIO_WRITE)) {
		target = (bp->bio_cmd == BIO_READ ? gds_read_target_us :
		    gds_sync_target_us) * SBT_1US;
		if (bp->bio_cmd == BIO_READ)
			gds_lat_add(sd, GDS_LAT_READ, elapsed);
		else if (class != G_IO_BACKGROUND)
			gds_lat_add(sd, GDS_LAT_SYNC, elapsed);
		if (atomic_load_int(&gds_enabled) != 0) {
			if (class != G_IO_BACKGROUND && (bp->bio_cmd == BIO_READ ||
			    class == G_IO_INTERACTIVE) && elapsed > target)
				gds_cut(sd, now);
			else
				gds_ramp(sd, now);
		}
	}
	mtx_unlock(&sd->lock);
	gds_dispatch(sd);
}

void
g_disk_sched_enable(int on)
{

	atomic_store_int(&gds_enabled, on != 0);
}

int
g_disk_sched_enabled(void)
{

	return (atomic_load_int(&gds_enabled));
}

bool
g_disk_sched_weighted(void)
{

	return (gds_weighted != 0);
}

void
g_disk_sched_stats(struct sbuf *sb)
{
	struct g_disk_sched *sd;
	uint64_t ios[GDS_CLASSES], bytes[GDS_CLASSES], contended[GDS_CLASSES];
	uint64_t read_p99, sync_p99, violations, cuts;
	u_int inflight[GDS_CLASSES], queued[GDS_CLASSES];
	u_int lb, ln;
	int i;

	memset(ios, 0, sizeof(ios));
	memset(bytes, 0, sizeof(bytes));
	memset(contended, 0, sizeof(contended));
	memset(inflight, 0, sizeof(inflight));
	memset(queued, 0, sizeof(queued));
	read_p99 = sync_p99 = violations = cuts = 0;
	lb = ln = 0;
	mtx_lock(&gds_list_lock);
	LIST_FOREACH(sd, &gds_list, link) {
		mtx_lock(&sd->lock);
		for (i = 0; i < GDS_CLASSES; i++) {
			ios[i] += sd->ios[i];
			bytes[i] += sd->bytes[i];
			contended[i] += sd->weighted_contended[i];
			inflight[i] += sd->inflight[i];
			queued[i] += sd->queued[i];
		}
		violations += sd->violations;
		cuts += sd->cuts;
		read_p99 = MAX(read_p99, gds_lat_p99(sd, GDS_LAT_READ));
		sync_p99 = MAX(sync_p99, gds_lat_p99(sd, GDS_LAT_SYNC));
		lb = MAX(lb, sd->limit_background);
		ln = MAX(ln, sd->limit_normal);
		mtx_unlock(&sd->lock);
	}
	mtx_unlock(&gds_list_lock);
	for (i = 0; i < GDS_CLASSES; i++)
		sbuf_printf(sb, "%s_ios %ju\n%s_bytes %ju\n%s_inflight %u\n"
		    "%s_queued %u\n", gds_names[i], (uintmax_t)ios[i],
		    gds_names[i], (uintmax_t)bytes[i], gds_names[i],
		    inflight[i], gds_names[i], queued[i]);
	for (i = 0; i < GDS_CLASSES; i++)
		sbuf_printf(sb, "%s_weighted_contended %ju\n", gds_names[i],
		    (uintmax_t)contended[i]);
	sbuf_printf(sb, "background_limit %u\nnormal_limit %u\n", lb, ln);
	sbuf_printf(sb, "violations %ju\ncuts %ju\n", (uintmax_t)violations,
	    (uintmax_t)cuts);
	sbuf_printf(sb, "read_p99_us %ju\nsync_p99_us %ju\n",
	    (uintmax_t)read_p99, (uintmax_t)sync_p99);
}
