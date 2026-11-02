/*-
 * SPDX-License-Identifier: MPL-2.0
 *
 * Three I/O classes per disk: interactive work goes first, normal and
 * background work are limited in flight and cut back when a read or a
 * synchronous write misses its latency target.  Background always keeps a
 * minimum share.
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/bio.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/mutex.h>
#include <sys/queue.h>
#include <sys/sbuf.h>
#include <sys/time.h>

#include <geom/geom.h>
#include <geom/geom_disk_sched.h>

#define	GDS_CLASSES		3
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

struct g_disk_sched {
	LIST_ENTRY(g_disk_sched) link;
	struct mtx	lock;
	g_disk_sched_start_t *start;
	TAILQ_HEAD(, bio) queue[GDS_CLASSES];
	u_int		queued[GDS_CLASSES];
	u_int		inflight[GDS_CLASSES];
	uint64_t	ios[GDS_CLASSES];
	uint64_t	bytes[GDS_CLASSES];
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
};

static struct mtx gds_list_lock;
MTX_SYSINIT(gds_list, &gds_list_lock, "disk sched list", MTX_DEF);
static LIST_HEAD(, g_disk_sched) gds_list = LIST_HEAD_INITIALIZER(gds_list);
static int gds_enabled;
static u_int gds_read_target_us = 5000;
static u_int gds_sync_target_us = 20000;
static u_int gds_background_min = 10;

g_io_class_t *g_io_class_hook;

struct g_disk_sched *
g_disk_sched_alloc(g_disk_sched_start_t *start)
{
	struct g_disk_sched *sd;
	int i;

	sd = malloc(sizeof(*sd), M_GDS, M_WAITOK | M_ZERO);
	mtx_init(&sd->lock, "disk sched", NULL, MTX_DEF);
	sd->start = start;
	sd->limit_normal = GDS_DEPTH;
	sd->limit_background = GDS_DEPTH;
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
	bool background;

	background = sd->queued[G_IO_BACKGROUND] > 0 &&
	    sd->inflight[G_IO_BACKGROUND] < sd->limit_background;
	if (background && sd->credit * gds_background_min >=
	    100 - gds_background_min)
		return (G_IO_BACKGROUND);
	if (sd->queued[G_IO_INTERACTIVE] > 0)
		return (G_IO_INTERACTIVE);
	if (sd->queued[G_IO_NORMAL] > 0 &&
	    sd->inflight[G_IO_NORMAL] < sd->limit_normal)
		return (G_IO_NORMAL);
	if (background && sd->inflight[G_IO_INTERACTIVE] == 0)
		return (G_IO_BACKGROUND);
	return (-1);
}

static void
gds_dispatch(struct g_disk_sched *sd)
{
	struct bio *bp;
	int class;

	mtx_lock(&sd->lock);
	while ((class = gds_pick(sd)) >= 0) {
		bp = TAILQ_FIRST(&sd->queue[class]);
		TAILQ_REMOVE(&sd->queue[class], bp, bio_queue);
		sd->queued[class]--;
		sd->inflight[class]++;
		sd->ios[class]++;
		sd->bytes[class] += bp->bio_length;
		sd->credit = class == G_IO_BACKGROUND ? 0 : sd->credit + 1;
		bp->bio_sched_t0 = sbinuptime();
		mtx_unlock(&sd->lock);
		sd->start(bp);
		mtx_lock(&sd->lock);
	}
	mtx_unlock(&sd->lock);
}

bool
g_disk_sched_enqueue(struct g_disk_sched *sd, struct bio *bp)
{
	int class;

	if (bp->bio_sched_t0 != 0 ||
	    (bp->bio_cmd != BIO_READ && bp->bio_cmd != BIO_WRITE))
		return (false);
	if (atomic_load_int(&gds_enabled) == 0) {
		bp->bio_sched_t0 = sbinuptime();
		bp->bio_ioclass = G_IO_NOCLASS;
		return (false);
	}
	class = bp->bio_ioclass < GDS_CLASSES ? bp->bio_ioclass : G_IO_NORMAL;
	bp->bio_ioclass = class;
	mtx_lock(&sd->lock);
	TAILQ_INSERT_TAIL(&sd->queue[class], bp, bio_queue);
	sd->queued[class]++;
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
	sd->limit_normal = MIN(GDS_DEPTH, sd->limit_normal +
	    MAX(1, sd->limit_normal / 4));
	sd->limit_background = MIN(GDS_DEPTH, sd->limit_background +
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
g_disk_sched_done(struct g_disk_sched *sd, struct bio *bp)
{
	sbintime_t now, target;
	int class;

	class = bp->bio_ioclass;
	if (class >= GDS_CLASSES)
		return;
	now = sbinuptime();
	target = (bp->bio_cmd == BIO_READ ? gds_read_target_us :
	    gds_sync_target_us) * SBT_1US;
	mtx_lock(&sd->lock);
	sd->inflight[class]--;
	if (bp->bio_cmd == BIO_READ)
		gds_lat_add(sd, GDS_LAT_READ, now - bp->bio_sched_t0);
	else if (class != G_IO_BACKGROUND)
		gds_lat_add(sd, GDS_LAT_SYNC, now - bp->bio_sched_t0);
	if (class != G_IO_BACKGROUND && (bp->bio_cmd == BIO_READ ||
	    class == G_IO_INTERACTIVE) && now - bp->bio_sched_t0 > target)
		gds_cut(sd, now);
	else
		gds_ramp(sd, now);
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

void
g_disk_sched_stats(struct sbuf *sb)
{
	struct g_disk_sched *sd;
	uint64_t ios[GDS_CLASSES], bytes[GDS_CLASSES];
	uint64_t read_p99, sync_p99, violations, cuts;
	u_int inflight[GDS_CLASSES], queued[GDS_CLASSES];
	u_int lb, ln;
	int i;

	memset(ios, 0, sizeof(ios));
	memset(bytes, 0, sizeof(bytes));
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
	sbuf_printf(sb, "background_limit %u\nnormal_limit %u\n", lb, ln);
	sbuf_printf(sb, "violations %ju\ncuts %ju\n", (uintmax_t)violations,
	    (uintmax_t)cuts);
	sbuf_printf(sb, "read_p99_us %ju\nsync_p99_us %ju\n",
	    (uintmax_t)read_p99, (uintmax_t)sync_p99);
}
