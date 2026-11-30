/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _GEOM_GEOM_DISK_SCHED_H_
#define	_GEOM_GEOM_DISK_SCHED_H_

#ifdef _KERNEL

#define	G_IO_INTERACTIVE	0
#define	G_IO_NORMAL		1
#define	G_IO_BACKGROUND		2

#define	G_IO_BE_LEVELS		8

struct bio;
struct buf;
struct g_consumer;
struct g_disk_sched;
struct g_io_group;

struct g_io_tag {
	struct g_io_group *group;
	uint16_t	weight;
	uint8_t		ioclass;
	uint8_t		priority;	/* Best-effort level plus one, or zero. */
};
struct sbuf;

typedef void g_disk_sched_start_t(struct bio *);
typedef int g_io_class_t(struct g_io_tag *, uint16_t, bool);

struct g_io_group *g_io_group_alloc(struct g_io_group *, uintptr_t);
struct g_io_group *g_io_group_hold(struct g_io_group *);
void	g_io_group_release(struct g_io_group *);
void	g_io_group_set_weight(struct g_io_group *, u_int);
extern g_io_class_t *g_io_class_hook;
/* A capture owns one reference to tag->group. */
void	g_io_capture(struct g_io_tag *, uint16_t, bool);
/* Transfer the captured group reference to the buffer. */
void	g_io_buf_tag(struct buf *, struct g_io_tag *);
void	g_io_buf_untag(struct buf *);
/* An explicit tag replaces inherited attribution on a cloned BIO. */
void	g_io_request_tagged(struct bio *, struct g_consumer *,
	    const struct g_io_tag *);

struct g_disk_sched *g_disk_sched_alloc(g_disk_sched_start_t *);
void	g_disk_sched_free(struct g_disk_sched *);
bool	g_disk_sched_enqueue(struct g_disk_sched *, struct bio *);
void	g_disk_sched_done(struct g_disk_sched *, struct bio *, int);
void	g_disk_sched_bio_done(struct bio *, int);
void	g_disk_sched_enable(int);
int	g_disk_sched_enabled(void);
bool	g_disk_sched_weighted(void);
void	g_disk_sched_stats(struct sbuf *);

#endif
#endif
