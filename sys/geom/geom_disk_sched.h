/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _GEOM_GEOM_DISK_SCHED_H_
#define	_GEOM_GEOM_DISK_SCHED_H_

#ifdef _KERNEL

#define	G_IO_INTERACTIVE	0
#define	G_IO_NORMAL		1
#define	G_IO_BACKGROUND		2
#define	G_IO_NOCLASS		255

struct bio;
struct g_disk_sched;
struct sbuf;

typedef void g_disk_sched_start_t(struct bio *);
typedef int g_io_class_t(struct bio *);

extern g_io_class_t *g_io_class_hook;

struct g_disk_sched *g_disk_sched_alloc(g_disk_sched_start_t *);
void	g_disk_sched_free(struct g_disk_sched *);
bool	g_disk_sched_enqueue(struct g_disk_sched *, struct bio *);
void	g_disk_sched_done(struct g_disk_sched *, struct bio *);
void	g_disk_sched_enable(int);
int	g_disk_sched_enabled(void);
void	g_disk_sched_stats(struct sbuf *);

#endif
#endif
