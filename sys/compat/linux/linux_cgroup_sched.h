/*-
 * SPDX-License-Identifier: BSD-2-Clause
 */

#ifndef _LINUX_CGROUP_SCHED_H_
#define	_LINUX_CGROUP_SCHED_H_

struct lcg;
struct runq;
struct thread;

extern int linux_cgroup_sched_enabled;

void	linux_cgroup_sched_runnable(struct thread *, bool);
struct thread *linux_cgroup_sched_choose(struct runq *, struct thread *,
    int, int, int);
bool	linux_cgroup_sched_start(const struct thread *, struct lcg **);
void	linux_cgroup_sched_charge(struct lcg *, uint64_t);

#endif
