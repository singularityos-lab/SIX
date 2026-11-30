/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * Copyright (c) 2006 Roman Divacky
 * All rights reserved.
 * Copyright (c) 2013 Dmitry Chagin <dchagin@FreeBSD.org>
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

#ifndef _LINUX_EMUL_H_
#define	_LINUX_EMUL_H_

struct image_params;

/*
 * modeled after similar structure in NetBSD
 * this will be extended as we need more functionality
 */
struct linux_emuldata {
	int    *child_set_tid;	/* in clone(): Child's TID to set on clone */
	int    *child_clear_tid;/* in clone(): Child's TID to clear on exit */

	int	flags;			/* thread emuldata flags */
	int	em_tid;			/* thread id */

	struct	linux_robust_list_head	*robust_futexes;
	u_int	em_ioprio;
};

struct linux_emuldata	*em_find(struct thread *);

void	linux_proc_init(struct thread *, struct thread *, bool);
void	linux_on_exit(struct proc *);
void	linux_schedtail(struct thread *);
int	linux_on_exec(struct proc *, struct image_params *);
void	linux_thread_dtor(struct thread *);
int	linux_common_execve(struct thread *, struct image_args *);

/* process emuldata flags */
#define	LINUX_XDEPR_REQUEUEOP	0x00000001	/* uses deprecated
						   futex REQUEUE op*/
#define	LINUX_XUNSUP_EPOLL	0x00000002	/* unsupported epoll events */
#define	LINUX_XUNSUP_FUTEXPIOP	0x00000004	/* uses unsupported pi futex */

struct linux_cgroup_cpu {
	uint64_t	user_usec;
	uint64_t	system_usec;
};

struct linux_pemuldata {
	uint32_t	flags;		/* process emuldata flags */
	struct sx	pem_sx;		/* lock for this struct */
	uint32_t	persona;	/* process execution domain */
	uint32_t	ptrace_flags;	/* used by ptrace(2) */
	uint32_t	oom_score_adj;	/* /proc/self/oom_score_adj */
	uint32_t	so_timestamp;	/* requested timeval */
	uint32_t	so_timestampns;	/* requested timespec */
	struct linux_seccomp_filter *pem_seccomp; /* installed filter chain */
	struct linux_ns *pem_ns;	/* namespace emulation state */
	void	*pem_pidroot;		/* root of the PID namespace, compared only */
	struct linux_landlock *pem_landlock; /* filesystem restrictions */
	struct lcg	*pem_cgroup;	/* cgroup, NULL for the root */
	struct linux_cgroup_cpu pem_cgroup_cpu;
	struct linux_cgroup_cpu pem_cgroup_cpu_base;
	u_int	pem_cgroup_runnable;
};

#define	LINUX_PEM_XLOCK(p)	sx_xlock(&(p)->pem_sx)
#define	LINUX_PEM_XUNLOCK(p)	sx_xunlock(&(p)->pem_sx)
#define	LINUX_PEM_SLOCK(p)	sx_slock(&(p)->pem_sx)
#define	LINUX_PEM_SUNLOCK(p)	sx_sunlock(&(p)->pem_sx)

struct linux_pemuldata	*pem_find(struct proc *);
int	linux_seccomp_check(struct thread *);
int	linux_landlock_check(struct thread *);
void	linux_seccomp_inherit(struct linux_pemuldata *, struct linux_pemuldata *);
void	linux_seccomp_release(struct linux_pemuldata *);
void	linux_cgroup_inherit(struct linux_pemuldata *, struct linux_pemuldata *);
void	linux_cgroup_publish(struct proc *, struct linux_pemuldata *);
void	linux_cgroup_release(struct proc *, struct linux_pemuldata *);
struct lcg;
int	linux_cgroup_fd_hold(struct thread *, int, struct lcg **);
void	linux_cgroup_fd_drop(struct lcg *);
bool	linux_cgroup_proc_under(struct proc *, struct lcg *);
uint64_t	linux_cgroup_id(struct lcg *);
int	linux_cgroup_class_store(char *);
void	linux_cgroup_enter(struct proc *, struct lcg *);
struct sbuf;
void	linux_cgroup_proc_path(struct proc *, struct sbuf *);
struct sbuf;
void	linux_ns_inherit(struct linux_pemuldata *, struct linux_pemuldata *);
void	linux_ns_release(struct linux_pemuldata *);
void	linux_ns_visibility_init(void);
void	linux_ns_visibility_fini(void);
int	linux_ns_unshare_proc(struct proc *, int);
int	linux_ns_open(struct thread *, const char *, int *);
bool	linux_ns_active(struct thread *);
int	linux_ns_mount(struct thread *, const char *, const char *, const char *,
	    const char *, uint32_t);
int	linux_ns_umount(struct thread *, const char *, int);
uint32_t linux_ns_id(struct proc *);
uint32_t linux_ns_uid(uint32_t);
uint32_t linux_ns_gid(uint32_t);
void	linux_ns_map_show(struct proc *, struct proc *, struct sbuf *, bool);
int	linux_ns_map_write(struct thread *, struct proc *, char *, bool);
void	linux_ns_syscall_enter(struct thread *);
int	linux_ns_syscall_exit(struct thread *, int);
int	linux_ns_sethostname(struct thread *, const char *, int);
void	linux_ns_hostname(struct thread *, char *, size_t);
void	linux_ns_mountinfo(struct thread *, struct sbuf *, u_int, const char *,
	    size_t, bool);

#endif	/* !_LINUX_EMUL_H_ */
