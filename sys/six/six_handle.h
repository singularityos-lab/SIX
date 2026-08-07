/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _SIX_SIX_HANDLE_H_
#define	_SIX_SIX_HANDLE_H_

struct image_params;
struct image_args;
struct proc;
struct six_domain;
struct sysentvec;
struct thread;

struct six_domain *six_handle_domain_borrow(struct proc *, uint64_t *);

int	six_handle_bootstrap_args(struct thread *, struct image_args *);
int	six_handle_exec_activate(struct image_params *,
	    const struct sysentvec *, bool);
int	six_handle_exec_check(struct image_params *, const struct sysentvec *);
int	six_handle_onexec(struct proc *, struct image_params *);
int	six_handle_onexec_pre(struct proc *, struct image_params *);
int	six_handle_compat_onexec_pre(struct proc *, struct image_params *);
int	six_handle_compat_onexec(struct proc *, struct image_params *);
void	six_handle_onexec_old(struct thread *);
void	six_handle_onexec_cred(struct proc *, struct image_params *);
void	six_handle_onexec_commit(struct proc *, struct image_params *);
void	six_handle_compat_onexec_cred(struct proc *, struct image_params *);
void	six_handle_compat_onexec_commit(struct proc *, struct image_params *);
void	six_handle_compat_onexit(struct proc *);
void	six_handle_onexit(struct proc *);
int	six_handle_fork_check(struct thread *);
int	six_setid_allowed(struct thread *, struct image_params *);
void	six_set_syscall_retval(struct thread *, int);

#endif /* !_SIX_SIX_HANDLE_H_ */
