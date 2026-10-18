/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#ifndef _SIX_SIX_HANDLE_H_
#define	_SIX_SIX_HANDLE_H_

struct image_params;
struct image_args;
struct file;
struct proc;
struct six_endpoint_policy;
struct six_handle;
struct six_portal_response_info;
struct six_portal_session;
struct six_portal_context;
struct six_portal_decision_desc;
struct six_domain;
struct sysentvec;
struct thread;
struct vnode;

struct six_domain *six_handle_domain_borrow(struct proc *, uint64_t *);
struct six_domain *six_handle_domain_borrow_locked(struct proc *, uint64_t *);
struct six_domain *six_handle_domain_borrow_epoch(struct proc *, uint64_t *,
	    uint64_t *);
struct six_domain *six_handle_domain_borrow_epoch_locked(struct proc *,
	    uint64_t *, uint64_t *);
int	six_network_handle_import(struct proc *, struct file *,
	    const struct six_endpoint_policy *, bool, struct six_handle *);
int	six_portal_complete(struct proc *, const struct six_handle *,
	    const struct six_portal_decision_desc *);
int	six_portal_request_bind(struct thread *, struct proc *,
	    const struct six_handle *, struct six_portal_session *,
	    struct six_portal_context *);
int	six_device_handle_import(struct proc *, struct file *,
	    const struct six_handle *, const uint8_t *, uint64_t,
	    struct six_handle *);

int	six_handle_bootstrap_args(struct thread *, struct image_args *);
int	six_handle_exec_activate(struct image_params *,
	    const struct sysentvec *, bool);
int	six_handle_exec_check(struct image_params *, const struct sysentvec *);
void	*six_handle_exec_cookie(const struct image_args *);
void	six_handle_exec_abort(void *, int);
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
void	six_handle_onreap(struct proc *);
int	six_handle_fork_check(struct thread *);
int	six_setid_allowed(struct thread *, struct image_params *);
int	six_developer_vnode_exec_check(struct thread *, struct vnode *);
void	six_set_syscall_retval(struct thread *, int);

#endif /* !_SIX_SIX_HANDLE_H_ */
