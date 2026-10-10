/* SPDX-License-Identifier: MPL-2.0 */

#ifdef SIX_LAYOUT_WITH_OPTIONS
#include "opt_six.h"
#endif

#include <sys/param.h>
#include <sys/capsicum.h>
#include <sys/proc.h>
#include <sys/procdesc.h>

#include <vm/vm.h>
#include <vm/pmap.h>
#include <vm/vm_map.h>
#include <vm/vm_object.h>

/* Shared layouts must not depend on inclusion of opt_six.h. */
const size_t six_kernel_layout[] = {
	sizeof(struct vm_map),
	sizeof(struct vmspace),
	__offsetof(struct vmspace, vm_pmap),
	__offsetof(struct vmspace, vm_refcnt),
	sizeof(struct fork_req),
	sizeof(struct vm_map_entry),
	sizeof(struct vm_object),
	sizeof(struct thread),
	sizeof(struct proc),
	sizeof(struct procdesc),
};
