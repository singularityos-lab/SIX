/*-
 * SPDX-License-Identifier: BSD-2-Clause
 *
 * /dev/kvm for Linux processes, implemented on top of vmm(4).
 *
 * The Linux ioctl ABI is translated to the in-kernel vmm interfaces.  Guest
 * memory is the caller's own mapping: each memory slot adopts the VM objects
 * backing the host range and maps them in the guest vmspace, so the host and
 * the guest share pages.  The local APIC, I/O APIC, PIC, PIT and HPET are the
 * vmm device models; everything else exits to userspace.
 *
 * Known limits: read-only slots and irqfd resampling are not supported, dirty
 * logging reports every page as dirty, and device state cannot be saved or restored
 * (the KVM_GET and KVM_SET calls for the interrupt controllers accept a reset
 * but do not transfer live state).
 */

#include <sys/param.h>
#include <sys/systm.h>
#include <sys/capsicum.h>
#include <sys/conf.h>
#include <sys/eventfd.h>
#include <sys/fcntl.h>
#include <sys/file.h>
#include <sys/filedesc.h>
#include <sys/kernel.h>
#include <sys/lock.h>
#include <sys/malloc.h>
#include <sys/module.h>
#include <sys/mman.h>
#include <sys/mutex.h>
#include <sys/proc.h>
#include <sys/queue.h>
#include <sys/refcount.h>
#include <sys/rwlock.h>
#include <sys/signalvar.h>
#include <sys/stat.h>
#include <sys/sx.h>
#include <sys/syscallsubr.h>
#include <sys/taskqueue.h>
#include <sys/sysent.h>
#include <sys/vnode.h>

#include <vm/vm.h>
#include <vm/vm_param.h>
#include <vm/pmap.h>
#include <vm/vm_extern.h>
#include <vm/vm_kern.h>
#include <vm/vm_map.h>
#include <vm/vm_object.h>
#include <vm/vm_page.h>
#include <vm/vm_pager.h>

#include <machine/clock.h>
#include <machine/cpufunc.h>
#include <machine/md_var.h>
#include <machine/specialreg.h>
#include <machine/vmm.h>
#include <machine/vmm_instruction_emul.h>

#include <dev/vmm/vmm_mem.h>
#include <dev/vmm/vmm_vm.h>

#include "vlapic.h"
#include "vlapic_priv.h"
#include "vioapic.h"
#include "vatpic.h"
#include "vmm_lapic.h"

#include <amd64/linux/linux.h>
#include <amd64/linux/linux_proto.h>
#include <compat/linux/linux_ioctl.h>

#define	KVM_API_VERSION		12
#define	KVM_MAX_SLOTS		64
#define	KVM_MAX_GSI	1024
#define	KVM_RUN_REINIT	(-1000)
#define	KVM_MAX_VCPUS		64
#define	KVM_RUN_PAGES		3
#define	KVM_IO_PAGE		1
#define	KVM_SLOT_SEGS		4

#define	IOC_NR(c)		((c) & 0xff)
#define	IOC_LEN(c)		(((c) >> 16) & 0x3fff)
#define	IOC_OUT(c)		(((c) & 0x80000000u) != 0)

#define	KVM_EXIT_UNKNOWN	0
#define	KVM_EXIT_IO		2
#define	KVM_EXIT_HLT		5
#define	KVM_EXIT_MMIO		6
#define	KVM_EXIT_SHUTDOWN	8
#define	KVM_EXIT_FAIL_ENTRY	9
#define	KVM_EXIT_INTR		10
#define	KVM_EXIT_INTERNAL_ERROR	17

#define	KVM_MP_RUNNABLE		0
#define	KVM_MP_UNINITIALIZED	1

#define	KVM_MEM_LOG_DIRTY	1
#define	KVM_MEM_READONLY	2

#define	KVM_IOEV_DATAMATCH	1
#define	KVM_IOEV_PIO		2
#define	KVM_IOEV_DEASSIGN	4

#define	KVM_ROUTE_IRQCHIP	1
#define	KVM_ROUTE_MSI		2

struct kvm_u_run {
	uint8_t		request_interrupt_window;
	uint8_t		immediate_exit;
	uint8_t		padding1[6];
	uint32_t	exit_reason;
	uint8_t		ready_for_interrupt_injection;
	uint8_t		if_flag;
	uint16_t	flags;
	uint64_t	cr8;
	uint64_t	apic_base;
	union {
		struct {
			uint8_t		direction;
			uint8_t		size;
			uint16_t	port;
			uint32_t	count;
			uint64_t	data_offset;
		} io;
		struct {
			uint64_t	phys_addr;
			uint8_t		data[8];
			uint32_t	len;
			uint8_t		is_write;
		} mmio;
		struct {
			uint64_t	hardware_entry_failure_reason;
			uint32_t	cpu;
		} fail_entry;
		struct {
			uint32_t	suberror;
			uint32_t	ndata;
			uint64_t	data[16];
		} internal;
		char		padding[256];
	} u;
};
CTASSERT(__offsetof(struct kvm_u_run, u) == 32);

struct kvm_u_regs {
	uint64_t	rax, rbx, rcx, rdx, rsi, rdi, rsp, rbp;
	uint64_t	r8, r9, r10, r11, r12, r13, r14, r15;
	uint64_t	rip, rflags;
};

struct kvm_u_segment {
	uint64_t	base;
	uint32_t	limit;
	uint16_t	selector;
	uint8_t		type, present, dpl, db, s, l, g, avl, unusable;
	uint8_t		padding;
};
CTASSERT(sizeof(struct kvm_u_segment) == 24);

struct kvm_u_dtable {
	uint64_t	base;
	uint16_t	limit;
	uint16_t	padding[3];
};

struct kvm_u_sregs {
	struct kvm_u_segment	cs, ds, es, fs, gs, ss, tr, ldt;
	struct kvm_u_dtable	gdt, idt;
	uint64_t		cr0, cr2, cr3, cr4, cr8, efer, apic_base;
	uint64_t		interrupt_bitmap[4];
};
CTASSERT(sizeof(struct kvm_u_sregs) == 312);

struct kvm_u_memregion {
	uint32_t	slot;
	uint32_t	flags;
	uint64_t	guest_phys_addr;
	uint64_t	memory_size;
	uint64_t	userspace_addr;
};

struct kvm_u_dirty_log {
	uint32_t	slot;
	uint32_t	padding;
	uint64_t	bitmap;
};

struct kvm_u_irq {
	uint32_t	irq;
	int32_t		level;
};

struct kvm_u_msi {
	uint32_t	address_lo;
	uint32_t	address_hi;
	uint32_t	data;
	uint32_t	flags;
	uint32_t	devid;
	uint8_t		pad[12];
};

struct kvm_u_route {
	uint32_t	gsi;
	uint32_t	type;
	uint32_t	flags;
	uint32_t	pad;
	union {
		struct {
			uint32_t	irqchip;
			uint32_t	pin;
		} irqchip;
		struct {
			uint32_t	address_lo;
			uint32_t	address_hi;
			uint32_t	data;
		} msi;
		uint32_t	pad[8];
	} u;
};
CTASSERT(sizeof(struct kvm_u_route) == 48);

struct kvm_u_ioeventfd {
	uint64_t	datamatch;
	uint64_t	addr;
	uint32_t	len;
	int32_t		fd;
	uint32_t	flags;
	uint8_t		pad[36];
};

struct kvm_u_msr_entry {
	uint32_t	index;
	uint32_t	reserved;
	uint64_t	data;
};

struct kvm_u_cpuid_entry {
	uint32_t	function;
	uint32_t	index;
	uint32_t	flags;
	uint32_t	eax, ebx, ecx, edx;
	uint32_t	padding[3];
};
CTASSERT(sizeof(struct kvm_u_cpuid_entry) == 40);

struct kvm_slot {
	bool		used;
	uint32_t	flags;
	uint64_t	gpa;
	uint64_t	size;
	uint64_t	hva;
	int		nsegs;
	int		seg[KVM_SLOT_SEGS];
	uint64_t	seg_gpa[KVM_SLOT_SEGS];
	uint64_t	seg_len[KVM_SLOT_SEGS];
};

struct kvm_ioev {
	TAILQ_ENTRY(kvm_ioev) link;
	uint64_t	addr;
	uint64_t	datamatch;
	uint32_t	len;
	uint32_t	flags;
	struct eventfd	*efd;
};

struct kvm_irqfd {
	TAILQ_ENTRY(kvm_irqfd) link;
	struct kvm_vm	*kvm;
	uint32_t	gsi;
	struct eventfd	*efd;
	struct task	task;
};

struct kvm_u_irqfd {
	uint32_t	fd;
	uint32_t	gsi;
	uint32_t	flags;
	uint32_t	resamplefd;
	uint8_t		pad[16];
};

enum kvm_pending {
	KVM_PEND_NONE,
	KVM_PEND_IN,
	KVM_PEND_INS,
	KVM_PEND_MMIO_READ,
};

struct kvm_vm;

struct kvm_vcpu {
	struct kvm_vm	*kvm;
	struct vcpu	*vcpu;
	int		id;
	bool		started;
	struct mtx	lock;
	struct kvm_u_run *run;
	vm_object_t	run_obj;
	vm_offset_t	run_kva;
	vm_page_t	run_pages[KVM_RUN_PAGES];
	bool		sigset_valid;
	sigset_t	sigset;
	enum kvm_pending pending;
	uint32_t	in_eax;
	struct vm_inout_str ins;
	uint32_t	ins_count;
	uint64_t	mm_gpa;
	struct vie	mm_vie;
	struct vm_guest_paging mm_paging;
	bool		mm_have_read;
	uint64_t	mm_rdata;
	bool		mm_want_read;
	bool		mm_wrote;
	uint64_t	mm_addr;
	uint64_t	mm_data;
	int		mm_size;
};

struct kvm_vm {
	struct vm	*vm;
	volatile u_int	refs;
	struct sx	lock;
	struct mtx	ev_lock;
	bool		irqchip;
	struct kvm_slot	slots[KVM_MAX_SLOTS];
	bool		seg_used[VM_MAX_MEMSEGS];
	struct kvm_u_route *routes;
	uint32_t	nroutes;
	volatile uint8_t irq_level[KVM_MAX_GSI];
	TAILQ_HEAD(, kvm_ioev) ioevs;
	TAILQ_HEAD(, kvm_irqfd) irqfds;
	struct kvm_vcpu	*vcpus[KVM_MAX_VCPUS];
};

static MALLOC_DEFINE(M_KVM, "linuxkvm", "Linux KVM ABI");

static struct cdev *kvm_dev;
static volatile u_int kvm_seq;

static fo_close_t kvm_vm_close;
static fo_close_t kvm_vcpu_close;
static fo_stat_t kvm_stat;
static fo_mmap_t kvm_vcpu_mmap;

static const struct fileops kvm_vm_ops = {
	.fo_read = invfo_rdwr,
	.fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = invfo_ioctl,
	.fo_poll = invfo_poll,
	.fo_kqfilter = invfo_kqfilter,
	.fo_stat = kvm_stat,
	.fo_close = kvm_vm_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_flags = DFLAG_PASSABLE,
};

static const struct fileops kvm_vcpu_ops = {
	.fo_read = invfo_rdwr,
	.fo_write = invfo_rdwr,
	.fo_truncate = invfo_truncate,
	.fo_ioctl = invfo_ioctl,
	.fo_poll = invfo_poll,
	.fo_kqfilter = invfo_kqfilter,
	.fo_stat = kvm_stat,
	.fo_close = kvm_vcpu_close,
	.fo_chmod = invfo_chmod,
	.fo_chown = invfo_chown,
	.fo_sendfile = invfo_sendfile,
	.fo_mmap = kvm_vcpu_mmap,
	.fo_flags = DFLAG_PASSABLE,
};

static int
kvm_stat(struct file *fp, struct stat *sb, struct ucred *cred)
{

	bzero(sb, sizeof(*sb));
	sb->st_mode = S_IFCHR | 0600;
	return (0);
}

static void
kvm_freeze_all(struct kvm_vm *kvm)
{

	vm_lock_vcpus(kvm->vm);
	(void)vcpu_set_state_all(kvm->vm, VCPU_FROZEN);
}

static void
kvm_thaw_all(struct kvm_vm *kvm)
{
	struct vcpu *vcpu;
	int i;

	for (i = 0; i < vm_get_maxcpus(kvm->vm); i++) {
		vcpu = vm_vcpu(kvm->vm, i);
		if (vcpu != NULL)
			(void)vcpu_set_state(vcpu, VCPU_IDLE, false);
	}
	vm_unlock_vcpus(kvm->vm);
}

static void
kvm_vcpu_free(struct kvm_vcpu *kv)
{
	int i;

	pmap_qremove(kv->run_kva, KVM_RUN_PAGES);
	kva_free(kv->run_kva, ptoa(KVM_RUN_PAGES));
	VM_OBJECT_WLOCK(kv->run_obj);
	for (i = 0; i < KVM_RUN_PAGES; i++) {
		vm_page_unwire_noq(kv->run_pages[i]);
	}
	VM_OBJECT_WUNLOCK(kv->run_obj);
	vm_object_deallocate(kv->run_obj);
	mtx_destroy(&kv->lock);
	free(kv, M_KVM);
}

static void
kvm_irqfd_free(struct kvm_irqfd *fd)
{

	eventfd_set_notify(fd->efd, NULL, NULL);
	taskqueue_drain(taskqueue_thread, &fd->task);
	eventfd_put(fd->efd);
	free(fd, M_KVM);
}

static void
kvm_vm_unref(struct kvm_vm *kvm)
{
	struct kvm_irqfd *fd;
	struct kvm_ioev *ev;
	int i;

	if (!refcount_release(&kvm->refs))
		return;
	while ((fd = TAILQ_FIRST(&kvm->irqfds)) != NULL) {
		TAILQ_REMOVE(&kvm->irqfds, fd, link);
		kvm_irqfd_free(fd);
	}
	vm_disable_vcpu_creation(kvm->vm);
	vm_lock_vcpus(kvm->vm);
	(void)vcpu_set_state_all(kvm->vm, VCPU_FROZEN);
	vm_unlock_vcpus(kvm->vm);
	vm_destroy(kvm->vm);
	for (i = 0; i < KVM_MAX_VCPUS; i++) {
		if (kvm->vcpus[i] != NULL)
			kvm_vcpu_free(kvm->vcpus[i]);
	}
	while ((ev = TAILQ_FIRST(&kvm->ioevs)) != NULL) {
		TAILQ_REMOVE(&kvm->ioevs, ev, link);
		eventfd_put(ev->efd);
		free(ev, M_KVM);
	}
	free(kvm->routes, M_KVM);
	mtx_destroy(&kvm->ev_lock);
	sx_destroy(&kvm->lock);
	free(kvm, M_KVM);
}

static int
kvm_vm_close(struct file *fp, struct thread *td)
{

	kvm_vm_unref(fp->f_data);
	return (0);
}

static int
kvm_vcpu_close(struct file *fp, struct thread *td)
{
	struct kvm_vcpu *kv;

	kv = fp->f_data;
	kvm_vm_unref(kv->kvm);
	return (0);
}

static int
kvm_vcpu_mmap(struct file *fp, vm_map_t map, vm_offset_t *addr, vm_size_t size,
    vm_prot_t prot, vm_prot_t cap_maxprot, int flags, vm_ooffset_t foff,
    struct thread *td)
{
	struct kvm_vcpu *kv;
	int error;

	kv = fp->f_data;
	if (foff < 0 || size == 0 || foff + size > ptoa(KVM_RUN_PAGES))
		return (EINVAL);
	if ((flags & MAP_SHARED) == 0)
		return (EINVAL);
	vm_object_reference(kv->run_obj);
	error = vm_mmap_object(map, addr, size, prot, cap_maxprot, flags,
	    kv->run_obj, foff, FALSE, td);
	if (error != 0)
		vm_object_deallocate(kv->run_obj);
	return (error);
}

static int
kvm_install(struct thread *td, const struct fileops *ops, void *data)
{
	struct file *fp;
	int error, fd;

	error = falloc(td, &fp, &fd, O_CLOEXEC);
	if (error != 0)
		return (error);
	finit(fp, FREAD | FWRITE, DTYPE_NONE, data, ops);
	fdrop(fp, td);
	td->td_retval[0] = fd;
	return (0);
}

static int
kvm_create_vm(struct thread *td)
{
	struct kvm_vm *kvm;
	struct vm *vm;
	char name[VM_MAX_NAMELEN + 1];
	int error;

	snprintf(name, sizeof(name), "kvm%u",
	    atomic_fetchadd_int(&kvm_seq, 1));
	error = vm_create(name, &vm);
	if (error != 0)
		return (error);
	kvm = malloc(sizeof(*kvm), M_KVM, M_WAITOK | M_ZERO);
	kvm->vm = vm;
	refcount_init(&kvm->refs, 1);
	sx_init(&kvm->lock, "kvmvm");
	mtx_init(&kvm->ev_lock, "kvmev", NULL, MTX_DEF);
	TAILQ_INIT(&kvm->ioevs);
	TAILQ_INIT(&kvm->irqfds);
	vm_set_kvm_flags(vm, VM_KVM_USER_RTC | VM_KVM_USER_HLT);
	error = kvm_install(td, &kvm_vm_ops, kvm);
	if (error != 0)
		kvm_vm_unref(kvm);
	return (error);
}

static void
kvm_seg_set(struct vcpu *vcpu, int reg, uint16_t sel, uint64_t base,
    uint32_t limit, uint32_t access)
{
	struct seg_desc d;

	d.base = base;
	d.limit = limit;
	d.access = access;
	(void)vm_set_seg_desc(vcpu, reg, &d);
	(void)vm_set_register(vcpu, reg, sel);
}

static void
kvm_vcpu_reset_state(struct vcpu *vcpu)
{
	struct seg_desc d;
	static const int data_segs[] = {
		VM_REG_GUEST_DS, VM_REG_GUEST_ES, VM_REG_GUEST_FS,
		VM_REG_GUEST_GS, VM_REG_GUEST_SS,
	};
	u_int i;

	(void)vm_set_register(vcpu, VM_REG_GUEST_RFLAGS, 2);
	(void)vm_set_register(vcpu, VM_REG_GUEST_RIP, 0xfff0);
	(void)vm_set_register(vcpu, VM_REG_GUEST_CR0, 0x60000010);
	(void)vm_set_register(vcpu, VM_REG_GUEST_CR3, 0);
	(void)vm_set_register(vcpu, VM_REG_GUEST_CR4, 0);
	(void)vm_set_register(vcpu, VM_REG_GUEST_EFER, 0);
	(void)vm_set_register(vcpu, VM_REG_GUEST_RDX, 0x600);
	kvm_seg_set(vcpu, VM_REG_GUEST_CS, 0xf000, 0xffff0000, 0xffff, 0x9b);
	for (i = 0; i < nitems(data_segs); i++)
		kvm_seg_set(vcpu, data_segs[i], 0, 0, 0xffff, 0x93);
	kvm_seg_set(vcpu, VM_REG_GUEST_TR, 0, 0, 0xffff, 0x8b);
	kvm_seg_set(vcpu, VM_REG_GUEST_LDTR, 0, 0, 0xffff, 0x82);
	d.base = 0;
	d.limit = 0xffff;
	d.access = 0;
	(void)vm_set_seg_desc(vcpu, VM_REG_GUEST_GDTR, &d);
	(void)vm_set_seg_desc(vcpu, VM_REG_GUEST_IDTR, &d);
}

static int
kvm_vcpu_setup(struct kvm_vcpu *kv)
{
	struct vcpu *vcpu;
	int error;

	vcpu = kv->vcpu;
	error = vm_set_capability(vcpu, VM_CAP_UNRESTRICTED_GUEST, 1);
	if (error != 0)
		return (error);
	error = vm_set_capability(vcpu, VM_CAP_HALT_EXIT, 1);
	if (error != 0)
		return (error);
	error = vm_set_capability(vcpu, VM_CAP_IPI_EXIT, 1);
	if (error != 0)
		return (error);
	(void)vm_set_capability(vcpu, VM_CAP_ENABLE_INVPCID, 1);
	(void)vm_set_capability(vcpu, VM_CAP_RDPID, 1);
	(void)vm_set_capability(vcpu, VM_CAP_RDTSCP, 1);
	kvm_vcpu_reset_state(vcpu);
	return (0);
}

static int
kvm_create_vcpu(struct thread *td, struct kvm_vm *kvm, int id)
{
	struct kvm_vcpu *kv;
	struct vcpu *vcpu;
	vm_page_t m;
	int error, i;

	if (id < 0 || id >= vm_get_maxcpus(kvm->vm))
		return (EINVAL);
	sx_xlock(&kvm->lock);
	if (kvm->vcpus[id] != NULL) {
		sx_xunlock(&kvm->lock);
		return (EEXIST);
	}
	vcpu = vm_alloc_vcpu(kvm->vm, id);
	if (vcpu == NULL) {
		sx_xunlock(&kvm->lock);
		return (ENOMEM);
	}
	kv = malloc(sizeof(*kv), M_KVM, M_WAITOK | M_ZERO);
	kv->kvm = kvm;
	kv->vcpu = vcpu;
	kv->id = id;
	mtx_init(&kv->lock, "kvmvcpu", NULL, MTX_DEF);
	kv->run_obj = vm_pager_allocate(OBJT_PHYS, NULL, ptoa(KVM_RUN_PAGES),
	    VM_PROT_ALL, 0, td->td_ucred);
	kv->run_kva = kva_alloc(ptoa(KVM_RUN_PAGES));
	VM_OBJECT_WLOCK(kv->run_obj);
	for (i = 0; i < KVM_RUN_PAGES; i++) {
		m = vm_page_grab(kv->run_obj, i,
		    VM_ALLOC_NORMAL | VM_ALLOC_WIRED | VM_ALLOC_ZERO);
		vm_page_valid(m);
		vm_page_xunbusy(m);
		kv->run_pages[i] = m;
	}
	VM_OBJECT_WUNLOCK(kv->run_obj);
	pmap_qenter(kv->run_kva, kv->run_pages, KVM_RUN_PAGES);
	kv->run = (struct kvm_u_run *)kv->run_kva;

	error = vcpu_set_state(vcpu, VCPU_FROZEN, true);
	if (error == 0) {
		error = kvm_vcpu_setup(kv);
		if (error == 0 && id == 0) {
			kv->started = true;
			(void)vm_activate_cpu(vcpu);
		}
		(void)vcpu_set_state(vcpu, VCPU_IDLE, false);
	}
	if (error == 0) {
		kvm->vcpus[id] = kv;
		refcount_acquire(&kvm->refs);
		error = kvm_install(td, &kvm_vcpu_ops, kv);
		if (error != 0) {
			kvm->vcpus[id] = NULL;
			refcount_release(&kvm->refs);
		}
	}
	sx_xunlock(&kvm->lock);
	if (error != 0)
		kvm_vcpu_free(kv);
	return (error);
}

static void
kvm_slot_unmap(struct kvm_vm *kvm, struct kvm_slot *s)
{
	int i;

	for (i = 0; i < s->nsegs; i++) {
		(void)vm_munmap_memseg(kvm->vm, s->seg_gpa[i], s->seg_len[i]);
		vm_free_memseg(kvm->vm, s->seg[i]);
		kvm->seg_used[s->seg[i]] = false;
	}
	s->nsegs = 0;
	s->used = false;
}

static int
kvm_seg_alloc(struct kvm_vm *kvm)
{
	int i;

	for (i = 0; i < VM_MAX_MEMSEGS; i++) {
		if (!kvm->seg_used[i]) {
			kvm->seg_used[i] = true;
			return (i);
		}
	}
	return (-1);
}

static int
kvm_slot_map(struct thread *td, struct kvm_vm *kvm, struct kvm_slot *s)
{
	vm_map_t map, lmap;
	vm_map_entry_t entry;
	vm_object_t obj;
	vm_pindex_t pindex;
	vm_prot_t prot, fault;
	boolean_t wired;
	vm_ooffset_t objoff;
	uint64_t len, off, end;
	int error, id, mapprot;

	map = &td->td_proc->p_vmspace->vm_map;
	s->nsegs = 0;
	for (off = 0; off < s->size; off += len) {
		if (s->nsegs == KVM_SLOT_SEGS) {
			error = ENOSPC;
			goto fail;
		}
		lmap = map;
		fault = VM_PROT_READ | VM_PROT_WRITE;
		mapprot = VM_PROT_ALL;
		if (vm_map_lookup(&lmap, s->hva + off, fault, &entry, &obj,
		    &pindex, &prot, &wired) != KERN_SUCCESS) {
			lmap = map;
			fault = VM_PROT_READ;
			mapprot = VM_PROT_READ | VM_PROT_EXECUTE;
			if (vm_map_lookup(&lmap, s->hva + off, fault, &entry,
			    &obj, &pindex, &prot, &wired) != KERN_SUCCESS) {
				error = EFAULT;
				goto fail;
			}
		}
		end = MIN(entry->end, s->hva + s->size);
		len = end - (s->hva + off);
		objoff = ptoa(pindex);
		vm_object_reference(obj);
		VM_OBJECT_WLOCK(obj);
		vm_object_clear_flag(obj, OBJ_ONEMAPPING);
		VM_OBJECT_WUNLOCK(obj);
		vm_map_lookup_done(lmap, entry);
		(void)vm_map_inherit(map, s->hva + off, end, VM_INHERIT_SHARE);

		id = kvm_seg_alloc(kvm);
		if (id < 0) {
			vm_object_deallocate(obj);
			error = ENOSPC;
			goto fail;
		}
		error = vm_adopt_memseg(kvm->vm, id, objoff + len, obj);
		if (error != 0) {
			kvm->seg_used[id] = false;
			vm_object_deallocate(obj);
			goto fail;
		}
		error = vm_mmap_memseg(kvm->vm, s->gpa + off, id, objoff, len,
		    mapprot, 0);
		if (error != 0) {
			vm_free_memseg(kvm->vm, id);
			kvm->seg_used[id] = false;
			goto fail;
		}
		s->seg[s->nsegs] = id;
		s->seg_gpa[s->nsegs] = s->gpa + off;
		s->seg_len[s->nsegs] = len;
		s->nsegs++;
	}
	s->used = true;
	return (0);
fail:
	s->used = false;
	kvm_slot_unmap(kvm, s);
	return (error);
}

static int
kvm_set_memory(struct thread *td, struct kvm_vm *kvm,
    const struct kvm_u_memregion *r)
{
	struct kvm_slot *s;
	uint32_t id;
	int error;

	id = r->slot & 0xffff;
	if (id >= KVM_MAX_SLOTS || (r->slot >> 16) != 0)
		return (EINVAL);
	if ((r->flags & ~KVM_MEM_LOG_DIRTY) != 0)
		return (EINVAL);
	if (((r->guest_phys_addr | r->memory_size | r->userspace_addr) &
	    PAGE_MASK) != 0)
		return (EINVAL);

	error = 0;
	sx_xlock(&kvm->lock);
	s = &kvm->slots[id];
	if (s->used && r->memory_size == s->size &&
	    r->guest_phys_addr == s->gpa && r->userspace_addr == s->hva) {
		s->flags = r->flags;
		sx_xunlock(&kvm->lock);
		return (0);
	}
	vm_xlock_memsegs(kvm->vm);
	kvm_freeze_all(kvm);
	if (s->used)
		kvm_slot_unmap(kvm, s);
	if (r->memory_size != 0) {
		s->flags = r->flags;
		s->gpa = r->guest_phys_addr;
		s->size = r->memory_size;
		s->hva = r->userspace_addr;
		error = kvm_slot_map(td, kvm, s);
	}
	kvm_thaw_all(kvm);
	vm_unlock_memsegs(kvm->vm);
	sx_xunlock(&kvm->lock);
	return (error);
}

static int
kvm_dirty_log(struct kvm_vm *kvm, const struct kvm_u_dirty_log *dl)
{
	struct kvm_slot *s;
	uint64_t bytes, chunk, uaddr;
	char *buf;
	int error;

	if (dl->slot >= KVM_MAX_SLOTS)
		return (EINVAL);
	s = &kvm->slots[dl->slot];
	sx_slock(&kvm->lock);
	if (!s->used || (s->flags & KVM_MEM_LOG_DIRTY) == 0) {
		sx_sunlock(&kvm->lock);
		return (ENOENT);
	}
	bytes = roundup2(atop(s->size), 64) / 8;
	sx_sunlock(&kvm->lock);
	buf = malloc(PAGE_SIZE, M_KVM, M_WAITOK);
	memset(buf, 0xff, PAGE_SIZE);
	uaddr = dl->bitmap;
	error = 0;
	while (bytes > 0 && error == 0) {
		chunk = MIN(bytes, PAGE_SIZE);
		error = copyout(buf, (void *)uaddr, chunk);
		uaddr += chunk;
		bytes -= chunk;
	}
	free(buf, M_KVM);
	return (error);
}

static void
kvm_gsi_identity(struct vm *vm, uint32_t gsi, int level)
{

	if (gsi < 16) {
		if (level)
			(void)vatpic_assert_irq(vm, gsi);
		else
			(void)vatpic_deassert_irq(vm, gsi);
	}
	if (level)
		(void)vioapic_assert_irq(vm, gsi);
	else
		(void)vioapic_deassert_irq(vm, gsi);
}

static void
kvm_irq_line(struct kvm_vm *kvm, uint32_t gsi, int level)
{
	struct kvm_u_route *r;
	uint32_t i, pin;
	bool found;

	if (gsi >= KVM_MAX_GSI)
		return;
	/* The ABI sets a level; the vmm models count assertions. */
	level = level != 0;
	if (atomic_cmpset_8(&kvm->irq_level[gsi], !level, level) == 0)
		return;
	sx_slock(&kvm->lock);
	found = false;
	for (i = 0; i < kvm->nroutes; i++) {
		r = &kvm->routes[i];
		if (r->gsi != gsi)
			continue;
		found = true;
		if (r->type == KVM_ROUTE_MSI) {
			if (level)
				(void)lapic_intr_msi(kvm->vm,
				    (uint64_t)r->u.msi.address_hi << 32 |
				    r->u.msi.address_lo, r->u.msi.data);
			continue;
		}
		if (r->type != KVM_ROUTE_IRQCHIP)
			continue;
		pin = r->u.irqchip.pin;
		switch (r->u.irqchip.irqchip) {
		case 0:
		case 1:
			pin += r->u.irqchip.irqchip * 8;
			if (level)
				(void)vatpic_assert_irq(kvm->vm, pin);
			else
				(void)vatpic_deassert_irq(kvm->vm, pin);
			break;
		case 2:
			if (level)
				(void)vioapic_assert_irq(kvm->vm, pin);
			else
				(void)vioapic_deassert_irq(kvm->vm, pin);
			break;
		}
	}
	if (!found)
		kvm_gsi_identity(kvm->vm, gsi, level);
	sx_sunlock(&kvm->lock);
}

static int
kvm_set_routing(struct kvm_vm *kvm, void *uaddr)
{
	struct kvm_u_route *routes, *old;
	uint32_t hdr[2];
	int error;

	error = copyin(uaddr, hdr, sizeof(hdr));
	if (error != 0)
		return (error);
	if (hdr[0] > 4096)
		return (EINVAL);
	routes = NULL;
	if (hdr[0] != 0) {
		routes = malloc(hdr[0] * sizeof(*routes), M_KVM, M_WAITOK);
		error = copyin((char *)uaddr + sizeof(hdr), routes,
		    hdr[0] * sizeof(*routes));
		if (error != 0) {
			free(routes, M_KVM);
			return (error);
		}
	}
	sx_xlock(&kvm->lock);
	old = kvm->routes;
	kvm->routes = routes;
	kvm->nroutes = hdr[0];
	sx_xunlock(&kvm->lock);
	free(old, M_KVM);
	return (0);
}

static int
kvm_ioeventfd(struct thread *td, struct kvm_vm *kvm,
    const struct kvm_u_ioeventfd *u)
{
	struct kvm_ioev *ev, *n;
	struct eventfd *efd;
	struct file *fp;
	cap_rights_t rights;
	int error;

	if ((u->flags & ~(KVM_IOEV_DATAMATCH | KVM_IOEV_PIO |
	    KVM_IOEV_DEASSIGN)) != 0)
		return (EINVAL);
	error = fget(td, u->fd, cap_rights_init_one(&rights, CAP_WRITE), &fp);
	if (error != 0)
		return (error);
	efd = eventfd_get(fp);
	fdrop(fp, td);
	if (efd == NULL)
		return (EINVAL);
	if ((u->flags & KVM_IOEV_DEASSIGN) != 0) {
		mtx_lock(&kvm->ev_lock);
		TAILQ_FOREACH_SAFE(ev, &kvm->ioevs, link, n) {
			if (ev->efd == efd && ev->addr == u->addr &&
			    ev->len == u->len) {
				TAILQ_REMOVE(&kvm->ioevs, ev, link);
				mtx_unlock(&kvm->ev_lock);
				eventfd_put(ev->efd);
				eventfd_put(efd);
				free(ev, M_KVM);
				return (0);
			}
		}
		mtx_unlock(&kvm->ev_lock);
		eventfd_put(efd);
		return (ENOENT);
	}
	ev = malloc(sizeof(*ev), M_KVM, M_WAITOK);
	ev->addr = u->addr;
	ev->len = u->len;
	ev->datamatch = u->datamatch;
	ev->flags = u->flags;
	ev->efd = efd;
	mtx_lock(&kvm->ev_lock);
	TAILQ_INSERT_TAIL(&kvm->ioevs, ev, link);
	mtx_unlock(&kvm->ev_lock);
	return (0);
}

static void
kvm_irqfd_task(void *arg, int pending)
{
	struct kvm_irqfd *fd;

	fd = arg;
	if (eventfd_consume(fd->efd) == 0)
		return;
	kvm_irq_line(fd->kvm, fd->gsi, 1);
	kvm_irq_line(fd->kvm, fd->gsi, 0);
}

static void
kvm_irqfd_notify(void *arg)
{
	struct kvm_irqfd *fd;

	fd = arg;
	taskqueue_enqueue(taskqueue_thread, &fd->task);
}

static int
kvm_irqfd(struct thread *td, struct kvm_vm *kvm, const struct kvm_u_irqfd *u)
{
	struct kvm_irqfd *fd, *n;
	struct eventfd *efd;
	struct file *fp;
	cap_rights_t rights;
	int error;

	if ((u->flags & ~1u) != 0)
		return (EINVAL);
	error = fget(td, u->fd, cap_rights_init_one(&rights, CAP_READ), &fp);
	if (error != 0)
		return (error);
	efd = eventfd_get(fp);
	fdrop(fp, td);
	if (efd == NULL)
		return (EINVAL);
	if ((u->flags & 1) != 0) {
		error = ENOENT;
		mtx_lock(&kvm->ev_lock);
		TAILQ_FOREACH_SAFE(fd, &kvm->irqfds, link, n) {
			if (fd->efd == efd && fd->gsi == u->gsi) {
				TAILQ_REMOVE(&kvm->irqfds, fd, link);
				mtx_unlock(&kvm->ev_lock);
				kvm_irqfd_free(fd);
				eventfd_put(efd);
				return (0);
			}
		}
		mtx_unlock(&kvm->ev_lock);
		eventfd_put(efd);
		return (error);
	}
	fd = malloc(sizeof(*fd), M_KVM, M_WAITOK | M_ZERO);
	fd->kvm = kvm;
	fd->gsi = u->gsi;
	fd->efd = efd;
	TASK_INIT(&fd->task, 0, kvm_irqfd_task, fd);
	mtx_lock(&kvm->ev_lock);
	TAILQ_INSERT_TAIL(&kvm->irqfds, fd, link);
	mtx_unlock(&kvm->ev_lock);
	eventfd_set_notify(efd, kvm_irqfd_notify, fd);
	return (0);
}

static bool
kvm_ioev_fire(struct kvm_vm *kvm, bool pio, uint64_t addr, int len,
    uint64_t data)
{
	struct kvm_ioev *ev;
	uint64_t mask;
	bool hit;

	hit = false;
	mask = len >= 8 ? ~0ul : (1ul << (len * 8)) - 1;
	mtx_lock(&kvm->ev_lock);
	TAILQ_FOREACH(ev, &kvm->ioevs, link) {
		if (ev->addr != addr ||
		    ((ev->flags & KVM_IOEV_PIO) != 0) != pio)
			continue;
		if (ev->len != 0 && ev->len != (uint32_t)len)
			continue;
		if ((ev->flags & KVM_IOEV_DATAMATCH) != 0 &&
		    (ev->datamatch & mask) != (data & mask))
			continue;
		eventfd_signal(ev->efd);
		hit = true;
		break;
	}
	mtx_unlock(&kvm->ev_lock);
	return (hit);
}

static int
kvm_mmio_read(struct vcpu *vcpu, uint64_t gpa, uint64_t *rval, int size,
    void *arg)
{
	struct kvm_vcpu *kv;

	kv = arg;
	if (kv->mm_have_read && kv->mm_addr == gpa && kv->mm_size == size) {
		*rval = kv->mm_rdata;
		return (0);
	}
	kv->mm_addr = gpa;
	kv->mm_size = size;
	kv->mm_want_read = true;
	return (EAGAIN);
}

static int
kvm_mmio_write(struct vcpu *vcpu, uint64_t gpa, uint64_t wval, int size,
    void *arg)
{
	struct kvm_vcpu *kv;

	kv = arg;
	kv->mm_addr = gpa;
	kv->mm_size = size;
	kv->mm_data = wval;
	kv->mm_wrote = true;
	return (0);
}

static void
kvm_internal_error(struct kvm_vcpu *kv, uint32_t suberror, uint64_t a,
    uint64_t b)
{
	struct kvm_u_run *run;

	run = kv->run;
	run->exit_reason = KVM_EXIT_INTERNAL_ERROR;
	run->u.internal.suberror = suberror;
	run->u.internal.ndata = 2;
	run->u.internal.data[0] = a;
	run->u.internal.data[1] = b;
}

/*
 * Run the decoded instruction with the MMIO callbacks.  Returns true when the
 * guest can continue without a userspace exit.
 */
static bool
kvm_mmio_step(struct kvm_vcpu *kv)
{
	struct kvm_u_run *run;
	int error;

	run = kv->run;
	kv->mm_want_read = false;
	kv->mm_wrote = false;
	error = vmm_emulate_instruction(kv->vcpu, kv->mm_gpa, &kv->mm_vie,
	    &kv->mm_paging, kvm_mmio_read, kvm_mmio_write, kv);
	if (kv->mm_want_read) {
		run->exit_reason = KVM_EXIT_MMIO;
		run->u.mmio.phys_addr = kv->mm_addr;
		run->u.mmio.len = kv->mm_size;
		run->u.mmio.is_write = 0;
		kv->pending = KVM_PEND_MMIO_READ;
		return (false);
	}
	kv->pending = KVM_PEND_NONE;
	kv->mm_have_read = false;
	if (error != 0) {
		kvm_internal_error(kv, 1, kv->mm_gpa, error);
		return (false);
	}
	if (!kv->mm_wrote)
		return (true);
	if (kvm_ioev_fire(kv->kvm, false, kv->mm_addr, kv->mm_size,
	    kv->mm_data))
		return (true);
	run->exit_reason = KVM_EXIT_MMIO;
	run->u.mmio.phys_addr = kv->mm_addr;
	run->u.mmio.len = kv->mm_size;
	run->u.mmio.is_write = 1;
	memcpy(run->u.mmio.data, &kv->mm_data, 8);
	return (false);
}

static char *
kvm_io_data(struct kvm_vcpu *kv)
{

	return ((char *)kv->run + ptoa(KVM_IO_PAGE));
}

static void
kvm_io_exit(struct kvm_vcpu *kv, int out, int bytes, int port, uint32_t count)
{
	struct kvm_u_run *run;

	run = kv->run;
	run->exit_reason = KVM_EXIT_IO;
	run->u.io.direction = out;
	run->u.io.size = bytes;
	run->u.io.port = port;
	run->u.io.count = count;
	run->u.io.data_offset = ptoa(KVM_IO_PAGE);
}

/*
 * Copy string I/O elements between the guest and the shared data page.  On a
 * guest fault the exception is pending and the copy stops at that element.
 */
static uint32_t
kvm_str_copy(struct kvm_vcpu *kv, struct vm_inout_str *vis, uint32_t n)
{
	struct vm_copyinfo info[2];
	uint64_t gla, index;
	uint32_t done;
	int bytes, error, fault, in, prot;
	char *data;

	bytes = vis->inout.bytes;
	in = vis->inout.in;
	prot = in ? VM_PROT_WRITE : VM_PROT_READ;
	index = vis->index & vie_size2mask(vis->addrsize);
	data = kvm_io_data(kv);
	for (done = 0; done < n; done++) {
		if (vie_calculate_gla(vis->paging.cpu_mode, vis->seg_name,
		    &vis->seg_desc, index, bytes, vis->addrsize, prot, &gla)) {
			vm_inject_gp(kv->vcpu);
			break;
		}
		error = vm_copy_setup(kv->vcpu, &vis->paging, gla, bytes, prot,
		    info, nitems(info), &fault);
		if (error != 0 || fault != 0)
			break;
		if (in)
			vm_copyout(data + done * bytes, info, bytes);
		else
			vm_copyin(info, data + done * bytes, bytes);
		vm_copy_teardown(info, nitems(info));
		if (vis->rflags & PSL_D)
			index -= bytes;
		else
			index += bytes;
	}
	(void)vie_update_register(kv->vcpu,
	    in ? VM_REG_GUEST_RDI : VM_REG_GUEST_RSI, index, vis->addrsize);
	return (done);
}

static void
kvm_str_finish(struct kvm_vcpu *kv, struct vm_inout_str *vis, uint32_t done)
{
	uint64_t count;

	count = (vis->count & vie_size2mask(vis->addrsize)) - done;
	if (vis->inout.rep)
		(void)vie_update_register(kv->vcpu, VM_REG_GUEST_RCX, count,
		    vis->addrsize);
	if (count != 0)
		(void)vm_restart_instruction(kv->vcpu);
}

static uint32_t
kvm_str_batch(struct vm_inout_str *vis)
{
	uint64_t count;

	count = vis->count & vie_size2mask(vis->addrsize);
	return (MIN(count, ptoa(KVM_RUN_PAGES - KVM_IO_PAGE) /
	    vis->inout.bytes));
}

static void
kvm_complete(struct kvm_vcpu *kv)
{
	struct kvm_u_run *run;
	uint32_t mask, val;
	uint32_t done;

	run = kv->run;
	switch (kv->pending) {
	case KVM_PEND_IN:
		mask = vie_size2mask(run->u.io.size);
		memcpy(&val, kvm_io_data(kv), sizeof(val));
		(void)vm_set_register(kv->vcpu, VM_REG_GUEST_RAX,
		    (kv->in_eax & ~mask) | (val & mask));
		kv->pending = KVM_PEND_NONE;
		break;
	case KVM_PEND_INS:
		done = kvm_str_copy(kv, &kv->ins, kv->ins_count);
		kvm_str_finish(kv, &kv->ins, done);
		kv->pending = KVM_PEND_NONE;
		break;
	default:
		break;
	}
}

/*
 * INIT parks a running vcpu: its thread leaves the guest through the debug
 * exit and waits for the startup IPI in the run loop.
 */
static void
kvm_handle_init(struct kvm_vcpu *kv, int target)
{
	struct kvm_vcpu *tv;

	if (target < 0 || target >= KVM_MAX_VCPUS)
		return;
	tv = kv->kvm->vcpus[target];
	if (tv == NULL || tv == kv)
		return;
	mtx_lock(&tv->lock);
	if (tv->started) {
		tv->started = false;
		(void)vm_suspend_cpu(kv->kvm->vm, tv->vcpu);
	}
	mtx_unlock(&tv->lock);
}

static void
kvm_handle_spinup(struct kvm_vcpu *kv, int target, uint64_t rip)
{
	struct kvm_vcpu *tv;
	struct seg_desc d;
	uint64_t vector;

	if (target < 0 || target >= KVM_MAX_VCPUS)
		return;
	tv = kv->kvm->vcpus[target];
	if (tv == NULL)
		return;
	if (tv->started)
		return;
	vector = rip >> PAGE_SHIFT;
	if (vcpu_set_state(tv->vcpu, VCPU_FROZEN, true) != 0)
		return;
	(void)vm_resume_cpu(kv->kvm->vm, tv->vcpu);
	tv->pending = KVM_PEND_NONE;
	kvm_vcpu_reset_state(tv->vcpu);
	(void)vm_set_register(tv->vcpu, VM_REG_GUEST_RIP, 0);
	(void)vm_get_seg_desc(tv->vcpu, VM_REG_GUEST_CS, &d);
	d.base = vector << PAGE_SHIFT;
	(void)vm_set_seg_desc(tv->vcpu, VM_REG_GUEST_CS, &d);
	(void)vm_set_register(tv->vcpu, VM_REG_GUEST_CS, vector << 8);
	(void)vcpu_set_state(tv->vcpu, VCPU_IDLE, false);
	mtx_lock(&tv->lock);
	if (!tv->started) {
		tv->started = true;
		(void)vm_activate_cpu(tv->vcpu);
	}
	wakeup(tv);
	mtx_unlock(&tv->lock);
}

static void
kvm_reinit(struct kvm_vcpu *kv)
{
	struct kvm_vm *kvm;
	struct kvm_vcpu *t;
	int i;

	kvm = kv->kvm;
	kvm_freeze_all(kvm);
	if (vm_reinit(kvm->vm) == 0) {
		for (i = 0; i < KVM_MAX_VCPUS; i++) {
			t = kvm->vcpus[i];
			if (t == NULL)
				continue;
			(void)kvm_vcpu_setup(t);
			t->pending = KVM_PEND_NONE;
			t->started = i == 0;
			if (i == 0)
				(void)vm_activate_cpu(t->vcpu);
		}
	}
	kvm_thaw_all(kvm);
}

/*
 * Translate one vmm exit.  Returns true to reenter the guest; otherwise *errp
 * is the ioctl result and the kvm_run page describes the exit.
 */
static bool
kvm_exit(struct thread *td, struct kvm_vcpu *kv, struct vm_exit *vme, int *errp)
{
	struct kvm_u_run *run;
	struct vm_inout_str *vis;
	uint32_t n;
	int i;
	bool sig;

	run = kv->run;
	*errp = 0;
	switch (vme->exitcode) {
	case VM_EXITCODE_INOUT:
		if (vme->u.inout.in) {
			kv->in_eax = vme->u.inout.eax;
			kv->pending = KVM_PEND_IN;
			kvm_io_exit(kv, 0, vme->u.inout.bytes, vme->u.inout.port,
			    1);
			return (false);
		}
		if (kvm_ioev_fire(kv->kvm, true, vme->u.inout.port,
		    vme->u.inout.bytes, vme->u.inout.eax))
			return (true);
		memcpy(kvm_io_data(kv), &vme->u.inout.eax, 4);
		kvm_io_exit(kv, 1, vme->u.inout.bytes, vme->u.inout.port, 1);
		return (false);
	case VM_EXITCODE_INOUT_STR:
		vis = &vme->u.inout_str;
		n = kvm_str_batch(vis);
		if (n == 0)
			return (true);
		if (vis->inout.in) {
			kv->ins = *vis;
			kv->ins_count = n;
			kv->pending = KVM_PEND_INS;
			kvm_io_exit(kv, 0, vis->inout.bytes, vis->inout.port,
			    n);
			return (false);
		}
		n = kvm_str_copy(kv, vis, n);
		kvm_str_finish(kv, vis, n);
		if (n == 0)
			return (true);
		kvm_io_exit(kv, 1, vis->inout.bytes, vis->inout.port, n);
		return (false);
	case VM_EXITCODE_INST_EMUL:
		if (!vme->u.inst_emul.vie.decoded) {
			kvm_internal_error(kv, 1, vme->u.inst_emul.gpa,
			    vme->rip);
			return (false);
		}
		kv->mm_gpa = vme->u.inst_emul.gpa;
		kv->mm_vie = vme->u.inst_emul.vie;
		kv->mm_paging = vme->u.inst_emul.paging;
		kv->mm_have_read = false;
		return (kvm_mmio_step(kv));
	case VM_EXITCODE_HLT:
		run->exit_reason = KVM_EXIT_HLT;
		return (false);
	case VM_EXITCODE_RDMSR:
		(void)vm_set_register(kv->vcpu, VM_REG_GUEST_RAX, 0);
		(void)vm_set_register(kv->vcpu, VM_REG_GUEST_RDX, 0);
		return (true);
	case VM_EXITCODE_WRMSR:
	case VM_EXITCODE_MTRAP:
	case VM_EXITCODE_PAUSE:
		return (true);
	case VM_EXITCODE_SPINUP_AP:
		kvm_handle_spinup(kv, vme->u.spinup_ap.vcpu,
		    vme->u.spinup_ap.rip);
		return (true);
	case VM_EXITCODE_IPI:
		CPU_FOREACH_ISSET(i, vm_exitinfo_cpuset(kv->vcpu)) {
			if (vme->u.ipi.mode == APIC_DELMODE_INIT)
				kvm_handle_init(kv, i);
			else if (vme->u.ipi.mode == APIC_DELMODE_STARTUP)
				kvm_handle_spinup(kv, i,
				    (uint64_t)vme->u.ipi.vector << PAGE_SHIFT);
		}
		return (true);
	case VM_EXITCODE_DEBUG:
		*errp = ERESTART;
		return (false);
	case VM_EXITCODE_SUSPENDED:
		run->exit_reason = KVM_EXIT_SHUTDOWN;
		kv->pending = KVM_PEND_NONE;
		*errp = KVM_RUN_REINIT;
		return (false);
	case VM_EXITCODE_BOGUS:
	case VM_EXITCODE_REQIDLE:
	case VM_EXITCODE_RENDEZVOUS:
		PROC_LOCK(td->td_proc);
		sig = SIGPENDING(td);
		PROC_UNLOCK(td->td_proc);
		*errp = sig ? EINTR : ERESTART;
		return (false);
	case VM_EXITCODE_VMX:
		if (vme->u.vmx.status != 0) {
			run->exit_reason = KVM_EXIT_FAIL_ENTRY;
			run->u.fail_entry.hardware_entry_failure_reason =
			    vme->u.vmx.inst_error;
			run->u.fail_entry.cpu = curcpu;
			return (false);
		}
		kvm_internal_error(kv, 3, vme->u.vmx.exit_reason,
		    vme->u.vmx.exit_qualification);
		return (false);
	default:
		kvm_internal_error(kv, 3, vme->exitcode, vme->rip);
		return (false);
	}
}

static int
kvm_run_loop(struct thread *td, struct kvm_vcpu *kv)
{
	struct kvm_u_run *run;
	struct vm_exit *vme;
	int error, st;
	bool reinit;

	run = kv->run;
	if (run->immediate_exit)
		return (EINTR);
	mtx_lock(&kv->lock);
	while (!kv->started) {
		error = msleep(kv, &kv->lock, PCATCH, "kvmwfs", 0);
		if (error != 0) {
			mtx_unlock(&kv->lock);
			return (EINTR);
		}
	}
	mtx_unlock(&kv->lock);

	error = vcpu_set_state(kv->vcpu, VCPU_FROZEN, true);
	if (error != 0)
		return (error);
	reinit = false;
	kvm_complete(kv);
	if (kv->pending == KVM_PEND_MMIO_READ) {
		memcpy(&kv->mm_rdata, run->u.mmio.data, 8);
		kv->mm_have_read = true;
		if (!kvm_mmio_step(kv))
			goto out;
	}
	for (;;) {
		error = vm_run(kv->vcpu);
		if (error != 0) {
			if (error == EFAULT) {
				vme = vm_exitinfo(kv->vcpu);
				kvm_internal_error(kv, 1, vme->rip,
				    vme->exitcode);
				error = 0;
			}
			break;
		}
		vme = vm_exitinfo(kv->vcpu);
		if (kvm_exit(td, kv, vme, &st))
			continue;
		if (st == KVM_RUN_REINIT) {
			reinit = true;
			st = 0;
		}
		error = st;
		break;
	}
out:
	{
		uint64_t rflags;

		rflags = 0;
		(void)vm_get_register(kv->vcpu, VM_REG_GUEST_RFLAGS, &rflags);
		run->if_flag = (rflags & PSL_I) != 0;
		run->apic_base = vlapic_get_apicbase(vm_lapic(kv->vcpu));
	}
	(void)vcpu_set_state(kv->vcpu, VCPU_IDLE, false);
	if (reinit)
		kvm_reinit(kv);
	return (error);
}

static int
kvm_vcpu_run(struct thread *td, struct kvm_vcpu *kv)
{
	sigset_t old;
	int error;

	if (kv->sigset_valid)
		kern_sigprocmask(td, SIG_SETMASK, &kv->sigset, &old, 0);
	error = kvm_run_loop(td, kv);
	if (kv->sigset_valid)
		kern_sigprocmask(td, SIG_SETMASK, &old, NULL, 0);
	if (error == EINTR)
		kv->run->exit_reason = KVM_EXIT_INTR;
	return (error);
}

static void
kvm_seg_to_user(struct vcpu *vcpu, int reg, struct kvm_u_segment *u)
{
	struct seg_desc d;
	uint64_t sel;

	bzero(u, sizeof(*u));
	(void)vm_get_seg_desc(vcpu, reg, &d);
	(void)vm_get_register(vcpu, reg, &sel);
	u->base = d.base;
	u->limit = d.limit;
	u->selector = sel;
	u->type = d.access & 0xf;
	u->s = (d.access >> 4) & 1;
	u->dpl = (d.access >> 5) & 3;
	u->present = (d.access >> 7) & 1;
	u->avl = (d.access >> 12) & 1;
	u->l = (d.access >> 13) & 1;
	u->db = (d.access >> 14) & 1;
	u->g = (d.access >> 15) & 1;
	u->unusable = (d.access >> 16) & 1;
}

static void
kvm_seg_from_user(struct vcpu *vcpu, int reg, const struct kvm_u_segment *u)
{
	uint32_t access;

	access = u->type | (uint32_t)u->s << 4 | (uint32_t)u->dpl << 5 |
	    (uint32_t)u->present << 7 | (uint32_t)u->avl << 12 |
	    (uint32_t)u->l << 13 | (uint32_t)u->db << 14 |
	    (uint32_t)u->g << 15 | (uint32_t)u->unusable << 16;
	if (!u->present)
		access |= 1u << 16;
	kvm_seg_set(vcpu, reg, u->selector, u->base, u->limit, access);
}

static const struct {
	int	off;
	int	reg;
} kvm_gprs[] = {
	{ __offsetof(struct kvm_u_regs, rax), VM_REG_GUEST_RAX },
	{ __offsetof(struct kvm_u_regs, rbx), VM_REG_GUEST_RBX },
	{ __offsetof(struct kvm_u_regs, rcx), VM_REG_GUEST_RCX },
	{ __offsetof(struct kvm_u_regs, rdx), VM_REG_GUEST_RDX },
	{ __offsetof(struct kvm_u_regs, rsi), VM_REG_GUEST_RSI },
	{ __offsetof(struct kvm_u_regs, rdi), VM_REG_GUEST_RDI },
	{ __offsetof(struct kvm_u_regs, rsp), VM_REG_GUEST_RSP },
	{ __offsetof(struct kvm_u_regs, rbp), VM_REG_GUEST_RBP },
	{ __offsetof(struct kvm_u_regs, r8), VM_REG_GUEST_R8 },
	{ __offsetof(struct kvm_u_regs, r9), VM_REG_GUEST_R9 },
	{ __offsetof(struct kvm_u_regs, r10), VM_REG_GUEST_R10 },
	{ __offsetof(struct kvm_u_regs, r11), VM_REG_GUEST_R11 },
	{ __offsetof(struct kvm_u_regs, r12), VM_REG_GUEST_R12 },
	{ __offsetof(struct kvm_u_regs, r13), VM_REG_GUEST_R13 },
	{ __offsetof(struct kvm_u_regs, r14), VM_REG_GUEST_R14 },
	{ __offsetof(struct kvm_u_regs, r15), VM_REG_GUEST_R15 },
	{ __offsetof(struct kvm_u_regs, rip), VM_REG_GUEST_RIP },
	{ __offsetof(struct kvm_u_regs, rflags), VM_REG_GUEST_RFLAGS },
};

static const struct {
	int	off;
	int	reg;
} kvm_segs[] = {
	{ __offsetof(struct kvm_u_sregs, cs), VM_REG_GUEST_CS },
	{ __offsetof(struct kvm_u_sregs, ds), VM_REG_GUEST_DS },
	{ __offsetof(struct kvm_u_sregs, es), VM_REG_GUEST_ES },
	{ __offsetof(struct kvm_u_sregs, fs), VM_REG_GUEST_FS },
	{ __offsetof(struct kvm_u_sregs, gs), VM_REG_GUEST_GS },
	{ __offsetof(struct kvm_u_sregs, ss), VM_REG_GUEST_SS },
	{ __offsetof(struct kvm_u_sregs, tr), VM_REG_GUEST_TR },
	{ __offsetof(struct kvm_u_sregs, ldt), VM_REG_GUEST_LDTR },
};

static void
kvm_get_regs(struct vcpu *vcpu, struct kvm_u_regs *r)
{
	u_int i;

	for (i = 0; i < nitems(kvm_gprs); i++)
		(void)vm_get_register(vcpu, kvm_gprs[i].reg,
		    (uint64_t *)((char *)r + kvm_gprs[i].off));
}

static void
kvm_set_regs(struct vcpu *vcpu, const struct kvm_u_regs *r)
{
	u_int i;

	for (i = 0; i < nitems(kvm_gprs); i++)
		(void)vm_set_register(vcpu, kvm_gprs[i].reg,
		    *(const uint64_t *)((const char *)r + kvm_gprs[i].off));
}

static void
kvm_get_sregs(struct vcpu *vcpu, struct kvm_u_sregs *s)
{
	struct seg_desc d;
	u_int i;

	bzero(s, sizeof(*s));
	for (i = 0; i < nitems(kvm_segs); i++)
		kvm_seg_to_user(vcpu, kvm_segs[i].reg,
		    (struct kvm_u_segment *)((char *)s + kvm_segs[i].off));
	(void)vm_get_seg_desc(vcpu, VM_REG_GUEST_GDTR, &d);
	s->gdt.base = d.base;
	s->gdt.limit = d.limit;
	(void)vm_get_seg_desc(vcpu, VM_REG_GUEST_IDTR, &d);
	s->idt.base = d.base;
	s->idt.limit = d.limit;
	(void)vm_get_register(vcpu, VM_REG_GUEST_CR0, &s->cr0);
	(void)vm_get_register(vcpu, VM_REG_GUEST_CR2, &s->cr2);
	(void)vm_get_register(vcpu, VM_REG_GUEST_CR3, &s->cr3);
	(void)vm_get_register(vcpu, VM_REG_GUEST_CR4, &s->cr4);
	(void)vm_get_register(vcpu, VM_REG_GUEST_EFER, &s->efer);
	s->apic_base = vlapic_get_apicbase(vm_lapic(vcpu));
}

static void
kvm_set_sregs(struct vcpu *vcpu, const struct kvm_u_sregs *s)
{
	struct seg_desc d;
	u_int i;

	for (i = 0; i < nitems(kvm_segs); i++)
		kvm_seg_from_user(vcpu, kvm_segs[i].reg,
		    (const struct kvm_u_segment *)((const char *)s +
		    kvm_segs[i].off));
	d.access = 0;
	d.base = s->gdt.base;
	d.limit = s->gdt.limit;
	(void)vm_set_seg_desc(vcpu, VM_REG_GUEST_GDTR, &d);
	d.base = s->idt.base;
	d.limit = s->idt.limit;
	(void)vm_set_seg_desc(vcpu, VM_REG_GUEST_IDTR, &d);
	(void)vm_set_register(vcpu, VM_REG_GUEST_CR0, s->cr0);
	(void)vm_set_register(vcpu, VM_REG_GUEST_CR2, s->cr2);
	(void)vm_set_register(vcpu, VM_REG_GUEST_CR3, s->cr3);
	(void)vm_set_register(vcpu, VM_REG_GUEST_CR4, s->cr4);
	(void)vm_set_register(vcpu, VM_REG_GUEST_EFER, s->efer);
}

static const uint32_t kvm_msr_list[] = {
	MSR_EFER, MSR_STAR, MSR_LSTAR, MSR_CSTAR, MSR_SF_MASK, MSR_KGSBASE,
	MSR_TSC, MSR_SYSENTER_CS_MSR, MSR_SYSENTER_ESP_MSR,
	MSR_SYSENTER_EIP_MSR, MSR_PAT,
};

static int
kvm_msr_access(struct vcpu *vcpu, void *uaddr, bool write, register_t *ret)
{
	struct kvm_u_msr_entry e;
	char *p;
	uint32_t hdr[2], i;
	int error;

	error = copyin(uaddr, hdr, sizeof(hdr));
	if (error != 0)
		return (error);
	p = (char *)uaddr + sizeof(hdr);
	for (i = 0; i < hdr[0]; i++, p += sizeof(e)) {
		error = copyin(p, &e, sizeof(e));
		if (error != 0)
			return (error);
		if (write) {
			if (e.index == MSR_EFER)
				(void)vm_set_register(vcpu, VM_REG_GUEST_EFER,
				    e.data);
			continue;
		}
		e.data = 0;
		switch (e.index) {
		case MSR_EFER:
			(void)vm_get_register(vcpu, VM_REG_GUEST_EFER, &e.data);
			break;
		case MSR_TSC:
			e.data = rdtsc();
			break;
		case MSR_PAT:
			e.data = 0x0007040600070406ul;
			break;
		}
		error = copyout(&e, p, sizeof(e));
		if (error != 0)
			return (error);
	}
	*ret = hdr[0];
	return (0);
}

static int
kvm_supported_cpuid(void *uaddr)
{
	struct kvm_u_cpuid_entry *list, *e;
	uint32_t hdr[2], leaf, maxleaf, sub, regs[4];
	u_int n;
	int error;

	error = copyin(uaddr, hdr, sizeof(hdr));
	if (error != 0)
		return (error);
	list = malloc(sizeof(*list) * 256, M_KVM, M_WAITOK | M_ZERO);
	n = 0;
	do_cpuid(0, regs);
	maxleaf = MIN(regs[0], 0x1f);
	for (leaf = 0; leaf <= maxleaf && n < 200; leaf++) {
		bool indexed = leaf == 4 || leaf == 7 || leaf == 0xb ||
		    leaf == 0xd || leaf == 0x1f;

		for (sub = 0; sub < (indexed ? 16 : 1); sub++) {
			cpuid_count(leaf, sub, regs);
			if (indexed && sub > 0 && regs[0] == 0 &&
			    regs[1] == 0 && regs[2] == 0 && regs[3] == 0)
				break;
			e = &list[n++];
			e->function = leaf;
			e->index = sub;
			e->flags = indexed ? 1 : 0;
			e->eax = regs[0];
			e->ebx = regs[1];
			e->ecx = regs[2];
			e->edx = regs[3];
			if (leaf == 1) {
				e->ecx &= ~(CPUID2_VMX | CPUID2_SMX |
				    CPUID2_EST | CPUID2_TM2 | CPUID2_DTES64 |
				    CPUID2_MON | CPUID2_DS_CPL | CPUID2_X2APIC);
				e->ecx |= CPUID2_HV;
			}
		}
	}
	do_cpuid(0x80000000, regs);
	maxleaf = MIN(regs[0], 0x80000008);
	for (leaf = 0x80000000; leaf <= maxleaf && n < 256; leaf++) {
		do_cpuid(leaf, regs);
		e = &list[n++];
		e->function = leaf;
		e->eax = regs[0];
		e->ebx = regs[1];
		e->ecx = regs[2];
		e->edx = regs[3];
	}
	if (hdr[0] < n) {
		hdr[0] = n;
		(void)copyout(hdr, uaddr, sizeof(hdr));
		free(list, M_KVM);
		return (E2BIG);
	}
	hdr[0] = n;
	error = copyout(hdr, uaddr, sizeof(hdr));
	if (error == 0)
		error = copyout(list, (char *)uaddr + sizeof(hdr),
		    n * sizeof(*list));
	free(list, M_KVM);
	return (error);
}

static int
kvm_extension(struct kvm_vm *kvm, u_long cap)
{

	switch (cap) {
	case 0:		/* IRQCHIP */
	case 1:		/* HLT */
	case 3:		/* USER_MEMORY */
	case 4:		/* SET_TSS_ADDR */
	case 7:		/* EXT_CPUID */
	case 11:	/* PIT */
	case 14:	/* MP_STATE */
	case 16:	/* SYNC_MMU */
	case 21:	/* DESTROY_MEMORY_REGION_WORKS */
	case 22:	/* USER_NMI */
	case 24:	/* REINJECT_CONTROL */
	case 26:	/* IRQ_INJECT_STATUS */
	case 30:	/* JOIN_MEMORY_REGIONS_WORKS */
	case 32:	/* IRQFD */
	case 33:	/* PIT2 */
	case 35:	/* PIT_STATE2 */
	case 36:	/* IOEVENTFD */
	case 37:	/* SET_IDENTITY_MAP_ADDR */
	case 39:	/* ADJUST_CLOCK */
	case 40:	/* INTERNAL_ERROR_DATA */
	case 41:	/* VCPU_EVENTS */
	case 50:	/* DEBUGREGS */
	case 51:	/* X86_ROBUST_SINGLESTEP */
	case 55:	/* XSAVE */
	case 56:	/* XCRS */
	case 61:	/* GET_TSC_KHZ */
	case 77:	/* SIGNAL_MSI */
	case 100:	/* IOEVENTFD_NO_LENGTH */
	case 122:	/* IOEVENTFD_ANY_LENGTH */
	case 136:	/* IMMEDIATE_EXIT */
		return (1);
	case 9:		/* NR_VCPUS */
	case 66:	/* MAX_VCPUS */
	case 128:	/* MAX_VCPU_ID */
		return (KVM_MAX_VCPUS);
	case 25:	/* IRQ_ROUTING */
		return (KVM_MAX_GSI);
	case 10:	/* NR_MEMSLOTS */
		return (KVM_MAX_SLOTS);
	case 31:	/* MCE */
		return (10);
	default:
		return (0);
	}
}

static int
kvm_zero_out(u_int cmd, void *uaddr)
{
	char *buf;
	u_int len;
	int error;

	len = IOC_LEN(cmd);
	if (!IOC_OUT(cmd) || len == 0)
		return (0);
	buf = malloc(len, M_KVM, M_WAITOK | M_ZERO);
	error = copyout(buf, uaddr, len);
	free(buf, M_KVM);
	return (error);
}

static int
kvm_system_ioctl(struct thread *td, u_int cmd, void *uaddr, u_long arg)
{
	uint32_t hdr[2];
	uint64_t mce;
	int error;

	switch (IOC_NR(cmd)) {
	case 0x00:
		td->td_retval[0] = KVM_API_VERSION;
		return (0);
	case 0x01:
		return (kvm_create_vm(td));
	case 0x02:
		error = copyin(uaddr, hdr, sizeof(uint32_t));
		if (error != 0)
			return (error);
		if (hdr[0] < nitems(kvm_msr_list)) {
			hdr[0] = nitems(kvm_msr_list);
			(void)copyout(hdr, uaddr, sizeof(uint32_t));
			return (E2BIG);
		}
		hdr[0] = nitems(kvm_msr_list);
		error = copyout(hdr, uaddr, sizeof(uint32_t));
		if (error == 0)
			error = copyout(kvm_msr_list,
			    (char *)uaddr + sizeof(uint32_t),
			    sizeof(kvm_msr_list));
		return (error);
	case 0x03:
		td->td_retval[0] = kvm_extension(NULL, arg);
		return (0);
	case 0x04:
		td->td_retval[0] = ptoa(KVM_RUN_PAGES);
		return (0);
	case 0x05:
		return (kvm_supported_cpuid(uaddr));
	case 0x9d:
		mce = 10;
		return (copyout(&mce, uaddr, sizeof(mce)));
	default:
		return (ENOTTY);
	}
}

static int
kvm_vm_ioctl(struct thread *td, struct kvm_vm *kvm, u_int cmd, void *uaddr,
    u_long arg)
{
	struct kvm_u_memregion mr;
	struct kvm_u_dirty_log dl;
	struct kvm_u_irq irq;
	struct kvm_u_msi msi;
	struct kvm_u_ioeventfd iev;
	struct kvm_u_irqfd ifd;
	struct {
		uint64_t clock;
		uint32_t flags;
		uint32_t pad0;
		uint64_t realtime;
		uint64_t host_tsc;
		uint32_t pad[4];
	} clk;
	struct timespec ts;
	int error;

	switch (IOC_NR(cmd)) {
	case 0x03:
		td->td_retval[0] = kvm_extension(kvm, arg);
		return (0);
	case 0x41:
		return (kvm_create_vcpu(td, kvm, arg));
	case 0x42:
		error = copyin(uaddr, &dl, sizeof(dl));
		return (error != 0 ? error : kvm_dirty_log(kvm, &dl));
	case 0x46:
		error = copyin(uaddr, &mr, sizeof(mr));
		return (error != 0 ? error : kvm_set_memory(td, kvm, &mr));
	case 0x47:
	case 0x48:
	case 0x71:
	case 0x78:
		return (0);
	case 0x60:
		kvm->irqchip = true;
		vm_set_kvm_flags(kvm->vm, VM_KVM_USER_RTC);
		return (0);
	case 0x61:
	case 0x67:
		error = copyin(uaddr, &irq, sizeof(irq));
		if (error != 0)
			return (error);
		kvm_irq_line(kvm, irq.irq, irq.level);
		if (IOC_NR(cmd) == 0x67) {
			irq.level = 1;
			error = copyout(&irq, uaddr, sizeof(irq));
		}
		return (error);
	case 0x62:
	case 0x65:
	case 0x9f:
		return (kvm_zero_out(cmd, uaddr));
	case 0x63:
	case 0x64:
	case 0x66:
	case 0x77:
	case 0xa0:
		return (0);
	case 0x6a:
		return (kvm_set_routing(kvm, uaddr));
	case 0x76:
		error = copyin(uaddr, &ifd, sizeof(ifd));
		return (error != 0 ? error : kvm_irqfd(td, kvm, &ifd));
	case 0x79:
		error = copyin(uaddr, &iev, sizeof(iev));
		return (error != 0 ? error : kvm_ioeventfd(td, kvm, &iev));
	case 0x7b:
		return (0);
	case 0x7c:
		bzero(&clk, sizeof(clk));
		nanouptime(&ts);
		clk.clock = ts.tv_sec * 1000000000ul + ts.tv_nsec;
		return (copyout(&clk, uaddr, sizeof(clk)));
	case 0xa3:
		return (EINVAL);
	case 0xa5:
		error = copyin(uaddr, &msi, sizeof(msi));
		if (error != 0)
			return (error);
		(void)lapic_intr_msi(kvm->vm,
		    (uint64_t)msi.address_hi << 32 | msi.address_lo, msi.data);
		td->td_retval[0] = 1;
		return (0);
	default:
		printf("kvm: unsupported vm ioctl %#x\n", cmd);
		return (ENOTTY);
	}
}

static int
kvm_vcpu_ioctl(struct thread *td, struct kvm_vcpu *kv, u_int cmd, void *uaddr,
    u_long arg)
{
	struct kvm_u_regs regs;
	struct kvm_u_sregs sregs;
	struct vcpu *vcpu;
	struct vlapic *vlapic;
	char *lapic;
	uint32_t mp, ss[2];
	l_sigset_t lset;
	int error, nr;

	nr = IOC_NR(cmd);
	vcpu = kv->vcpu;
	if (nr == 0x80)
		return (kvm_vcpu_run(td, kv));
	switch (nr) {
	case 0x8b:
		error = copyin(uaddr, ss, sizeof(uint32_t));
		if (error != 0)
			return (error);
		if (uaddr == NULL) {
			kv->sigset_valid = false;
			return (0);
		}
		if (ss[0] != sizeof(lset))
			return (EINVAL);
		error = copyin((char *)uaddr + sizeof(uint32_t), &lset,
		    sizeof(lset));
		if (error != 0)
			return (error);
		linux_to_bsd_sigset(&lset, &kv->sigset);
		SIG_CANTMASK(kv->sigset);
		kv->sigset_valid = true;
		return (0);
	case 0x81: case 0x82: case 0x83: case 0x84: case 0x8e: case 0x8f:
	case 0x98: case 0x99: case 0x9a:
		break;
	case 0x03:
		td->td_retval[0] = kvm_extension(kv->kvm, arg);
		return (0);
	case 0x88:
		error = vcpu_set_state(vcpu, VCPU_FROZEN, true);
		if (error != 0)
			return (error);
		error = kvm_msr_access(vcpu, uaddr, false, &td->td_retval[0]);
		(void)vcpu_set_state(vcpu, VCPU_IDLE, false);
		return (error);
	case 0x89:
		error = vcpu_set_state(vcpu, VCPU_FROZEN, true);
		if (error != 0)
			return (error);
		error = kvm_msr_access(vcpu, uaddr, true, &td->td_retval[0]);
		(void)vcpu_set_state(vcpu, VCPU_IDLE, false);
		return (error);
	case 0x90:
	case 0x92:
	case 0x93:
	case 0x9c:
	case 0x9e:
	case 0xa0:
	case 0xa2:
	case 0xa5:
	case 0xa7:
	case 0xad:
		if (nr == 0xa2 && !IOC_OUT(cmd) && IOC_LEN(cmd) == 0)
			return (0);
		return (0);
	case 0x9f:
	case 0xa1:
	case 0xa4:
	case 0xa6:
		return (kvm_zero_out(cmd, uaddr));
	case 0xa3:
		if (IOC_LEN(cmd) == 0) {
			td->td_retval[0] = tsc_freq / 1000;
			return (0);
		}
		return (EINVAL);
	default:
		printf("kvm: unsupported vcpu ioctl %#x\n", cmd);
		return (ENOTTY);
	}

	error = vcpu_set_state(vcpu, VCPU_FROZEN, true);
	if (error != 0)
		return (error);
	switch (nr) {
	case 0x81:
		kvm_get_regs(vcpu, &regs);
		error = copyout(&regs, uaddr, sizeof(regs));
		break;
	case 0x82:
		error = copyin(uaddr, &regs, sizeof(regs));
		if (error == 0)
			kvm_set_regs(vcpu, &regs);
		break;
	case 0x83:
		kvm_get_sregs(vcpu, &sregs);
		error = copyout(&sregs, uaddr, sizeof(sregs));
		break;
	case 0x84:
		error = copyin(uaddr, &sregs, sizeof(sregs));
		if (error == 0)
			kvm_set_sregs(vcpu, &sregs);
		break;
	case 0x8e:
		vlapic = vm_lapic(vcpu);
		error = copyout(vlapic->apic_page, uaddr, 1024);
		break;
	case 0x8f:
		lapic = malloc(1024, M_KVM, M_WAITOK);
		error = copyin(uaddr, lapic, 1024);
		if (error == 0 &&
		    (*(uint32_t *)(lapic + 0xf0) & APIC_SVR_ENABLE) == 0)
			vlapic_reset(vm_lapic(vcpu));
		free(lapic, M_KVM);
		break;
	case 0x98:
		mp = kv->started ? KVM_MP_RUNNABLE : KVM_MP_UNINITIALIZED;
		error = copyout(&mp, uaddr, sizeof(mp));
		break;
	case 0x99:
		error = copyin(uaddr, &mp, sizeof(mp));
		if (error == 0 && mp == KVM_MP_RUNNABLE) {
			mtx_lock(&kv->lock);
			if (!kv->started) {
				kv->started = true;
				(void)vm_activate_cpu(vcpu);
			}
			wakeup(kv);
			mtx_unlock(&kv->lock);
		}
		break;
	case 0x9a:
		error = vm_inject_nmi(vcpu);
		break;
	}
	(void)vcpu_set_state(vcpu, VCPU_IDLE, false);
	return (error);
}

static int
kvm_linux_ioctl(struct thread *td, struct linux_ioctl_args *args)
{
	cap_rights_t rights;
	struct file *fp;
	u_int cmd;
	void *uaddr;
	int error;

	error = fget(td, args->fd, cap_rights_init_one(&rights, CAP_IOCTL),
	    &fp);
	if (error != 0)
		return (error);
	cmd = args->cmd;
	uaddr = (void *)args->arg;
	if (fp->f_ops == &kvm_vm_ops)
		error = kvm_vm_ioctl(td, fp->f_data, cmd, uaddr, args->arg);
	else if (fp->f_ops == &kvm_vcpu_ops)
		error = kvm_vcpu_ioctl(td, fp->f_data, cmd, uaddr, args->arg);
	else if (fp->f_type == DTYPE_VNODE && fp->f_vnode->v_type == VCHR &&
	    fp->f_vnode->v_rdev == kvm_dev)
		error = kvm_system_ioctl(td, cmd, uaddr, args->arg);
	else
		error = ENOIOCTL;
	fdrop(fp, td);
	return (error);
}

static struct linux_ioctl_handler kvm_handler = {
	kvm_linux_ioctl, 0xae00, 0xaeff
};

static struct cdevsw kvm_cdevsw = {
	.d_version = D_VERSION,
	.d_name = "kvm",
};

static int
linuxkvm_modevent(module_t mod, int what, void *arg)
{

	switch (what) {
	case MOD_LOAD:
		kvm_dev = make_dev_credf(0, &kvm_cdevsw, 0, NULL, UID_ROOT,
		    GID_WHEEL, 0666, "kvm");
		linux_ioctl_register_handler(&kvm_handler);
		return (0);
	case MOD_UNLOAD:
		return (EBUSY);
	default:
		return (EOPNOTSUPP);
	}
}

static moduledata_t linuxkvm_mod = {
	"linuxkvm",
	linuxkvm_modevent,
	NULL
};

DECLARE_MODULE(linuxkvm, linuxkvm_mod, SI_SUB_DRIVERS, SI_ORDER_ANY);
MODULE_VERSION(linuxkvm, 1);
MODULE_DEPEND(linuxkvm, vmm, 1, 1, 1);
MODULE_DEPEND(linuxkvm, linux64, 1, 1, 1);
