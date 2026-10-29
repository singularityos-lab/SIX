/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#if defined(__amd64__)
#include <amd64/linux/linux_syscall.h>
#elif defined(__i386__)
#include <i386/linux/linux_syscall.h>
#elif defined(__aarch64__)
#include <arm64/linux/linux_syscall.h>
#else
#error unsupported Linux memory probe architecture
#endif

/* The compatibility headers also require kernel-only types. */
#define	LINUX_MAP_SHARED	0x0001
#define	LINUX_MAP_PRIVATE	0x0002
#define	LINUX_MAP_FIXED		0x0010
#define	LINUX_MAP_ANON		0x0020
#define	LINUX_MREMAP_MAYMOVE	1
#define	LINUX_MREMAP_FIXED	2
#define	LINUX_MREMAP_DONTUNMAP	4
#define	LINUX_MADV_DONTDUMP	16
#define	LINUX_MADV_DODUMP	17

#if !defined(__i386__)
static long
linux_memory_call6(long number, long arg0, long arg1, long arg2, long arg3,
    long arg4, long arg5)
{
#if defined(__amd64__)
	register long rax __asm("rax") = number;
	register long r10 __asm("r10") = arg3;
	register long r8 __asm("r8") = arg4;
	register long r9 __asm("r9") = arg5;

	__asm volatile("syscall" : "+a" (rax)
	    : "D" (arg0), "S" (arg1), "d" (arg2), "r" (r10), "r" (r8),
	    "r" (r9) : "rcx", "r11", "memory", "cc");
	return (rax);
#else
	register long x0 __asm("x0") = arg0;
	register long x1 __asm("x1") = arg1;
	register long x2 __asm("x2") = arg2;
	register long x3 __asm("x3") = arg3;
	register long x4 __asm("x4") = arg4;
	register long x5 __asm("x5") = arg5;
	register long x8 __asm("x8") = number;

	__asm volatile("svc #0" : "+r" (x0)
	    : "r" (x1), "r" (x2), "r" (x3), "r" (x4), "r" (x5), "r" (x8)
	    : "memory", "cc");
	return (x0);
#endif
}
#endif

static long
linux_memory_call(long number, long arg0, long arg1, long arg2, long arg3,
    long arg4)
{
#if defined(__i386__)
	register long eax __asm("eax") = number;

	__asm volatile("int $0x80" : "+a" (eax)
	    : "b" (arg0), "c" (arg1), "d" (arg2), "S" (arg3), "D" (arg4)
	    : "memory", "cc");
	return (eax);
#else
	return (linux_memory_call6(number, arg0, arg1, arg2, arg3, arg4, 0));
#endif
}

static long
linux_memory_map_fd_offset(long address, long length, long prot, long flags,
    long fd, long offset)
{
#if defined(__i386__)
	unsigned long args[6];

	args[0] = address;
	args[1] = length;
	args[2] = prot;
	args[3] = flags;
	args[4] = fd;
	args[5] = offset;
	return (linux_memory_call(LINUX_SYS_linux_mmap, (long)args,
	    0, 0, 0, 0));
#else
	return (linux_memory_call6(LINUX_SYS_linux_mmap2, address, length,
	    prot, flags, fd, offset));
#endif
}

static long
linux_memory_map_fd_prot(long address, long length, long prot, long flags,
    long fd)
{

	return (linux_memory_map_fd_offset(address, length, prot, flags, fd, 0));
}

static long
linux_memory_map_fd(long address, long length, long flags, long fd)
{

	return (linux_memory_map_fd_prot(address, length, 3, flags, fd));
}

static long
linux_memory_map(long address, long length, long flags)
{

	return (linux_memory_map_fd(address, length, flags, -1));
}

static int
linux_memory_error(long value)
{

	return ((unsigned long)value >= (unsigned long)-4095);
}

static int
linux_memory_expect_bus(volatile unsigned char *address)
{
	long child;
	int status;

	child = linux_memory_call(LINUX_SYS_linux_clone, 17, 0, 0, 0, 0);
	if (linux_memory_error(child))
		return (1);
	if (child == 0) {
		status = *address;
		linux_memory_call(LINUX_SYS_linux_exit, status, 0, 0, 0, 0);
		return (1);
	}
	status = -1;
	return (linux_memory_call(LINUX_SYS_linux_wait4, child, (long)&status,
	    0, 0, 0) != child || (status & 0x7f) != 7);
}

static int
linux_memory_split_probe(void)
{
	volatile unsigned char *data, *guard, *blocker;
	long base, moved, destination, result, child, blocker_map;
	int flags, status;

	flags = LINUX_MAP_PRIVATE | LINUX_MAP_ANON;
	base = linux_memory_map(0, 7 * 4096, flags);
	if (linux_memory_error(base))
		return (147);
	data = (volatile unsigned char *)base;
	data[0] = 0x12;
	data[4096] = 0x34;
	data[8192] = 0x56;
	if (linux_memory_call(LINUX_SYS_munmap, base + 3 * 4096,
	    4 * 4096, 0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_linux_madvise, base + 4096,
	    4096, LINUX_MADV_DONTDUMP, 0, 0) != 0)
		return (148);
	if (linux_memory_call(LINUX_SYS_linux_mremap, base, 3 * 4096,
	    4 * 4096, LINUX_MREMAP_MAYMOVE, 0) != -14 ||
	    data[0] != 0x12 || data[4096] != 0x34 || data[8192] != 0x56)
		return (149);
	if (linux_memory_call(LINUX_SYS_linux_madvise, base + 4096,
	    4096, LINUX_MADV_DODUMP, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_linux_mprotect, base + 8192,
	    4096, 1, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base, 3 * 4096,
	    4 * 4096, LINUX_MREMAP_MAYMOVE, 0) != -14 ||
	    data[0] != 0x12 || data[4096] != 0x34 || data[8192] != 0x56 ||
	    linux_memory_call(LINUX_SYS_linux_mprotect, base + 8192,
	    4096, 3, 0, 0) != 0)
		return (158);
	child = linux_memory_call(LINUX_SYS_linux_clone, 17, 0, 0, 0, 0);
	if (linux_memory_error(child))
		return (159);
	if (child == 0) {
		linux_memory_call(LINUX_SYS_linux_exit, 0, 0, 0, 0, 0);
		return (160);
	}
	status = -1;
	if (linux_memory_call(LINUX_SYS_linux_wait4, child, (long)&status,
	    0, 0, 0) != child || status != 0)
		return (161);
	if (linux_memory_call(LINUX_SYS_linux_mremap, base, 3 * 4096,
	    4 * 4096, 0, 0) != base || data[3 * 4096] != 0)
		return (150);
	data[4 * 4096 - 1] = 0x78;
	blocker_map = linux_memory_map(base + 6 * 4096, 4096,
	    flags | LINUX_MAP_FIXED);
	if (blocker_map != base + 6 * 4096)
		return (151);
	blocker = (volatile unsigned char *)blocker_map;
	blocker[0] = 0xab;
	if (linux_memory_call(LINUX_SYS_linux_mremap, blocker_map, 4096,
	    4096, LINUX_MREMAP_FIXED | LINUX_MREMAP_MAYMOVE,
	    base + 4 * 4096) != base + 4 * 4096)
		return (151);
	blocker = (volatile unsigned char *)(base + 4 * 4096);
	if (linux_memory_call(LINUX_SYS_linux_mremap, base, 5 * 4096,
	    6 * 4096, LINUX_MREMAP_MAYMOVE, 0) != -14 ||
	    data[0] != 0x12 || data[4 * 4096 - 1] != 0x78 ||
	    blocker[0] != 0xab)
		return (208);
	moved = linux_memory_call(LINUX_SYS_linux_mremap, base, 4 * 4096,
	    5 * 4096, LINUX_MREMAP_MAYMOVE, 0);
	if (linux_memory_error(moved) || moved == base)
		return (152);
	data = (volatile unsigned char *)moved;
	if (data[0] != 0x12 || data[4096] != 0x34 || data[8192] != 0x56 ||
	    data[4 * 4096 - 1] != 0x78 || data[4 * 4096] != 0 ||
	    blocker[0] != 0xab ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base, 4 * 4096,
	    5 * 4096, 0, 0) != -14 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base, 4 * 4096,
	    4 * 4096, 0, 0) != base ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base, 4 * 4096,
	    3 * 4096, 0, 0) != base || blocker[0] != 0xab)
		return (153);
	destination = linux_memory_map(0, 6 * 4096, flags);
	if (linux_memory_error(destination))
		return (154);
	guard = (volatile unsigned char *)destination;
	guard[0] = 0x9a;
	guard[6 * 4096 - 1] = 0xbc;
	result = linux_memory_call(LINUX_SYS_linux_mremap, moved,
	    5 * 4096, 3 * 4096, LINUX_MREMAP_FIXED | LINUX_MREMAP_MAYMOVE,
	    destination + 4096);
	if (result != destination + 4096)
		return (155);
	data = (volatile unsigned char *)result;
	if (data[0] != 0x12 || data[4096] != 0x34 || data[8192] != 0x56 ||
	    guard[0] != 0x9a || guard[6 * 4096 - 1] != 0xbc ||
	    linux_memory_call(LINUX_SYS_munmap, result + 4096, 4096,
	    0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, result, 3 * 4096,
	    4 * 4096, 0, 0) != -14 || data[0] != 0x12 || data[8192] != 0x56)
		return (156);
	moved = linux_memory_call(LINUX_SYS_linux_mremap, result,
	    3 * 4096, 4096, LINUX_MREMAP_FIXED | LINUX_MREMAP_MAYMOVE,
	    destination + 4 * 4096);
	if (moved != destination + 4 * 4096 ||
	    *(volatile unsigned char *)moved != 0x12 ||
	    guard[0] != 0x9a || guard[6 * 4096 - 1] != 0xbc ||
	    linux_memory_call(LINUX_SYS_linux_mremap, result, 4096,
	    8192, 0, 0) != -14 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, result + 2 * 4096,
	    4096, 8192, 0, 0) != -14)
		return (177);
	if (linux_memory_call(LINUX_SYS_munmap, destination, 6 * 4096,
	    0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, base + 4 * 4096, 4096,
	    0, 0, 0) != 0)
		return (157);
	return (0);
}

static int
linux_memory_fixed_failure_probe(void)
{
	volatile unsigned char *data, *guard;
	unsigned char resident[2];
	long base, destination;
	int flags, move_flags;

	flags = LINUX_MAP_PRIVATE | LINUX_MAP_ANON;
	move_flags = LINUX_MREMAP_FIXED | LINUX_MREMAP_MAYMOVE;
	base = linux_memory_map(0, 4 * 4096, flags);
	destination = linux_memory_map(0, 4 * 4096, flags);
	if (linux_memory_error(base) || linux_memory_error(destination))
		return (100);
	data = (volatile unsigned char *)base;
	guard = (volatile unsigned char *)destination;
	data[0] = 0x73;
	data[3 * 4096] = 0x95;
	guard[0] = 0x17;
	guard[3 * 4096] = 0x39;
	if (linux_memory_call(LINUX_SYS_munmap, base + 4096,
	    4096, 0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base + 4096,
	    4096, 4096, move_flags, destination + 4096) != -14 ||
	    linux_memory_call(LINUX_SYS_linux_mincore, destination + 4096,
	    4096, (long)resident, 0, 0) != -12 ||
	    data[0] != 0x73 || data[3 * 4096] != 0x95 ||
	    guard[0] != 0x17 || guard[3 * 4096] != 0x39)
		return (101);
	if (linux_memory_call(LINUX_SYS_linux_mremap, base, 3 * 4096,
	    2 * 4096, move_flags, destination + 4096) != -14 ||
	    linux_memory_call(LINUX_SYS_linux_mincore, destination + 4096,
	    2 * 4096, (long)resident, 0, 0) != -12 ||
	    linux_memory_call(LINUX_SYS_linux_mincore, base + 2 * 4096,
	    4096, (long)resident, 0, 0) != -12 ||
	    data[0] != 0x73 || data[3 * 4096] != 0x95 ||
	    guard[0] != 0x17 || guard[3 * 4096] != 0x39)
		return (102);
	if (linux_memory_map(destination + 4096, 4096,
	    flags | LINUX_MAP_FIXED) != destination + 4096 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base, 0,
	    4096, move_flags, destination + 4096) != -22 ||
	    linux_memory_call(LINUX_SYS_linux_mincore, destination + 4096,
	    4096, (long)resident, 0, 0) != -12 ||
	    data[0] != 0x73 || data[3 * 4096] != 0x95 ||
	    guard[0] != 0x17 || guard[3 * 4096] != 0x39)
		return (103);
	if (linux_memory_call(LINUX_SYS_munmap, base, 4 * 4096,
	    0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, destination, 4 * 4096,
	    0, 0, 0) != 0)
		return (104);
	return (0);
}

static int
linux_memory_adjacent_probe(void)
{
	volatile unsigned char *data, *other_data;
	long base, other;
	int flags;

	flags = LINUX_MAP_PRIVATE | LINUX_MAP_ANON;
	base = linux_memory_map(0, 6 * 4096, flags);
	if (linux_memory_error(base) ||
	    linux_memory_call(LINUX_SYS_munmap, base + 2 * 4096,
	    4 * 4096, 0, 0, 0) != 0)
		return (209);
	data = (volatile unsigned char *)base;
	data[0] = 0x27;
	other = linux_memory_map(base + 4 * 4096, 2 * 4096,
	    flags | LINUX_MAP_FIXED);
	if (other != base + 4 * 4096)
		return (210);
	other_data = (volatile unsigned char *)other;
	other_data[0] = 0x49;
	if (linux_memory_call(LINUX_SYS_linux_mremap, other, 2 * 4096,
	    2 * 4096, LINUX_MREMAP_FIXED | LINUX_MREMAP_MAYMOVE,
	    base + 2 * 4096) != base + 2 * 4096)
		return (210);
	if (linux_memory_call(LINUX_SYS_linux_mremap, base, 4 * 4096,
	    5 * 4096, 0, 0) != -14 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base, 4 * 4096,
	    5 * 4096, LINUX_MREMAP_MAYMOVE, 0) != -14 ||
	    data[0] != 0x27 || data[2 * 4096] != 0x49 ||
	    linux_memory_call(LINUX_SYS_munmap, base, 4 * 4096, 0, 0, 0) != 0)
		return (211);
	return (0);
}

static int
linux_memory_offset_probe(void)
{
	static const char name[] = "six-remap-offset";
	volatile unsigned char *file, *data, *guard, *kept_data, *alias;
	long fd, control, base, source, destination, moved;
	int flags, move_flags;

	fd = linux_memory_call(LINUX_SYS_linux_memfd_create, (long)name,
	    0, 0, 0, 0);
	if (linux_memory_error(fd) ||
	    linux_memory_call(LINUX_SYS_linux_ftruncate, fd, 4 * 4096,
	    0, 0, 0) != 0)
		return (105);
	control = linux_memory_map_fd(0, 4 * 4096, LINUX_MAP_SHARED, fd);
	flags = LINUX_MAP_PRIVATE | LINUX_MAP_ANON;
	base = linux_memory_map(0, 6 * 4096, flags);
	if (linux_memory_error(control) || linux_memory_error(base))
		return (105);
	file = (volatile unsigned char *)control;
	file[0] = 0x10;
	file[4096] = 0x21;
	file[2 * 4096] = 0x32;
	file[3 * 4096] = 0x43;
	guard = (volatile unsigned char *)base;
	guard[0] = 0x54;
	guard[4 * 4096] = 0x65;
	source = base + 4096;
	if (linux_memory_map_fd_offset(source, 2 * 4096, 3,
	    LINUX_MAP_PRIVATE | LINUX_MAP_FIXED, fd, 4096) != source ||
	    linux_memory_call(LINUX_SYS_munmap, base + 3 * 4096,
	    4096, 0, 0, 0) != 0)
		return (106);
	data = (volatile unsigned char *)source;
	if (data[0] != 0x21 || data[4096] != 0x32 ||
	    linux_memory_call(LINUX_SYS_linux_mprotect, source + 4096,
	    4096, 2, 0, 0) != 0)
		return (106);
	data[0] = 0xa1;
	data[4096] = 0xb2;
	if (linux_memory_call(LINUX_SYS_linux_mprotect, source + 4096,
	    4096, 3, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, source, 2 * 4096,
	    3 * 4096, 0, 0) != source || data[0] != 0xa1 ||
	    data[4096] != 0xb2 || data[2 * 4096] != 0x43 ||
	    file[4096] != 0x21 || file[2 * 4096] != 0x32 ||
	    guard[0] != 0x54 || guard[4 * 4096] != 0x65)
		return (107);
	destination = linux_memory_map(0, 5 * 4096, flags);
	if (linux_memory_error(destination))
		return (108);
	guard = (volatile unsigned char *)destination;
	guard[0] = 0x76;
	guard[4 * 4096] = 0x87;
	move_flags = LINUX_MREMAP_FIXED | LINUX_MREMAP_MAYMOVE;
	moved = linux_memory_call(LINUX_SYS_linux_mremap, source, 3 * 4096,
	    3 * 4096, move_flags | LINUX_MREMAP_DONTUNMAP,
	    destination + 4096);
	if (moved != destination + 4096)
		return (108);
	kept_data = (volatile unsigned char *)moved;
	if (kept_data[0] != 0xa1 || kept_data[4096] != 0xb2 ||
	    kept_data[2 * 4096] != 0x43 || data[0] != 0x21 ||
	    data[4096] != 0x32 || data[2 * 4096] != 0x43 ||
	    guard[0] != 0x76 || guard[4 * 4096] != 0x87 ||
	    linux_memory_call(LINUX_SYS_munmap, base, 6 * 4096,
	    0, 0, 0) != 0)
		return (109);
	base = linux_memory_map(0, 4 * 4096, flags);
	if (linux_memory_error(base))
		return (110);
	guard = (volatile unsigned char *)base;
	guard[0] = 0x98;
	guard[3 * 4096] = 0xa9;
	if (linux_memory_call(LINUX_SYS_linux_mremap, control + 4096,
	    0, 2 * 4096, move_flags, base + 4096) != base + 4096)
		return (110);
	alias = (volatile unsigned char *)(base + 4096);
	if (alias[0] != 0x21 || alias[4096] != 0x32)
		return (111);
	alias[4096] = 0xc3;
	if (file[2 * 4096] != 0xc3 || file[0] != 0x10 ||
	    file[4096] != 0x21 || kept_data[4096] != 0xb2 ||
	    guard[0] != 0x98 || guard[3 * 4096] != 0xa9 ||
	    linux_memory_call(LINUX_SYS_munmap, base, 4 * 4096,
	    0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, destination, 5 * 4096,
	    0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, control, 4 * 4096,
	    0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_close, fd, 0, 0, 0, 0) != 0)
		return (111);
	return (0);
}

static int
linux_memory_private_boundary_probe(void)
{
	static const char name[] = "six-remap-private-boundary";
	volatile unsigned char *file, *data, *other_data, *guard;
	unsigned char resident[2];
	long fd, control, base, source, other, destination;
	int flags, move_flags;

	fd = linux_memory_call(LINUX_SYS_linux_memfd_create, (long)name,
	    0, 0, 0, 0);
	if (linux_memory_error(fd) ||
	    linux_memory_call(LINUX_SYS_linux_ftruncate, fd, 4 * 4096,
	    0, 0, 0) != 0)
		return (112);
	control = linux_memory_map_fd(0, 4 * 4096, LINUX_MAP_SHARED, fd);
	flags = LINUX_MAP_PRIVATE | LINUX_MAP_ANON;
	base = linux_memory_map(0, 6 * 4096, flags);
	destination = linux_memory_map(0, 4 * 4096, flags);
	if (linux_memory_error(control) || linux_memory_error(base) ||
	    linux_memory_error(destination))
		return (112);
	file = (volatile unsigned char *)control;
	file[4096] = 0x21;
	file[2 * 4096] = 0x32;
	source = base + 4096;
	other = base + 4 * 4096;
	if (linux_memory_map_fd_offset(source, 4096, 3,
	    LINUX_MAP_PRIVATE | LINUX_MAP_FIXED, fd, 4096) != source ||
	    linux_memory_map_fd_offset(other, 4096, 3,
	    LINUX_MAP_PRIVATE | LINUX_MAP_FIXED, fd, 2 * 4096) != other)
		return (113);
	data = (volatile unsigned char *)source;
	other_data = (volatile unsigned char *)other;
	data[0] = 0xa1;
	other_data[0] = 0xb2;
	move_flags = LINUX_MREMAP_FIXED | LINUX_MREMAP_MAYMOVE;
	if (linux_memory_call(LINUX_SYS_linux_mremap, other, 4096,
	    4096, move_flags, source + 4096) != source + 4096 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, source, 2 * 4096,
	    3 * 4096, LINUX_MREMAP_MAYMOVE, 0) != -14 ||
	    data[0] != 0xa1 || data[4096] != 0xb2 ||
	    file[4096] != 0x21 || file[2 * 4096] != 0x32)
		return (114);
	guard = (volatile unsigned char *)destination;
	guard[0] = 0x43;
	guard[3 * 4096] = 0x54;
	if (linux_memory_call(LINUX_SYS_linux_mremap, source, 2 * 4096,
	    2 * 4096, move_flags, destination + 4096) != -14 ||
	    linux_memory_call(LINUX_SYS_linux_mincore, destination + 4096,
	    2 * 4096, (long)resident, 0, 0) != -12 ||
	    data[0] != 0xa1 || data[4096] != 0xb2 ||
	    guard[0] != 0x43 || guard[3 * 4096] != 0x54 ||
	    linux_memory_call(LINUX_SYS_munmap, base, 6 * 4096,
	    0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, destination, 4 * 4096,
	    0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, control, 4 * 4096,
	    0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_close, fd, 0, 0, 0, 0) != 0)
		return (115);
	return (0);
}

static int
linux_memory_coalesce_probe(void)
{
	volatile unsigned char *data, *guard, *moved;
	long base, destination, result;
	int flags, mode;

	flags = LINUX_MAP_PRIVATE | LINUX_MAP_ANON;
	for (mode = 0; mode != 2; mode++) {
		base = linux_memory_map(0, 3 * 4096, flags);
		destination = linux_memory_map(0, 3 * 4096, flags);
		if (linux_memory_error(base) || linux_memory_error(destination))
			return (253);
		data = (volatile unsigned char *)base;
		guard = (volatile unsigned char *)destination;
		data[0] = 0x25;
		data[4096] = 0x37;
		data[8192] = 0x49;
		guard[0] = 0x5b;
		guard[8192] = 0x6d;
		result = linux_memory_call(LINUX_SYS_linux_mremap, base + 4096,
		    4096, 4096, LINUX_MREMAP_FIXED | LINUX_MREMAP_MAYMOVE,
		    destination + 4096);
		if (result != destination + 4096)
			return (253);
		moved = (volatile unsigned char *)result;
		if (mode == 0)
			result = linux_memory_call(LINUX_SYS_linux_mremap, base,
			    4096, 8192, 0, 0);
		else
			result = linux_memory_map(base + 4096, 4096,
			    flags | LINUX_MAP_FIXED);
		if (result != base + (mode == 0 ? 0 : 4096) ||
		    data[0] != 0x25 || data[4096] != 0 ||
		    data[8192] != 0x49 || moved[0] != 0x37 ||
		    guard[0] != 0x5b || guard[8192] != 0x6d)
			return (253);
		data[4096] = 0xa1;
		if (moved[0] != 0x37 || data[0] != 0x25 ||
		    data[8192] != 0x49 || guard[0] != 0x5b ||
		    guard[8192] != 0x6d ||
		    linux_memory_call(LINUX_SYS_munmap, base, 3 * 4096,
		    0, 0, 0) != 0 ||
		    linux_memory_call(LINUX_SYS_munmap, destination, 3 * 4096,
		    0, 0, 0) != 0)
			return (253);
	}
	return (0);
}

static int
linux_memory_fork_fragments_probe(void)
{
	volatile unsigned char *data;
	long base, child;
	int status;

	base = linux_memory_map(0, 4 * 4096,
	    LINUX_MAP_PRIVATE | LINUX_MAP_ANON);
	if (linux_memory_error(base))
		return (208);
	data = (volatile unsigned char *)base;
	data[0] = 0x19;
	data[4096] = 0x27;
	data[8192] = 0x35;
	if (linux_memory_call(LINUX_SYS_munmap, base + 3 * 4096,
	    4096, 0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_linux_mprotect, base + 4096,
	    4096, 1, 0, 0) != 0)
		return (209);
	child = linux_memory_call(LINUX_SYS_linux_clone, 17, 0, 0, 0, 0);
	if (linux_memory_error(child))
		return (210);
	if (child == 0) {
		status = linux_memory_call(LINUX_SYS_linux_mprotect,
		    base + 4096, 4096, 3, 0, 0) != 0 ||
		    linux_memory_call(LINUX_SYS_linux_mremap, base, 3 * 4096,
		    4 * 4096, 0, 0) != base;
		if (status == 0) {
			status = data[0] != 0x19 || data[4096] != 0x27 ||
			    data[8192] != 0x35 || data[12288] != 0;
			data[0] = 0xa1;
			data[4096] = 0xb2;
			data[8192] = 0xc3;
			data[12288] = 0xd4;
		}
		linux_memory_call(LINUX_SYS_linux_exit, status, 0, 0, 0, 0);
		return (211);
	}
	status = -1;
	if (linux_memory_call(LINUX_SYS_linux_wait4, child, (long)&status,
	    0, 0, 0) != child || status != 0 ||
	    data[0] != 0x19 || data[4096] != 0x27 || data[8192] != 0x35)
		return (212);
	if (linux_memory_call(LINUX_SYS_linux_mprotect, base + 4096,
	    4096, 3, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base, 3 * 4096,
	    4 * 4096, 0, 0) != base ||
	    data[0] != 0x19 || data[4096] != 0x27 || data[8192] != 0x35 ||
	    data[12288] != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, base, 4 * 4096,
	    0, 0, 0) != 0)
		return (213);
	return (0);
}

static int
linux_memory_lineage_probe(void)
{
	volatile unsigned char *data, *guard;
	long base, destination, child;
	int flags, move_flags, status;

	flags = LINUX_MAP_PRIVATE | LINUX_MAP_ANON;
	base = linux_memory_map(0, 6 * 4096, flags);
	destination = linux_memory_map(0, 6 * 4096, flags);
	if (linux_memory_error(base) || linux_memory_error(destination))
		return (116);
	data = (volatile unsigned char *)base;
	data[0] = 0x12;
	data[4096] = 0x34;
	if (linux_memory_call(LINUX_SYS_munmap, base + 2 * 4096,
	    4 * 4096, 0, 0, 0) != 0)
		return (116);
	child = linux_memory_call(LINUX_SYS_linux_clone, 17, 0, 0, 0, 0);
	if (linux_memory_error(child))
		return (117);
	if (child == 0) {
		linux_memory_call(LINUX_SYS_linux_exit, 0, 0, 0, 0, 0);
		return (117);
	}
	status = -1;
	if (linux_memory_call(LINUX_SYS_linux_wait4, child, (long)&status,
	    0, 0, 0) != child || status != 0 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base, 2 * 4096,
	    3 * 4096, 0, 0) != base)
		return (118);
	data[2 * 4096] = 0x56;
	guard = (volatile unsigned char *)destination;
	guard[0] = 0x78;
	guard[5 * 4096] = 0x9a;
	move_flags = LINUX_MREMAP_FIXED | LINUX_MREMAP_MAYMOVE;
	if (linux_memory_call(LINUX_SYS_linux_mremap, base + 2 * 4096,
	    4096, 4096, move_flags, destination + 4096) !=
	    destination + 4096 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base, 4096,
	    4096, move_flags, destination + 2 * 4096) !=
	    destination + 2 * 4096)
		return (119);
	data = (volatile unsigned char *)(destination + 4096);
	if (linux_memory_call(LINUX_SYS_linux_mremap, destination + 4096,
	    2 * 4096, 3 * 4096, LINUX_MREMAP_MAYMOVE, 0) != -14 ||
	    data[0] != 0x56 || data[4096] != 0x12 ||
	    guard[0] != 0x78 || guard[5 * 4096] != 0x9a)
		return (120);
	/* Rejoin the same fragments in their original order. */
	if (linux_memory_call(LINUX_SYS_linux_mremap, destination + 4096,
	    4096, 4096, move_flags, destination + 3 * 4096) !=
	    destination + 3 * 4096 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, destination + 2 * 4096,
	    4096, 4096, move_flags, destination + 4096) !=
	    destination + 4096 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base + 4096,
	    4096, 4096, move_flags, destination + 2 * 4096) !=
	    destination + 2 * 4096 ||
	    linux_memory_call(LINUX_SYS_munmap, destination + 4 * 4096,
	    4096, 0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, destination + 4096,
	    3 * 4096, 4 * 4096, 0, 0) != destination + 4096 ||
	    data[0] != 0x12 || data[4096] != 0x34 ||
	    data[2 * 4096] != 0x56 || data[3 * 4096] != 0 ||
	    guard[0] != 0x78 || guard[5 * 4096] != 0x9a ||
	    linux_memory_call(LINUX_SYS_munmap, destination, 6 * 4096,
	    0, 0, 0) != 0)
		return (121);
	return (0);
}

static int
linux_memory_locked(long *locked)
{
	static const char path[] = "/proc/self/status";
	static const char key[] = "VmLck:";
	char input[256], line[128];
	unsigned long value;
	long fd, count, i;
	unsigned int used, j;
	int error;

	fd = linux_memory_call(LINUX_SYS_linux_openat, -100, (long)path,
	    0, 0, 0);
	if (linux_memory_error(fd))
		return (1);
	used = 0;
	error = 1;
	for (;;) {
		count = linux_memory_call(LINUX_SYS_read, fd, (long)input,
		    sizeof(input), 0, 0);
		if (count <= 0)
			break;
		for (i = 0; i < count; i++) {
			if (input[i] != '\n') {
				if (used < sizeof(line))
					line[used++] = input[i];
				continue;
			}
			for (j = 0; j < sizeof(key) - 1 && j < used; j++) {
				if (line[j] != key[j])
					break;
			}
			if (j != sizeof(key) - 1) {
				used = 0;
				continue;
			}
			if (used == sizeof(line))
				goto out;
			while (j < used && (line[j] == ' ' || line[j] == '\t'))
				j++;
			if (j == used || line[j] < '0' || line[j] > '9')
				goto out;
			value = 0;
			while (j < used && line[j] >= '0' && line[j] <= '9') {
				if (value > ((~0UL >> 1) - (line[j] - '0')) / 10)
					goto out;
				value = value * 10 + line[j++] - '0';
			}
			while (j < used && (line[j] == ' ' || line[j] == '\t'))
				j++;
			if (j + 2 != used || line[j] != 'k' || line[j + 1] != 'B')
				goto out;
			*locked = value;
			error = 0;
			goto out;
		}
	}
out:
	if (linux_memory_call(LINUX_SYS_close, fd, 0, 0, 0, 0) != 0)
		error = 1;
	return (error);
}

static int
linux_memory_wire_probe(void)
{
	volatile unsigned char *data, *guard, *moved_data;
	unsigned char resident[2];
	long base, destination, moved, kept;
	long initial, locked;
	int flags;

	if (linux_memory_locked(&initial) != 0 ||
	    (unsigned long)initial > (~0UL >> 1) - 16)
		return (221);
	flags = LINUX_MAP_PRIVATE | LINUX_MAP_ANON;
	base = linux_memory_map(0, 6 * 4096, flags);
	if (linux_memory_error(base) ||
	    linux_memory_call(LINUX_SYS_munmap, base + 2 * 4096,
	    4 * 4096, 0, 0, 0) != 0)
		return (212);
	data = (volatile unsigned char *)base;
	data[0] = 0x61;
	data[4096] = 0x83;
	if (linux_memory_call(LINUX_SYS_mlock, base, 2 * 4096, 0, 0, 0) != 0)
		return (213);
	if (linux_memory_locked(&locked) != 0 || locked != initial + 8)
		return (222);
	if (linux_memory_call(LINUX_SYS_mlock, base, 2 * 4096, 0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_mlock, base + 4096,
	    4096, 0, 0, 0) != 0 ||
	    linux_memory_locked(&locked) != 0 || locked != initial + 8)
		return (239);
	if (linux_memory_call(LINUX_SYS_mlock, base + 4096,
	    2 * 4096, 0, 0, 0) != -12 ||
	    linux_memory_locked(&locked) != 0 || locked != initial + 8)
		return (240);
	if (linux_memory_call(LINUX_SYS_linux_mremap, base, 2 * 4096,
	    3 * 4096, 0, 0) != base ||
	    linux_memory_locked(&locked) != 0 || locked != initial + 12 ||
	    linux_memory_call(LINUX_SYS_linux_mincore, base + 2 * 4096,
	    4096, (long)resident, 0, 0) != 0 || (resident[0] & 1) == 0 ||
	    data[0] != 0x61 || data[4096] != 0x83 || data[2 * 4096] != 0)
		return (241);
	data[2 * 4096] = 0xa4;
	if (linux_memory_call(LINUX_SYS_linux_mremap, base, 3 * 4096,
	    4 * 4096, 0, 0) != base ||
	    linux_memory_locked(&locked) != 0 || locked != initial + 16 ||
	    linux_memory_call(LINUX_SYS_linux_mincore, base + 3 * 4096,
	    4096, (long)resident, 0, 0) != 0 || (resident[0] & 1) == 0 ||
	    data[0] != 0x61 || data[4096] != 0x83 ||
	    data[2 * 4096] != 0xa4 || data[3 * 4096] != 0)
		return (242);
	if (linux_memory_call(LINUX_SYS_linux_mremap, base, 4 * 4096,
	    2 * 4096, 0, 0) != base ||
	    linux_memory_locked(&locked) != 0 || locked != initial + 8 ||
	    data[0] != 0x61 || data[4096] != 0x83)
		return (243);
	destination = linux_memory_map(0, 6 * 4096, flags);
	if (linux_memory_error(destination))
		return (214);
	guard = (volatile unsigned char *)destination;
	guard[0] = 0x17;
	guard[5 * 4096] = 0x28;
	if (linux_memory_call(LINUX_SYS_mlock, destination + 4096,
	    2 * 4096, 0, 0, 0) != 0)
		return (214);
	if (linux_memory_locked(&locked) != 0 || locked != initial + 16)
		return (223);
	moved = linux_memory_call(LINUX_SYS_linux_mremap, base, 2 * 4096,
	    2 * 4096, LINUX_MREMAP_FIXED | LINUX_MREMAP_MAYMOVE,
	    destination + 4096);
	if (moved != destination + 4096 ||
	    linux_memory_call(LINUX_SYS_linux_mincore, moved, 2 * 4096,
	    (long)resident, 0, 0) != 0 || (resident[0] & 1) == 0 ||
	    (resident[1] & 1) == 0)
		return (215);
	if (linux_memory_locked(&locked) != 0 || locked != initial + 8)
		return (224);
	moved_data = (volatile unsigned char *)moved;
	if (moved_data[0] != 0x61 || moved_data[4096] != 0x83 ||
	    guard[0] != 0x17 || guard[5 * 4096] != 0x28 ||
	    linux_memory_call(LINUX_SYS_linux_mincore, base, 2 * 4096,
	    (long)resident, 0, 0) != -12)
		return (216);
	moved = linux_memory_call(LINUX_SYS_linux_mremap, moved, 2 * 4096,
	    4096, LINUX_MREMAP_FIXED | LINUX_MREMAP_MAYMOVE,
	    destination + 4 * 4096);
	if (moved != destination + 4 * 4096 ||
	    linux_memory_call(LINUX_SYS_linux_mincore, moved, 4096,
	    (long)resident, 0, 0) != 0 || (resident[0] & 1) == 0 ||
	    *(volatile unsigned char *)moved != 0x61 ||
	    guard[0] != 0x17 || guard[5 * 4096] != 0x28)
		return (217);
	if (linux_memory_locked(&locked) != 0 || locked != initial + 4)
		return (225);
	kept = linux_memory_call(LINUX_SYS_linux_mremap, moved, 4096,
	    4096, LINUX_MREMAP_MAYMOVE | LINUX_MREMAP_DONTUNMAP, 0);
	if (linux_memory_error(kept) || kept == moved)
		return (129);
	if (linux_memory_call(LINUX_SYS_linux_mincore, kept, 4096,
	    (long)resident, 0, 0) != 0 || (resident[0] & 1) == 0 ||
	    linux_memory_call(LINUX_SYS_linux_mincore, moved, 4096,
	    (long)resident, 0, 0) != 0 || (resident[0] & 1) != 0)
		return (218);
	if (linux_memory_locked(&locked) != 0 || locked != initial + 4)
		return (226);
	moved_data = (volatile unsigned char *)kept;
	if (moved_data[0] != 0x61 || *(volatile unsigned char *)moved != 0 ||
	    linux_memory_call(LINUX_SYS_munlock, kept, 4096, 0, 0, 0) != 0)
		return (219);
	if (linux_memory_locked(&locked) != 0 || locked != initial)
		return (227);
	moved_data[0] = 0x92;
	if (*(volatile unsigned char *)moved != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, kept, 4096, 0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, destination, 6 * 4096,
	    0, 0, 0) != 0)
		return (220);
	return (0);
}

static int
linux_memory_wire_move_probe(void)
{
	volatile unsigned char *data, *blocker, *guard;
	unsigned char resident[4];
	long base, moved, destination, result, initial, locked;
	int flags;

	if (linux_memory_locked(&initial) != 0 ||
	    (unsigned long)initial > (~0UL >> 1) - 28)
		return (244);
	flags = LINUX_MAP_PRIVATE | LINUX_MAP_ANON;
	base = linux_memory_map(0, 6 * 4096, flags);
	if (linux_memory_error(base))
		return (244);
	data = (volatile unsigned char *)base;
	data[0] = 0x61;
	data[4096] = 0x83;
	blocker = (volatile unsigned char *)(base + 2 * 4096);
	blocker[0] = 0x17;
	blocker[3 * 4096] = 0x28;
	if (linux_memory_call(LINUX_SYS_mlock, base, 2 * 4096, 0, 0, 0) != 0 ||
	    linux_memory_locked(&locked) != 0 || locked != initial + 8)
		return (245);
	moved = linux_memory_call(LINUX_SYS_linux_mremap, base, 2 * 4096,
	    3 * 4096, LINUX_MREMAP_MAYMOVE, 0);
	if (linux_memory_error(moved) || moved == base ||
	    linux_memory_locked(&locked) != 0 || locked != initial + 12 ||
	    linux_memory_call(LINUX_SYS_linux_mincore, moved, 3 * 4096,
	    (long)resident, 0, 0) != 0 || (resident[0] & 1) == 0 ||
	    (resident[1] & 1) == 0 || (resident[2] & 1) == 0)
		return (246);
	data = (volatile unsigned char *)moved;
	if (data[0] != 0x61 || data[4096] != 0x83 || data[2 * 4096] != 0 ||
	    blocker[0] != 0x17 || blocker[3 * 4096] != 0x28 ||
	    linux_memory_call(LINUX_SYS_linux_mincore, base, 2 * 4096,
	    (long)resident, 0, 0) != -12)
		return (247);
	data[2 * 4096] = 0xa4;
	destination = linux_memory_map(0, 8 * 4096, flags);
	if (linux_memory_error(destination))
		return (248);
	guard = (volatile unsigned char *)destination;
	guard[0] = 0x39;
	guard[7 * 4096] = 0x4a;
	if (linux_memory_call(LINUX_SYS_mlock, destination + 4096,
	    4 * 4096, 0, 0, 0) != 0 ||
	    linux_memory_locked(&locked) != 0 || locked != initial + 28)
		return (248);
	result = linux_memory_call(LINUX_SYS_linux_mremap, moved, 3 * 4096,
	    4 * 4096, LINUX_MREMAP_FIXED | LINUX_MREMAP_MAYMOVE,
	    destination + 4096);
	if (result != destination + 4096 ||
	    linux_memory_locked(&locked) != 0 || locked != initial + 16 ||
	    linux_memory_call(LINUX_SYS_linux_mincore, result, 4 * 4096,
	    (long)resident, 0, 0) != 0 || (resident[0] & 1) == 0 ||
	    (resident[1] & 1) == 0 || (resident[2] & 1) == 0 ||
	    (resident[3] & 1) == 0)
		return (249);
	data = (volatile unsigned char *)result;
	if (data[0] != 0x61 || data[4096] != 0x83 ||
	    data[2 * 4096] != 0xa4 || data[3 * 4096] != 0 ||
	    guard[0] != 0x39 || guard[7 * 4096] != 0x4a ||
	    linux_memory_call(LINUX_SYS_linux_mincore, moved, 3 * 4096,
	    (long)resident, 0, 0) != -12 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, result, 4 * 4096,
	    2 * 4096, 0, 0) != result ||
	    linux_memory_locked(&locked) != 0 || locked != initial + 8 ||
	    linux_memory_call(LINUX_SYS_munlock, result, 2 * 4096, 0, 0, 0) != 0 ||
	    linux_memory_locked(&locked) != 0 || locked != initial)
		return (250);
	if (linux_memory_call(LINUX_SYS_munmap, destination, 8 * 4096,
	    0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, base + 2 * 4096,
	    4 * 4096, 0, 0, 0) != 0)
		return (251);
	return (0);
}

static int
linux_memory_wire_alias_body(void)
{
	unsigned long long limit[2], address_limit[2], address_soft;
	volatile unsigned char *data, *alias, *guard;
	unsigned char resident[2];
	long base, duplicate, destination, locked;

	if (linux_memory_locked(&locked) != 0 || locked != 0)
		return (252);
	base = linux_memory_map(0, 3 * 4096, LINUX_MAP_SHARED | LINUX_MAP_ANON);
	if (linux_memory_error(base))
		return (252);
	data = (volatile unsigned char *)base;
	data[0] = 0x19;
	data[4096] = 0x28;
	data[2 * 4096] = 0x39;
	if (linux_memory_call(LINUX_SYS_mlock, base, 2 * 4096, 0, 0, 0) != 0 ||
	    linux_memory_locked(&locked) != 0 || locked != 8 ||
	    linux_memory_call(LINUX_SYS_linux_prlimit64, 0, 8,
	    0, (long)limit, 0) != 0)
		return (252);
	limit[0] = 8192;
	if (linux_memory_call(LINUX_SYS_linux_prlimit64, 0, 8,
	    (long)limit, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_linux_prlimit64, 0, 9,
	    0, (long)address_limit, 0) != 0)
		return (253);
	/* MEMLOCK must win when both growth limits would reject the request. */
	address_soft = address_limit[0];
	address_limit[0] = 0;
	if (linux_memory_call(LINUX_SYS_linux_prlimit64, 0, 9,
	    (long)address_limit, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base, 0,
	    4096, LINUX_MREMAP_MAYMOVE, 0) != -11 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base, 2 * 4096,
	    3 * 4096, LINUX_MREMAP_MAYMOVE, 0) != -11)
		return (253);
	address_limit[0] = address_soft;
	if (linux_memory_call(LINUX_SYS_linux_prlimit64, 0, 9,
	    (long)address_limit, 0, 0) != 0 ||
	    linux_memory_locked(&locked) != 0 || locked != 8 ||
	    data[0] != 0x19 || data[4096] != 0x28 || data[2 * 4096] != 0x39)
		return (253);
	destination = linux_memory_map(0, 3 * 4096,
	    LINUX_MAP_PRIVATE | LINUX_MAP_ANON);
	if (linux_memory_error(destination))
		return (253);
	guard = (volatile unsigned char *)destination;
	guard[0] = 0x17;
	guard[2 * 4096] = 0x28;
	limit[0] = 3 * 4096;
	if (linux_memory_call(LINUX_SYS_linux_prlimit64, 0, 8,
	    (long)limit, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_mlock, destination + 4096,
	    4096, 0, 0, 0) != 0)
		return (253);
	limit[0] = 8192;
	if (linux_memory_call(LINUX_SYS_linux_prlimit64, 0, 8,
	    (long)limit, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base, 0,
	    4096, LINUX_MREMAP_FIXED | LINUX_MREMAP_MAYMOVE,
	    destination + 4096) != -11 ||
	    linux_memory_call(LINUX_SYS_linux_mincore, destination + 4096,
	    4096, (long)resident, 0, 0) != -12 ||
	    linux_memory_locked(&locked) != 0 || locked != 8 ||
	    data[0] != 0x19 || data[4096] != 0x28 ||
	    guard[0] != 0x17 || guard[2 * 4096] != 0x28 ||
	    linux_memory_call(LINUX_SYS_munmap, destination, 3 * 4096,
	    0, 0, 0) != 0)
		return (253);
	limit[0] = 4 * 4096;
	if (linux_memory_call(LINUX_SYS_linux_prlimit64, 0, 8,
	    (long)limit, 0, 0) != 0)
		return (253);
	duplicate = linux_memory_call(LINUX_SYS_linux_mremap, base, 0,
	    2 * 4096, LINUX_MREMAP_MAYMOVE, 0);
	if (linux_memory_error(duplicate) || duplicate == base ||
	    linux_memory_locked(&locked) != 0 || locked != 16 ||
	    linux_memory_call(LINUX_SYS_linux_mincore, duplicate, 2 * 4096,
	    (long)resident, 0, 0) != 0 ||
	    (resident[0] & 1) == 0 || (resident[1] & 1) == 0)
		return (253);
	alias = (volatile unsigned char *)duplicate;
	if (alias[0] != 0x19 || alias[4096] != 0x28)
		return (253);
	alias[0] = 0x91;
	if (data[0] != 0x91 ||
	    linux_memory_call(LINUX_SYS_munlock, duplicate, 2 * 4096,
	    0, 0, 0) != 0 ||
	    linux_memory_locked(&locked) != 0 || locked != 8 ||
	    linux_memory_call(LINUX_SYS_mlock, duplicate, 4096, 0, 0, 0) != 0 ||
	    linux_memory_locked(&locked) != 0 || locked != 12 ||
	    linux_memory_call(LINUX_SYS_munmap, duplicate, 2 * 4096,
	    0, 0, 0) != 0 ||
	    linux_memory_locked(&locked) != 0 || locked != 8 ||
	    linux_memory_call(LINUX_SYS_linux_mincore, base, 2 * 4096,
	    (long)resident, 0, 0) != 0 ||
	    (resident[0] & 1) == 0 || (resident[1] & 1) == 0)
		return (253);
	destination = linux_memory_map(0, 5 * 4096,
	    LINUX_MAP_PRIVATE | LINUX_MAP_ANON);
	if (linux_memory_error(destination))
		return (254);
	guard = (volatile unsigned char *)destination;
	guard[0] = 0x17;
	guard[4 * 4096] = 0x28;
	if (linux_memory_call(LINUX_SYS_mlock, destination + 4096,
	    2 * 4096, 0, 0, 0) != 0 ||
	    linux_memory_locked(&locked) != 0 || locked != 16)
		return (254);
	duplicate = linux_memory_call(LINUX_SYS_linux_mremap, base, 0,
	    2 * 4096, LINUX_MREMAP_FIXED | LINUX_MREMAP_MAYMOVE,
	    destination + 4096);
	if (duplicate != destination + 4096 ||
	    linux_memory_locked(&locked) != 0 || locked != 16 ||
	    linux_memory_call(LINUX_SYS_linux_mincore, duplicate, 2 * 4096,
	    (long)resident, 0, 0) != 0 ||
	    (resident[0] & 1) == 0 || (resident[1] & 1) == 0)
		return (254);
	alias = (volatile unsigned char *)duplicate;
	if (alias[0] != 0x91 || alias[4096] != 0x28 ||
	    guard[0] != 0x17 || guard[4 * 4096] != 0x28)
		return (254);
	alias[4096] = 0xab;
	if (data[4096] != 0xab ||
	    linux_memory_call(LINUX_SYS_munmap, base, 2 * 4096, 0, 0, 0) != 0 ||
	    linux_memory_locked(&locked) != 0 || locked != 8 ||
	    linux_memory_call(LINUX_SYS_linux_mincore, duplicate, 2 * 4096,
	    (long)resident, 0, 0) != 0 ||
	    (resident[0] & 1) == 0 || (resident[1] & 1) == 0 ||
	    alias[0] != 0x91 || alias[4096] != 0xab ||
	    data[2 * 4096] != 0x39 ||
	    linux_memory_call(LINUX_SYS_munlock, duplicate, 2 * 4096,
	    0, 0, 0) != 0 ||
	    linux_memory_locked(&locked) != 0 || locked != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, destination, 5 * 4096,
	    0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, base + 2 * 4096,
	    4096, 0, 0, 0) != 0)
		return (255);
	return (0);
}

static int
linux_memory_wire_alias_probe(void)
{
	long child;
	int status;

	child = linux_memory_call(LINUX_SYS_linux_clone, 17, 0, 0, 0, 0);
	if (linux_memory_error(child))
		return (252);
	if (child == 0) {
		status = linux_memory_wire_alias_body();
		linux_memory_call(LINUX_SYS_linux_exit, status, 0, 0, 0, 0);
		return (252);
	}
	status = -1;
	if (linux_memory_call(LINUX_SYS_linux_wait4, child, (long)&status,
	    0, 0, 0) != child || (status & 0x7f) != 0)
		return (252);
	return ((status >> 8) & 0xff);
}

static int
linux_memory_wire_eof_body(void)
{
	static const char name[] = "six-wire-eof";
	unsigned long long limit[2];
	volatile unsigned char *data, *alias, *guard;
	unsigned char resident[4];
	long base, fd, duplicate, destination, moved, locked, child;
	int flags, status;

	if (linux_memory_locked(&locked) != 0 || locked != 0 ||
	    linux_memory_call(LINUX_SYS_linux_prlimit64, 0, 8,
	    0, (long)limit, 0) != 0)
		return (252);
	limit[0] = 24576;
	if (linux_memory_call(LINUX_SYS_linux_prlimit64, 0, 8,
	    (long)limit, 0, 0) != 0)
		return (252);
	fd = linux_memory_call(LINUX_SYS_linux_memfd_create, (long)name,
	    0, 0, 0, 0);
	if (linux_memory_error(fd) ||
	    linux_memory_call(LINUX_SYS_linux_ftruncate, fd, 4096, 0, 0, 0) != 0)
		return (252);
	flags = LINUX_MAP_PRIVATE | LINUX_MAP_ANON;
	base = linux_memory_map(0, 6 * 4096, flags);
	if (linux_memory_error(base) ||
	    linux_memory_map_fd(base, 4096, LINUX_MAP_SHARED | LINUX_MAP_FIXED,
	    fd) != base ||
	    linux_memory_call(LINUX_SYS_munmap, base + 4096, 4 * 4096,
	    0, 0, 0) != 0)
		return (252);
	data = (volatile unsigned char *)base;
	guard = (volatile unsigned char *)(base + 5 * 4096);
	data[0] = 0x4a;
	guard[0] = 0x6b;
	if (linux_memory_call(LINUX_SYS_mlock, base, 4096, 0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base, 4096,
	    3 * 4096, 0, 0) != base ||
	    linux_memory_locked(&locked) != 0 || locked != 12 ||
	    linux_memory_call(LINUX_SYS_linux_mincore, base, 3 * 4096,
	    (long)resident, 0, 0) != 0 || (resident[0] & 1) == 0 ||
	    (resident[1] & 1) != 0 || (resident[2] & 1) != 0 ||
	    data[0] != 0x4a || guard[0] != 0x6b ||
	    linux_memory_expect_bus(data + 4096) != 0)
		return (253);

	/* Unpopulated lock intent still consumes the virtual lock quota. */
	limit[0] = 12288;
	if (linux_memory_call(LINUX_SYS_linux_prlimit64, 0, 8,
	    (long)limit, 0, 0) != 0 ||
	    linux_memory_map(base + 4 * 4096, 4096,
	    flags | LINUX_MAP_FIXED) != base + 4 * 4096 ||
	    linux_memory_call(LINUX_SYS_mlock, base + 4 * 4096,
	    4096, 0, 0, 0) != -12 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base, 3 * 4096,
	    4 * 4096, 0, 0) != -11 ||
	    linux_memory_locked(&locked) != 0 || locked != 12 ||
	    linux_memory_call(LINUX_SYS_munmap, base + 4 * 4096,
	    4096, 0, 0, 0) != 0)
		return (253);
	limit[0] = 24576;
	if (linux_memory_call(LINUX_SYS_linux_prlimit64, 0, 8,
	    (long)limit, 0, 0) != 0)
		return (253);
	duplicate = linux_memory_call(LINUX_SYS_linux_mremap, base, 0,
	    3 * 4096, LINUX_MREMAP_MAYMOVE, 0);
	if (linux_memory_error(duplicate))
		return (253);
	alias = (volatile unsigned char *)duplicate;
	if (alias[0] != 0x4a ||
	    linux_memory_locked(&locked) != 0 || locked != 24 ||
	    linux_memory_expect_bus(alias + 4096) != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, duplicate,
	    3 * 4096, 0, 0, 0) != 0 ||
	    linux_memory_locked(&locked) != 0 || locked != 12)
		return (253);

	/* A fork must not inherit either physical wires or lock intent. */
	child = linux_memory_call(LINUX_SYS_linux_clone, 17, 0, 0, 0, 0);
	if (linux_memory_error(child))
		return (254);
	if (child == 0) {
		status = linux_memory_locked(&locked) != 0 || locked != 0 ||
		    data[0] != 0x4a;
		linux_memory_call(LINUX_SYS_linux_exit, status, 0, 0, 0, 0);
		return (254);
	}
	status = -1;
	if (linux_memory_call(LINUX_SYS_linux_wait4, child, (long)&status,
	    0, 0, 0) != child || status != 0 ||
	    linux_memory_locked(&locked) != 0 || locked != 12)
		return (254);
	destination = linux_memory_map(0, 6 * 4096, flags);
	if (linux_memory_error(destination))
		return (254);
	guard = (volatile unsigned char *)destination;
	guard[0] = 0x7c;
	guard[5 * 4096] = 0x8d;
	moved = linux_memory_call(LINUX_SYS_linux_mremap, base, 3 * 4096,
	    4 * 4096, LINUX_MREMAP_MAYMOVE | LINUX_MREMAP_FIXED,
	    destination + 4096);
	if (moved != destination + 4096 ||
	    linux_memory_locked(&locked) != 0 || locked != 16 ||
	    guard[0] != 0x7c || guard[5 * 4096] != 0x8d ||
	    ((volatile unsigned char *)base)[5 * 4096] != 0x6b ||
	    linux_memory_expect_bus((volatile unsigned char *)moved + 4096) != 0)
		return (254);

	/* Extending the file permits fault-time wiring of the missing pages. */
	if (linux_memory_call(LINUX_SYS_linux_ftruncate, fd,
	    4 * 4096, 0, 0, 0) != 0)
		return (255);
	data = (volatile unsigned char *)moved;
	if (data[0] != 0x4a || data[4096] != 0 || data[3 * 4096] != 0)
		return (255);
	data[4096] = 0x9e;
	data[3 * 4096] = 0xaf;
	if (linux_memory_locked(&locked) != 0 || locked != 16 ||
	    linux_memory_call(LINUX_SYS_linux_mincore, moved, 4 * 4096,
	    (long)resident, 0, 0) != 0 || (resident[0] & 1) == 0 ||
	    (resident[1] & 1) == 0 || (resident[3] & 1) == 0 ||
	    linux_memory_call(LINUX_SYS_munlock, moved + 4096,
	    2 * 4096, 0, 0, 0) != 0 ||
	    linux_memory_locked(&locked) != 0 || locked != 8 ||
	    data[4096] != 0x9e || data[2 * 4096] != 0 || data[3 * 4096] != 0xaf)
		return (255);
	if (linux_memory_call(LINUX_SYS_munlockall, 0, 0, 0, 0, 0) != 0 ||
	    linux_memory_locked(&locked) != 0 || locked != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, destination,
	    6 * 4096, 0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, base + 5 * 4096,
	    4096, 0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_close, fd, 0, 0, 0, 0) != 0)
		return (255);
	return (0);
}

static int
linux_memory_wire_eof_probe(void)
{
	long child;
	int status;

	child = linux_memory_call(LINUX_SYS_linux_clone, 17, 0, 0, 0, 0);
	if (linux_memory_error(child))
		return (252);
	if (child == 0) {
		status = linux_memory_wire_eof_body();
		linux_memory_call(LINUX_SYS_linux_exit, status, 0, 0, 0, 0);
		return (252);
	}
	status = -1;
	if (linux_memory_call(LINUX_SYS_linux_wait4, child, (long)&status,
	    0, 0, 0) != child || (status & 0x7f) != 0)
		return (252);
	return ((status >> 8) & 0xff);
}

static int
linux_memory_wire_vnode_body(void)
{
	static const char path[] = "/usr/local/libexec/six-developer-target";
	unsigned long long limit[2];
	volatile unsigned char *data, *file, *guard, *kept_data;
	unsigned char resident[2], first, last;
	long fd, size, length, base, control, destination, kept, locked;
	int flags;

	if (linux_memory_locked(&locked) != 0 || locked != 0)
		return (252);
	fd = linux_memory_call(LINUX_SYS_linux_openat, -100, (long)path,
	    0, 0, 0);
	if (linux_memory_error(fd))
		return (252);
	size = linux_memory_call(LINUX_SYS_linux_lseek, fd, 0, 2, 0, 0);
	if (size <= 0 || size > 16 * 1024 * 1024)
		return (252);
	length = (size + 4095) & ~4095L;
	if (linux_memory_call(LINUX_SYS_linux_prlimit64, 0, 8,
	    0, (long)limit, 0) != 0)
		return (252);
	limit[0] = length + 2 * 4096;
	if (linux_memory_call(LINUX_SYS_linux_prlimit64, 0, 8,
	    (long)limit, 0, 0) != 0)
		return (252);
	control = linux_memory_map_fd_prot(0, length, 1, LINUX_MAP_SHARED, fd);
	if (linux_memory_error(control))
		return (252);
	file = (volatile unsigned char *)control;
	first = file[0];
	last = file[size - 1];
	if (first != 0x7f)
		return (252);
	flags = LINUX_MAP_PRIVATE | LINUX_MAP_ANON;
	base = linux_memory_map(0, length + 4 * 4096, flags);
	if (linux_memory_error(base) ||
	    linux_memory_map_fd(base, length,
	    LINUX_MAP_PRIVATE | LINUX_MAP_FIXED, fd) != base ||
	    linux_memory_call(LINUX_SYS_munmap, base + length,
	    3 * 4096, 0, 0, 0) != 0)
		return (252);
	data = (volatile unsigned char *)base;
	guard = (volatile unsigned char *)(base + length + 3 * 4096);
	guard[0] = 0x91;
	data[0] = first ^ 0xff;
	data[size - 1] = last ^ 0xff;
	if (linux_memory_call(LINUX_SYS_mlock, base, length, 0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base, length,
	    length + 2 * 4096, 0, 0) != base ||
	    linux_memory_locked(&locked) != 0 ||
	    locked != (length + 2 * 4096) / 1024 ||
	    data[0] != (unsigned char)(first ^ 0xff) ||
	    data[size - 1] != (unsigned char)(last ^ 0xff) ||
	    file[0] != first || file[size - 1] != last || guard[0] != 0x91 ||
	    linux_memory_call(LINUX_SYS_linux_mincore, base + length, 2 * 4096,
	    (long)resident, 0, 0) != 0 ||
	    (resident[0] & 1) != 0 || (resident[1] & 1) != 0 ||
	    linux_memory_call(LINUX_SYS_linux_madvise, base + length,
	    2 * 4096, 4, 0, 0) != -22 ||
	    linux_memory_expect_bus(data + length) != 0)
		return (253);
	if (size < length && data[size] != 0)
		return (253);
	if (linux_memory_call(LINUX_SYS_close, fd, 0, 0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, control, length, 0, 0, 0) != 0)
		return (253);

	/* DONTUNMAP refaults private file content, not the moved COW pages. */
	destination = linux_memory_map(0, length + 4 * 4096, flags);
	if (linux_memory_error(destination))
		return (254);
	guard = (volatile unsigned char *)destination;
	guard[0] = 0xa2;
	guard[length + 3 * 4096] = 0xb3;
	kept = linux_memory_call(LINUX_SYS_linux_mremap, base,
	    length + 2 * 4096, length + 2 * 4096,
	    LINUX_MREMAP_MAYMOVE | LINUX_MREMAP_FIXED | LINUX_MREMAP_DONTUNMAP,
	    destination + 4096);
	if (kept != destination + 4096)
		return (254);
	kept_data = (volatile unsigned char *)kept;
	if (kept_data[0] != (unsigned char)(first ^ 0xff) ||
	    kept_data[size - 1] != (unsigned char)(last ^ 0xff) ||
	    data[0] != first || data[size - 1] != last ||
	    guard[0] != 0xa2 || guard[length + 3 * 4096] != 0xb3 ||
	    linux_memory_locked(&locked) != 0 ||
	    locked != (length + 2 * 4096) / 1024 ||
	    linux_memory_expect_bus(data + length) != 0 ||
	    linux_memory_expect_bus(kept_data + length) != 0)
		return (254);
	if (linux_memory_call(LINUX_SYS_linux_mremap, kept,
	    length + 2 * 4096, length, 0, 0) != kept ||
	    linux_memory_locked(&locked) != 0 || locked != length / 1024 ||
	    linux_memory_call(LINUX_SYS_munlock, kept, length, 0, 0, 0) != 0 ||
	    linux_memory_locked(&locked) != 0 || locked != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, base,
	    length + 4 * 4096, 0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, destination,
	    length + 4 * 4096, 0, 0, 0) != 0)
		return (255);
	return (0);
}

static int
linux_memory_wire_vnode_probe(void)
{
	long child;
	int status;

	child = linux_memory_call(LINUX_SYS_linux_clone, 17, 0, 0, 0, 0);
	if (linux_memory_error(child))
		return (252);
	if (child == 0) {
		status = linux_memory_wire_vnode_body();
		linux_memory_call(LINUX_SYS_linux_exit, status, 0, 0, 0, 0);
		return (252);
	}
	status = -1;
	if (linux_memory_call(LINUX_SYS_linux_wait4, child, (long)&status,
	    0, 0, 0) != child || (status & 0x7f) != 0)
		return (252);
	return ((status >> 8) & 0xff);
}

static int
linux_memory_future_body(void)
{
	volatile unsigned char *data, *guard, *alias;
	unsigned char resident;
	long base, destination, moved, kept, shared, duplicate, fresh, locked;
	int flags;

	if (linux_memory_locked(&locked) != 0 || locked != 0)
		return (228);
	flags = LINUX_MAP_PRIVATE | LINUX_MAP_ANON;
	base = linux_memory_map(0, 6 * 4096, flags);
	destination = linux_memory_map(0, 12 * 4096, flags);
	shared = linux_memory_map(0, 4096, LINUX_MAP_SHARED | LINUX_MAP_ANON);
	if (linux_memory_error(base) || linux_memory_error(destination) ||
	    linux_memory_error(shared) ||
	    linux_memory_call(LINUX_SYS_munmap, base + 2 * 4096,
	    4 * 4096, 0, 0, 0) != 0)
		return (229);
	data = (volatile unsigned char *)base;
	data[0] = 0x61;
	data[4096] = 0x83;
	guard = (volatile unsigned char *)destination;
	guard[0] = 0x17;
	guard[11 * 4096] = 0x28;
	*(volatile unsigned char *)shared = 0x47;
	if (linux_memory_call(LINUX_SYS_mlockall, 2, 0, 0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base, 2 * 4096,
	    3 * 4096, 0, 0) != base ||
	    linux_memory_locked(&locked) != 0 || locked != 0 ||
	    data[0] != 0x61 || data[4096] != 0x83 || data[8192] != 0)
		return (230);
	moved = linux_memory_call(LINUX_SYS_linux_mremap, base, 3 * 4096,
	    4 * 4096, LINUX_MREMAP_FIXED | LINUX_MREMAP_MAYMOVE,
	    destination + 4096);
	if (moved != destination + 4096 ||
	    linux_memory_locked(&locked) != 0 || locked != 0)
		return (231);
	data = (volatile unsigned char *)moved;
	if (data[0] != 0x61 || data[4096] != 0x83 || data[3 * 4096] != 0)
		return (231);
	kept = linux_memory_call(LINUX_SYS_linux_mremap, moved, 4 * 4096,
	    4 * 4096, LINUX_MREMAP_FIXED | LINUX_MREMAP_MAYMOVE |
	    LINUX_MREMAP_DONTUNMAP, destination + 6 * 4096);
	if (kept != destination + 6 * 4096 ||
	    linux_memory_locked(&locked) != 0 || locked != 0 ||
	    *(volatile unsigned char *)kept != 0x61 ||
	    *(volatile unsigned char *)moved != 0)
		return (232);
	duplicate = linux_memory_call(LINUX_SYS_linux_mremap, shared,
	    0, 4096, LINUX_MREMAP_MAYMOVE, 0);
	if (linux_memory_error(duplicate) || duplicate == shared ||
	    linux_memory_locked(&locked) != 0 || locked != 0)
		return (233);
	alias = (volatile unsigned char *)duplicate;
	if (alias[0] != 0x47)
		return (233);
	alias[0] = 0x74;
	if (*(volatile unsigned char *)shared != 0x74)
		return (233);
	/* A new mmap must still obey the unchanged future-wiring policy. */
	fresh = linux_memory_map(0, 4096, flags);
	if (linux_memory_error(fresh) ||
	    linux_memory_locked(&locked) != 0 || locked != 4 ||
	    linux_memory_call(LINUX_SYS_linux_mincore, fresh, 4096,
	    (long)&resident, 0, 0) != 0 || (resident & 1) == 0)
		return (234);
	if (linux_memory_call(LINUX_SYS_linux_mremap, fresh, 4096,
	    4096, LINUX_MREMAP_FIXED | LINUX_MREMAP_MAYMOVE,
	    destination + 10 * 4096) != destination + 10 * 4096 ||
	    linux_memory_locked(&locked) != 0 || locked != 4 ||
	    linux_memory_call(LINUX_SYS_linux_mincore, destination + 10 * 4096,
	    4096, (long)&resident, 0, 0) != 0 || (resident & 1) == 0 ||
	    guard[0] != 0x17 || guard[11 * 4096] != 0x28)
		return (235);
	if (linux_memory_call(LINUX_SYS_munlockall, 0, 0, 0, 0, 0) != 0 ||
	    linux_memory_locked(&locked) != 0 || locked != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, duplicate, 4096, 0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, shared, 4096, 0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, base, 6 * 4096, 0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, destination, 12 * 4096,
	    0, 0, 0) != 0)
		return (236);
	return (0);
}

static int
linux_memory_future_probe(void)
{
	long child;
	int status;

	child = linux_memory_call(LINUX_SYS_linux_clone, 17, 0, 0, 0, 0);
	if (linux_memory_error(child))
		return (237);
	if (child == 0) {
		status = linux_memory_future_body();
		linux_memory_call(LINUX_SYS_linux_exit, status, 0, 0, 0, 0);
		return (238);
	}
	status = -1;
	if (linux_memory_call(LINUX_SYS_linux_wait4, child, (long)&status,
	    0, 0, 0) != child || (status & 0x7f) != 0)
		return (238);
	return ((status >> 8) & 0xff);
}

static int
linux_memory_file_probe(void)
{
	static const char name[] = "six-remap";
	volatile unsigned char *data, *file, *blocker;
	long fd, shared, base, moved, result;
	int flags;

	fd = linux_memory_call(LINUX_SYS_linux_memfd_create, (long)name,
	    0, 0, 0, 0);
	if (linux_memory_error(fd) ||
	    linux_memory_call(LINUX_SYS_linux_ftruncate, fd, 4 * 4096,
	    0, 0, 0) != 0)
		return (162);
	shared = linux_memory_map_fd(0, 4 * 4096, LINUX_MAP_SHARED, fd);
	if (linux_memory_error(shared))
		return (163);
	file = (volatile unsigned char *)shared;
	file[0] = 0x21;
	file[4096] = 0x43;
	file[8192] = 0x65;
	file[3 * 4096] = 0x87;
	flags = LINUX_MAP_PRIVATE | LINUX_MAP_ANON;
	base = linux_memory_map(0, 7 * 4096, flags);
	if (linux_memory_error(base) ||
	    linux_memory_call(LINUX_SYS_munmap, base, 7 * 4096,
	    0, 0, 0) != 0 ||
	    linux_memory_map_fd(base, 2 * 4096,
	    LINUX_MAP_PRIVATE | LINUX_MAP_FIXED, fd) != base)
		return (164);
	data = (volatile unsigned char *)base;
	if (data[0] != 0x21 || data[4096] != 0x43)
		return (165);
	data[0] = 0xa1;
	if (linux_memory_call(LINUX_SYS_linux_mremap, base, 2 * 4096,
	    3 * 4096, 0, 0) != base || data[0] != 0xa1 ||
	    data[4096] != 0x43 || data[8192] != 0x65 || file[0] != 0x21)
		return (166);
	if (linux_memory_map(base + 3 * 4096, 4096,
	    flags | LINUX_MAP_FIXED) != base + 3 * 4096)
		return (167);
	blocker = (volatile unsigned char *)(base + 3 * 4096);
	blocker[0] = 0xc3;
	moved = linux_memory_call(LINUX_SYS_linux_mremap, base, 3 * 4096,
	    4 * 4096, LINUX_MREMAP_MAYMOVE, 0);
	if (linux_memory_error(moved) || moved == base)
		return (168);
	data = (volatile unsigned char *)moved;
	if (data[0] != 0xa1 || data[4096] != 0x43 || data[8192] != 0x65 ||
	    data[3 * 4096] != 0x87 || file[0] != 0x21 || blocker[0] != 0xc3)
		return (169);
	data[8192] = 0xe5;
	if (file[8192] != 0x65 ||
	    linux_memory_call(LINUX_SYS_munmap, moved, 4 * 4096,
	    0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, base + 3 * 4096, 4096,
	    0, 0, 0) != 0)
		return (170);
	result = linux_memory_call(LINUX_SYS_linux_mremap, shared, 4 * 4096,
	    5 * 4096, LINUX_MREMAP_MAYMOVE, 0);
	if (linux_memory_error(result))
		return (171);
	file = (volatile unsigned char *)result;
	if (file[0] != 0x21 || file[4096] != 0x43 || file[8192] != 0x65 ||
	    file[3 * 4096] != 0x87 ||
	    linux_memory_call(LINUX_SYS_linux_lseek, fd, 0, 2, 0, 0) != 4 * 4096)
		return (172);
	if (linux_memory_expect_bus(file + 4 * 4096) != 0 ||
	    linux_memory_call(LINUX_SYS_linux_ftruncate, fd, 5 * 4096,
	    0, 0, 0) != 0 || file[4 * 4096] != 0)
		return (175);
	file[4 * 4096] = 0x39;
	if (linux_memory_call(LINUX_SYS_munmap, result, 5 * 4096,
	    0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_close, fd, 0, 0, 0, 0) != 0)
		return (176);
	return (0);
}

static int
linux_memory_alias_probe(void)
{
	volatile unsigned char *data, *alias;
	long shared, duplicate;

	shared = linux_memory_map(0, 4 * 4096, LINUX_MAP_PRIVATE | LINUX_MAP_ANON);
	if (linux_memory_error(shared) ||
	    linux_memory_call(LINUX_SYS_munmap, shared, 4 * 4096,
	    0, 0, 0) != 0 ||
	    linux_memory_map(shared, 2 * 4096,
	    LINUX_MAP_SHARED | LINUX_MAP_ANON | LINUX_MAP_FIXED) != shared)
		return (178);
	data = (volatile unsigned char *)shared;
	data[0] = 0x19;
	data[4096] = 0x28;
	duplicate = linux_memory_call(LINUX_SYS_linux_mremap, shared,
	    0, 3 * 4096, LINUX_MREMAP_MAYMOVE, 0);
	if (linux_memory_error(duplicate) || duplicate == shared)
		return (179);
	alias = (volatile unsigned char *)duplicate;
	if (alias[0] != 0x19 || alias[4096] != 0x28 ||
	    linux_memory_expect_bus(alias + 2 * 4096) != 0)
		return (180);
	alias[0] = 0x91;
	if (data[0] != 0x91 ||
	    linux_memory_call(LINUX_SYS_munmap, duplicate, 3 * 4096,
	    0, 0, 0) != 0 || data[0] != 0x91 || data[4096] != 0x28)
		return (181);
	duplicate = linux_memory_call(LINUX_SYS_linux_mremap, shared,
	    0, 2 * 4096, LINUX_MREMAP_FIXED | LINUX_MREMAP_MAYMOVE,
	    shared + 4096);
	if (duplicate != shared + 4096)
		return (182);
	alias = (volatile unsigned char *)duplicate;
	if (data[0] != 0x91 || alias[0] != 0x91 || alias[4096] != 0x28)
		return (183);
	alias[0] = 0xa9;
	if (data[0] != 0xa9 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, shared, 0,
	    4096, LINUX_MREMAP_FIXED | LINUX_MREMAP_MAYMOVE, shared) != -14 ||
	    alias[0] != 0xa9 || alias[4096] != 0x28 ||
	    linux_memory_call(LINUX_SYS_munmap, shared, 3 * 4096,
	    0, 0, 0) != 0)
		return (184);
	return (0);
}

static int
linux_memory_keep_probe(void)
{
	volatile unsigned char *source, *target;
	long base, destination, moved, child, result;
	int flags, status, fds[2];
	char token;

	flags = LINUX_MAP_PRIVATE | LINUX_MAP_ANON;
	base = linux_memory_map(0, 4 * 4096, flags);
	destination = linux_memory_map(0, 4 * 4096, flags);
	if (linux_memory_error(base) || linux_memory_error(destination))
		return (185);
	source = (volatile unsigned char *)base;
	target = (volatile unsigned char *)destination;
	source[0] = 0x55;
	source[4096] = 0x32;
	source[8192] = 0x64;
	source[12288] = 0x99;
	target[0] = 0xa3;
	target[12288] = 0xd5;
	if (linux_memory_call(LINUX_SYS_linux_mremap, base + 4096, 8192,
	    8192, LINUX_MREMAP_DONTUNMAP, 0) != -22 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base + 4096, 4095,
	    4096, LINUX_MREMAP_MAYMOVE | LINUX_MREMAP_DONTUNMAP, 0) != -22 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base + 4096, 8192,
	    8192, LINUX_MREMAP_MAYMOVE | LINUX_MREMAP_DONTUNMAP,
	    destination + 1) != -22 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base + 4096, 8192,
	    8192, LINUX_MREMAP_MAYMOVE | LINUX_MREMAP_DONTUNMAP, base) != -22 ||
	    source[4096] != 0x32 || source[8192] != 0x64)
		return (186);
	if (linux_memory_call(LINUX_SYS_linux_pipe2, (long)fds,
	    0, 0, 0, 0) != 0)
		return (187);
	child = linux_memory_call(LINUX_SYS_linux_clone, 17, 0, 0, 0, 0);
	if (linux_memory_error(child))
		return (188);
	if (child == 0) {
		linux_memory_call(LINUX_SYS_close, fds[1], 0, 0, 0, 0);
		status = linux_memory_call(LINUX_SYS_read, fds[0],
		    (long)&token, 1, 0, 0) != 1 || token != 1 ||
		    source[0] != 0x55 || source[4096] != 0x32 ||
		    source[8192] != 0x64 || source[12288] != 0x99;
		linux_memory_call(LINUX_SYS_linux_exit, status, 0, 0, 0, 0);
		return (189);
	}
	linux_memory_call(LINUX_SYS_close, fds[0], 0, 0, 0, 0);
	result = linux_memory_call(LINUX_SYS_linux_mremap, base + 4096, 8192,
	    8192, LINUX_MREMAP_FIXED | LINUX_MREMAP_MAYMOVE |
	    LINUX_MREMAP_DONTUNMAP, destination + 4096);
	if (result != destination + 4096 || source[4096] != 0 ||
	    source[8192] != 0 || source[0] != 0x55 || source[12288] != 0x99 ||
	    target[4096] != 0x32 || target[8192] != 0x64 ||
	    target[0] != 0xa3 || target[12288] != 0xd5)
		return (190);
	token = 1;
	if (linux_memory_call(LINUX_SYS_linux_write, fds[1], (long)&token,
	    1, 0, 0) != 1)
		return (191);
	linux_memory_call(LINUX_SYS_close, fds[1], 0, 0, 0, 0);
	status = -1;
	if (linux_memory_call(LINUX_SYS_linux_wait4, child, (long)&status,
	    0, 0, 0) != child || status != 0)
		return (192);
	source[4096] = 0xb7;
	target[8192] = 0xe6;
	if (target[4096] != 0x32 || source[8192] != 0)
		return (193);
	moved = linux_memory_call(LINUX_SYS_linux_mremap, destination + 4096,
	    8192, 8192, LINUX_MREMAP_MAYMOVE | LINUX_MREMAP_DONTUNMAP, 0);
	if (linux_memory_error(moved) || moved == destination + 4096)
		return (194);
	source = (volatile unsigned char *)moved;
	if (source[0] != 0x32 || source[4096] != 0xe6 ||
	    target[4096] != 0 || target[8192] != 0 ||
	    target[0] != 0xa3 || target[12288] != 0xd5 ||
	    linux_memory_call(LINUX_SYS_munmap, base, 4 * 4096, 0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, destination, 4 * 4096,
	    0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, moved, 8192, 0, 0, 0) != 0)
		return (195);
	base = linux_memory_map(0, 8192, LINUX_MAP_SHARED | LINUX_MAP_ANON);
	if (linux_memory_error(base))
		return (196);
	source = (volatile unsigned char *)base;
	source[0] = 0x19;
	source[4096] = 0x28;
	moved = linux_memory_call(LINUX_SYS_linux_mremap, base, 8192, 8192,
	    LINUX_MREMAP_MAYMOVE | LINUX_MREMAP_DONTUNMAP, 0);
	if (linux_memory_error(moved) || moved == base)
		return (197);
	target = (volatile unsigned char *)moved;
	if (target[0] != 0x19 || target[4096] != 0x28 ||
	    source[0] != 0x19 || source[4096] != 0x28)
		return (198);
	target[0] = 0x91;
	if (source[0] != 0x91 ||
	    linux_memory_call(LINUX_SYS_munmap, moved, 8192, 0, 0, 0) != 0 ||
	    source[0] != 0x91 || source[4096] != 0x28 ||
	    linux_memory_call(LINUX_SYS_munmap, base, 8192, 0, 0, 0) != 0)
		return (199);
	return (0);
}

static int
linux_memory_keep_file_probe(void)
{
	static const char name[] = "six-keep";
	volatile unsigned char *file, *source, *target;
	long fd, shared, base, moved;

	fd = linux_memory_call(LINUX_SYS_linux_memfd_create, (long)name,
	    0, 0, 0, 0);
	if (linux_memory_error(fd) ||
	    linux_memory_call(LINUX_SYS_linux_ftruncate, fd, 8192, 0, 0, 0) != 0)
		return (200);
	shared = linux_memory_map_fd(0, 8192, LINUX_MAP_SHARED, fd);
	base = linux_memory_map_fd(0, 8192, LINUX_MAP_PRIVATE, fd);
	if (linux_memory_error(shared) || linux_memory_error(base))
		return (201);
	file = (volatile unsigned char *)shared;
	source = (volatile unsigned char *)base;
	file[0] = 0x41;
	file[4096] = 0x82;
	source[0] = 0xb1;
	moved = linux_memory_call(LINUX_SYS_linux_mremap, base, 8192, 8192,
	    LINUX_MREMAP_MAYMOVE | LINUX_MREMAP_DONTUNMAP, 0);
	if (linux_memory_error(moved) || moved == base)
		return (202);
	target = (volatile unsigned char *)moved;
	if (target[0] != 0xb1 || target[4096] != 0x82 ||
	    source[0] != 0x41 || source[4096] != 0x82)
		return (203);
	source[0] = 0xc7;
	target[0] = 0xa1;
	if (file[0] != 0x41 || source[0] != 0xc7 || target[0] != 0xa1 ||
	    linux_memory_call(LINUX_SYS_munmap, base, 8192, 0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, moved, 8192, 0, 0, 0) != 0)
		return (204);
	base = shared;
	moved = linux_memory_call(LINUX_SYS_linux_mremap, base, 8192, 8192,
	    LINUX_MREMAP_MAYMOVE | LINUX_MREMAP_DONTUNMAP, 0);
	if (linux_memory_error(moved) || moved == base)
		return (205);
	target = (volatile unsigned char *)moved;
	if (target[0] != 0x41 || target[4096] != 0x82 || file[0] != 0x41)
		return (206);
	target[4096] = 0x67;
	if (file[4096] != 0x67 ||
	    linux_memory_call(LINUX_SYS_munmap, moved, 8192, 0, 0, 0) != 0 ||
	    file[4096] != 0x67 ||
	    linux_memory_call(LINUX_SYS_munmap, base, 8192, 0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_close, fd, 0, 0, 0, 0) != 0)
		return (207);
	return (0);
}

int
six_linux_memory_probe(void)
{
	static const char marker[] = "SIX_LINUX_MEMORY_REMAP_OK\n";
	volatile unsigned char *data, *alias, *guard;
	long base, moved, destination, shared, duplicate, result;
	int flags;

	flags = LINUX_MAP_PRIVATE | LINUX_MAP_ANON;
	base = linux_memory_map(0, 6 * 4096, flags);
	if (linux_memory_error(base))
		return (130);
	data = (volatile unsigned char *)base;
	data[0] = 0x5a;
	data[4095] = 0xa5;
	if (linux_memory_call(LINUX_SYS_munmap, base + 4096, 5 * 4096,
	    0, 0, 0) != 0)
		return (131);
	if (linux_memory_call(LINUX_SYS_linux_mremap, base + 1, 4096,
	    8192, 0, 0) != -22 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base, 4096,
	    0, 0, 0) != -22 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base, 4096,
	    8192, 8, 0) != -22 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base, 4096,
	    8192, LINUX_MREMAP_FIXED, base + 8192) != -22 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base, 4096,
	    8192, LINUX_MREMAP_FIXED | LINUX_MREMAP_MAYMOVE, base) != -22 ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base, 4096,
	    -1, 0, 0) != -22 || data[0] != 0x5a || data[4095] != 0xa5)
		return (132);
	if (linux_memory_call(LINUX_SYS_linux_mremap, base, 4096,
	    8192, 0, 0) != base || data[0] != 0x5a ||
	    data[4095] != 0xa5 || data[4096] != 0 || data[8191] != 0)
		return (133);
	data[8191] = 0x3c;
	if (linux_memory_map(base + 8192, 4096,
	    flags | LINUX_MAP_FIXED) != base + 8192)
		return (134);
	guard = (volatile unsigned char *)(base + 8192);
	guard[0] = 0x7e;
	if (linux_memory_call(LINUX_SYS_linux_mremap, base, 8192,
	    3 * 4096, 0, 0) != -12 || data[0] != 0x5a ||
	    data[8191] != 0x3c || guard[0] != 0x7e)
		return (135);
	moved = linux_memory_call(LINUX_SYS_linux_mremap, base, 8192,
	    3 * 4096, LINUX_MREMAP_MAYMOVE, 0);
	if (linux_memory_error(moved) || moved == base)
		return (136);
	data = (volatile unsigned char *)moved;
	if (data[0] != 0x5a || data[4095] != 0xa5 || data[8191] != 0x3c ||
	    data[8192] != 0 || data[3 * 4096 - 1] != 0 || guard[0] != 0x7e ||
	    linux_memory_call(LINUX_SYS_linux_mremap, base, 8192,
	    3 * 4096, 0, 0) != -14)
		return (137);
	destination = linux_memory_map(0, 4 * 4096, flags);
	if (linux_memory_error(destination))
		return (138);
	guard = (volatile unsigned char *)destination;
	guard[0] = 0x6d;
	guard[4 * 4096 - 1] = 0xd6;
	result = linux_memory_call(LINUX_SYS_linux_mremap, moved,
	    3 * 4096, 8192, LINUX_MREMAP_FIXED | LINUX_MREMAP_MAYMOVE,
	    destination + 4096);
	if (result != destination + 4096 || guard[0] != 0x6d ||
	    guard[4 * 4096 - 1] != 0xd6)
		return (139);
	data = (volatile unsigned char *)result;
	if (data[0] != 0x5a || data[8191] != 0x3c ||
	    linux_memory_call(LINUX_SYS_linux_mremap, result, 8192,
	    4096, 0, 0) != result || data[4095] != 0xa5)
		return (140);
	if (linux_memory_call(LINUX_SYS_munmap, destination, 4 * 4096,
	    0, 0, 0) != 0 ||
	    linux_memory_call(LINUX_SYS_munmap, base + 8192, 4096,
	    0, 0, 0) != 0)
		return (141);
	shared = linux_memory_map(0, 4096, LINUX_MAP_SHARED | LINUX_MAP_ANON);
	if (linux_memory_error(shared))
		return (142);
	data = (volatile unsigned char *)shared;
	data[0] = 0x19;
	duplicate = linux_memory_call(LINUX_SYS_linux_mremap, shared,
	    0, 4096, LINUX_MREMAP_MAYMOVE, 0);
	if (linux_memory_error(duplicate) || duplicate == shared)
		return (143);
	alias = (volatile unsigned char *)duplicate;
	if (alias[0] != 0x19)
		return (144);
	alias[0] = 0x91;
	if (data[0] != 0x91 ||
	    linux_memory_call(LINUX_SYS_munmap, duplicate, 4096, 0, 0, 0) != 0 ||
	    data[0] != 0x91 ||
	    linux_memory_call(LINUX_SYS_munmap, shared, 4096, 0, 0, 0) != 0)
		return (145);
	result = linux_memory_split_probe();
	if (result != 0)
		return (result);
	result = linux_memory_adjacent_probe();
	if (result != 0)
		return (result);
	result = linux_memory_fixed_failure_probe();
	if (result != 0)
		return (result);
	result = linux_memory_wire_probe();
	if (result != 0)
		return (result);
	result = linux_memory_wire_move_probe();
	if (result != 0)
		return (result);
	result = linux_memory_wire_alias_probe();
	if (result != 0)
		return (result);
	result = linux_memory_wire_eof_probe();
	if (result != 0)
		return (result);
	result = linux_memory_wire_vnode_probe();
	if (result != 0)
		return (result);
	result = linux_memory_future_probe();
	if (result != 0)
		return (result);
	result = linux_memory_file_probe();
	if (result != 0)
		return (result);
	result = linux_memory_offset_probe();
	if (result != 0)
		return (result);
	result = linux_memory_private_boundary_probe();
	if (result != 0)
		return (result);
	result = linux_memory_lineage_probe();
	if (result != 0)
		return (result);
	result = linux_memory_coalesce_probe();
	if (result != 0)
		return (result);
	result = linux_memory_fork_fragments_probe();
	if (result != 0)
		return (result);
	result = linux_memory_alias_probe();
	if (result != 0)
		return (result);
	result = linux_memory_keep_probe();
	if (result != 0)
		return (result);
	result = linux_memory_keep_file_probe();
	if (result != 0)
		return (result);
	result = linux_memory_call(LINUX_SYS_linux_write, 1, (long)marker,
	    sizeof(marker) - 1, 0, 0);
	if (result != -9 && result != sizeof(marker) - 1)
		return (146);
	return (0);
}
