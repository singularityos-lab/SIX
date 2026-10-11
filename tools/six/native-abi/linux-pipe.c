/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#if defined(__amd64__)
#include <amd64/linux/linux_syscall.h>
#elif defined(__i386__)
#include <i386/linux/linux_syscall.h>
#elif defined(__aarch64__)
#include <arm64/linux/linux_syscall.h>
#define LINUX_O_DIRECT 000200000
#else
#error unsupported Linux pipe probe architecture
#endif
#include <compat/linux/linux_file.h>

static long
linux_call(long number, long arg0, long arg1, long arg2)
{
#if defined(__amd64__)
	register long rax __asm("rax") = number;

	__asm volatile("syscall" : "+a" (rax)
	    : "D" (arg0), "S" (arg1), "d" (arg2)
	    : "rcx", "r11", "memory", "cc");
	return (rax);
#elif defined(__i386__)
	register long eax __asm("eax") = number;

	__asm volatile("int $0x80" : "+a" (eax)
	    : "b" (arg0), "c" (arg1), "d" (arg2) : "memory", "cc");
	return (eax);
#else
	register long x0 __asm("x0") = arg0;
	register long x1 __asm("x1") = arg1;
	register long x2 __asm("x2") = arg2;
	register long x8 __asm("x8") = number;

	__asm volatile("svc #0" : "+r" (x0)
	    : "r" (x1), "r" (x2), "r" (x8) : "memory", "cc");
	return (x0);
#endif
}

static int
pipe_read_equal(int fd, const char *expected, int length, int capacity)
{
	static char buffer[8192];
	int i;

	if (linux_call(LINUX_SYS_read, fd, (long)buffer, capacity) != length)
		return (0);
	for (i = 0; i < length; i++)
		if (buffer[i] != expected[i])
			return (0);
	return (1);
}

int
six_linux_pipe_probe(void)
{
	static char large[8192];
	static const char marker[] = "SIX_LINUX_PACKET_PIPE_OK\n";
	int fds[2], duplicate, i;
	long flags, written;

	if (linux_call(LINUX_SYS_linux_pipe2, (long)fds, LINUX_O_APPEND, 0) != -22 ||
	    linux_call(LINUX_SYS_linux_pipe2, 1, LINUX_O_DIRECT, 0) != -14)
		return (120);
	if (linux_call(LINUX_SYS_linux_pipe2, (long)fds,
	    LINUX_O_DIRECT | LINUX_O_CLOEXEC | LINUX_O_NONBLOCK, 0) != 0)
		return (121);
	flags = linux_call(LINUX_SYS_linux_fcntl, fds[1], LINUX_F_GETFL, 0);
	if ((flags & (LINUX_O_DIRECT | LINUX_O_NONBLOCK | LINUX_O_ACCMODE)) !=
	    (LINUX_O_DIRECT | LINUX_O_NONBLOCK | LINUX_O_WRONLY) ||
	    (linux_call(LINUX_SYS_linux_fcntl, fds[0], LINUX_F_GETFL, 0) &
	    (LINUX_O_DIRECT | LINUX_O_ACCMODE)) != LINUX_O_RDONLY ||
	    linux_call(LINUX_SYS_linux_fcntl, fds[0], LINUX_F_GETFD, 0) != 1 ||
	    linux_call(LINUX_SYS_linux_fcntl, fds[1], LINUX_F_GETFD, 0) != 1 ||
	    linux_call(LINUX_SYS_linux_write, fds[0], (long)"x", 1) != -9 ||
	    linux_call(LINUX_SYS_read, fds[1], (long)large, 1) != -9)
		return (122);
	if (linux_call(LINUX_SYS_linux_write, fds[1], (long)"abcdef", 6) != 6 ||
	    linux_call(LINUX_SYS_linux_write, fds[1], (long)"XY", 2) != 2 ||
	    linux_call(LINUX_SYS_read, fds[0], 1, 0) != 0 ||
	    linux_call(LINUX_SYS_linux_write, fds[1], 1, 0) != 0 ||
	    linux_call(LINUX_SYS_read, fds[0], 1, 1) != -14 ||
	    !pipe_read_equal(fds[0], "ab", 2, 2) ||
	    !pipe_read_equal(fds[0], "XY", 2, 8192) ||
	    linux_call(LINUX_SYS_read, fds[0], (long)large, 1) != -11 ||
	    linux_call(LINUX_SYS_linux_write, fds[1], 1, 1) != -14)
		return (123);
	for (i = 0; i < 8192; i++)
		large[i] = (i < 4096 ? 'A' : 'B');
	if (linux_call(LINUX_SYS_linux_write, fds[1], (long)large, 8192) != 8192 ||
	    !pipe_read_equal(fds[0], large, 4096, 8192) ||
	    !pipe_read_equal(fds[0], large + 4096, 4096, 8192))
		return (124);
	if (linux_call(LINUX_SYS_linux_write, fds[1], (long)"packet", 6) != 6 ||
	    linux_call(LINUX_SYS_linux_fcntl, fds[1], LINUX_F_SETFL,
	    flags & ~LINUX_O_DIRECT) != 0 ||
	    linux_call(LINUX_SYS_linux_write, fds[1], (long)"stream", 6) != 6 ||
	    !pipe_read_equal(fds[0], "pac", 3, 3) ||
	    !pipe_read_equal(fds[0], "stream", 6, 8192))
		return (125);
	if (linux_call(LINUX_SYS_linux_write, fds[1], (long)"head", 4) != 4 ||
	    linux_call(LINUX_SYS_linux_fcntl, fds[1], LINUX_F_SETFL, flags) != 0 ||
	    linux_call(LINUX_SYS_linux_write, fds[1], (long)"tail", 4) != 4 ||
	    !pipe_read_equal(fds[0], "headtail", 8, 8192))
		return (126);
	duplicate = linux_call(LINUX_SYS_dup, fds[1], 0, 0);
	if (duplicate < 0 ||
	    linux_call(LINUX_SYS_close, fds[1], 0, 0) != 0 ||
	    linux_call(LINUX_SYS_linux_write, duplicate, (long)"dup", 3) != 3 ||
	    linux_call(LINUX_SYS_close, duplicate, 0, 0) != 0 ||
	    !pipe_read_equal(fds[0], "dup", 3, 8192) ||
	    linux_call(LINUX_SYS_read, fds[0], (long)large, 1) != 0 ||
	    linux_call(LINUX_SYS_close, fds[0], 0, 0) != 0)
		return (127);
	/* Developer targets start with no inherited POSIX descriptors. */
	written = linux_call(LINUX_SYS_linux_write, 1, (long)marker,
	    sizeof(marker) - 1);
	if (written != -9 && written != sizeof(marker) - 1)
		return (128);
	return (0);
}

#ifdef SIX_PIPE_STANDALONE
#if defined(__amd64__)
__asm(".text\n.globl _start\n_start:\n"
    "andq $-16, %rsp\ncall six_linux_pipe_probe\n"
    "movl %eax, %edi\nmovl $60, %eax\nsyscall\nud2\n");
#elif defined(__i386__)
__asm(".text\n.globl _start\n_start:\n"
    "andl $-16, %esp\ncall six_linux_pipe_probe\n"
    "movl %eax, %ebx\nmovl $1, %eax\nint $0x80\nud2\n");
#else
__asm(".text\n.globl _start\n_start:\n"
    "bl six_linux_pipe_probe\nmov x8, #93\nsvc #0\nbrk #0\n");
#endif
#endif
