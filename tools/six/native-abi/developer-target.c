/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <sys/types.h>
#include <sys/errno.h>
#include <sys/syscall.h>
#include <stddef.h>

static long
bsd_call(long number, long arg0, long arg1, long arg2, long arg3)
{
#if defined(__amd64__)
	register long rax __asm("rax") = number;
	register long r10 __asm("r10") = arg3;
	unsigned char carry;

	__asm volatile("syscall\n\tsetc %1"
	    : "+a" (rax), "=qm" (carry)
	    : "D" (arg0), "S" (arg1), "d" (arg2), "r" (r10)
	    : "rcx", "r11", "memory", "cc");
	return (carry ? -rax : rax);
#elif defined(__aarch64__)
	register long x0 __asm("x0") = arg0;
	register long x1 __asm("x1") = arg1;
	register long x2 __asm("x2") = arg2;
	register long x3 __asm("x3") = arg3;
	register long x8 __asm("x8") = number;
	unsigned int carry;

	__asm volatile("svc #0\n\tcset %w1, cs"
	    : "+r" (x0), "=r" (carry)
	    : "r" (x1), "r" (x2), "r" (x3), "r" (x8)
	    : "memory", "cc");
	return (carry ? -x0 : x0);
#else
#error unsupported SIX developer target architecture
#endif
}

static __attribute__((noreturn)) void
bsd_exit(int status)
{

	(void)bsd_call(SYS_exit, status, 0, 0, 0);
	for (;;)
		__asm volatile("");
}

__attribute__((noreturn)) void
_start(void)
{
	static const char native[] = "/usr/local/libexec/six-native-root";
	static const char *argv[] = { native, NULL };
	static const char *env[] = { NULL };
	int status;
	long child;

	if (bsd_call(SYS_getuid, 0, 0, 0, 0) != 1002 ||
	    bsd_call(SYS_getgid, 0, 0, 0, 0) != 1002 ||
	    bsd_call(SYS_setuid, 0, 0, 0, 0) != -EPERM ||
	    bsd_call(SYS_execve, (long)native, (long)argv, (long)env, 0) != -EAUTH)
		bsd_exit(181);
	child = bsd_call(SYS_fork, 0, 0, 0, 0);
	if (child < 0)
		bsd_exit(182);
	if (child == 0) {
		if (bsd_call(SYS_getuid, 0, 0, 0, 0) != 1002 ||
		    bsd_call(SYS_setuid, 0, 0, 0, 0) != -EPERM)
			bsd_exit(183);
		bsd_exit(0);
	}
	status = -1;
	if (bsd_call(SYS_wait4, child, (long)&status, 0, 0) != child || status != 0)
		bsd_exit(184);
	bsd_exit(0);
}
