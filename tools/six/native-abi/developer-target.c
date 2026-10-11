/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <sys/types.h>
#include <sys/errno.h>
#include <sys/syscall.h>
#include <sys/fcntl.h>
#ifdef SIX_DEVELOPER_BOOT_LINUX
#include <sys/mount.h>
#include <sys/uio.h>
#endif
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

static int
bsd_pipe_probe(void)
{
	char buffer[8];
	int fds[2], i;

	if (bsd_call(SYS_pipe2, (long)fds, O_DIRECT, 0, 0) != -EINVAL ||
	    bsd_call(SYS_pipe2, (long)fds, O_NONBLOCK | O_CLOEXEC, 0, 0) != 0)
		return (170);
	if (bsd_call(SYS_write, fds[0], (long)"ab", 2, 0) != 2 ||
	    bsd_call(SYS_write, fds[0], (long)"cd", 2, 0) != 2 ||
	    bsd_call(SYS_read, fds[1], (long)buffer, sizeof(buffer), 0) != 4)
		return (171);
	for (i = 0; i < 4; i++)
		if (buffer[i] != "abcd"[i])
			return (172);
	if (bsd_call(SYS_close, fds[0], 0, 0, 0) != 0 ||
	    bsd_call(SYS_close, fds[1], 0, 0, 0) != 0)
		return (173);
	return (0);
}

#ifdef SIX_DEVELOPER_BOOT_LINUX
static int
bsd_boot_probe(void)
{
	static struct statfs fs;
	static const char *paths[] = {
		"/compat/linux/proc", "/compat/linux/sys", "/dev/fd",
		"/dev/shm", "/tmp",
		"/compat/linux/dev/fd", "/compat/linux/dev/shm",
	};
	static char fstype[] = "fstype", tmpfs[] = "tmpfs";
	static char fspath[] = "fspath", temporary[] = "/tmp";
	static struct iovec mount_args[] = {
		{ fstype, sizeof(fstype) }, { tmpfs, sizeof(tmpfs) },
		{ fspath, sizeof(fspath) }, { temporary, sizeof(temporary) },
	};
	static const char filename[] = "/tmp/six-boot-probe";
	char link[sizeof(filename)];
	u_int i;
	long fd;

	for (i = 0; i < sizeof(paths) / sizeof(paths[0]); i++) {
		if (bsd_call(SYS_statfs, (long)paths[i], (long)&fs, 0, 0) != 0)
			return (190 + i);
		if ((fs.f_flags & (MNT_NOSUID | MNT_NOEXEC)) !=
		    (MNT_NOSUID | MNT_NOEXEC))
			return (200 + i);
		if ((fs.f_flags & MNT_RDONLY) !=
		    (i < 3 || i == 5 ? MNT_RDONLY : 0))
			return (210 + i);
	}
	if (bsd_call(SYS_nmount, (long)mount_args,
	    sizeof(mount_args) / sizeof(mount_args[0]), MNT_UPDATE, 0) != -EPERM)
		return (186);
	fd = bsd_call(SYS_open, (long)filename, O_CREAT | O_EXCL | O_RDWR,
	    0600, 0);
	if (fd != 0 || bsd_call(SYS_write, fd, (long)"data", 4, 0) != 4)
		return (187);
	if (bsd_call(SYS_readlink, (long)"/dev/fd/0", (long)link,
	    sizeof(link), 0) != sizeof(filename) - 1)
		return (188);
	for (i = 0; i < sizeof(filename) - 1; i++)
		if (link[i] != filename[i])
			return (188);
	if (bsd_call(SYS_close, fd, 0, 0, 0) != 0 ||
	    bsd_call(SYS_unlink, (long)filename, 0, 0, 0) != 0)
		return (187);
	return (0);
}
#endif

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
	    bsd_call(SYS_setgid, 1002, 0, 0, 0) != 0 ||
	    bsd_call(SYS_setuid, 1002, 0, 0, 0) != 0 ||
	    bsd_call(SYS_setgid, 0, 0, 0, 0) != -EPERM ||
	    bsd_call(SYS_setuid, 0, 0, 0, 0) != -EPERM ||
	    bsd_call(SYS_setgid, 1003, 0, 0, 0) != -EPERM ||
	    bsd_call(SYS_setuid, 1003, 0, 0, 0) != -EPERM ||
	    bsd_call(SYS_execve, (long)native, (long)argv, (long)env, 0) != -EAUTH)
		bsd_exit(181);
	status = bsd_pipe_probe();
	if (status != 0)
		bsd_exit(status);
#ifdef SIX_DEVELOPER_BOOT_LINUX
	status = bsd_boot_probe();
	if (status != 0)
		bsd_exit(status);
#endif
	child = bsd_call(SYS_fork, 0, 0, 0, 0);
	if (child < 0)
		bsd_exit(182);
	if (child == 0) {
		if (bsd_call(SYS_getuid, 0, 0, 0, 0) != 1002 ||
		    bsd_call(SYS_setgid, 1002, 0, 0, 0) != 0 ||
		    bsd_call(SYS_setuid, 1002, 0, 0, 0) != 0 ||
		    bsd_call(SYS_setuid, 0, 0, 0, 0) != -EPERM)
			bsd_exit(183);
		bsd_exit(0);
	}
	status = -1;
	if (bsd_call(SYS_wait4, child, (long)&status, 0, 0) != child || status != 0)
		bsd_exit(184);
	bsd_exit(0);
}
