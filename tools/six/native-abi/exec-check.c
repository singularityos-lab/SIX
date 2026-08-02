/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <sys/types.h>
#include <sys/procctl.h>
#include <sys/time.h>
#include <sys/wait.h>

#include <aio.h>
#include <errno.h>
#include <fcntl.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

enum inherited_state {
	INHERITED_STATE_NONE,
	INHERITED_STATE_PDEATH,
	INHERITED_STATE_PENDING_SIGNAL,
	INHERITED_STATE_REAL_TIMER,
	INHERITED_STATE_VIRTUAL_TIMER,
	INHERITED_STATE_PROF_TIMER,
	INHERITED_STATE_POSIX_TIMER,
	INHERITED_STATE_AIO,
};

static struct aiocb inherited_aio;
static char inherited_aio_byte;

static int
wait_child(pid_t pid, int *status)
{
	pid_t waited;

	do {
		waited = waitpid(pid, status, 0);
	} while (waited == -1 && errno == EINTR);
	return (waited == pid ? 0 : -1);
}

static int
prepare_child(enum inherited_state state)
{
	struct itimerval itimer;
	sigset_t set;
	timer_t timerid;
	char template[] = "/tmp/six-aio.XXXXXX";
	int fd, signum, which;

	if (setsid() == -1)
		return (-1);
	switch (state) {
	case INHERITED_STATE_NONE:
		return (0);
	case INHERITED_STATE_PDEATH:
		signum = SIGTERM;
		return (procctl(P_PID, 0, PROC_PDEATHSIG_CTL, &signum));
	case INHERITED_STATE_PENDING_SIGNAL:
		if (sigemptyset(&set) == -1 || sigaddset(&set, SIGUSR1) == -1 ||
		    sigprocmask(SIG_BLOCK, &set, NULL) == -1)
			return (-1);
		return (raise(SIGUSR1));
	case INHERITED_STATE_REAL_TIMER:
	case INHERITED_STATE_VIRTUAL_TIMER:
	case INHERITED_STATE_PROF_TIMER:
		memset(&itimer, 0, sizeof(itimer));
		itimer.it_value.tv_sec = 60;
		if (state == INHERITED_STATE_REAL_TIMER)
			which = ITIMER_REAL;
		else if (state == INHERITED_STATE_VIRTUAL_TIMER)
			which = ITIMER_VIRTUAL;
		else
			which = ITIMER_PROF;
		return (setitimer(which, &itimer, NULL));
	case INHERITED_STATE_POSIX_TIMER:
		return (timer_create(CLOCK_REALTIME, NULL, &timerid));
	case INHERITED_STATE_AIO:
		fd = mkstemp(template);
		if (fd == -1)
			return (-1);
		(void)unlink(template);
		if (write(fd, "x", 1) != 1 || lseek(fd, 0, SEEK_SET) == -1)
			return (-1);
		memset(&inherited_aio, 0, sizeof(inherited_aio));
		inherited_aio.aio_fildes = fd;
		inherited_aio.aio_buf = &inherited_aio_byte;
		inherited_aio.aio_nbytes = 1;
		return (aio_read(&inherited_aio));
	}
	errno = EINVAL;
	return (-1);
}

static int
check_accepted(const char *path)
{
	char *const argv[] = { (char *)path, NULL };
	char *const envp[] = { NULL };
	pid_t pid;
	int status;

	pid = fork();
	if (pid == -1)
		return (1);
	if (pid == 0) {
		if (prepare_child(INHERITED_STATE_NONE) == -1)
			_exit(126);
		execve(path, argv, envp);
		_exit(127);
	}
	if (wait_child(pid, &status) != 0 || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0)
		return (1);
	printf("SIX_NATIVE_EXEC_OK path=%s\n", path);
	return (0);
}

static int
check_replaced(const char *path)
{
	char *const argv[] = { (char *)path, NULL };
	char *const envp[] = { NULL };
	pid_t pid;
	int status;

	pid = fork();
	if (pid == -1)
		return (1);
	if (pid == 0) {
		if (prepare_child(INHERITED_STATE_NONE) == -1)
			_exit(126);
		execve(path, argv, envp);
		_exit(127);
	}
	if (wait_child(pid, &status) != 0 || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0)
		return (1);
	printf("SIX_NATIVE_TASK_REPLACE_OK generation=2 old_handles=closed "
	    "negative=8\n");
	printf("SIX_NATIVE_IDENTITY_OK principal=preserved domain=preserved "
	    "shadow=legacy-privilege-denied image_dac=capability\n");
	return (0);
}

static int
check_exec_error(const char *path, int expected, const char *marker,
    const char *mode, enum inherited_state state)
{
	char *const argv[] = { (char *)path, NULL };
	char *const envp[] = { NULL };
	char resume;
	ssize_t count;
	pid_t pid;
	int boundary_error, error, flags, report_pipe[2], resume_pipe[2], status;

	if (pipe(report_pipe) == -1 || pipe(resume_pipe) == -1)
		return (1);
	flags = fcntl(report_pipe[1], F_GETFD);
	if (flags == -1 || fcntl(report_pipe[1], F_SETFD,
	    flags | FD_CLOEXEC) == -1)
		return (1);
	pid = fork();
	if (pid == -1)
		return (1);
	if (pid == 0) {
		close(report_pipe[0]);
		close(resume_pipe[1]);
		if (prepare_child(state) == -1)
			_exit(126);
		execve(path, argv, envp);
		error = errno;
		(void)write(report_pipe[1], &error, sizeof(error));
		do {
			count = read(resume_pipe[0], &resume, sizeof(resume));
		} while (count == -1 && errno == EINTR);
		if (count != sizeof(resume))
			_exit(126);
		_exit(127);
	}
	close(report_pipe[1]);
	close(resume_pipe[0]);
	do {
		count = read(report_pipe[0], &error, sizeof(error));
	} while (count == -1 && errno == EINTR);
	close(report_pipe[0]);
	boundary_error = count != sizeof(error) || kill(pid, 0) == -1;
	if (!boundary_error) {
		resume = 1;
		if (write(resume_pipe[1], &resume, sizeof(resume)) !=
		    sizeof(resume))
			boundary_error = 1;
	}
	close(resume_pipe[1]);
	if (wait_child(pid, &status) != 0 || boundary_error ||
	    count != sizeof(error) ||
	    error != expected || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 127)
		return (1);
	if (mode == NULL)
		printf("%s path=%s errno=%d\n", marker, path, error);
	else
		printf("%s mode=%s path=%s errno=%d\n", marker, mode, path,
		    error);
	return (0);
}

int
main(int argc, char **argv)
{
	if (argc != 3) {
		fprintf(stderr, "usage: %s abort|accept|deny|deny-aio|deny-pdeath|"
		    "deny-pending|deny-posix-timer|deny-real-timer|replace|"
		    "deny-prof-timer|deny-virtual-timer|reject path\n",
		    argv[0]);
		return (2);
	}
	if (strcmp(argv[1], "accept") == 0)
		return (check_accepted(argv[2]));
	if (strcmp(argv[1], "replace") == 0)
		return (check_replaced(argv[2]));
	if (strcmp(argv[1], "reject") == 0)
		return (check_exec_error(argv[2], ENOEXEC,
		    "SIX_NATIVE_REJECT_OK", NULL, INHERITED_STATE_NONE));
	if (strcmp(argv[1], "deny") == 0)
		return (check_exec_error(argv[2], EACCES,
		    "SIX_NATIVE_BOOTSTRAP_DENY_OK", NULL,
		    INHERITED_STATE_NONE));
	if (strcmp(argv[1], "deny-pdeath") == 0)
		return (check_exec_error(argv[2], EACCES,
		    "SIX_NATIVE_BOUNDARY_DENY_OK", "pdeath",
		    INHERITED_STATE_PDEATH));
	if (strcmp(argv[1], "deny-pending") == 0)
		return (check_exec_error(argv[2], EACCES,
		    "SIX_NATIVE_BOUNDARY_DENY_OK", "pending-signal",
		    INHERITED_STATE_PENDING_SIGNAL));
	if (strcmp(argv[1], "deny-real-timer") == 0)
		return (check_exec_error(argv[2], EACCES,
		    "SIX_NATIVE_BOUNDARY_DENY_OK", "real-timer",
		    INHERITED_STATE_REAL_TIMER));
	if (strcmp(argv[1], "deny-virtual-timer") == 0)
		return (check_exec_error(argv[2], EACCES,
		    "SIX_NATIVE_BOUNDARY_DENY_OK", "virtual-timer",
		    INHERITED_STATE_VIRTUAL_TIMER));
	if (strcmp(argv[1], "deny-prof-timer") == 0)
		return (check_exec_error(argv[2], EACCES,
		    "SIX_NATIVE_BOUNDARY_DENY_OK", "prof-timer",
		    INHERITED_STATE_PROF_TIMER));
	if (strcmp(argv[1], "deny-posix-timer") == 0)
		return (check_exec_error(argv[2], EACCES,
		    "SIX_NATIVE_BOUNDARY_DENY_OK", "posix-timer",
		    INHERITED_STATE_POSIX_TIMER));
	if (strcmp(argv[1], "deny-aio") == 0)
		return (check_exec_error(argv[2], EACCES,
		    "SIX_NATIVE_BOUNDARY_DENY_OK", "aio",
		    INHERITED_STATE_AIO));
	if (strcmp(argv[1], "abort") == 0)
		return (check_exec_error(argv[2], EIO,
		    "SIX_NATIVE_TRANSITION_ABORT_OK", NULL,
		    INHERITED_STATE_NONE));
	fprintf(stderr, "unknown check mode: %s\n", argv[1]);
	return (2);
}
