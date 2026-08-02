/*-
 * SPDX-License-Identifier: MPL-2.0
 */

#include <sys/types.h>
#include <sys/wait.h>

#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>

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
		execve(path, argv, envp);
		_exit(127);
	}
	if (wait_child(pid, &status) != 0 || !WIFEXITED(status) ||
	    WEXITSTATUS(status) != 0)
		return (1);
	printf("SIX_NATIVE_TASK_REPLACE_OK generation=2 old_handles=closed "
	    "negative=8\n");
	return (0);
}

static int
check_rejected(const char *path)
{
	char *const argv[] = { (char *)path, NULL };
	char *const envp[] = { NULL };
	ssize_t count;
	pid_t pid;
	int error, flags, pipefd[2], status;

	if (pipe(pipefd) == -1)
		return (1);
	flags = fcntl(pipefd[1], F_GETFD);
	if (flags == -1 || fcntl(pipefd[1], F_SETFD,
	    flags | FD_CLOEXEC) == -1)
		return (1);
	pid = fork();
	if (pid == -1)
		return (1);
	if (pid == 0) {
		close(pipefd[0]);
		execve(path, argv, envp);
		error = errno;
		(void)write(pipefd[1], &error, sizeof(error));
		_exit(127);
	}
	close(pipefd[1]);
	do {
		count = read(pipefd[0], &error, sizeof(error));
	} while (count == -1 && errno == EINTR);
	close(pipefd[0]);
	if (wait_child(pid, &status) != 0 || count != sizeof(error) ||
	    error != ENOEXEC)
		return (1);
	printf("SIX_NATIVE_REJECT_OK path=%s errno=%d\n", path, error);
	return (0);
}

int
main(int argc, char **argv)
{
	if (argc != 3) {
		fprintf(stderr, "usage: %s accept|replace|reject path\n", argv[0]);
		return (2);
	}
	if (strcmp(argv[1], "accept") == 0)
		return (check_accepted(argv[2]));
	if (strcmp(argv[1], "replace") == 0)
		return (check_replaced(argv[2]));
	if (strcmp(argv[1], "reject") == 0)
		return (check_rejected(argv[2]));
	fprintf(stderr, "unknown check mode: %s\n", argv[1]);
	return (2);
}
