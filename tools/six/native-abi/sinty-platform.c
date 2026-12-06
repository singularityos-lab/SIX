/*-
 * SPDX-License-Identifier: MPL-2.0
 */

/*
 * Native stage of Sinty under SIX. It mounts the installed Sinty data
 * layout under /compat/linux, starts the Linux side of the platform with a
 * door to the native tools it needs, and becomes the Sinty init.
 */

#include <sys/param.h>
#include <sys/types.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/sysctl.h>
#include <sys/utsname.h>
#include <sys/wait.h>

#include <ctype.h>
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <glob.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdarg.h>
#include <stdbool.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define	DATA	"/.mount"
#define	LINUX	"/compat/linux"
#define	KMOD	"/usr/lib/six/kmod"
#define	DRM	LINUX "/usr/local/six-drm"
#define	WLAN	"/tmp/six-wlan"
#define	LOGS	"/var/log/six"
#define	SINIT	LINUX "/usr/lib/sinit/sinit"
#define	KEPT_BOOTS	5
#define	REQUEST_MAX	65536
#define	OUTPUT_MAX	(16 * 1024 * 1024)

extern char **environ;

static char boot_logs[256];
static bool quiet_errors;

static void
fail(const char *message)
{

	fprintf(stderr, "SIX: %s\n", message);
	exit(1);
}

static void
console(void)
{
	struct stat sb;
	const char *out;
	int input, output;

	out = "/dev/console";
	if (stat("/dev/cuau1", &sb) == 0 && S_ISCHR(sb.st_mode))
		out = "/dev/cuau1";
	input = open("/dev/null", O_RDONLY);
	output = open(out, O_WRONLY);
	if (input < 0 || output < 0)
		exit(1);
	if (dup2(input, 0) < 0 || dup2(output, 1) < 0 || dup2(output, 2) < 0)
		exit(1);
	if (input > 2)
		close(input);
	if (output > 2)
		close(output);
	setvbuf(stdout, NULL, _IOLBF, 0);
}

static int
wait_status(pid_t pid)
{
	int status;

	while (waitpid(pid, &status, 0) < 0)
		if (errno != EINTR)
			return (127);
	if (WIFEXITED(status))
		return (WEXITSTATUS(status));
	return (128 + WTERMSIG(status));
}

static int
spawn(const char *const argv[], int output, int door, bool wait)
{
	posix_spawn_file_actions_t actions;
	static char logs_env[300];
	char *env[5];
	pid_t pid;
	int error, moved;

	env[0] = "LC_ALL=C";
	env[1] = "PATH=/usr/bin:/bin:/sbin:/usr/sbin";
	env[2] = NULL;
	env[3] = NULL;
	env[4] = NULL;
	moved = -1;
	if (door >= 0) {
		moved = fcntl(door, F_DUPFD_CLOEXEC, 10);
		if (moved < 0)
			return (127);
		env[2] = "SIX_PLATFORM_DOOR=3";
		snprintf(logs_env, sizeof(logs_env), "SIX_PLATFORM_LOGS=%s",
		    boot_logs);
		env[3] = logs_env;
	}
	if (posix_spawn_file_actions_init(&actions) != 0) {
		if (moved >= 0)
			close(moved);
		return (127);
	}
	posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0);
	if (output >= 0) {
		posix_spawn_file_actions_adddup2(&actions, output, 1);
		posix_spawn_file_actions_adddup2(&actions, output, 2);
	}
	if (moved >= 0)
		posix_spawn_file_actions_adddup2(&actions, moved, 3);
	error = posix_spawn(&pid, argv[0], &actions, NULL,
	    (char *const *)argv, env);
	posix_spawn_file_actions_destroy(&actions);
	if (moved >= 0)
		close(moved);
	if (error != 0) {
		fprintf(stderr, "SIX: cannot start %s: %s\n", argv[0],
		    strerror(error));
		return (127);
	}
	if (!wait)
		return (0);
	return (wait_status(pid));
}

static void
must(const char *const argv[])
{

	if (spawn(argv, -1, -1, true) != 0) {
		fprintf(stderr, "SIX: %s failed\n", argv[0]);
		exit(1);
	}
}

static void
make_directories(const char *path, mode_t mode)
{
	char partial[PATH_MAX];
	size_t i;

	if (strlcpy(partial, path, sizeof(partial)) >= sizeof(partial))
		fail("path too long");
	for (i = 1; partial[i] != '\0'; i++) {
		if (partial[i] != '/')
			continue;
		partial[i] = '\0';
		if (mkdir(partial, mode) != 0 && errno != EEXIST)
			fail("cannot create a directory");
		partial[i] = '/';
	}
	if (mkdir(partial, mode) != 0 && errno != EEXIST)
		fail("cannot create a directory");
}

static bool
regular(const char *path, bool nonempty)
{
	struct stat sb;

	if (stat(path, &sb) != 0 || !S_ISREG(sb.st_mode))
		return (false);
	return (!nonempty || sb.st_size > 0);
}

static bool
directory(const char *path)
{
	struct stat sb;

	return (stat(path, &sb) == 0 && S_ISDIR(sb.st_mode));
}

static void
touch(const char *path)
{
	int fd;

	fd = open(path, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (fd < 0)
		fail("cannot create a marker");
	close(fd);
}

static void
prepend_module_path(const char *directory)
{
	char current[4096], wanted[4096];
	size_t length;

	length = sizeof(current);
	if (sysctlbyname("kern.module_path", current, &length, NULL, 0) != 0)
		fail("cannot read kern.module_path");
	if ((size_t)snprintf(wanted, sizeof(wanted), "%s;%s", directory,
	    current) >= sizeof(wanted))
		fail("kern.module_path too long");
	if (sysctlbyname("kern.module_path", NULL, NULL, wanted,
	    strlen(wanted) + 1) != 0)
		fail("cannot set kern.module_path");
}

static void
publish_identity(void)
{
	struct utsname name;
	char line[512], linux_release[64];
	size_t size;
	int fd, length, release;

	if (uname(&name) != 0)
		fail("cannot read the kernel identity");
	size = sizeof(release);
	if (sysctlbyname("kern.osreldate", &release, &size, NULL, 0) != 0)
		fail("cannot read the base release");
	size = sizeof(linux_release);
	if (sysctlbyname("compat.linux.osrelease", linux_release, &size, NULL,
	    0) != 0)
		strlcpy(linux_release, "", sizeof(linux_release));
	length = snprintf(line, sizeof(line),
	    "kernel=%s %s\nbase=FreeBSD %d.%d\nlinux=%s\n", name.sysname,
	    name.release, release / 100000, release / 1000 % 100,
	    linux_release);
	if (length < 0 || (size_t)length >= sizeof(line))
		fail("kernel identity too long");
	make_directories(LINUX "/run/six", 0755);
	fd = open(LINUX "/run/six/kernel", O_WRONLY | O_CREAT | O_TRUNC |
	    O_CLOEXEC, 0644);
	if (fd < 0 || write(fd, line, (size_t)length) != length)
		fail("cannot publish the kernel identity");
	close(fd);
}

static void
mount_layout(void)
{
	static const char *const steps[][8] = {
		{ "/sbin/mount", "-u", "-o", "rw", "-t", "f2fs",
		    "/dev/f2fs/atom-data", DATA },
		{ "/sbin/mount", "-t", "nullfs", DATA, LINUX "/var" },
		{ "/sbin/mount", "-t", "nullfs", DATA "/home", LINUX "/home" },
		{ "/sbin/mount", "-t", "nullfs", DATA "/boot", LINUX "/boot" },
		{ "/sbin/mount", "-t", "msdosfs", "/dev/msdosfs/SINGEFI",
		    LINUX "/boot/efi" },
	};
	static const char *const unions[] = { "/sbin/mount", "-t", "unionfs",
	    "-o", "noatime", DATA "/etc-upper", LINUX "/etc", NULL };
	static const char *const sysctls[] = { "/sbin/sysctl",
	    "kern.coredump=0", "kern.logsigexit=1", "vfs.usermount=1", NULL };
	static const char *const runtime[][8] = {
		{ "/sbin/mount", "-t", "devfs", "devfs", LINUX "/dev" },
		{ "/sbin/mount", "-t", "tmpfs", "-o", "mode=1777", "tmpfs",
		    LINUX "/dev/shm" },
		{ "/sbin/mount", "-t", "tmpfs", "-o", "mode=1777,nosuid",
		    "tmpfs", LINUX "/tmp" },
		{ "/sbin/mount", "-t", "cgroup2", "cgroup2",
		    LINUX "/sys/fs/cgroup" },
		{ "/sbin/mount", "-t", "fdescfs", "-o", "linrdlnk", "null",
		    LINUX "/proc/.sixfd" },
		{ "/sbin/mount", "-t", "fdescfs", "-o", "linrdlnk,sixpid",
		    "null", LINUX "/proc/.sixpid" },
		{ "/sbin/mount", "-t", "fdescfs", "-o", "sixpid,fdinfo",
		    "null", LINUX "/proc/.sixfdinfo" },
		{ "/sbin/mount", "-t", "fdescfs", "-o", "linrdlnk", "null",
		    LINUX "/dev/fd" },
	};
	int null;
	size_t i;

	if (!regular(DATA "/.atom-install-id", true) ||
	    !regular(DATA "/.atom-var", false) ||
	    !regular(DATA "/boot/rootfs/deployment.json", false) ||
	    !directory(DATA "/home") || !directory(DATA "/etc-upper"))
		fail("installed Sinty data layout not found");
	for (i = 0; i < nitems(steps); i++)
		must(steps[i]);
	if (!regular(LINUX "/boot/efi/EFI/atom/boot-state", false))
		fail("installed Sinty boot selector not found");
	must(unions);
	make_directories(LINUX "/run/atom", 0755);
	make_directories(LINUX "/var/lib/NetworkManager/system-connections",
	    0755);
	make_directories(LINUX "/var/lib/singularity", 0755);
	make_directories(LINUX "/var/lib/greetd", 0755);
	make_directories(LINUX "/var/log", 0755);
	prepend_module_path(KMOD);
	null = open("/dev/null", O_WRONLY | O_CLOEXEC);
	if (null < 0 || spawn(sysctls, null, -1, true) != 0)
		fail("cannot set the kernel limits");
	close(null);
	for (i = 0; i < nitems(runtime); i++)
		must(runtime[i]);
	touch(LINUX "/run/atom/installed");
	publish_identity();
}

static int
newest_first(const struct dirent **a, const struct dirent **b)
{

	return (strcmp((*b)->d_name, (*a)->d_name));
}

static int
boot_entry(const struct dirent *entry)
{

	return (strncmp(entry->d_name, "boot-", 5) == 0);
}

static void
remove_tree(const char *path)
{
	char child[PATH_MAX];
	struct dirent *entry;
	DIR *dir;

	dir = opendir(path);
	if (dir == NULL) {
		unlink(path);
		return;
	}
	while ((entry = readdir(dir)) != NULL) {
		if (strcmp(entry->d_name, ".") == 0 ||
		    strcmp(entry->d_name, "..") == 0)
			continue;
		if ((size_t)snprintf(child, sizeof(child), "%s/%s", path,
		    entry->d_name) >= sizeof(child))
			continue;
		if (entry->d_type == DT_DIR)
			remove_tree(child);
		else
			unlink(child);
	}
	closedir(dir);
	rmdir(path);
}

static void
open_boot_logs(void)
{
	char stamp[32], old[PATH_MAX];
	struct dirent **entries;
	struct tm when;
	time_t now;
	int count, i;

	make_directories(LINUX LOGS, 0755);
	now = time(NULL);
	gmtime_r(&now, &when);
	strftime(stamp, sizeof(stamp), "%Y%m%dT%H%M%SZ", &when);
	snprintf(boot_logs, sizeof(boot_logs), LOGS "/boot-%s", stamp);
	snprintf(old, sizeof(old), LINUX "%s", boot_logs);
	if (mkdir(old, 0755) != 0 && errno != EEXIST) {
		boot_logs[0] = '\0';
		return;
	}
	count = scandir(LINUX LOGS, &entries, boot_entry, newest_first);
	for (i = 0; i < count; i++) {
		if (i >= KEPT_BOOTS) {
			snprintf(old, sizeof(old), LINUX LOGS "/%s",
			    entries[i]->d_name);
			remove_tree(old);
		}
		free(entries[i]);
	}
	if (count >= 0)
		free(entries);
	printf("SIX_PLATFORM_LOGS %s\n", boot_logs);
}

static int
open_log(const char *name)
{
	char path[PATH_MAX];

	if (boot_logs[0] == '\0')
		return (open("/dev/null", O_WRONLY | O_CLOEXEC));
	snprintf(path, sizeof(path), LINUX "%s/%s", boot_logs, name);
	return (open(path, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644));
}

/*
 * The door. Each Linux stage gets one end of a socket pair as descriptor 3
 * and a door process of its own on the other end. A request is a list of
 * texts, each ended by a NUL byte, closed by an empty one: the operation,
 * then for "log" the log path, then the tool and its arguments; or "event"
 * and a timeout in milliseconds. The answer is "<status> <length>\n" and
 * that many bytes of output. Status 126 refuses the request.
 */

struct output {
	char	*data;
	size_t	 length;
};

static void
output_add(struct output *out, const char *data, size_t length)
{
	char *grown;

	if (out->length + length > OUTPUT_MAX)
		length = OUTPUT_MAX - out->length;
	if (length == 0)
		return;
	grown = realloc(out->data, out->length + length);
	if (grown == NULL)
		return;
	memcpy(grown + out->length, data, length);
	out->data = grown;
	out->length += length;
}

static void
output_format(struct output *out, const char *format, ...)
{
	char line[512];
	va_list ap;
	int n;

	va_start(ap, format);
	n = vsnprintf(line, sizeof(line), format, ap);
	va_end(ap);
	if (n > 0)
		output_add(out, line, (size_t)n < sizeof(line) ? (size_t)n :
		    sizeof(line) - 1);
}

static bool
name_like(const char *value, const char *extra)
{

	if (*value == '\0')
		return (false);
	for (; *value != '\0'; value++)
		if (!isalnum((unsigned char)*value) &&
		    strchr(extra, *value) == NULL)
			return (false);
	return (true);
}

static bool
under(const char *path, const char *directory)
{
	size_t length;

	length = strlen(directory);
	return (strncmp(path, directory, length) == 0 && path[length] == '/' &&
	    name_like(path + length + 1, "_.+-") &&
	    strstr(path, "..") == NULL);
}

static bool
ends_with(const char *value, const char *suffix)
{
	size_t a, b;

	a = strlen(value);
	b = strlen(suffix);
	return (a >= b && strcmp(value + a - b, suffix) == 0);
}

static bool
is_wlan(const char *value)
{

	return (strncmp(value, "wlan", 4) == 0 && value[4] != '\0' &&
	    name_like(value + 4, "") &&
	    strspn(value + 4, "0123456789") == strlen(value + 4));
}

static bool
is_ugen(const char *value)
{
	const char *dot;

	if (strncmp(value, "ugen", 4) != 0)
		return (false);
	dot = strchr(value + 4, '.');
	return (dot != NULL && dot > value + 4 && dot[1] != '\0' &&
	    strspn(value + 4, "0123456789") == (size_t)(dot - value - 4) &&
	    strspn(dot + 1, "0123456789") == strlen(dot + 1));
}

static bool
printable(const char *value)
{

	for (; *value != '\0'; value++)
		if (!isprint((unsigned char)*value))
			return (false);
	return (true);
}

static const char *
module_path_with_drm(char *buffer, size_t size)
{
	char current[4096];
	size_t length;

	length = sizeof(current);
	if (sysctlbyname("kern.module_path", current, &length, NULL, 0) != 0)
		return (NULL);
	if ((size_t)snprintf(buffer, size, "kern.module_path=%s;%s", current,
	    DRM) >= size)
		return (NULL);
	return (buffer);
}

/*
 * Checks a tool request against the fixed list and fills the argument
 * vector of the native tool. Returns false to refuse it.
 */
static bool
allowed(int argc, char **argv, const char **vector)
{
	static char module_path[4200];
	static char pid_file[64];
	const char *tool;
	int n;

	tool = argv[0];
	n = argc - 1;
	quiet_errors = strcmp(tool, "devmatch") == 0 ||
	    strcmp(tool, "usbconfig") == 0 ||
	    (strcmp(tool, "sysctl") == 0 && n == 2);
	vector[n + 1] = NULL;
	for (int i = 1; i <= n; i++)
		vector[i] = argv[i];
	if (strcmp(tool, "kldload") == 0) {
		vector[0] = "/sbin/kldload";
		return (n == 1 && ends_with(argv[1], ".ko") &&
		    (under(argv[1], KMOD) || under(argv[1], DRM)));
	}
	if (strcmp(tool, "kldstat") == 0) {
		vector[0] = "/sbin/kldstat";
		if (n == 3 && strcmp(argv[1], "-q") == 0 &&
		    strcmp(argv[2], "-n") == 0)
			return (name_like(argv[3], "_.+-"));
		return (n == 2 && strcmp(argv[1], "-qm") == 0 &&
		    name_like(argv[2], "_.+-"));
	}
	if (strcmp(tool, "devmatch") == 0) {
		vector[0] = "/sbin/devmatch";
		if ((n != 2 && n != 4) || strcmp(argv[1], "-h") != 0 ||
		    (strcmp(argv[2], KMOD "/linker.hints") != 0 &&
		    strcmp(argv[2], WLAN "/linker.hints") != 0))
			return (false);
		return (n == 2 || (strcmp(argv[3], "-p") == 0 &&
		    printable(argv[4])));
	}
	if (strcmp(tool, "sysctl") == 0) {
		vector[0] = "/sbin/sysctl";
		if (n == 2 && strcmp(argv[1], "-n") == 0)
			return (strcmp(argv[2], "kern.module_path") == 0 ||
			    strcmp(argv[2], "net.wlan.devices") == 0);
		if (n != 1)
			return (false);
		if (strcmp(argv[1], "hw.sixdrm.render=0") == 0 ||
		    strcmp(argv[1], "hw.sixdrm.render=1") == 0)
			return (true);
		if (strcmp(argv[1], "kern.module_path=+drm") != 0)
			return (false);
		vector[1] = module_path_with_drm(module_path,
		    sizeof(module_path));
		return (vector[1] != NULL);
	}
	if (strcmp(tool, "pciconf") == 0) {
		vector[0] = "/usr/sbin/pciconf";
		return (n == 1 && strcmp(argv[1], "-l") == 0);
	}
	if (strcmp(tool, "usbconfig") == 0) {
		vector[0] = "/usr/sbin/usbconfig";
		return (n == 3 && strcmp(argv[1], "-d") == 0 &&
		    is_ugen(argv[2]) &&
		    (strcmp(argv[3], "dump_device_desc") == 0 ||
		    strcmp(argv[3], "dump_curr_config_desc") == 0));
	}
	if (strcmp(tool, "ngctl") == 0) {
		vector[0] = "/usr/sbin/ngctl";
		if (n < 2 || (strcmp(argv[1], "info") != 0 &&
		    strcmp(argv[1], "mkpeer") != 0 &&
		    strcmp(argv[1], "name") != 0 &&
		    strcmp(argv[1], "connect") != 0 &&
		    strcmp(argv[1], "msg") != 0))
			return (false);
		for (int i = 2; i <= n; i++)
			if (!name_like(argv[i], "_:"))
				return (false);
		return (true);
	}
	if (strcmp(tool, "ifconfig") == 0) {
		vector[0] = "/sbin/ifconfig";
		if (n == 2)
			return (is_wlan(argv[1]) && strcmp(argv[2], "up") == 0);
		return (n == 4 && is_wlan(argv[1]) &&
		    strcmp(argv[2], "create") == 0 &&
		    strcmp(argv[3], "wlandev") == 0 && name_like(argv[4], ""));
	}
	if (strcmp(tool, "wpa_supplicant") == 0) {
		vector[0] = "/usr/sbin/wpa_supplicant";
		if (n != 9 || !is_wlan(argv[3]))
			return (false);
		snprintf(pid_file, sizeof(pid_file), WLAN "/%s.pid", argv[3]);
		return (strcmp(argv[1], "-B") == 0 &&
		    strcmp(argv[2], "-i") == 0 && strcmp(argv[4], "-D") == 0 &&
		    strcmp(argv[5], "bsd") == 0 && strcmp(argv[6], "-c") == 0 &&
		    strcmp(argv[7], WLAN "/wpa.conf") == 0 &&
		    strcmp(argv[8], "-P") == 0 &&
		    strcmp(argv[9], pid_file) == 0);
	}
	if (strcmp(tool, "sixuvcd") == 0) {
		vector[0] = "/usr/sbin/sixuvcd";
		return (n == 0);
	}
	return (false);
}

static int
run_tool(const char **vector, int output_fd, struct output *out)
{
	posix_spawn_file_actions_t actions;
	char buffer[4096];
	char *env[] = { "LC_ALL=C", "PATH=/usr/bin:/bin:/sbin:/usr/sbin",
	    NULL };
	ssize_t got;
	pid_t pid;
	int pipes[2], error;

	pipes[0] = pipes[1] = -1;
	if (output_fd < 0 && pipe2(pipes, O_CLOEXEC) != 0)
		return (127);
	if (posix_spawn_file_actions_init(&actions) != 0)
		return (127);
	posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0);
	posix_spawn_file_actions_adddup2(&actions,
	    output_fd >= 0 ? output_fd : pipes[1], 1);
	if (quiet_errors)
		posix_spawn_file_actions_addopen(&actions, 2, "/dev/null",
		    O_WRONLY, 0);
	else
		posix_spawn_file_actions_adddup2(&actions,
		    output_fd >= 0 ? output_fd : pipes[1], 2);
	error = posix_spawn(&pid, vector[0], &actions, NULL,
	    (char *const *)vector, env);
	posix_spawn_file_actions_destroy(&actions);
	if (pipes[1] >= 0)
		close(pipes[1]);
	if (error != 0) {
		if (pipes[0] >= 0)
			close(pipes[0]);
		output_format(out, "%s: %s\n", vector[0], strerror(error));
		return (127);
	}
	if (pipes[0] >= 0) {
		while ((got = read(pipes[0], buffer, sizeof(buffer))) != 0) {
			if (got < 0) {
				if (errno == EINTR)
					continue;
				break;
			}
			output_add(out, buffer, (size_t)got);
		}
		close(pipes[0]);
	}
	return (wait_status(pid));
}

static int
usb_devices(struct output *out)
{
	struct dirent **entries;
	int count, i;

	count = scandir("/dev", &entries, NULL, alphasort);
	if (count < 0)
		return (1);
	for (i = 0; i < count; i++) {
		if (is_ugen(entries[i]->d_name))
			output_format(out, "%s\n", entries[i]->d_name);
		free(entries[i]);
	}
	free(entries);
	return (0);
}

static void
copy_file(const char *from, const char *to)
{
	char buffer[65536];
	ssize_t got;
	int in, outfd;

	in = open(from, O_RDONLY | O_CLOEXEC);
	if (in < 0)
		return;
	outfd = open(to, O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC, 0644);
	if (outfd >= 0) {
		while ((got = read(in, buffer, sizeof(buffer))) > 0)
			if (write(outfd, buffer, (size_t)got) != got)
				break;
		close(outfd);
	}
	close(in);
}

/*
 * Lays out what the wlan stage keeps in the native /tmp: the
 * wpa_supplicant configuration and the device tables of the modules
 * shipped beside the DRM drivers.
 */
static int
prepare_wlan(struct output *out)
{
	static const char *const conf =
	    "ctrl_interface=" LINUX "/run/wpa_supplicant\n";
	static const char *xref[] = { "/usr/sbin/kldxref", WLAN "/h", NULL };
	char to[PATH_MAX];
	glob_t found;
	size_t i;
	int fd, status;

	if (mkdir(WLAN, 0755) != 0 && errno != EEXIST)
		return (1);
	fd = open(WLAN "/wpa.conf", O_WRONLY | O_CREAT | O_TRUNC | O_CLOEXEC,
	    0644);
	if (fd < 0)
		return (1);
	if (write(fd, conf, strlen(conf)) != (ssize_t)strlen(conf)) {
		close(fd);
		return (1);
	}
	close(fd);
	remove_tree(WLAN "/h");
	if (mkdir(WLAN "/h", 0755) != 0)
		return (1);
	if (glob(DRM "/*.ko", 0, NULL, &found) == 0) {
		for (i = 0; i < found.gl_pathc; i++) {
			snprintf(to, sizeof(to), WLAN "/h/%s",
			    strrchr(found.gl_pathv[i], '/') + 1);
			copy_file(found.gl_pathv[i], to);
		}
		globfree(&found);
	}
	quiet_errors = false;
	status = run_tool(xref, -1, out);
	if (status == 0 && rename(WLAN "/h/linker.hints",
	    WLAN "/linker.hints") != 0)
		status = 1;
	remove_tree(WLAN "/h");
	return (status);
}

static void
each_node(const char *pattern, gid_t group, bool owned, mode_t mode)
{
	glob_t found;
	size_t i;

	if (glob(pattern, 0, NULL, &found) != 0)
		return;
	for (i = 0; i < found.gl_pathc; i++) {
		if (owned && chown(found.gl_pathv[i], 0, group) != 0)
			continue;
		chmod(found.gl_pathv[i], mode);
	}
	globfree(&found);
}

/*
 * Gives the video group the DRM card nodes and everyone the render nodes,
 * in the native /dev and in the Linux one.
 */
static int
drm_access(int argc, char **argv)
{
	static const char *const cards[] = { "/dev/drm/[0-9]",
	    LINUX "/dev/drm/[0-9]", "/dev/dri/card[0-9]*",
	    LINUX "/dev/dri/card[0-9]*" };
	static const char *const renders[] = { "/dev/drm/1[0-9][0-9]",
	    LINUX "/dev/drm/1[0-9][0-9]", "/dev/dri/renderD[0-9]*",
	    LINUX "/dev/dri/renderD[0-9]*" };
	size_t i;
	gid_t group;

	if (argc > 2 || (argc == 2 && (argv[1][0] == '\0' ||
	    strspn(argv[1], "0123456789") != strlen(argv[1]))))
		return (126);
	if (argc == 2) {
		group = (gid_t)strtoul(argv[1], NULL, 10);
		for (i = 0; i < nitems(cards); i++)
			each_node(cards[i], group, true, 0660);
	}
	for (i = 0; i < nitems(renders); i++)
		each_node(renders[i], 0, false, 0666);
	return (0);
}

static int
card_present(void)
{

	return (access("/dev/dri/card0", F_OK) == 0 ? 0 : 1);
}

static int devctl = -1;

static int
next_event(const char *timeout, struct output *out)
{
	struct pollfd pfd;
	char buffer[1024];
	ssize_t got;
	long ms;

	if (timeout[0] == '\0' ||
	    strspn(timeout, "0123456789") != strlen(timeout))
		return (126);
	ms = strtol(timeout, NULL, 10);
	if (devctl < 0)
		devctl = open("/dev/devctl", O_RDONLY | O_CLOEXEC);
	if (devctl < 0) {
		output_format(out, "/dev/devctl: %s\n", strerror(errno));
		return (2);
	}
	pfd.fd = devctl;
	pfd.events = POLLIN;
	if (poll(&pfd, 1, ms > 600000 ? 600000 : (int)ms) <= 0)
		return (1);
	got = read(devctl, buffer, sizeof(buffer));
	if (got <= 0)
		return (1);
	output_add(out, buffer, (size_t)got);
	return (0);
}

static int
log_descriptor(const char *path)
{
	char native[PATH_MAX];
	const char *rest;

	if (strncmp(path, LOGS "/", strlen(LOGS) + 1) != 0 ||
	    strstr(path, "..") != NULL)
		return (-1);
	for (rest = path + strlen(LOGS) + 1; *rest != '\0'; rest++)
		if (!isalnum((unsigned char)*rest) &&
		    strchr("_.-/", *rest) == NULL)
			return (-1);
	snprintf(native, sizeof(native), LINUX "%s", path);
	return (open(native, O_WRONLY | O_CREAT | O_APPEND | O_CLOEXEC, 0644));
}

static int
serve(int argc, char **argv, struct output *out)
{
	const char *vector[16];
	int log_fd, status;

	if (argc >= 2 && strcmp(argv[0], "event") == 0)
		return (argc == 2 ? next_event(argv[1], out) : 126);
	log_fd = -1;
	if (argc >= 3 && strcmp(argv[0], "log") == 0) {
		log_fd = log_descriptor(argv[1]);
		if (log_fd < 0)
			return (126);
		argv += 2;
		argc -= 2;
	} else if (argc >= 2 && strcmp(argv[0], "run") == 0) {
		argv += 1;
		argc -= 1;
	} else
		return (126);
	status = 126;
	if (strcmp(argv[0], "usb-devices") == 0)
		status = argc == 1 ? usb_devices(out) : 126;
	else if (strcmp(argv[0], "prepare-wlan") == 0)
		status = argc == 1 ? prepare_wlan(out) : 126;
	else if (strcmp(argv[0], "drm-access") == 0)
		status = drm_access(argc, argv);
	else if (strcmp(argv[0], "card0") == 0)
		status = argc == 1 ? card_present() : 126;
	else if (argc <= 10 && allowed(argc, argv, vector))
		status = run_tool(vector, log_fd, out);
	if (log_fd >= 0)
		close(log_fd);
	return (status);
}

static bool
send_all(int fd, const char *data, size_t length)
{
	ssize_t sent;

	while (length > 0) {
		sent = write(fd, data, length);
		if (sent < 0 && errno == EINTR)
			continue;
		if (sent <= 0)
			return (false);
		data += sent;
		length -= (size_t)sent;
	}
	return (true);
}

/*
 * Finds a whole request at the start of `request`: texts ended by NUL bytes
 * and closed by an empty one. Returns its length, terminator included, or 0
 * when more bytes are needed.
 */
static size_t
whole_request(char *request, size_t used, char **argv, int *argc, int room)
{
	size_t i, start;

	*argc = 0;
	start = 0;
	for (i = 0; i < used; i++) {
		if (request[i] != '\0')
			continue;
		if (i == start) {
			argv[*argc] = NULL;
			return (i + 1);
		}
		if (*argc < room - 1)
			argv[(*argc)++] = request + start;
		start = i + 1;
	}
	return (0);
}

static __attribute__((noreturn)) void
door(int fd)
{
	static char request[REQUEST_MAX];
	char *argv[24], head[64];
	struct output out;
	size_t used, length;
	ssize_t got;
	int argc, status;

	signal(SIGPIPE, SIG_IGN);
	used = 0;
	for (;;) {
		length = whole_request(request, used, argv, &argc,
		    (int)nitems(argv));
		if (length == 0) {
			if (used == sizeof(request))
				_exit(1);
			got = read(fd, request + used, sizeof(request) - used);
			if (got < 0 && errno == EINTR)
				continue;
			if (got <= 0)
				_exit(0);
			used += (size_t)got;
			continue;
		}
		out.data = NULL;
		out.length = 0;
		status = argc == 0 ? 126 : serve(argc, argv, &out);
		snprintf(head, sizeof(head), "%d %zu\n", status, out.length);
		if (!send_all(fd, head, strlen(head)) ||
		    !send_all(fd, out.data == NULL ? "" : out.data, out.length))
			_exit(0);
		free(out.data);
		memmove(request, request + length, used - length);
		used -= length;
	}
}

/*
 * Starts `sinit six <stage>` with a door of its own and its output in the
 * stage log, or on the console when `log` is NULL. Waits for it when asked.
 */
static int
stage(const char *name, const char *log, bool wait)
{
	const char *const argv[] = { SINIT, "six", name, NULL };
	int pair[2], output, status;
	pid_t keeper;

	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) != 0) {
		fprintf(stderr, "SIX: no door for the %s stage\n", name);
		return (127);
	}
	keeper = fork();
	if (keeper < 0) {
		close(pair[0]);
		close(pair[1]);
		return (127);
	}
	if (keeper == 0) {
		close(pair[1]);
		door(pair[0]);
	}
	close(pair[0]);
	output = log == NULL ? -1 : open_log(log);
	status = spawn(argv, output, pair[1], wait);
	if (output >= 0)
		close(output);
	close(pair[1]);
	return (status);
}

int
main(void)
{
	static const char *const loopback[] = { "/sbin/ifconfig", "lo0",
	    "inet", "127.0.0.1/8", "up", NULL };
	static const char *const init[] = { SINIT, "init", "--force",
	    "--target", "graphical.target", NULL };
	static char *init_env[] = { "LC_ALL=C",
	    "PATH=/usr/bin:/bin:/sbin:/usr/sbin", NULL };
	int status;

	console();
	if (getuid() != 0 || getgid() != 0)
		exit(1);
	umask(022);
	signal(SIGCHLD, SIG_DFL);
	printf("SIX_SINTY_SESSION_START platform\n");
	mount_layout();
	open_boot_logs();
	status = stage("graphics", NULL, true);
	if (status != 0)
		printf("SIX_PLATFORM_STAGE graphics status=%d\n", status);
	stage("devices", "devices.log", false);
	stage("camera", "camera.log", false);
	spawn(loopback, -1, -1, true);
	stage("audio", "audio.log", false);
	execve(init[0], (char *const *)init, init_env);
	fprintf(stderr, "SIX: cannot start sinit: %s\n", strerror(errno));
	return (1);
}
