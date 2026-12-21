/* SPDX-License-Identifier: AGPL-3.0-only */
/* Native-only MemoryRegion FD proof with normal explicit POSIX spawn inheritance. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <oos/spawn.h>
#include <oos/sys.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Native kernel ABI; these are not POSIX memfd_create or mmap. */
enum { CREATE = 240, MAP = 241, UNMAP = 242, EXPORT = 247, FD_MAP = 248,
       HANDLE_CLOSE = 200, RO = 1, RW = 3, DATA = 3, CONTROL = 4,
       PAGE = 4096, FIRST = 0x31, SECOND = 0x52, START = 1, DONE = 2 };

static int byte_recv(int fd)
{
	struct pollfd fdset = { .fd = fd, .events = POLLIN };
	unsigned char b;
	return poll(&fdset, 1, 2000) > 0 && (fdset.revents & POLLIN)
	    && recv(fd, &b, 1, MSG_DONTWAIT) == 1 ? b : -1;
}

static int byte_send(int fd, unsigned char b)
{
	return send(fd, &b, 1, MSG_DONTWAIT | MSG_NOSIGNAL) == 1;
}

static int child(void)
{
	if (byte_recv(CONTROL) != START || (fcntl(DATA, F_GETFL) & O_ACCMODE) != O_RDWR) return 2;
	long addr = oos_syscall4(FD_MAP, DATA, PAGE, PAGE, RW);
	if (addr <= 0 || close(DATA) != 0) return 3;
	volatile unsigned char *view = (void *)addr;
	if (view[17] != FIRST) return 4;
	view[17] = SECOND;
	if (!byte_send(CONTROL, DONE)) return 5;
	/* Intentionally leave the live mapping to normal process reap. */
	return 0;
}

static int collect(pid_t child_pid)
{
	const struct timespec delay = { .tv_nsec = 10000000 };
	int status;
	for (unsigned i = 0; i < 250; ++i) {
		pid_t r = waitpid(child_pid, &status, WNOHANG);
		if (r == child_pid) return WIFEXITED(status) && WEXITSTATUS(status) == 0;
		if (r < 0 && errno != EINTR) return 0;
		nanosleep(&delay, NULL);
	}
	return 0;
}

static int run(char *self)
{
	long h = oos_syscall1(CREATE, 2 * PAGE), initial = 0, parent = 0;
	int fd = -1, pass = -1, child_sock = -1, sv[2] = { -1, -1 }, ret = 1;
	if (h < 0) goto cleanup;
	initial = oos_syscall3(MAP, h, 0, RW);
	if (initial <= 0) goto cleanup;
	((volatile unsigned char *)initial)[PAGE + 17] = FIRST;
	fd = (int)oos_syscall2(EXPORT, h, RW);
	if (fd < 0 || fcntl(fd, F_GETFD) != FD_CLOEXEC) goto cleanup;
	struct stat st;
	if (fstat(fd, &st) != -1 || errno != ENOTSUP) goto cleanup;
	if (oos_syscall1(UNMAP, initial) != 0) goto cleanup;
	initial = 0;
	if (oos_syscall1(HANDLE_CLOSE, h) != 0) goto cleanup;
	h = -1;

	/* After unmap + handle close, the descriptor is the only object root.
	 * Duplicating it and closing the original must preserve that root. */
	pass = fcntl(fd, F_DUPFD_CLOEXEC, CONTROL + 1);
	if (pass < 0 || close(fd) != 0) goto cleanup;
	fd = -1;
	parent = oos_syscall4(FD_MAP, pass, PAGE, PAGE, RO);
	if (parent <= 0 || ((const volatile unsigned char *)parent)[17] != FIRST) goto cleanup;
	puts("Memory FD: backing survived closing the only handle and original FD");

	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, sv) != 0) goto cleanup;
	child_sock = fcntl(sv[1], F_DUPFD_CLOEXEC, CONTROL + 1);
	if (child_sock < 0) goto cleanup;

	posix_spawn_file_actions_t actions;
	int error = posix_spawn_file_actions_init(&actions);
	pid_t pid;
	if (!error) {
		error = posix_spawn_file_actions_adddup2(&actions, pass, DATA);
		if (!error) error = posix_spawn_file_actions_adddup2(&actions, child_sock, CONTROL);
		if (!error) error = posix_spawn_file_actions_addclosefrom_np(&actions, CONTROL + 1);
		char *args[] = { self, "--child", NULL };
		char *const env[] = { NULL };
		if (!error) error = posix_spawn(&pid, self, &actions, NULL, args, env);
		posix_spawn_file_actions_destroy(&actions);
	}
	close(child_sock); child_sock = -1;
	close(sv[1]); sv[1] = -1;
	close(pass); pass = -1;
	if (error) { errno = error; perror("spawn inherited memory reader"); goto cleanup; }

	int observed = byte_send(sv[0], START) && byte_recv(sv[0]) == DONE
	    && ((const volatile unsigned char *)parent)[17] == SECOND;
	close(sv[0]); sv[0] = -1;
	if (!collect(pid) || !observed) goto cleanup;
	if (oos_syscall1(UNMAP, parent) != 0) goto cleanup;
	parent = 0;
	puts("Memory FD: inherited view update visible after both descriptors closed");
	puts("Memory FD: child mapping reaped and parent view unmapped");
	ret = 0;
cleanup:
	if (sv[0] >= 0) close(sv[0]);
	if (sv[1] >= 0) close(sv[1]);
	if (fd >= 0) close(fd);
	if (pass >= 0) close(pass);
	if (child_sock >= 0) close(child_sock);
	if (parent > 0) (void)oos_syscall1(UNMAP, parent);
	if (initial > 0) (void)oos_syscall1(UNMAP, initial);
	if (h >= 0) (void)oos_syscall1(HANDLE_CLOSE, h);
	if (ret) fputs("Memory FD proof failed\n", stderr);
	return ret;
}

int main(int argc, char **argv)
{
	if (argc == 2 && !strcmp(argv[1], "--child")) return child();
	if (argc != 1) return 2;
	return run(argv[0]);
}
