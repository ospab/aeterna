/* SPDX-License-Identifier: AGPL-3.0-only */
/* POSIX MAP_SHARED data views across an explicitly inherited native memory FD. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <oos/spawn.h>
#include <oos/sys.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* Native allocation/export only; both data views use the public POSIX API. */
enum { CREATE = 240, MAP = 241, UNMAP = 242, EXPORT = 247,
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
	void *addr = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, DATA, PAGE);
	if (addr == MAP_FAILED || close(DATA) != 0) return 3;
	volatile unsigned char *view = addr;
	if (view[17] != FIRST) return 4;
	view[17] = SECOND;
	if (!byte_send(CONTROL, DONE)) return 5;
	if (munmap(addr, PAGE) != 0) return 6;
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
	long h = oos_syscall1(CREATE, 2 * PAGE), initial = 0;
	void *parent = MAP_FAILED, *whole = MAP_FAILED;
	int fd = -1, rofd = -1, pass = -1, child_sock = -1, sv[2] = { -1, -1 }, ret = 1;
	if (h < 0) goto cleanup;
	initial = oos_syscall3(MAP, h, 0, RW);
	if (initial <= 0) goto cleanup;
	((volatile unsigned char *)initial)[PAGE + 17] = FIRST;
	fd = (int)oos_syscall2(EXPORT, h, RW);
	if (fd < 0 || fcntl(fd, F_GETFD) != FD_CLOEXEC) goto cleanup;
	struct stat st;
	if (fstat(fd, &st) != -1 || errno != ENOTSUP) goto cleanup;
	rofd = (int)oos_syscall2(EXPORT, h, RO);
	if (rofd < 0) goto cleanup;
	void *denied = mmap(NULL, PAGE, PROT_READ | PROT_WRITE, MAP_SHARED, rofd, 0);
	if (denied != MAP_FAILED) { munmap(denied, PAGE); goto cleanup; }
	if (errno != EACCES) goto cleanup;
	close(rofd); rofd = -1;
	denied = mmap(NULL, PAGE, PROT_READ | PROT_EXEC, MAP_SHARED, fd, 0);
	if (denied != MAP_FAILED) { munmap(denied, PAGE); goto cleanup; }
	if (errno != ENOTSUP) goto cleanup;
	denied = mmap(NULL, PAGE, PROT_READ, MAP_PRIVATE, fd, 0);
	if (denied != MAP_FAILED) { munmap(denied, PAGE); goto cleanup; }
	if (errno != ENOTSUP) goto cleanup;
	denied = mmap(NULL, PAGE, PROT_READ, MAP_SHARED, fd, PAGE + 1);
	if (denied != MAP_FAILED) { munmap(denied, PAGE); goto cleanup; }
	if (errno != EINVAL) goto cleanup;
	denied = mmap(NULL, PAGE + 1, PROT_READ, MAP_SHARED, fd, PAGE);
	if (denied != MAP_FAILED) { munmap(denied, PAGE + 1); goto cleanup; }
	if (errno != EINVAL) goto cleanup;
	puts("Typed POSIX mmap: read-only, no-exec, private and invalid ranges rejected");
	if (oos_syscall1(UNMAP, initial) != 0) goto cleanup;
	initial = 0;
	if (oos_syscall1(HANDLE_CLOSE, h) != 0) goto cleanup;
	h = -1;

	/* After unmap + handle close, the descriptor is the only object root.
	 * Duplicating it and closing the original must preserve that root. */
	pass = fcntl(fd, F_DUPFD_CLOEXEC, CONTROL + 1);
	if (pass < 0 || close(fd) != 0) goto cleanup;
	fd = -1;
	whole = mmap(NULL, 2 * PAGE, PROT_READ, MAP_SHARED, pass, 0);
	if (whole == MAP_FAILED) goto cleanup;
	if (munmap((unsigned char *)whole + PAGE, PAGE) != -1 || errno != EINVAL) goto cleanup;
	if (((const volatile unsigned char *)whole)[PAGE + 17] != FIRST) goto cleanup;
	if (munmap(whole, 2 * PAGE) != 0) goto cleanup;
	whole = MAP_FAILED;
	/* POSIX accepts a short length; backing is still mapped by full pages. */
	parent = mmap(NULL, 18, PROT_READ, MAP_SHARED, pass, PAGE);
	if (parent == MAP_FAILED || ((const volatile unsigned char *)parent)[17] != FIRST) goto cleanup;
	puts("Typed POSIX mmap: partial munmap refused; whole and short views supported");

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
	if (munmap(parent, 18) != 0) goto cleanup;
	parent = MAP_FAILED;
	puts("Typed POSIX mmap: inherited live update after both descriptors closed");
	puts("Typed POSIX mmap: both views unmapped and child exited");
	ret = 0;
cleanup:
	if (sv[0] >= 0) close(sv[0]);
	if (sv[1] >= 0) close(sv[1]);
	if (fd >= 0) close(fd);
	if (pass >= 0) close(pass);
	if (child_sock >= 0) close(child_sock);
	if (parent != MAP_FAILED) (void)munmap(parent, 18);
	if (whole != MAP_FAILED) (void)munmap(whole, 2 * PAGE);
	if (initial > 0) (void)oos_syscall1(UNMAP, initial);
	if (h >= 0) (void)oos_syscall1(HANDLE_CLOSE, h);
	if (ret) fputs("Typed POSIX mmap proof failed\n", stderr);
	return ret;
}

int main(int argc, char **argv)
{
	if (argc == 2 && !strcmp(argv[1], "--child")) return child();
	if (argc != 1) return 2;
	return run(argv[0]);
}
