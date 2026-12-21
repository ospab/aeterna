/* SPDX-License-Identifier: AGPL-3.0-only */
/* Separate fixture: checks private launch capability, not peer credentials. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#if __has_include(<oos/spawn.h>)
#include <oos/spawn.h>
#endif
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { CHANNEL = 3, READY = 0x17, ACCEPTED = 0x29, NO_ENDPOINT = 10, NO_ACCEPT = 11 };

static int read_byte(int fd, unsigned char expected)
{
	struct pollfd p = { .fd = fd, .events = POLLIN };
	unsigned char received;
	return poll(&p, 1, 2000) > 0 && (p.revents & POLLIN)
	    && recv(fd, &received, 1, MSG_DONTWAIT) == 1 && received == expected;
}

static int write_byte(int fd, unsigned char byte)
{
	return send(fd, &byte, 1, MSG_NOSIGNAL | MSG_DONTWAIT) == 1;
}

static int child(void)
{
	int type = 0, domain = 0;
	socklen_t n = sizeof type;
	if (getsockopt(CHANNEL, SOL_SOCKET, SO_TYPE, &type, &n) != 0
	    || n != sizeof type || type != SOCK_STREAM) return NO_ENDPOINT;
	n = sizeof domain;
	if (getsockopt(CHANNEL, SOL_SOCKET, SO_DOMAIN, &domain, &n) != 0
	    || n != sizeof domain || domain != AF_UNIX) return NO_ENDPOINT;
	/* Protocol bytes carry no PID, UID, GID, user name, or authority. */
	int admitted = write_byte(CHANNEL, READY) && read_byte(CHANNEL, ACCEPTED);
	close(CHANNEL);
	return admitted ? 0 : NO_ACCEPT;
}

static int collect(pid_t child_pid, int expected)
{
	const struct timespec delay = { .tv_nsec = 10000000 };
	int status;
	for (unsigned i = 0; i < 250; ++i) {
		pid_t r = waitpid(child_pid, &status, WNOHANG);
		if (r == child_pid) return WIFEXITED(status) && WEXITSTATUS(status) == expected;
		if (r < 0 && errno != EINTR) return 0;
		nanosleep(&delay, NULL);
	}
	return 0;
}

static int scenario(char *self, int grant, int accept, const char *description)
{
	int ends[2], ok = 0;
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, ends) != 0)
		return 0;
	/* Need a distinct source for dup2, plus deterministic descriptor cleanup. */
	int source = fcntl(ends[1], F_DUPFD_CLOEXEC, CHANNEL + 1);
	close(ends[1]);
	if (source < 0) { close(ends[0]); return 0; }
	posix_spawn_file_actions_t actions;
	int r = posix_spawn_file_actions_init(&actions);
	pid_t pid;
	if (r == 0) {
		r = grant ? posix_spawn_file_actions_adddup2(&actions, source, CHANNEL)
		    : posix_spawn_file_actions_addclosefrom_np(&actions, CHANNEL);
		if (r == 0 && grant) r = posix_spawn_file_actions_addclosefrom_np(&actions, CHANNEL + 1);
		char *args[] = { self, "--child", NULL };
		char *const env[] = { NULL };
		if (r == 0) r = posix_spawn(&pid, self, &actions, NULL, args, env);
		posix_spawn_file_actions_destroy(&actions);
	}
	close(source);
	if (r != 0) { close(ends[0]); return 0; }

	/* Normal denied path simply closes its endpoint: no timeout needed. */
	if (grant && accept) ok = read_byte(ends[0], READY) && write_byte(ends[0], ACCEPTED);
	else if (!grant) {
		struct pollfd p = { .fd = ends[0], .events = POLLIN };
		unsigned char b;
		ok = poll(&p, 1, 2000) > 0 && (p.revents & (POLLIN | POLLHUP))
		    && recv(ends[0], &b, 1, MSG_DONTWAIT) == 0;
	} else ok = read_byte(ends[0], READY);
	close(ends[0]);
	int exited = collect(pid, !grant ? NO_ENDPOINT : accept ? 0 : NO_ACCEPT);
	printf("M1 launch admission: %s (%s)\n", description, ok && exited ? "PASS" : "FAIL");
	return ok && exited;
}

int main(int argc, char **argv)
{
	if (argc == 2 && !strcmp(argv[1], "--child")) return child();
	if (argc != 1) return 2;
	int admitted = scenario(argv[0], 1, 1, "granted launch channel");
	int withheld = scenario(argv[0], 0, 0, "missing endpoint rejected");
	int closed = scenario(argv[0], 1, 0, "closed without acceptance rejected");
	return admitted && withheld && closed ? 0 : 1;
}
