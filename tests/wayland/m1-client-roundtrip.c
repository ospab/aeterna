/* SPDX-License-Identifier: AGPL-3.0-only */
/* Private, no-globals wire oracle for a genuine libwayland-client build.
 * This does not link libwayland-server or implement a Wayland service. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
#include <wayland-client-core.h>

#define CHILD_FD 10
#define DISPLAY_ID 1u
#define SERVER_ID_START 0xff000000u
#define HEADER(op) ((12u << 16) | (op))

static int closed_fd(int fd)
{
	return fcntl(fd, F_GETFD) < 0 && errno == EBADF;
}

static int child_main(int closed_peer, int server_fd, int original_fd)
{
	if (server_fd < 3 || original_fd < 3 || server_fd == CHILD_FD || original_fd == CHILD_FD
	    || !closed_fd(server_fd) || !closed_fd(original_fd) || fcntl(CHILD_FD, F_GETFD) != 0)
		return 2;
	struct wl_display *display = wl_display_connect_to_fd(CHILD_FD);
	if (!display) return 3;
	int result = wl_display_roundtrip(display);
	wl_display_disconnect(display);
	if (closed_peer ? result >= 0 : result < 0) return 4;
	printf("client PID %ld: %s\n", (long)getpid(),
	       closed_peer ? "no callback after peer close" : "libwayland roundtrip returned after callback");
	return 0;
}

static int wait_child(pid_t child)
{
	struct timespec tick = { .tv_nsec = 10000000 };
	for (unsigned i = 0; i < 200; ++i) {
		int status;
		pid_t pid = waitpid(child, &status, WNOHANG);
		if (pid == child) return WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
		if (pid < 0 && errno != EINTR) return -1;
		nanosleep(&tick, NULL);
	}
	return -1;
}

static int oracle(int fd, int closed_peer)
{
	/* Native-endian Wayland framing; this private pair is used on one host. */
	uint32_t req[3];
	unsigned char *bytes = (unsigned char *)req;
	for (size_t n = 0; n < sizeof req;) {
		struct pollfd p = { .fd = fd, .events = POLLIN };
		if (poll(&p, 1, 1000) != 1 || !(p.revents & POLLIN)) return -1;
		ssize_t r = recv(fd, bytes + n, sizeof req - n, MSG_DONTWAIT);
		if (r <= 0) return -1;
		n += (size_t)r;
	}
	if (req[0] != DISPLAY_ID || req[1] != HEADER(0) || req[2] <= DISPLAY_ID || req[2] >= SERVER_ID_START)
		return -1; /* Do not accept any other opcode/object, or server IDs. */
	if (closed_peer) return 0;
	const uint32_t events[] = { req[2], HEADER(0), 42u,
	                           DISPLAY_ID, HEADER(1), req[2] };
	return send(fd, events, sizeof events, MSG_DONTWAIT | MSG_NOSIGNAL) == (ssize_t)sizeof events ? 0 : -1;
}

static int run(char *self, int closed_peer)
{
	int ends[2];
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, ends) != 0) return -1;
	if (ends[0] == CHILD_FD || ends[1] == CHILD_FD) { close(ends[0]); close(ends[1]); return -1; }
	char server_fd[16], original_fd[16];
	snprintf(server_fd, sizeof server_fd, "%d", ends[0]);
	snprintf(original_fd, sizeof original_fd, "%d", ends[1]);
	char *args[] = { self, closed_peer ? "--child-closed" : "--child-sync",
	                 server_fd, original_fd, NULL };
	char *const env[] = { NULL };
	posix_spawn_file_actions_t actions;
	pid_t child;
	int rc = posix_spawn_file_actions_init(&actions);
	if (!rc) {
		rc = posix_spawn_file_actions_adddup2(&actions, ends[1], CHILD_FD);
		if (!rc) rc = posix_spawn(&child, self, &actions, NULL, args, env);
		posix_spawn_file_actions_destroy(&actions);
	}
	close(ends[1]);
	if (rc) { close(ends[0]); return -1; }
	printf("wire oracle PID %ld; spawned libwayland client PID %ld\n", (long)getpid(), (long)child);
	fflush(stdout);
	int wire = oracle(ends[0], closed_peer);
	/* Keep the successful peer open until completion to separate done from EOF. */
	if (wire || closed_peer) close(ends[0]);
	int collected = wait_child(child);
	if (!wire && !closed_peer) close(ends[0]);
	return wire || collected ? -1 : 0;
}

int main(int argc, char **argv)
{
	if (argc == 4 && !strcmp(argv[1], "--child-sync"))
		return child_main(0, atoi(argv[2]), atoi(argv[3]));
	if (argc == 4 && !strcmp(argv[1], "--child-closed"))
		return child_main(1, atoi(argv[2]), atoi(argv[3]));
	if (argc != 1) return 2;
	if (run(argv[0], 0) || run(argv[0], 1)) return 1;
	puts("private libwayland client wire oracle PASS (no libwayland-server)");
	return 0;
}
