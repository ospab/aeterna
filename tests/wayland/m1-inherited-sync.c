/* SPDX-License-Identifier: AGPL-3.0-only */
/* Desktop Wayland M1: isolated test, never a service or user authentication. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#if defined(WITH_LIBWAYLAND)
#include <wayland-client-core.h>
#include <wayland-server-core.h>
#endif

static int closed(int fd)
{
	return fcntl(fd, F_GETFD) < 0 && errno == EBADF;
}

static int peer(int fd, int old_parent, int old_child)
{
	if (fd < 3 || old_parent < 3 || old_child < 3 || !closed(old_parent) || !closed(old_child) || fcntl(fd, F_GETFD) != 0) {
		fputs("M1: unexpected descriptor inheritance\n", stderr);
		return 2;
	}
#if defined(WITH_LIBWAYLAND)
	struct wl_display *display = wl_display_connect_to_fd(fd);
	if (!display) return 3;
	/* Public API sends wl_display.sync, dispatches and awaits wl_callback.done. */
	int result = wl_display_roundtrip(display);
	wl_display_disconnect(display);
	if (result < 0) return 4;
	printf("M1: child PID %ld received wl_display.sync callback\n", (long)getpid());
#else
	/* Independent target admission probe; never claim this is Wayland IO. */
	const unsigned char hello = 0xa5;
	if (send(fd, &hello, 1, MSG_NOSIGNAL) != 1) return 3;
	if (close(fd) != 0) return 4;
#endif
	return 0;
}

static int collect(pid_t child, int *status)
{
	struct timespec delay = { .tv_nsec = 10000000 };
	for (int i = 0; i < 100; ++i) {
		pid_t r = waitpid(child, status, WNOHANG);
		if (r == child) return 0;
		if (r < 0 && errno != EINTR) return -1;
		nanosleep(&delay, NULL);
	}
	return -1;
}

int main(int argc, char **argv)
{
	if (argc == 5 && strcmp(argv[1], "--child") == 0)
		return peer(atoi(argv[2]), atoi(argv[3]), atoi(argv[4]));
	if (argc != 1) return 2;

	int ends[2], status;
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, ends) != 0) {
		perror("socketpair"); return 1;
	}

	int pass = 10;
	while (pass == ends[0] || pass == ends[1]) ++pass;
	char target[16], original_parent[16], original_child[16];
	snprintf(target, sizeof target, "%d", pass);
	snprintf(original_parent, sizeof original_parent, "%d", ends[0]);
	snprintf(original_child, sizeof original_child, "%d", ends[1]);
	char *args[] = { argv[0], "--child", target, original_parent, original_child, NULL };
	char *const empty_env[] = { NULL };
	posix_spawn_file_actions_t actions;
	int error = posix_spawn_file_actions_init(&actions);
	pid_t child;
	if (!error) {
		error = posix_spawn_file_actions_adddup2(&actions, ends[1], pass);
		if (!error) error = posix_spawn(&child, argv[0], &actions, NULL, args, empty_env);
		posix_spawn_file_actions_destroy(&actions);
	}
	close(ends[1]);
	if (error) {
		errno = error; perror("posix_spawn"); close(ends[0]); return 1;
	}

	printf("M1: parent PID %ld, spawned peer PID %ld\n", (long)getpid(), (long)child);
	fflush(stdout);
	int result = 1;
	struct ucred cred;
	socklen_t cred_size = sizeof cred;
	int cred_result = getsockopt(ends[0], SOL_SOCKET, SO_PEERCRED, &cred, &cred_size);
	int cred_error = errno;

#if defined(WITH_LIBWAYLAND)
	/* Inherited socket endpoints authorize only this local fixture.
	 * Even on Linux SO_PEERCRED is socketpair-time, not the child identity. */
	if (cred_result != 0 || cred_size != sizeof cred) {
		errno = cred_error;
		perror("M1 blocked: real socket peer credentials unavailable");
		close(ends[0]);
		(void)collect(child, &status);
		return 1;
	}
	printf("M1: kernel socketpair-creator PID %ld (not used as child identity)\n", (long)cred.pid);
	int flags = fcntl(ends[0], F_GETFL);
	if (flags < 0 || fcntl(ends[0], F_SETFL, flags | O_NONBLOCK) < 0) {
		close(ends[0]); (void)collect(child, &status); return 1;
	}
	struct wl_display *display = wl_display_create();
	struct wl_client *client = display ? wl_client_create(display, ends[0]) : NULL;
	if (client) {
		pid_t reported;
		wl_client_get_credentials(client, &reported, NULL, NULL);
		if (reported == cred.pid) {
			struct wl_event_loop *loop = wl_display_get_event_loop(display);
			for (int i = 0; i < 50; ++i) {
				if (wl_event_loop_dispatch(loop, 20) != 0) break;
				wl_display_flush_clients(display);
				pid_t r = waitpid(child, &status, WNOHANG);
				if (r == child) {
					result = !WIFEXITED(status) || WEXITSTATUS(status);
					child = -1;
					break;
				}
				if (r < 0 && errno != EINTR) break;
			}
		}
	} else {
		close(ends[0]);
	}
	if (display) {
		wl_display_destroy_clients(display);
		wl_display_destroy(display);
	}
	if (child > 0) (void)collect(child, &status);
	if (!result) puts("M1: upstream libwayland sync PASS (no globals advertised)");
#else
	unsigned char msg = 0;
	struct pollfd readable = { .fd = ends[0], .events = POLLIN };
	ssize_t n = -1;
	if (poll(&readable, 1, 2000) > 0 && (readable.revents & POLLIN))
		n = recv(ends[0], &msg, 1, MSG_DONTWAIT);
	close(ends[0]);
	if (collect(child, &status) != 0 || !WIFEXITED(status) || WEXITSTATUS(status) != 0
	    || n != 1 || msg != 0xa5) return 1;
	if (cred_result == -1 && cred_error == ENOPROTOOPT) {
		puts("M1 platform: the inherited socket and child work");
		puts("M1 blocked: SO_PEERCRED returns ENOPROTOOPT; no identity fabricated");
		result = 0;
	} else {
		printf("M1 platform: actual SO_PEERCRED changed (result=%d, errno=%d)\n",
		       cred_result, cred_error);
	}
#endif
	return result;
}
