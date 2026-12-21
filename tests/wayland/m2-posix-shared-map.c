/* SPDX-License-Identifier: AGPL-3.0-only */
/* Check actual POSIX shared mapping propagation, not mmap's return value. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#if __has_include(<oos/spawn.h>)
#include <oos/spawn.h>
#endif
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

enum { DATA = 3, CONTROL = 4, SIZE = 4096, BASE = 42, UPDATED = 88,
       MAPPED = 1, WROTE = 2 };

static int recv_byte(int fd)
{
	struct pollfd p = { .fd = fd, .events = POLLIN };
	unsigned char b;
	return poll(&p, 1, 2000) > 0 && (p.revents & POLLIN)
	    && recv(fd, &b, 1, MSG_DONTWAIT) == 1 ? b : -1;
}

static int send_byte(int fd, unsigned char b)
{
	return send(fd, &b, 1, MSG_DONTWAIT | MSG_NOSIGNAL) == 1;
}

static int peer(void)
{
	void *map = mmap(NULL, SIZE, PROT_READ, MAP_SHARED, DATA, 0);
	if (map == MAP_FAILED) return 2;
	const volatile unsigned char *view = map;
	int ok = view[SIZE - 1] == BASE && send_byte(CONTROL, MAPPED)
	    && recv_byte(CONTROL) == WROTE && send_byte(CONTROL, view[SIZE - 1]);
	munmap(map, SIZE);
	return ok ? 0 : 3;
}

static int finish(pid_t child)
{
	const struct timespec delay = { .tv_nsec = 10000000 };
	int status;
	for (unsigned i = 0; i < 250; ++i) {
		pid_t r = waitpid(child, &status, WNOHANG);
		if (r == child) return WIFEXITED(status) && WEXITSTATUS(status) == 0;
		if (r < 0 && errno != EINTR) return 0;
		nanosleep(&delay, NULL);
	}
	return 0;
}

static int measure(char *self, int expect_private)
{
	char path[] = "/tmp/wl-mapping-XXXXXX";
	unsigned char backing[SIZE] = { 0 };
	backing[SIZE - 1] = BASE;
	int file = mkstemp(path), file_keep = -1, peer_keep = -1, sv[2] = { -1, -1 }, ret = 1;
	void *map = MAP_FAILED;
	if (file < 0) { perror("mkstemp in /tmp"); return 1; }
	if (write(file, backing, sizeof backing) != sizeof backing) { perror("write backing"); goto cleanup; }
	file_keep = fcntl(file, F_DUPFD_CLOEXEC, CONTROL + 1);
	if (file_keep < 0) { perror("duplicate backing"); goto cleanup; }
	map = mmap(NULL, SIZE, PROT_READ | PROT_WRITE, MAP_SHARED, file, 0);
	if (map == MAP_FAILED) { perror("parent MAP_SHARED"); goto cleanup; }
	volatile unsigned char *view = map;
	if (view[SIZE - 1] != BASE) { fputs("wrong initial mapping\n", stderr); goto cleanup; }
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, sv) != 0) {
		perror("socketpair"); goto cleanup;
	}
	peer_keep = fcntl(sv[1], F_DUPFD_CLOEXEC, CONTROL + 1);
	if (peer_keep < 0) { perror("duplicate control"); goto cleanup; }

	posix_spawn_file_actions_t actions;
	int error = posix_spawn_file_actions_init(&actions);
	pid_t child;
	if (!error) {
		error = posix_spawn_file_actions_adddup2(&actions, file_keep, DATA);
		if (!error) error = posix_spawn_file_actions_adddup2(&actions, peer_keep, CONTROL);
		if (!error) error = posix_spawn_file_actions_addclosefrom_np(&actions, CONTROL + 1);
		char *args[] = { self, "--child", NULL };
		char *const env[] = { NULL };
		if (!error) error = posix_spawn(&child, self, &actions, NULL, args, env);
		posix_spawn_file_actions_destroy(&actions);
	}
	close(peer_keep); peer_keep = -1;
	close(sv[1]); sv[1] = -1;
	if (error) { errno = error; perror("spawn reader"); goto cleanup; }

	int observed = -1;
	if (recv_byte(sv[0]) == MAPPED) {
		view[SIZE - 1] = UPDATED;
		if (send_byte(sv[0], WROTE)) observed = recv_byte(sv[0]);
	}
	close(sv[0]); sv[0] = -1;
	if (!finish(child)) { fputs("reader did not exit successfully\n", stderr); goto cleanup; }
	unsigned char file_byte;
	if (lseek(file, SIZE - 1, SEEK_SET) != SIZE - 1 || read(file, &file_byte, 1) != 1) {
		perror("read backing"); goto cleanup;
	}
	printf("MAP_SHARED: parent=%u child=%d backing=%u\n", view[SIZE - 1], observed, file_byte);
	int expected = expect_private ? BASE : UPDATED;
	if (view[SIZE - 1] == UPDATED && observed == expected && file_byte == expected) {
		puts(expect_private
		    ? "POSIX MAP_SHARED blocked: mmap returned private snapshots; no shared storage"
		    : "POSIX MAP_SHARED control: child and backing observed the live write");
		ret = 0;
	} else fputs("Unexpected mapping behavior\n", stderr);

cleanup:
	if (sv[0] >= 0) close(sv[0]);
	if (sv[1] >= 0) close(sv[1]);
	if (file_keep >= 0) close(file_keep);
	if (peer_keep >= 0) close(peer_keep);
	if (map != MAP_FAILED) munmap(map, SIZE);
	close(file);
	if (unlink(path) != 0) { perror("cleanup backing"); ret = 1; }
	return ret;
}

int main(int argc, char **argv)
{
	if (argc == 2 && !strcmp(argv[1], "--child")) return peer();
	if (argc == 2 && !strcmp(argv[1], "--expect-private")) return measure(argv[0], 1);
	if (argc == 1) return measure(argv[0], 0);
	return 2;
}
