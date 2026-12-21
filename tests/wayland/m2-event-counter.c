/* SPDX-License-Identifier: AGPL-3.0-only */
/* A nonblocking eventfd control, independent of Wayland and epoll. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/eventfd.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

enum { CHILD_FD = 19 };
extern char **environ;

#define REQUIRE(test) do { \
    if (!(test)) { fprintf(stderr, "line %d, errno %d: %s\n", __LINE__, errno, #test); return 1; } \
} while (0)

static int child_write(const char *original)
{
    int parent_fd;
    char end;
    REQUIRE(sscanf(original, "%d%c", &parent_fd, &end) == 1);
    REQUIRE(parent_fd > 2 && parent_fd != CHILD_FD);
    REQUIRE(fcntl(parent_fd, F_GETFD) < 0 && errno == EBADF);
    REQUIRE(fcntl(CHILD_FD, F_GETFD) == 0);
    REQUIRE(eventfd_write(CHILD_FD, 11) == 0);
    REQUIRE(close(CHILD_FD) == 0);
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 3 && !strcmp(argv[1], "--child")) return child_write(argv[2]);
    REQUIRE(argc == 1);
    int parent_fd = eventfd(0, EFD_NONBLOCK | EFD_CLOEXEC);
    REQUIRE(parent_fd > 2 && parent_fd != CHILD_FD);
    REQUIRE(fcntl(parent_fd, F_GETFD) == FD_CLOEXEC);
    REQUIRE((fcntl(parent_fd, F_GETFL) & (O_ACCMODE | O_NONBLOCK)) == (O_RDWR | O_NONBLOCK));
    struct pollfd ready = { .fd = parent_fd, .events = POLLIN | POLLOUT };
    REQUIRE(poll(&ready, 1, 0) == 1 && ready.revents == POLLOUT);
    eventfd_t words[2] = {0, 0};
    REQUIRE(eventfd_read(parent_fd, words) < 0 && errno == EAGAIN);
    REQUIRE(read(parent_fd, words, 7) < 0 && errno == EINVAL);
    REQUIRE(write(parent_fd, words, 7) < 0 && errno == EINVAL);
#ifdef REQUIRE_AETERNA_EVENTFD
    REQUIRE(write(parent_fd, words, sizeof words) < 0 && errno == EINVAL);
    struct stat st;
    REQUIRE(fstat(parent_fd, &st) < 0 && errno == ENOTSUP);
    REQUIRE(fcntl(parent_fd, F_SETFL, 0) < 0 && errno == ENOTSUP);
    REQUIRE(eventfd(0, 0) < 0 && errno == ENOTSUP);
    REQUIRE(eventfd(0, EFD_NONBLOCK | EFD_SEMAPHORE) < 0 && errno == ENOTSUP);
#endif
    REQUIRE(eventfd_write(parent_fd, 3) == 0 && eventfd_write(parent_fd, 7) == 0);
    REQUIRE(poll(&ready, 1, 0) == 1 && ready.revents == (POLLIN | POLLOUT));
    int shared = fcntl(parent_fd, F_DUPFD_CLOEXEC, 3);
    REQUIRE(shared > 2 && shared != CHILD_FD);
    REQUIRE(close(parent_fd) == 0);
    REQUIRE(read(shared, words, sizeof words) == 8 && words[0] == 10);
    REQUIRE(eventfd_read(shared, words) < 0 && errno == EAGAIN);

    ready.fd = shared;
    REQUIRE(eventfd_write(shared, UINT64_MAX - 1) == 0);
    REQUIRE(poll(&ready, 1, 0) == 1 && ready.revents == POLLIN);
    REQUIRE(eventfd_write(shared, 1) < 0 && errno == EAGAIN);
    REQUIRE(eventfd_write(shared, UINT64_MAX) < 0 && errno == EINVAL);
    REQUIRE(eventfd_read(shared, words) == 0 && words[0] == UINT64_MAX - 1);

    int independent = eventfd(2, EFD_NONBLOCK | EFD_CLOEXEC);
    REQUIRE(independent > 2);
    REQUIRE(eventfd_read(independent, words) == 0 && words[0] == 2);
    REQUIRE(close(independent) == 0);
    REQUIRE(eventfd_read(shared, words) < 0 && errno == EAGAIN);

    posix_spawn_file_actions_t actions;
    REQUIRE(posix_spawn_file_actions_init(&actions) == 0);
    REQUIRE(posix_spawn_file_actions_adddup2(&actions, shared, CHILD_FD) == 0);
    char parent_arg[16];
    REQUIRE(snprintf(parent_arg, sizeof parent_arg, "%d", shared) > 0);
    char *args[] = { argv[0], "--child", parent_arg, NULL };
    pid_t pid;
    int error = posix_spawn(&pid, argv[0], &actions, NULL, args, environ);
    posix_spawn_file_actions_destroy(&actions);
    REQUIRE(error == 0);
    ready.events = POLLIN;
    REQUIRE(poll(&ready, 1, 2500) == 1 && ready.revents == POLLIN);
    REQUIRE(eventfd_read(shared, words) == 0 && words[0] == 11);
    int status;
    REQUIRE(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    REQUIRE(close(shared) == 0);
    REQUIRE(poll(&ready, 1, 0) == 1 && ready.revents == POLLNVAL);
    puts("EVENT-COUNTER PASS (nonblocking only)");
    return 0;
}
