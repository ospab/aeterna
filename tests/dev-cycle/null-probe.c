/* SPDX-License-Identifier: AGPL-3.0-only */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static int fail(const char *test)
{
    fprintf(stderr, "/dev/null: %s failed (errno %d)\n", test, errno);
    return 1;
}

#define CHECK(expr) do { if (!(expr)) return fail(#expr); } while (0)

int main(int argc, char **argv)
{
    char ch = 'x';
    if (argc > 1 && strcmp(argv[1], "--child") == 0) {
        CHECK(read(STDIN_FILENO, &ch, 1) == 0 && ch == 'x');
        CHECK(write(STDOUT_FILENO, "discard child\n", 14) == 14);
        return 0;
    }
    struct stat path, fd;
    CHECK(stat("/dev/null", &path) == 0);
    CHECK(S_ISCHR(path.st_mode) && path.st_size == 0);
    int rd = open("/dev/null", O_RDONLY);
    CHECK(rd >= 0);
    CHECK(fstat(rd, &fd) == 0 && S_ISCHR(fd.st_mode));
    CHECK(path.st_ino == fd.st_ino && path.st_rdev == fd.st_rdev && fd.st_size == 0);
    CHECK(read(rd, &ch, 1) == 0 && ch == 'x');
    CHECK(write(rd, &ch, 1) < 0 && errno == EBADF);
    CHECK(!isatty(rd));
    int wr = open("/dev/null", O_WRONLY);
    CHECK(wr >= 0 && (fcntl(wr, F_GETFL) & O_ACCMODE) == O_WRONLY);
    CHECK(read(wr, &ch, 1) < 0 && errno == EBADF);
    CHECK(write(wr, "discard", 7) == 7);
    CHECK(close(wr) == 0 && read(rd, &ch, 1) == 0 && ch == 'x');
    CHECK(close(rd) == 0);

    int rw = open("/dev/null", O_RDWR | O_APPEND | O_CLOEXEC);
    CHECK(rw >= 0 && (fcntl(rw, F_GETFD) & FD_CLOEXEC) != 0);
    CHECK((fcntl(rw, F_GETFL) & (O_APPEND | O_ACCMODE)) == (O_APPEND | O_RDWR));
    int copy = dup(rw);
    CHECK(copy >= 0 && (fcntl(copy, F_GETFD) & FD_CLOEXEC) == 0);
    CHECK(fcntl(copy, F_SETFL, O_NONBLOCK) == 0);
    CHECK((fcntl(rw, F_GETFL) & (O_APPEND | O_NONBLOCK)) == O_NONBLOCK);
    CHECK(write(copy, "discard", 7) == 7 && read(rw, &ch, 1) == 0);
    CHECK(lseek(rw, 100, SEEK_SET) == 0 && lseek(copy, 0, SEEK_CUR) == 0);
    struct pollfd poller = { rw, POLLIN | POLLOUT, 0 };
    CHECK(poll(&poller, 1, 0) == 1 && (poller.revents & (POLLIN | POLLOUT)) == (POLLIN | POLLOUT));
    CHECK(ftruncate(rw, 4096) == -1);
    CHECK(fstat(rw, &fd) == 0 && fd.st_size == 0);
    CHECK(close(copy) == 0);

    CHECK(argv[0][0] == '/');
    posix_spawn_file_actions_t actions;
    CHECK(posix_spawn_file_actions_init(&actions) == 0);
    CHECK(posix_spawn_file_actions_adddup2(&actions, rw, STDIN_FILENO) == 0);
    CHECK(posix_spawn_file_actions_adddup2(&actions, rw, STDOUT_FILENO) == 0);
    char *args[] = { argv[0], "--child", NULL };
    pid_t pid;
    CHECK(posix_spawn(&pid, argv[0], &actions, NULL, args, environ) == 0);
    CHECK(posix_spawn_file_actions_destroy(&actions) == 0);
    int status;
    CHECK(waitpid(pid, &status, 0) == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0);
    CHECK(close(rw) == 0);
    CHECK(open("/dev/null", O_RDONLY | O_DIRECTORY) < 0 && errno == ENOTDIR);
    CHECK(open("/dev/null", O_WRONLY | O_CREAT | O_EXCL, 0600) < 0 && errno == EEXIST);
    rd = open("/dev/null", O_RDONLY);
    CHECK(rd >= 0 && read(rd, &ch, 1) == 0 && ch == 'x' && close(rd) == 0);
    puts("PASS: /dev/null EOF/discard, char metadata, access modes, dup, poll, seek and spawn redirection");
    return 0;
}
