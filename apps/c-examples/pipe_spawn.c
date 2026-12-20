/* SPDX-License-Identifier: AGPL-3.0-only */
/* Processes: pipe, posix_spawn with file actions, waitpid, dup2, popen.
 *
 * Starts /usr/bin/c-cat twice. The first time its standard input is the read end of a pipe
 * and its standard output the write end of another one: the program writes a text, closes
 * the pipe, reads the text back and takes the exit code. The second time c-cat is asked for
 * a file that does not exist and must exit with 1. There is no fork: a child is started with
 * posix_spawn and gets only the descriptors the file actions give it.
 * `c-pipe --self-pipe` checks nonblocking wake readiness, saturation, drain and EOF. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

#define CAT "/usr/bin/c-cat"

static int fail(const char *what)
{
    printf("c-pipe: FAILED: %s (errno %d: %s)\n", what, errno, strerror(errno));
    return 1;
}

static int start(pid_t *pid, int in_fd, int out_fd, char *const argv[])
{
    posix_spawn_file_actions_t fa;
    int e;
    posix_spawn_file_actions_init(&fa);
    /* child: 0 = read end of the input pipe, 1 = write end of the output pipe */
    posix_spawn_file_actions_adddup2(&fa, in_fd, 0);
    posix_spawn_file_actions_adddup2(&fa, out_fd, 1);
    e = posix_spawn(pid, CAT, &fa, NULL, argv, environ);
    posix_spawn_file_actions_destroy(&fa);
    return e;
}

/* The Wayland stop watcher needs an actual readable wake, not eventfd counters. */
static int would_block(void)
{
    return errno == EAGAIN || errno == EWOULDBLOCK;
}

static int pipe_flags(int fd)
{
    int fd_flags = fcntl(fd, F_GETFD);
    int status_flags = fcntl(fd, F_GETFL);
    return fd_flags >= 0 && (fd_flags & FD_CLOEXEC) &&
           status_flags >= 0 && (status_flags & O_NONBLOCK);
}

static int self_pipe(void)
{
    int p[2];
    struct pollfd read_end;
    unsigned char bytes[1024] = {0};
    const unsigned char wake = 0x5a;
    unsigned char received;
    size_t written = 0, drained = 0;
    const char *check;
    ssize_t n;

    if (pipe2(p, O_NONBLOCK | O_CLOEXEC)) return fail("self-pipe: pipe2");
    read_end = (struct pollfd){ .fd = p[0], .events = POLLIN };

    check = "self-pipe: nonblocking and close-on-exec on both ends";
    if (!pipe_flags(p[0]) || !pipe_flags(p[1])) goto bad;
    check = "self-pipe: empty while the writer remains open";
    if (poll(&read_end, 1, 0) != 0 ||
        read(p[0], &received, 1) != -1 || !would_block()) goto bad;

    check = "self-pipe: one byte makes the watcher ready";
    if (write(p[1], &wake, 1) != 1 || poll(&read_end, 1, 0) != 1 ||
        !(read_end.revents & POLLIN) ||
        read(p[0], &received, 1) != 1 || received != wake) goto bad;

    /* The target pipe holds 16 KiB. Stop after at most 64 KiB of writes. */
    check = "self-pipe: a saturated watcher already has a pending wake";
    for (int i = 0; i < 64; i++) {
        n = write(p[1], bytes, sizeof bytes);
        if (n == -1 && would_block()) break;
        if (n <= 0) goto bad;
        written += (size_t)n;
    }
    if (written == 0 || write(p[1], &wake, 1) != -1 || !would_block() ||
        poll(&read_end, 1, 0) != 1 || !(read_end.revents & POLLIN)) goto bad;

    check = "self-pipe: drain clears readiness and re-arms the watcher";
    for (int i = 0; i < 64 && drained < written; i++) {
        n = read(p[0], bytes, sizeof bytes);
        if (n <= 0) goto bad;
        drained += (size_t)n;
    }
    if (drained != written || read(p[0], &received, 1) != -1 || !would_block() ||
        poll(&read_end, 1, 0) != 0) goto bad;

    check = "self-pipe: pending byte survives close and then reads EOF";
    if (write(p[1], &wake, 1) != 1) goto bad;
    close(p[1]);
    p[1] = -1;
    if (poll(&read_end, 1, 0) != 1 ||
        (read_end.revents & (POLLIN | POLLHUP)) != (POLLIN | POLLHUP) ||
        read(p[0], &received, 1) != 1 || received != wake ||
        read(p[0], &received, 1) != 0) goto bad;
    close(p[0]);
    puts("c-pipe: self-pipe wake, saturation, drain and EOF: ok");
    return 0;

bad:
    {
        int saved = errno;
        close(p[0]);
        if (p[1] >= 0) close(p[1]);
        errno = saved;
        return fail(check);
    }
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--self-pipe")) return self_pipe();
    const char text[] = "line one\nline two\nline three\n";
    char back[128];
    int to_child[2], from_child[2], status, e;
    pid_t pid;
    ssize_t n, got = 0;
    char *argv_cat[] = { "c-cat", NULL };

    /* 1: write into a child's stdin, read its stdout. The pipes are close-on-exec: the child
     * must not inherit the other ends (it would then never see the end of its input). The
     * dup2 actions give the child its own copies on 0 and 1, and dup2 clears the flag. */
    if (pipe2(to_child, O_CLOEXEC) || pipe2(from_child, O_CLOEXEC)) return fail("pipe2");
    printf("pipes: %d,%d and %d,%d\n", to_child[0], to_child[1], from_child[0], from_child[1]);
    if ((e = start(&pid, to_child[0], from_child[1], argv_cat))) {
        errno = e;
        return fail("posix_spawn c-cat (is the c-examples package installed?)");
    }
    printf("started c-cat, pid %d\n", (int)pid);
    /* the child has its own copies: close ours so that end of input and end of output arrive */
    close(to_child[0]);
    close(from_child[1]);
    if (write(to_child[1], text, sizeof text - 1) != (ssize_t)sizeof text - 1) return fail("write");
    close(to_child[1]);
    while ((n = read(from_child[0], back + got, sizeof back - 1 - got)) > 0) got += n;
    back[got] = 0;
    close(from_child[0]);
    if (waitpid(pid, &status, 0) != pid) return fail("waitpid");
    printf("child exit code %d, it echoed %d bytes\n", WEXITSTATUS(status), (int)got);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != 0) return fail("c-cat did not exit with 0");
    if (strcmp(back, text) != 0) return fail("the echoed text differs");

    /* 2: a failing child: its exit code comes back */
    {
        char *argv_bad[] = { "c-cat", "/no/such/file", NULL };
        posix_spawn_file_actions_t fa;
        posix_spawn_file_actions_init(&fa);
        posix_spawn_file_actions_addopen(&fa, 2, "/dev/null", O_WRONLY, 0);
        e = posix_spawn(&pid, CAT, &fa, NULL, argv_bad, environ);
        posix_spawn_file_actions_destroy(&fa);
        if (e) { errno = e; return fail("posix_spawn c-cat /no/such/file"); }
        if (waitpid(pid, &status, 0) != pid) return fail("waitpid");
        printf("c-cat /no/such/file: exit code %d\n", WEXITSTATUS(status));
        if (!WIFEXITED(status) || WEXITSTATUS(status) != 1) return fail("expected exit code 1");
    }

    /* 3: nothing left to wait for */
    if (waitpid(-1, &status, WNOHANG) != -1 || errno != ECHILD) return fail("expected ECHILD");

    /* 4: a program that does not exist */
    e = posix_spawn(&pid, "/usr/bin/no-such-program", NULL, NULL, argv_cat, environ);
    printf("posix_spawn of a missing file: %s\n", strerror(e));
    if (e != ENOENT) return fail("expected ENOENT");

    /* 5: popen runs /bin/sh -c; ospab.os has no shell program in ring 3 (yet) */
    {
        FILE *f = popen("echo hi", "r");
        if (f) {
            char line[32];
            if (fgets(line, sizeof line, f)) printf("popen: %s", line);
            printf("popen exit status %d\n", pclose(f));
        } else {
            printf("popen: %s (no /bin/sh in ring 3)\n", strerror(errno));
        }
    }

    puts("c-pipe: ok");
    return 0;
}
