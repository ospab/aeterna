/* SPDX-License-Identifier: AGPL-3.0-only */
/* Processes: pipe, posix_spawn with file actions, waitpid, dup2, popen.
 *
 * Starts /usr/bin/c-cat twice. The first time its standard input is the read end of a pipe
 * and its standard output the write end of another one: the program writes a text, closes
 * the pipe, reads the text back and takes the exit code. The second time c-cat is asked for
 * a file that does not exist and must exit with 1. There is no fork: a child is started with
 * posix_spawn and gets only the descriptors the file actions give it. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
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

int main(void)
{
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
