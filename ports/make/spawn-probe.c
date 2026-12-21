#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

#if defined(REQUIRE_AETERNA) && !defined(__ospab__)
#error "compile this probe with the AETERNA C SDK"
#endif

extern char **environ;

static int fail(const char *test, int error)
{
    fprintf(stderr, "%s: %s (%d)\n", test, strerror(error), error);
    return 1;
}

static int expect_exit(pid_t child, int expected)
{
    int status;
    pid_t result;
    do {
        result = waitpid(child, &status, 0);
    } while (result < 0 && errno == EINTR);
    if (result != child)
        return fail("waitpid", errno);
    if (!WIFEXITED(status) || WEXITSTATUS(status) != expected) {
        fprintf(stderr, "expected exit %d, got wait status %#x\n", expected, status);
        return 1;
    }
    return 0;
}

int main(void)
{
    char missing[] = "/bin/aeterna-gnu-make-probe-missing";
    char *missing_argv[] = { missing, NULL };
    pid_t child = -1;
    int error = posix_spawn(&child, missing, NULL, NULL, missing_argv, environ);
    if (error == 0) {
        (void)expect_exit(child, 127);
        fprintf(stderr, "missing executable did not fail synchronously\n");
        return 1;
    }
    if (error != ENOENT)
        return fail("missing executable", error);

    char *shell_argv[] = { "/bin/sh", "-c", "exit 7", NULL };
    error = posix_spawn(&child, shell_argv[0], NULL, NULL, shell_argv, environ);
    if (error)
        return fail("absolute shell spawn", error);
    if (expect_exit(child, 7))
        return 1;

    if (setenv("PATH", "/bin:/usr/bin", 1) != 0)
        return fail("set PATH", errno);
    posix_spawn_file_actions_t actions;
    int ends[2];
    if (pipe(ends) != 0)
        return fail("pipe", errno);
    error = posix_spawn_file_actions_init(&actions);
    if (error)
        return fail("init pipe actions", error);
    if (!(error = posix_spawn_file_actions_addclose(&actions, ends[0])) &&
        !(error = posix_spawn_file_actions_adddup2(&actions, ends[1], STDOUT_FILENO)) &&
        ends[1] != STDOUT_FILENO)
        error = posix_spawn_file_actions_addclose(&actions, ends[1]);
    if (error)
        return fail("prepare pipe actions", error);
    char *path_argv[] = { "sh", "-c", "echo spawn-ok", NULL };
    error = posix_spawnp(&child, "sh", &actions, NULL, path_argv, environ);
    posix_spawn_file_actions_destroy(&actions);
    close(ends[1]);
    if (error)
        return fail("PATH shell spawn", error);
    char output[16];
    size_t count = 0;
    while (count < sizeof output) {
        ssize_t got = read(ends[0], output + count, sizeof output - count);
        if (got < 0 && errno == EINTR)
            continue;
        if (got < 0)
            return fail("read redirected output", errno);
        if (!got)
            break;
        count += (size_t)got;
    }
    close(ends[0]);
    if (expect_exit(child, 0))
        return 1;
    static const char expected[] = "spawn-ok\n";
    if (count != sizeof expected - 1 || memcmp(output, expected, count) != 0) {
        fprintf(stderr, "wrong redirected output (%zu bytes)\n", count);
        return 1;
    }

    puts("PASS: synchronous ENOENT, shell exit status, PATH lookup, and redirected output");
    return 0;
}
