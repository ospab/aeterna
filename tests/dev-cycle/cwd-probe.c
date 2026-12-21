/* SPDX-License-Identifier: AGPL-3.0-only */
#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

static int check_cwd(const char *expected)
{
    char cwd[256];
    if (!getcwd(cwd, sizeof cwd)) {
        perror("getcwd");
        return 1;
    }
    if (strcmp(cwd, expected) != 0) {
        fprintf(stderr, "expected cwd %s but got %s\n", expected, cwd);
        return 1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 4 && strcmp(argv[1], "--child") == 0) {
        if (check_cwd(argv[2])) return 1;
        FILE *fp = fopen(argv[3], "r");
        if (!fp) { perror("open relative project header"); return 1; }
        fclose(fp);
        return 0;
    }
    if (argc != 2 || argv[0][0] != '/' || argv[1][0] != '/') {
        fprintf(stderr, "usage: /absolute/path/cwd-probe /absolute/path/dev-cycle\n");
        return 2;
    }
    if (chdir(argv[1]) != 0) { perror("chdir project"); return 1; }
    if (check_cwd(argv[1])) return 1;
    if (chdir("tally.h") == 0 || errno != ENOTDIR) {
        fprintf(stderr, "chdir accepted a non-directory or returned the wrong error\n");
        return 1;
    }
    if (chdir("absent-cwd-probe-directory") == 0 || errno != ENOENT) {
        fprintf(stderr, "chdir accepted a missing directory or returned the wrong error\n");
        return 1;
    }
    if (check_cwd(argv[1])) return 1;
    char *args[] = { argv[0], "--child", argv[1], "tally.h", NULL };
    char *env[] = { "PWD=/", NULL };
    pid_t pid, got;
    int status;
    int error = posix_spawn(&pid, argv[0], NULL, NULL, args, env);
    if (error) {
        fprintf(stderr, "spawn child: %s (%d)\n", strerror(error), error);
        return 1;
    }
    do { got = waitpid(pid, &status, 0); } while (got < 0 && errno == EINTR);
    if (got != pid || !WIFEXITED(status) || WEXITSTATUS(status)) {
        fprintf(stderr, "child failed its inherited-CWD check\n");
        return 1;
    }
    puts("PASS: failed chdir preserves CWD; child inherits CWD and opens relative file despite PWD=/");
    return 0;
}
