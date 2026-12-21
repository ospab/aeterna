/* SPDX-License-Identifier: AGPL-3.0-only */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;
#define WORK "/tmp/spawn-child-cwd-probe"
#define PROJECT WORK "/project"
#define CHILD PROJECT "/nested"
#define BEFORE_FD 10
#define AFTER_FD 11

static int cwd_is(const char *want)
{
    char cwd[256];
    return getcwd(cwd, sizeof cwd) && !strcmp(cwd, want);
}

static int marker(const char *path, char byte)
{
    int fd = open(path, O_CREAT | O_TRUNC | O_WRONLY, 0600);
    if (fd < 0) return 1;
    int bad = write(fd, &byte, 1) != 1;
    return close(fd) || bad;
}

static int regular_directory(const char *path)
{
    if (!mkdir(path, 0700)) return 0;
    struct stat st;
    return errno != EEXIST || stat(path, &st) || !S_ISDIR(st.st_mode);
}

static int copy_probe(const char *path)
{
    int in = open(path, O_RDONLY), out;
    if (in < 0) return 1;
    out = open(CHILD "/probe", O_CREAT | O_TRUNC | O_WRONLY, 0700);
    if (out < 0) { close(in); return 1; }
    char data[4096];
    ssize_t n;
    while ((n = read(in, data, sizeof data)) > 0) {
        size_t offset = 0;
        while (offset < (size_t)n) {
            ssize_t w = write(out, data + offset, (size_t)n - offset);
            if (w <= 0) goto fail;
            offset += (size_t)w;
        }
    }
    close(in);
    int status = close(out);
    return n < 0 || status;
fail:
    close(in);
    close(out);
    return 1;
}

static int child(void)
{
    char before = 0, after = 0;
    if (!cwd_is(CHILD) || read(BEFORE_FD, &before, 1) != 1 || before != 'A'
        || read(AFTER_FD, &after, 1) != 1 || after != 'B')
        return 12;
    if (write(STDOUT_FILENO, "child-ok", 8) != 8) return 13;
    return 7;
}

static int denied_child(void)
{
    if (!cwd_is(CHILD)) return 14;
    /* This benign fixture is intentionally not named as an argument and no
     * descriptor is passed for it. Changing directory must not grant a read. */
    int fd = open("unlisted", O_RDONLY);
    if (fd >= 0) { close(fd); return 15; }
    return errno == EACCES ? 0 : 16;
}

static int rejected(const char *self, const char *path, int expected)
{
    posix_spawn_file_actions_t act;
    if (posix_spawn_file_actions_init(&act)) return 17;
    int status = posix_spawn_file_actions_addchdir_np(&act, path);
    if (status) { posix_spawn_file_actions_destroy(&act); return 18; }
    char *args[] = { (char *)self, "--unreachable", NULL };
    pid_t pid = -123;
    status = posix_spawn(&pid, self, &act, NULL, args, environ);
    posix_spawn_file_actions_destroy(&act);
    if (status != expected || pid != -123 || !cwd_is(WORK)) return 19;
    if (waitpid(-1, NULL, WNOHANG) != -1 || errno != ECHILD) return 20;
    return 0;
}

static int stage(const char *self, int check_denied)
{
    if (regular_directory(WORK) || regular_directory(PROJECT) || regular_directory(CHILD)
        || marker(WORK "/marker", 'A') || marker(CHILD "/marker", 'B')
        || marker(CHILD "/unlisted", 'N') || copy_probe(self) || chdir(WORK))
        return 21;

    int p[2], st;
    posix_spawn_file_actions_t act;
    if (pipe2(p, O_CLOEXEC) || posix_spawn_file_actions_init(&act)) return 22;
    if (posix_spawn_file_actions_addopen(&act, BEFORE_FD, "marker", O_RDONLY, 0)
        || posix_spawn_file_actions_addchdir_np(&act, "project")
        || posix_spawn_file_actions_addchdir_np(&act, "nested")
        || posix_spawn_file_actions_addopen(&act, AFTER_FD, "marker", O_RDONLY, 0)
        || posix_spawn_file_actions_adddup2(&act, p[1], STDOUT_FILENO))
        return 23;
    char *args[] = { "probe", "--child", NULL };
    /* Relative executable path must be resolved from the final action CWD. */
    pid_t pid;
    int status = posix_spawn(&pid, "./probe", &act, NULL, args, environ);
    posix_spawn_file_actions_destroy(&act);
    if (status || !cwd_is(WORK)) {
        fprintf(stderr, "spawn child: %s (%d)\n", strerror(status), status);
        return 24;
    }
    close(p[1]);
    char text[8], extra;
    size_t size = 0;
    while (size < sizeof text) {
        ssize_t n = read(p[0], text + size, sizeof text - size);
        if (n <= 0) return 25;
        size += (size_t)n;
    }
    if (memcmp(text, "child-ok", sizeof text) || read(p[0], &extra, 1) != 0
        || close(p[0]) || waitpid(pid, &st, 0) != pid
        || !WIFEXITED(st) || WEXITSTATUS(st) != 7 || !cwd_is(WORK))
        return 26;
    if ((status = rejected(self, "missing-directory", ENOENT))
        || (status = rejected(self, "marker", ENOTDIR)))
        return status;

    /* Descriptor-relative chdir is deliberately unsupported by this SDK. */
#ifdef __ospab__
    if (posix_spawn_file_actions_init(&act)
        || posix_spawn_file_actions_addfchdir_np(&act, STDIN_FILENO))
        return 27;
    char *bad[] = { (char *)self, "--unreachable", NULL };
    status = posix_spawn(&pid, self, &act, NULL, bad, environ);
    posix_spawn_file_actions_destroy(&act);
    if (status != ENOSYS || !cwd_is(WORK)) return 28;
#endif

    if (check_denied) {
        if (posix_spawn_file_actions_init(&act)
            || posix_spawn_file_actions_addchdir_np(&act, CHILD))
            return 29;
        char *probe[] = { "probe", "--no-directory-grant", NULL };
        status = posix_spawn(&pid, "./probe", &act, NULL, probe, environ);
        posix_spawn_file_actions_destroy(&act);
        if (status || waitpid(pid, &st, 0) != pid || !WIFEXITED(st) || WEXITSTATUS(st))
            return 30;
        puts("PASS: child cwd did not grant access to an unlisted file");
    }
    puts("PASS: child-only addchdir, ordered relative FD actions, unchanged parent, ENOENT/ENOTDIR");
    return 0;
}

int main(int argc, char **argv)
{
    if (argc == 2 && !strcmp(argv[1], "--child")) return child();
    if (argc == 2 && !strcmp(argv[1], "--no-directory-grant")) return denied_child();
    if (argc > 2 || !argv[0] || argv[0][0] != '/') return 31;
    if (argc == 2 && strcmp(argv[1], "--check-denied")) return 32;
    int code = stage(argv[0], argc == 2);
    if (code) fprintf(stderr, "child cwd probe failed, stage %d\n", code);
    return code;
}
