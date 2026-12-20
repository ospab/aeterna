/* SPDX-License-Identifier: AGPL-3.0-only */

#define _POSIX_C_SOURCE 200809L
#include <errno.h>
#include <fcntl.h>
#include <spawn.h>
#include <sqlite3.h>
#include <stdio.h>
#include <string.h>
#include <sys/wait.h>
#include <unistd.h>

extern char **environ;

static int contend(const char *path)
{
    /* Unix VFS RESERVED byte. The SDK's parent process holds it during BEGIN IMMEDIATE. */
    struct flock lock = { .l_type = F_WRLCK, .l_whence = SEEK_SET,
                          .l_start = 0x40000001, .l_len = 1 };
    int fd = open(path, O_RDWR);
    if (fd < 0) {
        perror("open contender database");
        return 1;
    }

    int rc = fcntl(fd, F_GETLK, &lock);
    if (rc < 0 || lock.l_type != F_WRLCK || lock.l_pid != getppid()) {
        fprintf(stderr, "expected the parent's reserved lock: rc=%d type=%d pid=%ld\n",
                rc, lock.l_type, (long)lock.l_pid);
        close(fd);
        return 1;
    }
    rc = fcntl(fd, F_SETLK, &lock);
    int error = errno;
    close(fd);
    if (rc != -1 || (error != EACCES && error != EAGAIN)) {
        fprintf(stderr, "expected a record lock conflict: rc=%d errno=%d\n", rc, error);
        return 1;
    }

    sqlite3 *db = NULL;
    rc = sqlite3_open_v2(path, &db, SQLITE_OPEN_READWRITE, NULL);
    if (rc == SQLITE_OK)
        rc = sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL);
    sqlite3_close(db);
    if (rc != SQLITE_BUSY) {
        fprintf(stderr, "expected SQLITE_BUSY in the second process, got %d\n", rc);
        return 1;
    }
    puts("sqlite SDK: native record lock and second writer SQLITE_BUSY");
    return 0;
}

static int check_contender(char *program, char *path)
{
    char *args[] = { program, "--contend", path, NULL };
    pid_t pid;
    int rc = posix_spawn(&pid, program, NULL, NULL, args, environ);
    if (rc != 0) {
        fprintf(stderr, "spawn SQLite writer: %s\n", strerror(rc));
        return -1;
    }
    int status;
    pid_t waited;
    do {
        waited = waitpid(pid, &status, 0);
    } while (waited == -1 && errno == EINTR);
    return waited == pid && WIFEXITED(status) && WEXITSTATUS(status) == 0 ? 0 : -1;
}

static int check_sync(const char *path)
{
    int fd = open(path, O_RDWR);
    if (fd == -1) {
        perror("open SQLite database for sync");
        return -1;
    }
    int rc = fdatasync(fd);
    if (rc == -1) perror("fdatasync");
    if (rc == 0 && (rc = fsync(fd)) == -1) perror("fsync");
    close(fd);
    if (rc == 0) puts("sqlite SDK: fdatasync and fsync OK");
    return rc;
}

int main(int argc, char **argv)
{
    sqlite3 *db = NULL;
    sqlite3 *other = NULL;
    sqlite3_stmt *rows = NULL;
    int status = 1;

    if (argc == 3 && strcmp(argv[1], "--contend") == 0)
        return contend(argv[2]);

    if (argc != 2) {
        fprintf(stderr, "usage: %s DATABASE\n", argv[0]);
        return 2;
    }

    if (sqlite3_open_v2(argv[1], &db, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK ||
        sqlite3_prepare_v2(db, "SELECT id, label FROM items ORDER BY id", -1, &rows, NULL) != SQLITE_OK ||
        sqlite3_step(rows) != SQLITE_ROW ||
        sqlite3_column_int(rows, 0) != 1 ||
        sqlite3_column_type(rows, 1) != SQLITE_TEXT ||
        strcmp((const char *)sqlite3_column_text(rows, 1), "committed") != 0 ||
        sqlite3_step(rows) != SQLITE_DONE) {
        fprintf(stderr, "expected the single committed row: %s\n", sqlite3_errmsg(db));
        goto cleanup;
    }
    sqlite3_finalize(rows);
    rows = NULL;

    if (sqlite3_open_v2(argv[1], &other, SQLITE_OPEN_READWRITE, NULL) != SQLITE_OK ||
        sqlite3_exec(db, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_OK ||
        sqlite3_exec(other, "BEGIN IMMEDIATE", NULL, NULL, NULL) != SQLITE_BUSY ||
        check_contender(argv[0], argv[1]) != 0 ||
        sqlite3_exec(db, "ROLLBACK", NULL, NULL, NULL) != SQLITE_OK ||
        sqlite3_exec(other, "BEGIN IMMEDIATE; ROLLBACK", NULL, NULL, NULL) != SQLITE_OK) {
        fprintf(stderr, "writer contention or release failed: %s / %s\n",
                sqlite3_errmsg(db), sqlite3_errmsg(other));
        goto cleanup;
    }

    if (check_sync(argv[1]) != 0)
        goto cleanup;

    puts("sqlite SDK: committed row and writer contention OK");
    status = 0;

cleanup:
    sqlite3_finalize(rows);
    sqlite3_close(other);
    sqlite3_close(db);
    return status;
}
