/* SPDX-License-Identifier: AGPL-3.0-only */
/* ls with opendir/readdir/stat, then a small mkdir/write/rename/unlink/chdir exercise. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <dirent.h>
#include <sys/stat.h>
#include <unistd.h>

static int list(const char *path)
{
    DIR *d = opendir(path);
    if (!d) {
        printf("opendir(%s): %s\n", path, strerror(errno));
        return 1;
    }
    struct dirent *e;
    int n = 0;
    int failed = 0;
    for (;;) {
        errno = 0;
        e = readdir(d);
        if (!e) {
            if (errno) {
                perror("readdir");
                failed = 1;
            }
            break;
        }
        char full[256];
        struct stat st;
        int len = snprintf(full, sizeof full, "%s/%s", path, e->d_name);
        if (len >= 0 && (size_t)len < sizeof full && stat(full, &st) == 0) {
            printf("%c %8lld  %s\n", S_ISDIR(st.st_mode) ? 'd' : '-', (long long)st.st_size, e->d_name);
        } else {
            printf("? %8s  %s (%s)\n", "", e->d_name,
                   len < 0 || (size_t)len >= sizeof full ? "path too long" : strerror(errno));
            failed = 1;
        }
        n++;
    }
    if (closedir(d)) {
        perror("closedir");
        failed = 1;
    }
    printf("%d entries in %s\n", n, path);
    return failed;
}

int main(int argc, char **argv)
{
    if (list(argc > 1 ? argv[1] : "/")) return 1;

    printf("--- file operations in /tmp ---\n");
    char cwd[256], dir[64], line[64];
    int rc = 1;
    snprintf(dir, sizeof dir, "/tmp/cex-%ld", (long)getpid());
    if (mkdir(dir, 0700)) { perror("mkdir c-ls directory"); return 1; }
    if (chdir(dir)) { perror("chdir c-ls directory"); goto remove_dir; }
    if (!getcwd(cwd, sizeof cwd)) { perror("getcwd"); goto cleanup; }
    printf("cwd = %s\n", cwd);

    FILE *f = fopen("a.txt", "w");
    if (!f) { perror("fopen a.txt"); goto cleanup; }
    int wrote = fputs("line one\nline two\n", f);
    if (fclose(f) || wrote < 0) { perror("write a.txt"); goto cleanup; }
    f = fopen("a.txt", "a");
    if (!f) { perror("fopen a.txt for append"); goto cleanup; }
    wrote = fputs("line three\n", f);
    if (fclose(f) || wrote < 0) { perror("append a.txt"); goto cleanup; }

    struct stat st;
    if (stat("a.txt", &st)) { perror("stat a.txt"); goto cleanup; }
    printf("a.txt size = %lld (expected 29)\n", (long long)st.st_size);
    if (st.st_size != 29) goto cleanup;
    if (rename("a.txt", "b.txt")) { perror("rename a.txt"); goto cleanup; }
    int old_gone = access("a.txt", F_OK) == -1 && errno == ENOENT;
    int new_exists = access("b.txt", F_OK) == 0;
    printf("a.txt absent: %d, b.txt exists: %d\n", old_gone, new_exists);
    if (!old_gone || !new_exists) goto cleanup;
    f = fopen("b.txt", "r");
    if (!f) { perror("fopen b.txt"); goto cleanup; }
    while (fgets(line, sizeof line, f)) printf("  | %s", line);
    if (!ferror(f) && !fseek(f, -5, SEEK_END) && ftell(f) == 24 &&
        fread(line, 1, 5, f) == 5 && !memcmp(line, "hree\n", 5)) {
        printf("last 5 bytes at 24: ");
        fwrite(line, 1, 5, stdout);
        rc = 0;
    } else {
        fprintf(stderr, "c-ls: could not read the expected file tail\n");
    }
    if (fclose(f)) { perror("close b.txt"); rc = 1; }
    if (list(".")) rc = 1;

cleanup:
    if (unlink("a.txt") && errno != ENOENT) { perror("unlink a.txt"); rc = 1; }
    if (unlink("b.txt") && errno != ENOENT) { perror("unlink b.txt"); rc = 1; }
    if (chdir("/")) { perror("chdir /"); rc = 1; }
remove_dir:
    if (rmdir(dir)) { perror("rmdir c-ls directory"); rc = 1; }
    if (!rc) puts("file exercise passed");
    return rc;
}
