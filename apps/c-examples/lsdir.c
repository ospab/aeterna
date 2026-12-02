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
    while ((e = readdir(d)) != NULL) {
        char full[256];
        struct stat st;
        snprintf(full, sizeof full, "%s/%s", path, e->d_name);
        if (stat(full, &st) == 0)
            printf("%c %8lld  %s\n", S_ISDIR(st.st_mode) ? 'd' : '-', (long long)st.st_size, e->d_name);
        else
            printf("? %8s  %s\n", "", e->d_name);
        n++;
    }
    closedir(d);
    printf("%d entries in %s\n", n, path);
    return 0;
}

int main(int argc, char **argv)
{
    list(argc > 1 ? argv[1] : "/");

    printf("--- file operations in /tmp ---\n");
    char cwd[256];
    mkdir("/tmp/cex", 0755);
    chdir("/tmp/cex");
    printf("cwd = %s\n", getcwd(cwd, sizeof cwd));
    FILE *f = fopen("a.txt", "w");
    if (!f) { printf("fopen a.txt: %s\n", strerror(errno)); return 1; }
    fputs("line one\nline two\n", f);
    fclose(f);
    f = fopen("a.txt", "a");
    fputs("line three\n", f);
    fclose(f);
    struct stat st;
    stat("/tmp/cex/a.txt", &st);
    printf("a.txt size = %lld (expected 29)\n", (long long)st.st_size);
    rename("a.txt", "b.txt");
    printf("a.txt exists: %d, b.txt exists: %d\n", access("a.txt", F_OK) == 0, access("b.txt", F_OK) == 0);
    f = fopen("b.txt", "r");
    char line[64];
    while (fgets(line, sizeof line, f)) printf("  | %s", line);
    fseek(f, -5, SEEK_END);
    printf("last 5 bytes at %ld: ", ftell(f));
    fread(line, 1, 5, f);
    fwrite(line, 1, 5, stdout);
    fclose(f);
    list(".");
    unlink("b.txt");
    chdir("/");
    int r = rmdir("/tmp/cex");
    printf("unlink + rmdir: %s\n", r == 0 ? "ok" : strerror(errno));
    return 0;
}
