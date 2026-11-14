/* SPDX-License-Identifier: AGPL-3.0-only */
/* cat with stdio: files from the command line (relative paths use the working directory),
   standard input when there are none. */
#include <stdio.h>
#include <string.h>
#include <errno.h>

static int copy(FILE *in, const char *name)
{
    char buf[512];
    size_t n;
    while ((n = fread(buf, 1, sizeof buf, in)) > 0) {
        if (fwrite(buf, 1, n, stdout) != n) {
            fprintf(stderr, "cat: write error: %s\n", strerror(errno));
            return 1;
        }
    }
    if (ferror(in)) {
        fprintf(stderr, "cat: %s: read error\n", name);
        return 1;
    }
    return 0;
}

int main(int argc, char **argv)
{
    int rc = 0;
    if (argc < 2)
        return copy(stdin, "stdin");
    for (int i = 1; i < argc; i++) {
        FILE *f = fopen(argv[i], "r");
        if (!f) {
            fprintf(stderr, "cat: %s: %s\n", argv[i], strerror(errno));
            rc = 1;
            continue;
        }
        rc |= copy(f, argv[i]);
        fclose(f);
    }
    return rc;
}
