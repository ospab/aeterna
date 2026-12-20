/* SPDX-License-Identifier: AGPL-3.0-only */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <unistd.h>

extern char **environ;

static void bye(void) { puts("atexit handler ran"); }

__attribute__((constructor)) static void early(void) { puts("constructor ran"); }

int main(int argc, char **argv)
{
    atexit(bye);
    printf("hello from C on ospab.os (pid %d)\n", (int)getpid());
    printf("argc = %d\n", argc);
    for (int i = 0; i < argc; i++)
        printf("argv[%d] = %s\n", i, argv[i]);
    setenv("GREETING", "hi", 1);
    printf("getenv(GREETING) = %s\n", getenv("GREETING"));
    printf("isatty(1) = %d\n", isatty(1));
    FILE *f = fopen("/no/such/file", "r");
    printf("fopen missing: %s, errno = %d (%s)\n", f ? "opened" : "NULL", errno, strerror(errno));
    fprintf(stderr, "this line goes to stderr\n");
    return 3;
}
