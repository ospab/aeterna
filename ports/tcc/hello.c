/* Compiled by tcc inside ospab.os: tcc -o /tmp/hello /usr/share/tcc/hello.c */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fib(int n) { return n < 2 ? n : fib(n - 1) + fib(n - 2); }

int main(int argc, char **argv)
{
    char *s = malloc(64);
    snprintf(s, 64, "fib(20) = %d, pi = %.4f", fib(20), 3.14159265);
    printf("Hello from tcc on ospab.os: %s (%zu chars, %d args)\n", s, strlen(s), argc);
    free(s);
    return 0;
}
