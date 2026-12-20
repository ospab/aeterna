/* SPDX-License-Identifier: AGPL-3.0-only */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int cmp_int(const void *a, const void *b)
{
    int x = *(const int *)a, y = *(const int *)b;
    return (x > y) - (x < y);
}

static int cmp_str(const void *a, const void *b)
{
    return strcmp(*(const char *const *)a, *(const char *const *)b);
}

int main(void)
{
    enum { N = 20000 };
    static int v[N];
    unsigned s = 7;
    for (int i = 0; i < N; i++) { s = s * 1103515245u + 12345u; v[i] = (int)((s >> 8) % 100000); }
    qsort(v, N, sizeof v[0], cmp_int);
    int sorted = 1;
    for (int i = 1; i < N; i++) if (v[i - 1] > v[i]) sorted = 0;
    printf("qsort of %d ints: %s, min %d, max %d\n", N, sorted ? "sorted" : "NOT sorted", v[0], v[N - 1]);

    int key = v[N / 2];
    int *hit = bsearch(&key, v, N, sizeof v[0], cmp_int);
    printf("bsearch %d: %s\n", key, hit ? "found" : "missing");

    const char *words[] = { "pear", "apple", "orange", "banana", "kiwi", "cherry" };
    qsort(words, 6, sizeof words[0], cmp_str);
    for (int i = 0; i < 6; i++) printf("%s%s", words[i], i < 5 ? " " : "\n");
    return !sorted;
}
