/* SPDX-License-Identifier: AGPL-3.0-only */
/* malloc/calloc/realloc/free under load: many sizes, fill patterns checked, big blocks. */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <stdint.h>

#define SLOTS 2000

static uint32_t seed = 12345;
static uint32_t rnd(void) { seed = seed * 1664525u + 1013904223u; return seed >> 8; }

static int check(const unsigned char *p, size_t n, unsigned char v)
{
    for (size_t i = 0; i < n; i++)
        if (p[i] != v) return 0;
    return 1;
}

int main(void)
{
    static unsigned char *slot[SLOTS];
    static size_t size[SLOTS];
    size_t live = 0, bad = 0;

    for (int round = 0; round < 40000; round++) {
        int i = rnd() % SLOTS;
        if (slot[i]) {
            if (!check(slot[i], size[i], (unsigned char)i)) bad++;
            if (rnd() & 1) {
                size_t ns = rnd() % 3000 + 1;
                unsigned char *q = realloc(slot[i], ns);
                if (!q) { puts("realloc failed"); return 1; }
                size_t keep = ns < size[i] ? ns : size[i];
                if (!check(q, keep, (unsigned char)i)) bad++;
                memset(q, i, ns);
                slot[i] = q; size[i] = ns;
            } else {
                free(slot[i]); slot[i] = 0; live--;
            }
        } else {
            size_t n = rnd() % 5000 + 1;
            slot[i] = (rnd() & 7) ? malloc(n) : calloc(n, 1);
            if (!slot[i]) { puts("malloc failed"); return 1; }
            memset(slot[i], i, n);
            size[i] = n; live++;
        }
    }
    for (int i = 0; i < SLOTS; i++) {
        if (slot[i]) {
            if (!check(slot[i], size[i], (unsigned char)i)) bad++;
            free(slot[i]);
        }
    }
    printf("small blocks: %zu live at the end, %zu corrupted\n", live, bad);

    /* large blocks go to mmap */
    size_t big = 24u << 20;
    unsigned char *b = malloc(big);
    if (!b) { puts("big malloc failed"); return 1; }
    memset(b, 0xA5, big);
    b = realloc(b, big * 2);
    int ok = b && check(b, big, 0xA5);
    free(b);
    printf("24 MiB block grown to 48 MiB: %s\n", ok ? "ok" : "BAD");

    void *z = calloc(1000, 1000);
    ok = z && check(z, 1000000, 0);
    free(z);
    printf("calloc 1000000 bytes zeroed: %s\n", ok ? "ok" : "BAD");

    puts(bad == 0 ? "malloc stress: PASS" : "malloc stress: FAIL");
    return bad != 0;
}
