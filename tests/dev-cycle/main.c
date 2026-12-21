/* SPDX-License-Identifier: AGPL-3.0-only */
#include <stdio.h>
#include "tally.h"

#if defined(REQUIRE_AETERNA) && !defined(__ospab__)
#error Expected the native AETERNA compiler
#endif

int main(int argc, char **argv)
{
    int total;
    if (argc < 2 || !tally_sum(argc - 1, argv + 1, &total)) {
        fputs("usage: dev-tally DIGIT...\n", stderr);
        return 2;
    }
    printf("sum=%d\n", total);
    return 0;
}
