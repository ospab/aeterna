/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tally.h"

int main(void)
{
    char *good[] = {"4", "2", "9"};
    char *bad[] = {"2", "x"};
    char *wide[] = {"21"};
    char *empty[] = {""};
    int total = -1;
    if (!tally_sum(3, good, &total) || total != 15) return 1;
    if (tally_sum(2, bad, &total) || total != 15) return 2;
    if (tally_sum(1, wide, &total) || tally_sum(1, empty, &total)) return 3;
    return 0;
}
