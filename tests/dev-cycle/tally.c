/* SPDX-License-Identifier: AGPL-3.0-only */
#include <limits.h>
#include "tally.h"

int tally_sum(int count, char *const values[], int *total)
{
    int sum = 0;
    for (int i = 0; i < count; ++i) {
        int digit;
        if (!tally_parse_digit(values[i], &digit) || sum > INT_MAX - digit) return 0;
        sum += digit;
    }
    *total = sum;
    return 1;
}
