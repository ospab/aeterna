/* SPDX-License-Identifier: AGPL-3.0-only */
#include "tally.h"

int tally_parse_digit(const char *text, int *value)
{
    if (text[0] < '0' || text[0] > '9' || text[1] != '\0') return 0;
    *value = text[0] - '0';
    return 1;
}
