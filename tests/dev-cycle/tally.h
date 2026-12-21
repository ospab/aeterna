/* SPDX-License-Identifier: AGPL-3.0-only */
#ifndef DEV_CYCLE_TALLY_H
#define DEV_CYCLE_TALLY_H
int tally_parse_digit(const char *text, int *value);
int tally_sum(int count, char *const values[], int *total);
#endif
