/* SPDX-License-Identifier: AGPL-3.0-only */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
#include <unistd.h>

int main(void)
{
    char buf[64];
    strcpy(buf, "Hello, ");
    strcat(buf, "ospab");
    printf("strcat: %s (len %zu)\n", buf, strlen(buf));
    printf("strchr: %s, strstr: %s\n", strchr(buf, 'o'), strstr(buf, "pa"));
    printf("strncmp: %d, strcmp: %d\n", strncmp("abc", "abd", 2), strcmp("a", "b") < 0);
    char csv[] = "one,two,,three";
    for (char *t = strtok(csv, ","); t; t = strtok(NULL, ","))
        printf("token [%s]\n", t);
    for (char *p = buf; *p; p++) *p = toupper((unsigned char)*p);
    printf("upper: %s\n", buf);
    snprintf(buf, sizeof buf, "%s-%03d", "id", 7);
    printf("snprintf: %s\n", buf);
    printf("strtol: %ld %ld\n", strtol("0x1F", NULL, 16), strtol("-12abc", NULL, 10));
    printf("memcmp: %d, memset/memcpy ok: %d\n", memcmp("ab", "ac", 2) < 0,
           memcmp(memset(buf, 'x', 4), "xxxx", 4) == 0);

    time_t now = time(NULL);
    struct tm tm;
    gmtime_r(&now, &tm);
    strftime(buf, sizeof buf, "%Y-%m-%d %H:%M:%S UTC", &tm);
    printf("time(): %lld -> %s\n", (long long)now, buf);
    printf("year looks sane: %d\n", tm.tm_year + 1900 >= 2024);

    struct tm t2 = { .tm_year = 100, .tm_mon = 0, .tm_mday = 1, .tm_hour = 12 };
    time_t y2k = timegm(&t2);
    printf("timegm(2000-01-01 12:00) = %lld, expected 946728000\n", (long long)y2k);

    struct timespec a, b;
    clock_gettime(CLOCK_MONOTONIC, &a);
    struct timespec req = { 0, 250 * 1000 * 1000 };
    nanosleep(&req, NULL);
    clock_gettime(CLOCK_MONOTONIC, &b);
    long ms = (b.tv_sec - a.tv_sec) * 1000 + (b.tv_nsec - a.tv_nsec) / 1000000;
    printf("nanosleep(250 ms) took %ld ms: %s\n", ms, (ms >= 240 && ms < 600) ? "ok" : "BAD");
    printf("clock() = %ld\n", (long)clock());
    srand(1);
    printf("rand: %d %d\n", rand() % 100, rand() % 100);
    return 0;
}
