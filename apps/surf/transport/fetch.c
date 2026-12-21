/* SPDX-License-Identifier: AGPL-3.0-only */
#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define BODY_MAX (1024u * 1024u)
#define URL_MAX 511u
#ifndef SURF_CA_FILE
#define SURF_CA_FILE "/etc/ssl/cert.pem"
#endif

struct buffer {
    size_t size;
    unsigned char *data;
    int full;
};

static size_t receive(char *ptr, size_t size, size_t count, void *ctx)
{
    struct buffer *b = ctx;
    if (size && count > (BODY_MAX - b->size) / size) {
        b->full = 1;
        return 0;
    }
    size_t n = count * size;
    memcpy(b->data + b->size, ptr, n);
    b->size += n;
    return n;
}

static int field(const char *s, size_t limit)
{
    if (!s || strlen(s) > limit) return 0;
    for (const unsigned char *p = (const unsigned char *)s; *p; ++p)
        if (*p < 32 || *p > 126) return 0;
    return 1;
}

static int scheme(const char *url)
{
    if (!field(url, URL_MAX)) return 0;
    CURLU *u = curl_url();
    if (!u) return 0;
    char *value = NULL;
    int result = 0;
    if (!curl_url_set(u, CURLUPART_URL, url, CURLU_DISALLOW_USER) &&
        !curl_url_get(u, CURLUPART_SCHEME, &value, 0)) {
        if (!strcmp(value, "http")) result = 1;
        if (!strcmp(value, "https")) result = 2;
    }
    curl_free(value);
    curl_url_cleanup(u);
    return result;
}

static int redirect(long code)
{
    return code == 301 || code == 302 || code == 303 || code == 307 || code == 308;
}

static int emit(const struct buffer *b, long code, const char *type, const char *url)
{
    if (!type) type = "";
    if (code < 100 || code > 599 || !field(type, 255) || !field(url, URL_MAX)) return 1;
    if (printf("surf1\t%ld\t0\t%zu\t%s\t%s\n", code, b->size, type, url) < 0) return 1;
    for (size_t i = 0; i < b->size; ) {
        size_t n = b->size - i;
        if (n > 8192) n = 8192;
        if (fwrite(b->data + i, 1, n, stdout) != n) return 1;
        i += n;
    }
    return fflush(stdout) == EOF;
}

int main(int argc, char **argv)
{
    if (argc != 2 || curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) return 1;
    CURL *c = curl_easy_init();
    struct buffer b = {0, malloc(BODY_MAX), 0};
    char url[URL_MAX + 1];
    int result = 1;
    if (!c || !b.data || !scheme(argv[1])) goto done;
    strcpy(url, argv[1]);
#define OPT(o, v) if (curl_easy_setopt(c, o, v) != CURLE_OK) goto done
    OPT(CURLOPT_PROTOCOLS_STR, "http,https");
    OPT(CURLOPT_FOLLOWLOCATION, 0L);
    OPT(CURLOPT_DISALLOW_USERNAME_IN_URL, 1L);
    OPT(CURLOPT_PROXY, "");
    OPT(CURLOPT_CAINFO, SURF_CA_FILE);
    OPT(CURLOPT_SSL_VERIFYPEER, 1L);
    OPT(CURLOPT_SSL_VERIFYHOST, 2L);
    OPT(CURLOPT_SSLVERSION, CURL_SSLVERSION_TLSv1_2);
    OPT(CURLOPT_NOSIGNAL, 1L);
    OPT(CURLOPT_CONNECTTIMEOUT_MS, 6000L);
    OPT(CURLOPT_TIMEOUT_MS, 12000L);
    OPT(CURLOPT_USERAGENT, "AETERNA Surf");
    OPT(CURLOPT_WRITEFUNCTION, receive);
    OPT(CURLOPT_WRITEDATA, &b);
    for (int hop = 0; hop <= 5; ++hop) {
        int from = scheme(url);
        OPT(CURLOPT_URL, url);
        b.size = 0;
        b.full = 0;
        CURLcode rc = curl_easy_perform(c);
        if (rc != CURLE_OK) {
            if (rc == CURLE_PEER_FAILED_VERIFICATION) result = 60;
            else if (rc == CURLE_SSL_CACERT_BADFILE) result = 77;
            else if (b.full) result = 27;
            else result = (int)rc;
            goto done;
        }
        long code = 0;
        char *next = NULL, *type = NULL, *effective = NULL;
        if (curl_easy_getinfo(c, CURLINFO_RESPONSE_CODE, &code) != CURLE_OK ||
            curl_easy_getinfo(c, CURLINFO_REDIRECT_URL, &next) != CURLE_OK ||
            curl_easy_getinfo(c, CURLINFO_EFFECTIVE_URL, &effective) != CURLE_OK ||
            curl_easy_getinfo(c, CURLINFO_CONTENT_TYPE, &type) != CURLE_OK) goto done;
        if (!redirect(code) || !next) {
            if (scheme(effective) != from) goto done;
            result = emit(&b, code, type, effective);
            goto done;
        }
        int to = scheme(next);
        if (hop == 5 || !to || (from == 2 && to != 2)) {
            result = 47;
            goto done;
        }
        strcpy(url, next);
    }
#undef OPT
done:
    if (c) curl_easy_cleanup(c);
    free(b.data);
    curl_global_cleanup();
    return result;
}
