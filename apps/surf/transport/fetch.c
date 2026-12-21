/* SPDX-License-Identifier: AGPL-3.0-only */
#include <curl/curl.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>

#define BODY_MAX (1024u * 1024u)
#define STYLE_MAX (64u * 1024u)
#define URL_MAX 511u
#ifndef SURF_CA_FILE
#define SURF_CA_FILE "/etc/ssl/cert.pem"
#endif

struct buffer {
    size_t size;
    unsigned char *data;
    int full;
    size_t limit;
};

static size_t receive(char *ptr, size_t size, size_t count, void *ctx)
{
    struct buffer *b = ctx;
    if (size && count > (b->limit - b->size) / size) {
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

static int same_https_origin(const char *left, const char *right)
{
    CURLU *a = curl_url(), *b = curl_url();
    char *ah = NULL, *bh = NULL, *ap = NULL, *bp = NULL;
    int ok = a && b && scheme(left) == 2 && scheme(right) == 2 &&
        !curl_url_set(a, CURLUPART_URL, left, CURLU_DISALLOW_USER) &&
        !curl_url_set(b, CURLUPART_URL, right, CURLU_DISALLOW_USER) &&
        !curl_url_get(a, CURLUPART_HOST, &ah, 0) &&
        !curl_url_get(b, CURLUPART_HOST, &bh, 0) &&
        !curl_url_get(a, CURLUPART_PORT, &ap, CURLU_DEFAULT_PORT) &&
        !curl_url_get(b, CURLUPART_PORT, &bp, CURLU_DEFAULT_PORT) &&
        !strcasecmp(ah, bh) && !strcmp(ap, bp);
    curl_free(ah);
    curl_free(bh);
    curl_free(ap);
    curl_free(bp);
    if (a) curl_url_cleanup(a);
    if (b) curl_url_cleanup(b);
    return ok;
}

static int css_type(const char *type)
{
    if (!type) return 0;
    size_t n = strcspn(type, ";");
    while (n && (type[n - 1] == ' ' || type[n - 1] == '\t')) --n;
    return n == 8 && !strncasecmp(type, "text/css", n);
}

/* Deliberately do not interpret a document's CSP. Any enforcing CSP
 * suppresses the optional external stylesheet feature in the browser. */
static size_t headers(char *ptr, size_t size, size_t count, void *ctx)
{
    static const char csp[] = "Content-Security-Policy:";
    size_t n = size * count; /* libcurl invokes this with size == 1 */
    if (n >= sizeof(csp) - 1 && !strncasecmp(ptr, csp, sizeof(csp) - 1))
        *(int *)ctx = 1;
    return n;
}

static int emit(const struct buffer *b, long code, const char *type, const char *url,
                int suppress_style)
{
    if (!type) type = "";
    if (code < 100 || code > 599 || !field(type, 255) || !field(url, URL_MAX)) return 1;
    if (printf("surf1\t%ld\t0\t%zu\t%s%s\t%s\n", code, b->size, type,
               suppress_style ? "; surf-no-external-style" : "", url) < 0) return 1;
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
    int style = argc == 3 && !strcmp(argv[1], "--stylesheet");
    if ((!style && argc != 2) || curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) return 1;
    const char *initial = argv[style ? 2 : 1];
    size_t limit = style ? STYLE_MAX : BODY_MAX;
    CURL *c = curl_easy_init();
    struct buffer b = {0, malloc(limit), 0, limit};
    char url[URL_MAX + 1];
    int has_csp = 0;
    int result = 1;
    if (!c || !b.data || !scheme(initial) || (style && scheme(initial) != 2)) goto done;
    strcpy(url, initial);
#define OPT(o, v) if (curl_easy_setopt(c, o, v) != CURLE_OK) goto done
    OPT(CURLOPT_PROTOCOLS_STR, style ? "https" : "http,https");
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
    OPT(CURLOPT_HEADERFUNCTION, headers);
    OPT(CURLOPT_HEADERDATA, &has_csp);
    for (int hop = 0; hop <= 5; ++hop) {
        int from = scheme(url);
        OPT(CURLOPT_URL, url);
        b.size = 0;
        b.full = 0;
        has_csp = 0;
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
            if (style && (code != 200 || !css_type(type) ||
                          !same_https_origin(initial, effective))) goto done;
            result = emit(&b, code, type, effective, !style && has_csp);
            goto done;
        }
        int to = scheme(next);
        if (hop == 5 || !to || (from == 2 && to != 2) ||
            (style && !same_https_origin(initial, next))) {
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
