/* SPDX-License-Identifier: AGPL-3.0-only */
#include <curl/curl.h>
#include <stdio.h>
#include <string.h>

int main(void)
{
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK)
        return 1;

    const curl_version_info_data *version = curl_version_info(CURLVERSION_NOW);
    CURL *easy = curl_easy_init();
    int status = 1;

    if (!version || version->version_num != LIBCURL_VERSION_NUM ||
        !(version->features & CURL_VERSION_SSL) || !version->ssl_version ||
        strncmp(version->ssl_version, "OpenSSL/", 8) || !easy) {
        fputs("libcurl headers, TLS backend, or easy API did not match\n", stderr);
        goto out;
    }

    if (curl_easy_setopt(easy, CURLOPT_SSL_VERIFYPEER, 1L) != CURLE_OK ||
        curl_easy_setopt(easy, CURLOPT_SSL_VERIFYHOST, 2L) != CURLE_OK) {
        fputs("libcurl rejected verification options\n", stderr);
        goto out;
    }

    printf("libcurl SDK: %s (%s)\n", version->version, version->ssl_version);
    status = 0;
out:
    if (easy)
        curl_easy_cleanup(easy);
    curl_global_cleanup();
    return status;
}
