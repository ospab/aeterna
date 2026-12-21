/* SPDX-License-Identifier: AGPL-3.0-only */
#include <curl/curl.h>
#include <stdio.h>
#include <spawn.h>
#include <unistd.h>
#include <sys/wait.h>
#include <stdlib.h>
#include <string.h>

static int request(const char *url, const char *ca, int want)
{
    CURL *easy = curl_easy_init();
    if (!easy) return 1;
    struct curl_slist *resolve = curl_slist_append(NULL, "test.local:8443:127.0.0.1");
    if (!resolve) { curl_easy_cleanup(easy); return 1; }
    curl_easy_setopt(easy, CURLOPT_RESOLVE, resolve);
    curl_easy_setopt(easy, CURLOPT_URL, url);
    curl_easy_setopt(easy, CURLOPT_CAINFO, ca);
    curl_easy_setopt(easy, CURLOPT_SSL_VERIFYPEER, 1L);
    curl_easy_setopt(easy, CURLOPT_SSL_VERIFYHOST, 2L);
    curl_easy_setopt(easy, CURLOPT_TIMEOUT_MS, 25000L);
    const CURLcode rc = curl_easy_perform(easy);
    printf("TLS fixture expected %d; got %d: %s\n", want, (int)rc, curl_easy_strerror(rc));
    curl_easy_cleanup(easy);
    curl_slist_free_all(resolve);
    return (int)rc != want;
}
extern char **environ;
int main(void)
{
    int p[2];
    pid_t server;
    posix_spawn_file_actions_t actions;
    char *args[] = {"/mnt/probe/tls-server", NULL};
    if (pipe(p) || posix_spawn_file_actions_init(&actions)) return 3;
    if (posix_spawn_file_actions_adddup2(&actions, p[1], STDOUT_FILENO) ||
        posix_spawn_file_actions_addclose(&actions, p[0]) ||
        posix_spawn_file_actions_addclose(&actions, p[1]) ||
        posix_spawn(&server, args[0], &actions, NULL, args, environ)) return 3;
    posix_spawn_file_actions_destroy(&actions);
    close(p[1]);
    char ready;
    if (read(p[0], &ready, 1) != 1 || ready != 'r') return 3;
    close(p[0]);
    if (curl_global_init(CURL_GLOBAL_DEFAULT) != CURLE_OK) return 2;
    int bad = 0;
    bad += request("https://test.local:8443/", "/mnt/probe/ca.pem", CURLE_OK);
    bad += request("https://127.0.0.1:8443/", "/mnt/probe/ca.pem", CURLE_PEER_FAILED_VERIFICATION);
    bad += request("https://test.local:8443/", "/mnt/probe/bad.pem", CURLE_PEER_FAILED_VERIFICATION);
    curl_global_cleanup();
    int server_status;
    if (waitpid(server, &server_status, 0) != server || !WIFEXITED(server_status) ||
        WEXITSTATUS(server_status) != 0) return 4;
    return !!bad;
}
