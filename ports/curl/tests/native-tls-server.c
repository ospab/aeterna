/* SPDX-License-Identifier: AGPL-3.0-only */
#include <arpa/inet.h>
#include <netinet/in.h>
#include <openssl/err.h>
#include <openssl/ssl.h>
#include <stdio.h>
#include <sys/socket.h>
#include <unistd.h>

int main(void)
{
    struct sockaddr_in local = { .sin_family = AF_INET, .sin_port = htons(8443) };
    local.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int listener = socket(AF_INET, SOCK_STREAM, 0);
    if (listener < 0 || bind(listener, (struct sockaddr*)&local, sizeof local) || listen(listener, 4)) {
        perror("native TLS fixture listen"); return 1;
    }
    SSL_CTX *ctx = SSL_CTX_new(TLS_server_method());
    if (!ctx || SSL_CTX_use_certificate_file(ctx, "/mnt/probe/server.pem", SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_use_PrivateKey_file(ctx, "/mnt/probe/test-key.pem", SSL_FILETYPE_PEM) != 1 ||
        SSL_CTX_check_private_key(ctx) != 1) {
        ERR_print_errors_fp(stderr); return 1;
    }
    if (write(STDOUT_FILENO, "r", 1) != 1) return 1;
    unsigned http_requests = 0;
    for (unsigned i = 0; i < 3; i++) {
        int fd = accept(listener, NULL, NULL);
        SSL *conn = SSL_new(ctx);
        if (fd < 0 || !conn || !SSL_set_fd(conn, fd)) { perror("fixture accept"); return 1; }
        if (SSL_accept(conn) == 1) {
            char request[2048];
            if (SSL_read(conn, request, sizeof request) > 0) {
                static const char response[] = "HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: 28\r\n\r\nnative verified tls fixture\n";
                if (SSL_write(conn, response, sizeof(response) - 1) != sizeof(response) - 1) return 1;
                http_requests++;
            }
        }
        SSL_free(conn);
        close(fd);
    }
    fprintf(stderr, "local TLS server served %u verified HTTP request\n", http_requests);
    SSL_CTX_free(ctx);
    close(listener);
    return http_requests != 1;
}
