#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
set -euo pipefail
umask 077

# A test-only CA and private key. Never copy a real certificate or key here.
fixture="$(mktemp -d)"
(
    cd "$fixture"
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
        -subj '/CN=AETERNA isolated fixture CA' -keyout ca.key -out ca.pem
    openssl req -x509 -newkey rsa:2048 -nodes -days 1 \
        -subj '/CN=AETERNA unrelated fixture CA' -keyout bad.key -out bad.pem
    openssl req -new -newkey rsa:2048 -nodes \
        -subj '/CN=test.local' -keyout test-key.pem -out server.csr
    printf 'subjectAltName=DNS:test.local\nextendedKeyUsage=serverAuth\n' > extensions
    openssl x509 -req -days 1 -in server.csr -CA ca.pem -CAkey ca.key \
        -CAcreateserial -extfile extensions -out server.pem
    rm -f ca.key bad.key ca.srl server.csr extensions
) >&2
printf '%s\n' "$fixture"
