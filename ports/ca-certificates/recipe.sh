# SPDX-License-Identifier: AGPL-3.0-only
# Exact dated Mozilla-derived root bundle extracted and published by curl.
VERSION=2026.12.3
DESCRIPTION="Mozilla-derived CA trust bundle"
LICENSE=MPL-2.0
HOMEPAGE=https://curl.se/docs/caextract.html
URL=https://curl.se/ca/cacert-2026-12-03.pem
SHA256=e356a5219f234da64b8589947e3a6f1ed9fc0906358c8d354d804bf3c0ff2f12
SOURCE_KIND=file
NEEDS_LIBC=0
TRY='ls -l /etc/ssl/cert.pem'

build() {
    put "${URL##*/}" /etc/ssl/cert.pem
    put "$PORT/MPL-2.0.txt" /usr/share/licenses/ca-certificates/MPL-2.0.txt
    put "$PORT/NOTICE.md" /usr/share/doc/ca-certificates/NOTICE.md
}
