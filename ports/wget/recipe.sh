# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 ospab
# Build ports/openssl first. OOS_TLS_STAGE can point at an equivalent native SDK stage.

VERSION=1.25.0
REV=1
DESCRIPTION="GNU Wget command-line HTTP and HTTPS downloader"
LICENSE=GPL-3.0-or-later
HOMEPAGE=https://www.gnu.org/software/wget/
# Debian mirrors the original GNU release; there are no Debian patches in this archive.
URL=https://deb.debian.org/debian/pool/main/w/wget/wget_1.25.0.orig.tar.gz
SHA256=766e48423e79359ea31e41db9e5c289675947a7fcf2efdcedb726ac9d0da3784
TRY='/usr/bin/wget --version'
RIGHTS=("net" "read /etc/ssl/cert.pem")
DEPENDS=(ca-certificates)
BUILD_DEPENDS=(openssl)

build() {
    local tls_stage="${OOS_TLS_STAGE:-$WORK/openssl/dest}"
    local musl_notice="${OOS_MUSL_COPYRIGHT:-$ROOT/third_party/musl-src/COPYRIGHT}"
    local build_id
    [ -f "$tls_stage/usr/lib/libssl.a" ] && [ -f "$tls_stage/usr/lib/libcrypto.a" ] \
        || die "missing native OpenSSL SDK: build the openssl port first"
    [ -f "$tls_stage/usr/share/licenses/openssl/LICENSE.txt" ] \
        || die "native OpenSSL SDK must include its license notice"
    [ -f "$musl_notice" ] || die "set OOS_MUSL_COPYRIGHT to the native musl copyright file"
    build_id="$(bash build-aux/config.guess)"

    # The natively built archives and headers are the only dependencies exposed to pkg-config.
    PKG_CONFIG_PATH= PKG_CONFIG_LIBDIR="$tls_stage/usr/lib/pkgconfig" \
    PKG_CONFIG_SYSROOT_DIR="$tls_stage" \
    CC="bash $CC" CFLAGS="$CFLAGS" ./configure --build="$build_id" --host="$HOST" \
        --prefix=/usr --sysconfdir=/etc --with-ssl=openssl --disable-ipv6 --disable-iri \
        --disable-nls --disable-pcre --disable-pcre2 --disable-ntlm \
        --without-libpsl --without-zlib --without-libuuid
    make -C lib -j"$JOBS"
    make -C src -j"$JOBS" wget
    put -x src/wget /usr/bin/wget
    put COPYING /usr/share/licenses/wget/COPYING
    put "$tls_stage/usr/share/licenses/openssl/LICENSE.txt" /usr/share/licenses/wget/OpenSSL-LICENSE.txt
    put "$musl_notice" /usr/share/licenses/wget/musl-COPYRIGHT
    put "$PORT/PORT-NOTES.md" /usr/share/doc/wget/PORT-NOTES.md
}
