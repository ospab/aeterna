# SPDX-License-Identifier: AGPL-3.0-only
VERSION=8.24.0
REV=2
DESCRIPTION="Surf's verified HTTP and HTTPS transfer worker"
LICENSE='AGPL-3.0-only AND curl'
HOMEPAGE=https://github.com/ospab/aeterna
URL=https://curl.se/download/curl-8.24.0.tar.xz
SHA256=fc2186817a3966cc99567da5d7284bcd5ed0538d654a634f666ebeeeebe4b174
DEPENDS=(ca-certificates)
BUILD_DEPENDS=(mbedtls)
RIGHTS=("net" "read /etc/ssl/cert.pem")
TRY='/usr/bin/surf-verified-fetch https://ospab.org/'

build() {
    local tls="$WORK/mbedtls/dest/usr"
    export PKG_CONFIG_PATH= PKG_CONFIG_LIBDIR="$tls/lib/pkgconfig"
    export PKG_CONFIG_SYSROOT_DIR="$WORK/mbedtls/dest"
    [ "$(pkg-config --modversion mbedtls)" = 3.6.8 ] || die "Mbed TLS 3.6.8 SDK required"
    export OOS_SYSROOT="$SYSROOT"
    # Do not use any host headers, trust stores, or another TLS backend.
    CC="bash $CC"
    oos_configure --build="$(gcc -dumpmachine)" --disable-shared --enable-static \
        --disable-threaded-resolver --disable-ipv6 --disable-unix-sockets --disable-ldap --disable-ldaps \
        --without-libpsl --without-brotli --without-zstd --without-zlib --without-nghttp2 --without-libidn2 \
        --without-openssl --with-mbedtls="$tls" --with-ca-bundle=/etc/ssl/cert.pem --without-ca-path
    oos_make -C lib
    bash "$ROOT/scripts/oos-cc" -Os -Wall -Wextra -Werror -DCURL_STATICLIB \
        -Iinclude "$ROOT/apps/surf/transport/fetch.c" lib/.libs/libcurl.a \
        "$tls/lib/libmbedtls.a" "$tls/lib/libmbedx509.a" "$tls/lib/libmbedcrypto.a" -o surf-verified-fetch
    nm -g surf-verified-fetch > worker.symbols
    grep -qw mbedtls_ssl_handshake worker.symbols
    if grep -qw SSL_connect worker.symbols; then die "unexpected TLS backend"; fi
    put -x surf-verified-fetch /usr/bin/surf-verified-fetch
    put COPYING /usr/share/licenses/surf-transport/curl-COPYING
    for f in "$tls/share/licenses/mbedtls/"*; do
        put "$f" "/usr/share/licenses/surf-transport/mbedtls-${f##*/}"
    done
    put "$ROOT/third_party/musl-src/COPYRIGHT" /usr/share/licenses/surf-transport/musl-COPYRIGHT
}
