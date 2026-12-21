# SPDX-License-Identifier: AGPL-3.0-only
# Native static curl and libcurl SDK. The shared CA package supplies trust.
VERSION=8.24.0
REV=2
DESCRIPTION="curl command-line transfer tool and static development SDK"
LICENSE=curl
HOMEPAGE=https://curl.se/
URL=https://curl.se/download/curl-8.24.0.tar.xz
SHA256=fc2186817a3966cc99567da5d7284bcd5ed0538d654a634f666ebeeeebe4b174
TRY='/usr/bin/curl --version'
DEPENDS=(ca-certificates)
BUILD_DEPENDS=(openssl)
RIGHTS=("net" "read /etc/ssl/cert.pem")

build() {
    local stage="${OOS_TLS_STAGE:-$WORK/openssl/dest}"
    local ssl="$stage/usr"
    local license="$ssl/share/licenses/openssl/LICENSE.txt"
    local musl_notice="${OOS_MUSL_COPYRIGHT:-$ROOT/third_party/musl-src/COPYRIGHT}"
    local ca=/etc/ssl/cert.pem
    [ -s "$ssl/lib/libssl.a" ] && [ -s "$ssl/lib/libcrypto.a" ] && [ -r "$license" ] \
        || die "curl: build the native OpenSSL port first (stage: $stage)"
    [ -r "$musl_notice" ] || die "curl: set OOS_MUSL_COPYRIGHT to the native musl copyright file"

    export PKG_CONFIG_PATH= PKG_CONFIG_LIBDIR="$ssl/lib/pkgconfig" PKG_CONFIG_SYSROOT_DIR="$stage"
    [ "$(pkg-config --modversion openssl)" = 3.5.10 ] || die "curl: OpenSSL 3.5.10 required"
    CC="bash $CC"
    oos_configure --build="$(gcc -dumpmachine)" --disable-shared --enable-static \
        --disable-threaded-resolver --disable-ipv6 --disable-unix-sockets --disable-ldap --disable-ldaps \
        --without-libpsl --without-brotli --without-zstd --without-zlib --without-nghttp2 --without-libidn2 \
        --with-openssl="$ssl" --with-ca-bundle="$ca"
    oos_make
    put -x src/curl /usr/bin/curl
    # Use upstream's public-header install list, not internal/generated headers.
    oos_make -C include/curl DESTDIR="$DEST" install-data
    put lib/.libs/libcurl.a /usr/lib/libcurl.a
    # configure was pointed at our private OpenSSL stage. Keep those build
    # paths out of the SDK metadata; consumers supply both native packages.
    put "$PORT/libcurl.pc.in" /usr/lib/pkgconfig/libcurl.pc
    sed -i "s/@VERSION@/$VERSION/g" "$DEST/usr/lib/pkgconfig/libcurl.pc"
    put COPYING /usr/share/licenses/curl/COPYING
    put "$license" /usr/share/licenses/curl/OpenSSL-LICENSE.txt
    put "$musl_notice" /usr/share/licenses/curl/musl-COPYRIGHT
    put "$PORT/PORT-NOTES.md" /usr/share/doc/curl/PORT-NOTES.md
}
