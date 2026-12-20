#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
VERSION=0.1.0
DESCRIPTION="SSH server for a local AETERNA account"
LICENSE='AGPL-3.0-only and LGPL-2.1-or-later'
HOMEPAGE=https://www.libssh.org/
URL=https://www.libssh.org/files/0.12/libssh-0.12.2.tar.xz
SHA256=49560f677d96e3706a904ac2de1116e25f3680937d51e5c92198fcba4a1c1e9f
BUILD_DEPENDS=(openssl)
RIGHTS=("net" "write /dev/null" "write ~/" "read /bin" "read /usr/bin")
TRY='aeterna-sshd --help'

build() {
    local ssl="$WORK/openssl/dest/usr"
    local musl_notice="${OOS_MUSL_COPYRIGHT:-$ROOT/third_party/musl-src/COPYRIGHT}"
    command -v cmake >/dev/null || die "aeterna-sshd: host CMake is required"
    [ -s "$ssl/lib/libcrypto.a" ] || die "aeterna-sshd: native OpenSSL is required"
    [ -r "$musl_notice" ] || die "aeterna-sshd: native musl copyright file is required"

    export OOS_SYSROOT="$SYSROOT"
    cmake -S . -B .oos-build -DCMAKE_SYSTEM_NAME=Generic \
        -DCMAKE_C_COMPILER="$CC" -DCMAKE_AR="$(command -v "$AR")" \
        -DCMAKE_RANLIB="$(command -v "$RANLIB")" -DCMAKE_BUILD_TYPE=Release \
        -DCMAKE_C_FLAGS=-D__ospab__ -DBUILD_SHARED_LIBS=OFF -DWITH_EXAMPLES=OFF \
        -DWITH_GSSAPI=OFF -DWITH_ZLIB=OFF -DWITH_SFTP=OFF -DWITH_PCAP=OFF \
        -DWITH_SYMBOL_VERSIONING=OFF -DWITH_SERVER=ON \
        -DOPENSSL_INCLUDE_DIR="$ssl/include" -DOPENSSL_CRYPTO_LIBRARY="$ssl/lib/libcrypto.a" \
        -DOPENSSL_SSL_LIBRARY="$ssl/lib/libssl.a"
    cmake --build .oos-build --target ssh --parallel "$JOBS"

    bash "$CC" $CFLAGS -Wall -Wextra -Werror -Iinclude -I.oos-build/include \
        "$PORT/server.c" .oos-build/src/libssh.a "$ssl/lib/libcrypto.a" -o aeterna-sshd
    put -x aeterna-sshd /usr/bin/aeterna-sshd
    put COPYING /usr/share/licenses/aeterna-sshd/libssh-COPYING
    put "$ssl/share/licenses/openssl/LICENSE.txt" /usr/share/licenses/aeterna-sshd/OpenSSL-LICENSE.txt
    put "$musl_notice" /usr/share/licenses/aeterna-sshd/musl-COPYRIGHT
}
