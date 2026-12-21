# SPDX-License-Identifier: AGPL-3.0-only
VERSION=3.6.8
DESCRIPTION="Mbed TLS static native SDK"
LICENSE='Apache-2.0 OR GPL-2.0-or-later'
HOMEPAGE=https://www.trustedfirmware.org/projects/mbed-tls/
URL=https://github.com/Mbed-TLS/mbedtls/releases/download/mbedtls-3.6.8/mbedtls-3.6.8.tar.bz2
SHA256=bc54b818e87f49c0b3281dd85d24adaede0e63b4e822e3fbd49c005a38b9595b

build() {
    OOS_SYSROOT="$SYSROOT" cmake -S . -B native -DCMAKE_SYSTEM_NAME=Generic \
        -DCMAKE_SYSTEM_PROCESSOR=x86_64 -DCMAKE_TRY_COMPILE_TARGET_TYPE=STATIC_LIBRARY \
        -DCMAKE_C_COMPILER="$CC" -DCMAKE_C_FLAGS="$CFLAGS" -DCMAKE_INSTALL_PREFIX=/usr \
        -DCMAKE_INSTALL_LIBDIR=lib -DCMAKE_BUILD_TYPE=Release -DENABLE_PROGRAMS=OFF \
        -DENABLE_TESTING=OFF -DUSE_STATIC_MBEDTLS_LIBRARY=ON -DUSE_SHARED_MBEDTLS_LIBRARY=OFF
    OOS_SYSROOT="$SYSROOT" cmake --build native --parallel "$JOBS"
    DESTDIR="$DEST" cmake --install native
    put LICENSE /usr/share/licenses/mbedtls/LICENSE
    [ ! -f 3rdparty/everest/LICENSE ] || put 3rdparty/everest/LICENSE /usr/share/licenses/mbedtls/Everest-LICENSE
    [ ! -f 3rdparty/p256-m/LICENSE ] || put 3rdparty/p256-m/LICENSE /usr/share/licenses/mbedtls/p256-m-LICENSE
    nm -u "$DEST/usr/lib/libmbedcrypto.a" > native/mbedcrypto.symbols
    grep -qw getrandom native/mbedcrypto.symbols
}
