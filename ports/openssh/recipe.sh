#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
VERSION=10.6p2
DESCRIPTION="OpenSSH client for secure remote login and command execution"
LICENSE=OpenSSH
HOMEPAGE=https://www.openssh.com/
URL=https://cdn.openbsd.org/pub/OpenBSD/OpenSSH/portable/openssh-10.6p2.tar.gz
SHA256=9ae44872090cf2f06b3cf9ff147e7f16f309671340763ed2f99248398ae29d5b
BUILD_DEPENDS=(openssl)
RIGHTS=("net" "write /dev/null" "read ~/.ssh" "write ~/.ssh/known_hosts")
TRY='ssh -V'

build() {
    local ssl="$WORK/openssl/dest/usr"
    local musl_notice="${OOS_MUSL_COPYRIGHT:-$ROOT/third_party/musl-src/COPYRIGHT}"
    [ -s "$ssl/lib/libcrypto.a" ] || die "OpenSSH: build the native OpenSSL port first"
    [ -r "$musl_notice" ] || die "OpenSSH: set OOS_MUSL_COPYRIGHT to the native musl copyright file"

    CC="bash $CC"
    # Resolve POSIX account lookups from the AETERNA session in this executable.
    LDFLAGS="-Wl,--wrap=getpwuid" \
        oos_configure --build="$(gcc -dumpmachine)" --with-ssl-dir="$ssl" \
        --with-zlib=no --without-openssl-header-check --with-xauth=no
    oos_make ssh

    put -x ssh /usr/bin/ssh
    put LICENCE /usr/share/licenses/openssh/LICENCE
    put "$ssl/share/licenses/openssl/LICENSE.txt" /usr/share/licenses/openssh/OpenSSL-LICENSE.txt
    put "$musl_notice" /usr/share/licenses/openssh/musl-COPYRIGHT
}
