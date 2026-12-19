# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 ospab
# Native static SDK for ports which use OpenSSL. Does not install a CLI or a CA bundle.

VERSION=3.5.10
DESCRIPTION="OpenSSL static development libraries for ospab.os"
LICENSE=Apache-2.0
HOMEPAGE=https://www.openssl.org/
URL=https://github.com/openssl/openssl/releases/download/openssl-3.5.10/openssl-3.5.10.tar.gz
SHA256=809c73022dfbda5dc7c6c6908cb838d59cbbace61c02f4e6b5cbf0b3c456ca03

build() {
    # oos-cc is a shell script; invoking it this way also works with a non-executable checkout.
    CC="bash $CC" perl Configure ospab-x86_64 --prefix=/usr --openssldir=/etc/ssl \
        --libdir=lib --with-rand-seed=getrandom -D__ospab__ \
        no-pie no-shared no-dso no-module no-threads no-async no-apps no-tests no-docs
    make -j"$JOBS" build_libs
    make DESTDIR="$DEST" install_sw
    put LICENSE.txt /usr/share/licenses/openssl/LICENSE.txt
}
