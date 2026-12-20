# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 ospab
# Static development files only. Consumers link libzstd.a into their own binaries.

VERSION=1.6.0
REV=0
DESCRIPTION="Zstandard static compression library and headers"
LICENSE=BSD-3-Clause
HOMEPAGE=https://facebook.github.io/zstd/
URL=https://github.com/meta/zstd/releases/download/v1.6.0/zstd-1.6.0.tar.gz
SHA256=2ba599ae2a257976278e7e71e998433a387bfd18aa7b78678229fd5d84f5e9b8

build() {
    CC="bash $CC"
    # This target builds only the single-threaded archive, not a Linux shared object.
    oos_make -C lib libzstd.a-nomt libzstd.pc-nomt MT= PREFIX=/usr LIBDIR=/usr/lib INCLUDEDIR=/usr/include
    put lib/libzstd.a /usr/lib/libzstd.a
    put lib/zstd.h /usr/include/zstd.h
    put lib/zstd_errors.h /usr/include/zstd_errors.h
    put lib/zdict.h /usr/include/zdict.h
    put lib/libzstd.pc /usr/lib/pkgconfig/libzstd.pc
    put LICENSE /usr/share/licenses/zstd/LICENSE
}
