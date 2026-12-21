# SPDX-License-Identifier: AGPL-3.0-only
# Native static development library; programs that link it need no runtime package.
VERSION=1.4
REV=0
DESCRIPTION="zlib static compression library and headers"
LICENSE=Zlib
HOMEPAGE=https://zlib.net/
URL=https://github.com/madler/zlib/releases/download/v1.4/zlib-1.4.tar.gz
SHA256=02dd159783677a749c04adbdd02b55b8a2bcc7e054f51b76b549199a916ad584

build() {
    CC="bash $CC"
    CHOST="$HOST" CC="$CC" AR="$AR" RANLIB="$RANLIB" CFLAGS="$CFLAGS" \
        sh ./configure --static --prefix=/usr
    oos_make libz.a
    put libz.a /usr/lib/libz.a
    put zlib.h /usr/include/zlib.h
    put zconf.h /usr/include/zconf.h
    put zlib.pc /usr/lib/pkgconfig/zlib.pc
    put LICENSE /usr/share/licenses/zlib/LICENSE
}
