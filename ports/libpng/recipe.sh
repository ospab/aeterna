# SPDX-License-Identifier: AGPL-3.0-only
# Native PNG development library, using the shared zlib build stage.
VERSION=1.6.59
REV=0
DESCRIPTION="libpng static PNG library and headers"
LICENSE=libpng-2.0
HOMEPAGE=https://www.libpng.org/pub/png/libpng.html
URL=https://downloads.sourceforge.net/project/libpng/libpng16/1.6.59/libpng-1.6.59.tar.xz
SHA256=d80dd2a38a37f803cb9b6ac7b14bd6e74ddc3b654780a8380bdf93523fdb4389
DEPENDS=(zlib)

build() {
    local zlib="${OOS_ZLIB_STAGE:-$WORK/zlib/dest/usr}"
    [ -s "$zlib/lib/libz.a" ] && [ -r "$zlib/include/zlib.h" ] \
        || die "libpng: build zlib first in the same OOS_WORK (or set OOS_ZLIB_STAGE)"
    export CPPFLAGS="-I$zlib/include ${CPPFLAGS:-}"
    export LDFLAGS="-L$zlib/lib ${LDFLAGS:-}"
    CC="bash $CC"
    oos_configure --build="$(gcc -dumpmachine)" --disable-shared --enable-static --disable-tests --disable-tools
    oos_make
    put .libs/libpng16.a /usr/lib/libpng16.a
    put png.h /usr/include/libpng16/png.h
    put pngconf.h /usr/include/libpng16/pngconf.h
    put pnglibconf.h /usr/include/libpng16/pnglibconf.h
    put libpng.pc /usr/lib/pkgconfig/libpng.pc
    put libpng.pc /usr/lib/pkgconfig/libpng16.pc
    put LICENSE /usr/share/licenses/libpng/LICENSE
}
