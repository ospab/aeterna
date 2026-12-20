# SPDX-License-Identifier: AGPL-3.0-only
VERSION=2.14.3
DESCRIPTION="FreeType static font rasterizer and headers"
LICENSE=FTL
HOMEPAGE=https://freetype.org/
URL=https://download.savannah.gnu.org/releases/freetype/freetype-2.14.3.tar.xz
SHA256=36bc4f1cc413335368ee656c42afca65c5a3987e8768cc28cf11ba775e785a5f

build() {
    local stage="$SRC/install" header
    CC="bash $CC"
    # HarfBuzz uses this archive through hb-ft. Keep the bootstrap independent.
    oos_configure --build="$(gcc -dumpmachine)" --enable-static --disable-shared \
        --without-harfbuzz --without-png --without-brotli --without-bzip2 --without-zlib
    oos_make
    oos_make install DESTDIR="$stage"

    put "$stage/usr/lib/libfreetype.a" /usr/lib/libfreetype.a
    put "$stage/usr/lib/pkgconfig/freetype2.pc" /usr/lib/pkgconfig/freetype2.pc
    while IFS= read -r -d '' header; do
        put "$header" "${header#"$stage"}"
    done < <(find "$stage/usr/include/freetype2" -type f -print0)
    put LICENSE.TXT /usr/share/licenses/freetype/LICENSE.TXT
    put docs/FTL.TXT /usr/share/licenses/freetype/FTL.TXT
    put src/bdf/README /usr/share/licenses/freetype/BDF.txt
    put src/pcf/README /usr/share/licenses/freetype/PCF.txt
}
