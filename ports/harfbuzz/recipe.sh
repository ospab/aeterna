# SPDX-License-Identifier: AGPL-3.0-only
VERSION=12.2.0
DESCRIPTION="HarfBuzz static OpenType shaper with FreeType integration"
LICENSE=MIT
HOMEPAGE=https://harfbuzz.github.io/
URL=https://github.com/harfbuzz/harfbuzz/releases/download/12.2.0/harfbuzz-12.2.0.tar.xz
SHA256=ecb603aa426a8b24665718667bda64a84c1504db7454ee4cadbd362eea64e545
DEPENDS=(freetype)

build() {
    local ft="$WORK/freetype/dest/usr"
    local cxx_headers="${OOS_HB_CXX_HEADERS:-$SYSROOT/include/c++/v1}"
    local header
    local headers=(
        hb.h hb-aat.h hb-aat-layout.h hb-blob.h hb-buffer.h hb-common.h
        hb-cplusplus.hh hb-deprecated.h hb-draw.h hb-face.h hb-font.h hb-ft.h
        hb-map.h hb-ot.h hb-ot-color.h hb-ot-deprecated.h hb-ot-font.h
        hb-ot-layout.h hb-ot-math.h hb-ot-meta.h hb-ot-metrics.h hb-ot-name.h
        hb-ot-shape.h hb-ot-var.h hb-paint.h hb-script-list.h hb-set.h hb-shape.h
        hb-shape-plan.h hb-style.h hb-unicode.h hb-version.h
    )
    [ -s "$ft/lib/libfreetype.a" ] || die "harfbuzz: build freetype in the same OOS_WORK"
    [ -r "$cxx_headers/__config" ] \
        || die "harfbuzz: set OOS_HB_CXX_HEADERS to musl-compatible libc++ headers"

    # Use the release amalgamation. This build has no thread or mmap backend.
    # Compile against libc++ headers and require a successful link with the C SDK.
    # libc++ wraps C headers with include_next, so search it before the sysroot.
    bash "$CC" $CFLAGS --target=x86_64-linux-musl -std=c++11 \
        -nostdinc++ -I"$cxx_headers" -D_LIBCPP_HAS_MUSL_LIBC \
        -fno-exceptions -fno-rtti -fno-threadsafe-statics -fno-use-cxa-atexit \
        -DHB_NO_MT -DHB_NO_MMAP -DHB_NO_SETLOCALE -DHB_NO_ATEXIT \
        -DHAVE_FREETYPE -DHAVE_FT_GET_TRANSFORM -DHAVE_FT_DONE_MM_VAR \
        -DHAVE_FT_GET_VAR_BLEND_COORDINATES -DHAVE_FT_SET_VAR_BLEND_COORDINATES \
        -I"$ft/include/freetype2" -c src/harfbuzz.cc -o harfbuzz.o
    "$AR" rcs libharfbuzz.a harfbuzz.o

    bash "$CC" $CFLAGS -I"$ft/include/freetype2" -Isrc "$PORT/text-stack-smoke.c" \
        -Wl,--no-gc-sections -Wl,--whole-archive libharfbuzz.a "$ft/lib/libfreetype.a" \
        -Wl,--no-whole-archive -o text-stack-smoke

    put libharfbuzz.a /usr/lib/libharfbuzz.a
    for header in "${headers[@]}"; do
        put "src/$header" "/usr/include/harfbuzz/$header"
    done
    cat > harfbuzz.pc <<EOF
prefix=/usr
libdir=\${prefix}/lib
includedir=\${prefix}/include

Name: harfbuzz
Description: HarfBuzz text shaping library
Version: $VERSION
Requires: freetype2
Libs: -L\${libdir} -lharfbuzz
Cflags: -I\${includedir}/harfbuzz
EOF
    put harfbuzz.pc /usr/lib/pkgconfig/harfbuzz.pc
    put COPYING /usr/share/licenses/harfbuzz/COPYING
    put src/ms-use/COPYING /usr/share/licenses/harfbuzz/ms-use.txt
}
