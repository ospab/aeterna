# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 ospab
# Build the native zlib port first. OOS_ZLIB_STAGE can point at an equivalent stage.

VERSION=4.0.1
DESCRIPTION="PNG file integrity and metadata checker"
LICENSE='MIT/X11-style'
HOMEPAGE=https://github.com/pnggroup/pngcheck
# Official release tag; archive generated from 861c978c3b1bac93659202fd25b9b76bc852eee1.
URL=https://github.com/pnggroup/pngcheck/archive/refs/tags/v4.0.1.tar.gz
SHA256=a24ac2348efca5895e9d6f53fd316f3d5c409ab92a74b2b8106541759304da53
TRY='/usr/bin/pngcheck -v /tmp/pngcheck-smoke.png'
BUILD_DEPENDS=(zlib)

build() {
    local zlib_stage="${OOS_ZLIB_STAGE:-$WORK/zlib/dest/usr}"
    local zlib_notice="$zlib_stage/share/licenses/zlib/LICENSE"
    local musl_notice="${OOS_MUSL_COPYRIGHT:-$ROOT/third_party/musl-src/COPYRIGHT}"
    [ -r "$zlib_stage/include/zlib.h" ] && [ -r "$zlib_stage/include/zconf.h" ] &&
        [ -r "$zlib_stage/lib/libz.a" ] || die "pngcheck: build the native zlib port first"
    [ -r "$zlib_notice" ] || die "pngcheck: native zlib stage lacks its license notice"
    [ -r "$musl_notice" ] || die "pngcheck: set OOS_MUSL_COPYRIGHT to the native musl copyright file"

    # Upstream documents direct compilation with a static zlib archive.
    # Use the exact target archive, never search the host's library paths.
    # shellcheck disable=SC2086
    bash "$CC" $CFLAGS -I"$zlib_stage/include" -c pngcheck.c -o pngcheck.o
    bash "$CC" pngcheck.o "$zlib_stage/lib/libz.a" -o pngcheck
    put -x pngcheck /usr/bin/pngcheck
    put pngcheck.1 /usr/share/man/man1/pngcheck.1
    put LICENSE /usr/share/licenses/pngcheck/LICENSE
    put "$zlib_notice" /usr/share/licenses/pngcheck/zlib-LICENSE
    put "$musl_notice" /usr/share/licenses/pngcheck/musl-COPYRIGHT
}
