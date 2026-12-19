# SPDX-License-Identifier: AGPL-3.0-only
VERSION=2.11.0
REV=0
DESCRIPTION="Expat static XML parser library, headers and parser self-test"
LICENSE=MIT
HOMEPAGE=https://libexpat.github.io/
URL=https://github.com/libexpat/libexpat/releases/download/R_2_11_0/expat-2.11.0.tar.xz
SHA256=61e7614b602201c28a189dafee78f5bceaee192bbde46a930752ff09cf5542fa
TRY='/usr/bin/expat-smoke'

build() {
    local musl_notice="${OOS_MUSL_COPYRIGHT:-$ROOT/third_party/musl-src/COPYRIGHT}"
    [ -r "$musl_notice" ] || die "expat: set OOS_MUSL_COPYRIGHT to the native musl copyright file"

    local compiler="$CC"
    CC="bash $compiler"
    # Use the AETERNA libc wrapper for entropy. A link probe cannot validate
    # the Linux syscall ABI on the target.
    oos_configure --build="$(gcc -dumpmachine)" --disable-shared --enable-static \
        --without-xmlwf --without-examples --without-tests --without-docbook \
        --with-getrandom --without-getentropy --without-sys-getrandom \
        --without-arc4random --without-arc4random-buf --without-dev-urandom
    oos_make

    put lib/.libs/libexpat.a /usr/lib/libexpat.a
    put lib/expat.h /usr/include/expat.h
    put lib/expat_external.h /usr/include/expat_external.h
    put expat.pc /usr/lib/pkgconfig/expat.pc
    put COPYING /usr/share/licenses/expat/COPYING
    put "$musl_notice" /usr/share/licenses/expat/musl-COPYRIGHT

    # Compile with the exact headers and archive shipped by this package.
    # shellcheck disable=SC2086
    bash "$compiler" $CFLAGS -DXML_STATIC -I"$DEST/usr/include" \
        -c "$PORT/expat-smoke.c" -o expat-smoke.o
    bash "$compiler" expat-smoke.o "$DEST/usr/lib/libexpat.a" -o expat-smoke
    put -x expat-smoke /usr/bin/expat-smoke
}
