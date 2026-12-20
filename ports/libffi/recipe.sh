# SPDX-License-Identifier: AGPL-3.0-only
VERSION=3.5.2
REV=1
DESCRIPTION="libffi static foreign function interface SDK"
LICENSE=MIT
HOMEPAGE=https://sourceware.org/libffi/
URL=https://github.com/libffi/libffi/releases/download/v3.5.2/libffi-3.5.2.tar.gz
SHA256=f3a3082a23b37c293a4fcd1053147b371f2ff91fa7ea1b2a52e335676bac82dc

build() {
    local target_cc="$CC"
    CC="bash $target_cc"
    oos_configure --build="$(gcc -dumpmachine)" --libdir=/usr/lib \
        --disable-builddir --disable-shared --enable-static --disable-multi-os-directory \
        --disable-exec-static-tramp --disable-docs
    oos_make libffi.la
    bash "$target_cc" $CFLAGS -I. -Iinclude -c "$PORT/aeterna-closures.c" -o aeterna-closures.o
    "$AR" rcs .libs/libffi.a aeterna-closures.o
    put .libs/libffi.a /usr/lib/libffi.a
    put include/ffi.h /usr/include/ffi.h
    put include/ffitarget.h /usr/include/ffitarget.h
    put libffi.pc /usr/lib/pkgconfig/libffi.pc
    put LICENSE /usr/share/licenses/libffi/LICENSE
}
