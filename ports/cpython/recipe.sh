# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 ospab

VERSION=3.14.11
REV=6
DESCRIPTION="Static CPython bootstrap interpreter (limited standard library support)"
LICENSE=PSF-2.0
HOMEPAGE=https://www.python.org/
URL=https://www.python.org/ftp/python/3.14.11/Python-3.14.11.tar.xz
SHA256=700b6544c39dab58dcde2d9358e77a3408995aa1bf9fa6eb51105432fe4e6335
TRY='/usr/bin/python3 -I -B -S /usr/share/cpython/bootstrap-smoke.py'
BUILD_DEPENDS=(zlib)

build() {
    local hostpy musl_notice f zlib_stage sysconfig_dir
    hostpy="$(command -v "${CPYTHON_FOR_BUILD:-python3.14}")" \
        || die "cpython: host CPython $VERSION is required (set CPYTHON_FOR_BUILD)"
    hostpy="$(realpath "$hostpy")"
    [ "$("$hostpy" -I -B -c 'import platform; print(platform.python_implementation(), platform.python_version())')" = "CPython $VERSION" ] \
        || die "cpython: CPYTHON_FOR_BUILD must name host CPython $VERSION"
    musl_notice="${CPYTHON_MUSL_COPYRIGHT:-$ROOT/third_party/musl-src/COPYRIGHT}"
    [ -r "$musl_notice" ] || die "cpython: set CPYTHON_MUSL_COPYRIGHT to musl 1.2.5 COPYRIGHT from the C SDK"
    musl_notice="$(realpath "$musl_notice")"
    zlib_stage="$(realpath "$WORK/zlib/dest/usr")"
    [ -s "$zlib_stage/lib/libz.a" ] && [ -r "$zlib_stage/include/zlib.h" ] \
        || die "cpython: zlib must be built in the same OOS_WORK"
    grep -Fxq '#define ZLIB_VERSION "1.4"' "$zlib_stage/include/zlib.h" \
        || die "cpython: zlib 1.4 is required by this recipe revision"

    export CONFIG_SITE="$PORT/aeterna-config.site" MODULE_BUILDTYPE=static
    export PKG_CONFIG_PATH= PKG_CONFIG_LIBDIR="$SYSROOT/lib/pkgconfig:$SYSROOT/share/pkgconfig"
    export CPPFLAGS=-D__ospab__
    export ZLIB_CFLAGS="-I$zlib_stage/include" ZLIB_LIBS="$zlib_stage/lib/libz.a"
    CC="bash $CC"
    CFLAGS='-O1 -g0'
    mkdir -p .aeterna-build
    (
        cd .aeterna-build
        ../configure --build="$(../config.guess)" --host="$HOST" --prefix=/usr \
            --with-build-python="$hostpy" --disable-shared --disable-test-modules \
            --disable-ipv6 --without-ensurepip --without-mimalloc \
            CC="$CC" AR="$AR" RANLIB="$RANLIB" CFLAGS="$CFLAGS" >configure.log 2>&1 \
            || { tail -30 configure.log >&2; return 1; }
        grep -Fxq MODULE_ZLIB_STATE=yes Makefile \
            || die "cpython: configure did not enable the built-in zlib module"
        grep -Fxq MODULE_MMAP_STATE=yes Makefile \
            || die "cpython: configure did not enable the built-in mmap module"
        grep -Fxq MODULE__SOCKET_STATE=yes Makefile \
            || die "cpython: configure did not enable the built-in socket module"
        grep -Fxq '#define HAVE_POSIX_SPAWN_FILE_ACTIONS_ADDCLOSEFROM_NP 1' pyconfig.h \
            || die "cpython: rebuild the AETERNA C SDK with native spawn close-from"
        oos_make python pybuilddir.txt
    )

    put -x .aeterna-build/python /usr/bin/python3
    put "$PORT/bootstrap-smoke.py" /usr/share/cpython/bootstrap-smoke.py
    put "$PORT/mmap-smoke.py" /usr/share/cpython/mmap-smoke.py
    put "$PORT/socket-smoke.py" /usr/share/cpython/socket-smoke.py
    put "$PORT/subprocess-smoke.py" /usr/share/cpython/subprocess-smoke.py
    put "$PORT/STATIC-EXTENSIONS.txt" /usr/lib/python3.14/lib-dynload/README.AETERNA
    put "$PORT/PORT-NOTES.md" /usr/share/doc/cpython/PORT-NOTES.md
    # Stage upstream files byte for byte. The regression test tree and the
    # unsupported ensurepip/wheel package are not part of this bootstrap.
    while IFS= read -r -d '' f; do
        put "$f" "/usr/lib/python3.14/${f#Lib/}"
    done < <(find Lib \( -type d \( -name test -o -name tests -o -name fixtures \
        -o -name __pycache__ -o -name ensurepip \) -prune \) -o \
        \( -type f ! -name '*.pyc' ! -name '*.pyo' -print0 \))

    sysconfig_dir="$(cat .aeterna-build/pybuilddir.txt)" \
        || die "cpython: missing generated sysconfig directory"
    case "$sysconfig_dir" in
        build/lib.aeterna-*) ;;
        *) die "cpython: expected AETERNA sysconfig data" ;;
    esac
    "$hostpy" -I -B -S "$PORT/stage-sysconfig.py" \
        ".aeterna-build/$sysconfig_dir" .aeterna-build/runtime-sysconfig
    for f in .aeterna-build/runtime-sysconfig/_sysconfigdata__aeterna_.py \
             .aeterna-build/runtime-sysconfig/_sysconfig_vars__aeterna_.json; do
        put "$f" "/usr/lib/python3.14/${f##*/}"
    done

    put LICENSE /usr/share/licenses/cpython/LICENSE
    put Modules/expat/COPYING /usr/share/licenses/cpython/EXPAT
    put "$musl_notice" /usr/share/licenses/cpython/MUSL
    put "$ROOT/LICENSE" /usr/share/licenses/cpython/AETERNA
    sed '/^ \*\//q' Modules/_hacl/Hacl_Hash_SHA2.c >.aeterna-build/HACL-NOTICE
    sed '/^ \*\//q' Modules/_decimal/libmpdec/mpdecimal.c >.aeterna-build/MPDEC-NOTICE
    put .aeterna-build/HACL-NOTICE /usr/share/licenses/cpython/HACL
    put .aeterna-build/MPDEC-NOTICE /usr/share/licenses/cpython/MPDEC
    put "$zlib_stage/share/licenses/zlib/LICENSE" /usr/share/licenses/cpython/ZLIB
    put "$PORT/patches/0001-aeterna-bootstrap.patch" /usr/share/licenses/cpython/AETERNA-SOURCE-PATCH
    put "$PORT/patches/0002-aeterna-mmap.patch" /usr/share/licenses/cpython/AETERNA-MMAP-PATCH
    put "$PORT/patches/0003-aeterna-sysconfig-realpath.patch" /usr/share/licenses/cpython/AETERNA-SYSCONFIG-PATCH
    put "$PORT/patches/0004-aeterna-subprocess.patch" /usr/share/licenses/cpython/AETERNA-SUBPROCESS-PATCH
    put "$PORT/patches/0005-aeterna-socket.patch" /usr/share/licenses/cpython/AETERNA-SOCKET-PATCH
    put "$PORT/aeterna-config.site" /usr/share/licenses/cpython/AETERNA-CONFIG-SITE
}
