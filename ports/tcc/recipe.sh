# TinyCC: a C compiler that runs in ospab.os and makes static programs for it.
# The package carries the headers and the static C library, so tcc works without anything else.
# libtcc1.a is built here by clang: the tcc built here runs only in ospab.os.

VERSION=0.9.27
REV=1
DESCRIPTION="Tiny C Compiler"
LICENSE=LGPL-2.1
HOMEPAGE=https://bellard.org/tcc/
URL=https://download.savannah.gnu.org/releases/tinycc/tcc-0.9.27.tar.bz2
SHA256=de23af78fca90ce32dff2dd45b3432b2334740bb9bb7b05bf60fdbfc396ceb9c
TRY='tcc -o /tmp/hello /usr/share/tcc/hello.c'

DEPENDS=()
# The headers. Sources and output elsewhere are asked for, as for any program.
RIGHTS=("read /usr/include")

build() {
    local f
    # configure runs test programs; ours cannot run on Linux, so it reports crashes. They are harmless.
    ./configure --cc="$CC" --ar="$AR" --cpu=x86_64 --config-musl --enable-static --prefix=/usr \
        --tccdir=/usr/lib/tcc --sysincludepaths=/usr/lib/tcc/include:/usr/include \
        --libpaths=/usr/lib/tcc:/usr/lib --crtprefix=/usr/lib --elfinterp=/none \
        --extra-cflags="$CFLAGS" > configure.log 2>&1
    oos_make tcc
    put -x tcc /usr/bin/tcc

    # The runtime of tcc: helpers its generated code calls.
    for f in lib/libtcc1.c lib/va_list.c lib/alloca86_64.S; do
        "$CC" $CFLAGS -DTCC_TARGET_X86_64 -c "$f" -o "${f%.*}.o"
    done
    "$AR" rcs libtcc1.a lib/libtcc1.o lib/va_list.o lib/alloca86_64.o
    put libtcc1.a /usr/lib/tcc/libtcc1.a
    for f in include/*.h; do put "$f" "/usr/lib/tcc/$f"; done

    # The C library and its headers, the same that scripts/oos-cc uses.
    while IFS= read -r f; do
        put "$SYSROOT/include/$f" "/usr/include/$f"
    done < <(cd "$SYSROOT/include" && find . -type f | sed 's|^\./||')
    for f in crt1.o crti.o crtn.o libc.a libm.a; do put "$SYSROOT/lib/$f" "/usr/lib/$f"; done

    # The source, as the LGPL asks. tcc builds itself from it in ospab.os:
    #   tcc -o /tmp/tcc /usr/share/tcc/src/tcc.c
    # config.h gets the settings that make passes on the command line.
    {
        cat config.h
        echo '#define TCC_TARGET_X86_64 1'
        echo '#define TCC_MUSL 1'
        echo '#define CONFIG_TCC_SYSINCLUDEPATHS "/usr/lib/tcc/include:/usr/include"'
        echo '#define CONFIG_TCC_LIBPATHS "/usr/lib/tcc:/usr/lib"'
        echo '#define CONFIG_TCC_CRTPREFIX "/usr/lib"'
        echo '#define CONFIG_TCC_ELFINTERP "/none"'
    } > config-ospab.h
    put config-ospab.h /usr/share/tcc/src/config.h
    for f in *.c *.h *.def lib/*.c lib/*.S; do
        case "$f" in config.h|conftest.c) continue ;; esac
        put "$f" "/usr/share/tcc/src/$f"
    done
    for f in include/*.h; do put "$f" "/usr/share/tcc/src/$f"; done

    put "$PORT/hello.c" /usr/share/tcc/hello.c
    put COPYING /usr/share/licenses/tcc
    put "$ROOT/third_party/musl-src/COPYRIGHT" /usr/share/licenses/musl
}
