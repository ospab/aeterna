# SPDX-License-Identifier: AGPL-3.0-only
# Static CPU pixel compositing library used by Cairo.
VERSION=0.46.4
REV=0
DESCRIPTION="Pixman static pixel compositing library and headers"
LICENSE=MIT
HOMEPAGE=https://www.pixman.org/
URL=https://cairographics.org/releases/pixman-0.46.4.tar.xz
SHA256=a098c33924754ad43f981b740f6d576c70f9ed1006e12221b1845431ebce1239

build() {
    command -v meson >/dev/null || die "pixman: host Meson 1.3.0 or newer required"
    command -v ninja >/dev/null || die "pixman: host Ninja required"
    local archiver strip_tool
    archiver="$(type -P -- "$AR")" || die "pixman: host archiver unavailable"
    strip_tool="$(type -P -- strip)" || die "pixman: host strip unavailable"
    case "$BASH$CC$SYSROOT$archiver$strip_tool" in
        *"'"*|*\\*|*$'\n'*) die "pixman: unsupported path for Meson machine file" ;;
    esac
    cat > aeterna-cross.ini <<EOF
[binaries]
c = ['$BASH', '$CC']
ar = '$archiver'
strip = '$strip_tool'

[properties]
needs_exe_wrapper = true
sys_root = '$SYSROOT'
pkg_config_libdir = ['$SYSROOT/lib/pkgconfig']

[host_machine]
system = 'aeterna'
cpu_family = 'x86_64'
cpu = 'x86_64'
endian = 'little'
EOF
    unset CPATH C_INCLUDE_PATH LIBRARY_PATH GCC_EXEC_PREFIX COMPILER_PATH
    export OOS_SYSROOT="$SYSROOT"
    PKG_CONFIG_PATH= PKG_CONFIG_LIBDIR="$SYSROOT/lib/pkgconfig" \
        PKG_CONFIG_SYSROOT_DIR="$SYSROOT" meson setup \
        --cross-file "$PWD/aeterna-cross.ini" --wrap-mode=nofallback \
        --prefix=/usr --libdir=lib --buildtype=release -Ddefault_library=static \
        -Dtests=disabled -Ddemos=disabled -Dtls=enabled \
        -Dsse2=enabled -Dssse3=enabled .oos-build .
    meson compile -C .oos-build -j "$JOBS"
    DESTDIR="$DEST" meson install -C .oos-build --no-rebuild
    local output
    for output in lib/libpixman-1.a lib/pkgconfig/pixman-1.pc \
        include/pixman-1/pixman.h include/pixman-1/pixman-version.h; do
        [ -s "$DEST/usr/$output" ] || die "pixman: missing installed $output"
    done
    put COPYING /usr/share/licenses/pixman/COPYING
}
