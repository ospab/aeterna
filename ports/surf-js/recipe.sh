# SPDX-License-Identifier: AGPL-3.0-only
VERSION=2026.06.04
DESCRIPTION="Isolated single-script JavaScript worker for Surf"
LICENSE=MIT
HOMEPAGE=https://bellard.org/quickjs/
URL=https://bellard.org/quickjs/quickjs-2026-06-04.tar.xz
SHA256=b376e839b322978313d929fd20663b11ba58b75df5a46c126dd19ea2fa70ad2a

build() {
    local musl_notice="${OOS_MUSL_COPYRIGHT:-$ROOT/third_party/musl-src/COPYRIGHT}"
    [ -r "$musl_notice" ] || die "surf-js: set OOS_MUSL_COPYRIGHT to the native musl copyright file"
    local unit
    for unit in quickjs dtoa libregexp libunicode cutils; do
        # shellcheck disable=SC2086
        bash "$CC" $CFLAGS -D_GNU_SOURCE -DCONFIG_VERSION='"2026-06-04"' \
            -c "$unit.c" -o "$unit.o"
    done
    # Deliberately omit qjs, quickjs-libc, file/module loaders, and all host bindings.
    # shellcheck disable=SC2086
    bash "$CC" $CFLAGS -I. "$PORT/surf-js.c" quickjs.o dtoa.o libregexp.o libunicode.o cutils.o -o surf-js
    put -x surf-js /usr/bin/surf-js
    put LICENSE /usr/share/licenses/surf-js/QuickJS-LICENSE
    put "$musl_notice" /usr/share/licenses/surf-js/musl-COPYRIGHT
}
