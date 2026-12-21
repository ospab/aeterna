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
    # Embed the actual checked-in relative module byte-for-byte, with no guest
    # file lookup or network access at runtime.
    local fixture="$ROOT/apps/surf-engine/tests/fixtures/vite-entry/view.js"
    [ -s "$fixture" ] || die "surf-js: missing Vite fixture module"
    [ "$(wc -c < "$fixture")" -le 4096 ] || die "surf-js: Vite fixture module too big"
    od -An -v -tu1 "$fixture" | awk '{for (i=1;i<=NF;i++) printf "%s,", $i; print ""}' > vite-view.inc
    # shellcheck disable=SC2086
    bash "$CC" $CFLAGS -I. "$PORT/surf-js.c" quickjs.o dtoa.o libregexp.o libunicode.o cutils.o -o surf-js
    put -x surf-js /usr/bin/surf-js
    put LICENSE /usr/share/licenses/surf-js/QuickJS-LICENSE
    put "$musl_notice" /usr/share/licenses/surf-js/musl-COPYRIGHT
}
