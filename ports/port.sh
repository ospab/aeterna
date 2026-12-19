#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Build programs written by others for ospab.os from the recipes in ports/<name>/recipe.sh.
# Run in WSL or Linux after scripts/build-libc.sh. Guide: docs/en/dev/ports.md.
#
#   ports/port.sh list                 the recipes
#   ports/port.sh plan NAME...|all     show build order without downloading or building
#   ports/port.sh build NAME...|all    download, check, patch, build, pack into ports/out/
#   ports/port.sh fetch NAME...|all    only download and check the sources
#   ports/port.sh scan NAME...         build, then name the missing functions the program calls
#   ports/port.sh new NAME             start a recipe from ports/template.sh
#   ports/port.sh clean                delete the work directory
#
# Env: OOS_WORK (default /tmp/oos-ports), OOS_JOBS, OOS_OUT (default ports/out).
set -euo pipefail
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
PORTS="$ROOT/ports"
SOURCES="$ROOT/third_party"
WORK="${OOS_WORK:-/tmp/oos-ports}"
OUT="${OOS_OUT:-$PORTS/out}"
SYSROOT="${OOS_SYSROOT:-$ROOT/sysroot}"
JOBS="${OOS_JOBS:-$(nproc 2>/dev/null || echo 4)}"

die() { echo "port: $*" >&2; exit 1; }
say() { echo "[$NAME] $*"; }

names() {
    local f
    for f in "$PORTS"/*/recipe.sh; do
        [ -f "$f" ] && basename "$(dirname "$f")"
    done
    return 0
}

# --- functions for recipes -----------------------------------------------------------------

# put [-x] SRC DEST: copy a file into the package; -x marks a program.
put() {
    local mode=644
    if [ "$1" = -x ]; then mode=755; shift; fi
    install -D -m "$mode" "$1" "$DEST$2"
}

# oos_configure ARGS...: run ./configure for a static program without threads.
oos_configure() {
    ./configure --host=x86_64-unknown-none --prefix=/usr --sysconfdir=/etc \
        CC="$CC" AR="$AR" RANLIB="$RANLIB" CFLAGS="$CFLAGS" "$@" > configure.log 2>&1 \
        || { tail -20 configure.log >&2; die "$NAME: configure failed ($PWD/configure.log)"; }
}

# oos_make ARGS...: make with the cross compiler.
oos_make() {
    make -j"$JOBS" CC="$CC" AR="$AR" RANLIB="$RANLIB" "$@" > make.log 2>&1 \
        || { tail -30 make.log >&2; die "$NAME: make failed ($PWD/make.log)"; }
}

# --- steps ---------------------------------------------------------------------------------

load() {
    [[ "$1" =~ ^[a-z0-9][a-z0-9+._-]*$ ]] || die "bad name: $1"
    PORT="$PORTS/$1"
    [ -f "$PORT/recipe.sh" ] || die "no recipe $1 (ports/port.sh list)"
    NAME="$1" VERSION='' REV=0 DESCRIPTION='' LICENSE='' HOMEPAGE='' URL='' SHA256='' TRY=''
    GUI=tui DEPENDS=() BUILD_DEPENDS=() RIGHTS=() SOURCE_KIND=tar NEEDS_LIBC=1
    CC="$ROOT/scripts/oos-cc" AR=ar RANLIB=ranlib CFLAGS='-O2 -D__ospab__'
    HOST=x86_64-unknown-none
    unset -f build
    # shellcheck disable=SC1091
    . "$PORT/recipe.sh"
    local v
    for v in VERSION DESCRIPTION LICENSE URL SHA256; do
        [ -n "${!v}" ] || die "$NAME: recipe.sh does not set $v"
    done
    [ "$(type -t build)" = function ] || die "$NAME: recipe.sh has no build()"
    case "$SOURCE_KIND" in
        tar|file) ;;
        *) die "$NAME: SOURCE_KIND must be tar or file" ;;
    esac
    case "$NEEDS_LIBC" in
        0|1) ;;
        *) die "$NAME: NEEDS_LIBC must be 0 or 1" ;;
    esac
    ARCHIVE="$SOURCES/${URL##*/}"
    SRC="$WORK/$NAME/src"
    DEST="$WORK/$NAME/dest"
    PKGVER="$VERSION"
    [ "$REV" = 0 ] || PKGVER="$VERSION-$REV"
}

# Resolve dependencies before fetching anything. Build-only edges are not put in TMT metadata.
declare -A marks=()
build_order() {
    local n="$1" dep edges
    [[ "$n" =~ ^[a-z0-9][a-z0-9+._-]*$ ]] || die "bad dependency name: $n"
    case "${marks[$n]:-}" in
        active) die "dependency cycle: ${2:+$2 -> }$n" ;;
        done) return 0 ;;
    esac
    marks[$n]=active
    edges="$(load "$n"; printf '%s\n' "${BUILD_DEPENDS[@]}" "${DEPENDS[@]}")" || exit 1
    while IFS= read -r dep; do
        [ -n "$dep" ] || continue
        build_order "$dep" "${2:+$2 -> }$n"
    done <<< "$edges"
    marks[$n]=done
    printf '%s\n' "$n"
}

fetch() {
    mkdir -p "$SOURCES"
    if [ ! -f "$ARCHIVE" ]; then
        say "downloading $URL"
        rm -f "$ARCHIVE.part"
        curl -fsSL --proto '=https' --proto-redir '=https' -m 600 -o "$ARCHIVE.part" "$URL" \
            || die "$NAME: download failed; put ${ARCHIVE##*/} into third_party/"
        mv "$ARCHIVE.part" "$ARCHIVE"
    fi
    echo "$SHA256  $ARCHIVE" | sha256sum -c - >/dev/null 2>&1 \
        || die "$NAME: $ARCHIVE has another SHA-256: $(sha256sum "$ARCHIVE" | cut -d' ' -f1)"
    say "source ${ARCHIVE##*/}: checksum ok"
}

unpack() {
    rm -rf "${WORK:?}/$NAME"
    mkdir -p "$SRC" "$DEST"
    case "$SOURCE_KIND" in
        tar) tar xf "$ARCHIVE" -C "$SRC" --strip-components=1 ;;
        file) install -m 644 "$ARCHIVE" "$SRC/${ARCHIVE##*/}" ;;
    esac
    local p
    for p in "$PORT"/patches/*.patch; do
        [ -f "$p" ] || continue
        say "patch ${p##*/}"
        patch -d "$SRC" -p1 --no-backup-if-mismatch < "$p" >/dev/null || die "$NAME: ${p##*/} does not apply"
    done
}

compile() {
    [ "$NEEDS_LIBC" = 0 ] || [ -f "$SYSROOT/lib/libc.a" ] \
        || die "no C library: run scripts/build-libc.sh first"
    say "building $PKGVER"
    # No "|| die" here either: every failed command of build() has to stop it.
    ( trap '[ $? = 0 ] || echo "port: $NAME: build failed (sources: $SRC)" >&2' EXIT
      cd "$SRC"
      build )
    [ -n "$(find "$DEST" -type f -print -quit)" ] || die "$NAME: build() put no files into the package"
    local f
    while IFS= read -r f; do
        if [ "$(head -c 4 "$f" | od -An -tx1 | tr -d ' \n')" = 7f454c46 ]; then strip --strip-debug "$f"; fi
    done < <(find "$DEST" -type f)
}

# A TOML array of strings.
toml_list() {
    local s='' a
    for a in "$@"; do s="$s${s:+, }\"$a\""; done
    echo "[$s]"
}

pack() {
    local tmt="$ROOT/tools/tmt/bin/tmt" m="$WORK/$NAME/package.toml" f
    if [ ! -f "$tmt" ] || [ "$ROOT/tools/tmt/src/main.rs" -nt "$tmt" ]; then bash "$ROOT/tools/tmt/build.sh"; fi
    {
        echo "name = \"$NAME\""
        echo "version = \"$PKGVER\""
        echo "description = \"$DESCRIPTION ($LICENSE)\""
        echo 'arch = "x86_64"'
        echo "gui = \"$GUI\""
        echo "depends = $(toml_list ${DEPENDS[@]+"${DEPENDS[@]}"})"
        echo "rights = $(toml_list ${RIGHTS[@]+"${RIGHTS[@]}"})"
        while IFS= read -r f; do
            printf '\n[[files]]\nsrc = "dest%s"\ndest = "%s"\n' "${f#"$DEST"}" "${f#"$DEST"}"
        done < <(find "$DEST" -type f | sort)
    } > "$m"
    mkdir -p "$OUT"
    rm -f "$OUT/$NAME"-[0-9]*.tmt
    "$tmt" pack "$m" -o "$OUT"
    if [ -n "$TRY" ]; then say "try it in ospab.os: $TRY"; fi
}

# The functions of the C library that only return an error: everything oos_enosys.c defines,
# and the thread and plugin calls.
missing_functions() {
    mkdir -p "$WORK"
    ( cd "$WORK" && ar x "$SYSROOT/lib/libc.a" oos_enosys.o && nm -g --defined-only oos_enosys.o && rm -f oos_enosys.o ) \
        | awk '$3 !~ /^__/ { print $3 }'
    printf '%s\n' pthread_create dlopen dlsym
}

scan() {
    local found
    if [ "$NEEDS_LIBC" = 0 ] && [ -z "$(find "$SRC" -name '*.o' -print -quit)" ]; then
        say "scan: data package, no object files"
        return
    fi
    found="$(find "$SRC" -name '*.o' -exec nm -u {} + 2>/dev/null | awk '$1 == "U" { print $2 }' | sort -u \
        | comm -12 - <(missing_functions | sort -u))"
    if [ -z "$(find "$SRC" -name '*.o' -print -quit)" ]; then
        say "scan: no .o files left in $SRC, nothing to look at"
    elif [ -z "$found" ]; then
        say "scan: the program calls no missing function"
    else
        say "scan: these functions exist but always return an error:"
        while IFS= read -r f; do echo "    $f"; done <<< "$found"
    fi
}

# --- commands ------------------------------------------------------------------------------

cmd="${1:-}"
[ $# -gt 0 ] && shift
case "$cmd" in
    build|fetch|scan|plan)
        [ $# -gt 0 ] || die "usage: ports/port.sh $cmd NAME..."
        if [ "$1" = all ]; then mapfile -t todo < <(names); set -- "${todo[@]}"; fi
        if [ "$cmd" != fetch ]; then
            ordered="$(for n in "$@"; do build_order "$n"; done)"
            if [ "$cmd" = plan ]; then printf '%s\n' "$ordered"; exit 0; fi
            mapfile -t todo <<< "$ordered"
            set -- "${todo[@]}"
        fi
        for n in "$@"; do
            # A subshell for each recipe: what one sets does not reach the next.
            # Not "( ... ) || exit": inside a tested list the shell ignores "set -e".
            ( load "$n"
              fetch
              [ "$cmd" = fetch ] && exit 0
              unpack
              compile
              if [ "$cmd" = scan ]; then scan; else pack; fi )
        done ;;
    list)
        for n in $(names); do ( load "$n"; printf '%-12s %-10s %-14s %s\n' "$NAME" "$PKGVER" "$LICENSE" "$DESCRIPTION" ); done ;;
    new)
        [ $# = 1 ] || die "usage: ports/port.sh new NAME"
        [[ "$1" =~ ^[a-z0-9][a-z0-9+._-]*$ ]] || die "bad name: $1"
        [ -e "$PORTS/$1" ] && die "ports/$1 is there already"
        mkdir -p "$PORTS/$1"
        cp "$PORTS/template.sh" "$PORTS/$1/recipe.sh"
        echo "edit ports/$1/recipe.sh, then: ports/port.sh build $1" ;;
    clean) rm -rf "${WORK:?}" ;;
    *) sed -n '3,13p' "${BASH_SOURCE[0]}" | cut -c3- ; [ "$cmd" = help ] || exit 2 ;;
esac
