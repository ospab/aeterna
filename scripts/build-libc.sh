#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Build the C library (musl) for ospab.os into sysroot/ (include/, lib/).
#
#   scripts/build-libc.sh            run in WSL/Linux; needs clang, ar, make, tar, curl (or curl.exe)
#
# Upstream: musl 1.2.5 (MIT), tarball sha256 pinned below. It is fetched into third_party/ and
# unpacked fresh into third_party/musl-src on every run. Then:
#   1. every file listed in libc/removed.txt is deleted (the musl files that issue Linux system
#      calls: file, process, memory, thread, signal and Linux-only code);
#   2. libc/overlay/ is copied over the tree: <oos/sys.h> (the raw ospab.os system calls, the only
#      place with the SYSCALL instruction), src/internal/syscall.h (no __syscall, no SYS_xxx),
#      src/oos/*.c (the native replacements and the ENOSYS stubs) and in-place edited copies of
#      a few musl files (stdio, env, malloc, dirent, conf, time/__map_file.c);
#   3. musl is built, and scripts/check-libc.sh verifies that nothing of the Linux layer is left.
# There is no Linux system call translation: the library calls the ospab.os kernel directly
# (docs/en/dev/c-programs.md).
# Output (ignored by git): sysroot/include, sysroot/lib/{libc.a,crt1.o,crti.o,crtn.o,oos.ld}.
# Env: CC (default clang), OOS_JOBS, MUSL_TARBALL (local archive), MUSL_URL (mirror).
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VER=1.2.5
SHA256=a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4
URL="${MUSL_URL:-https://musl.libc.org/releases/musl-$VER.tar.gz}"
TP="$ROOT/third_party"
TARBALL="${MUSL_TARBALL:-$TP/musl-$VER.tar.gz}"
SRC="${OOS_WORK:-$TP/musl-src}"   # OOS_WORK=/tmp/musl-src builds much faster inside WSL
SYSROOT="$ROOT/sysroot"
CC="${CC:-clang}"
JOBS="${OOS_JOBS:-$(nproc 2>/dev/null || echo 4)}"

mkdir -p "$TP"
if [ ! -f "$TARBALL" ]; then
    echo "[libc] fetching $URL"
    curl -fsSL -m 120 -o "$TARBALL" "$URL" 2>/dev/null \
        || curl.exe -fsSL -m 120 -o "$(wslpath -w "$TARBALL" 2>/dev/null || echo "$TARBALL")" "$URL" \
        || { echo "download failed; put musl-$VER.tar.gz into third_party/" >&2; exit 1; }
fi
echo "$SHA256  $TARBALL" | sha256sum -c - >/dev/null || { echo "bad sha256 of $TARBALL" >&2; exit 1; }

echo "[libc] unpacking musl $VER"
rm -rf "$SRC"
mkdir -p "$SRC"
tar xzf "$TARBALL" -C "$SRC" --strip-components=1

echo "[libc] removing the files of libc/removed.txt"
nrem=0
while read -r f; do
    case "$f" in ''|'#'*) continue ;; esac
    [ -e "$SRC/$f" ] || { echo "libc/removed.txt: $f not in the musl tree" >&2; exit 1; }
    rm -f "$SRC/$f"
    nrem=$((nrem + 1))
done < "$ROOT/libc/removed.txt"
echo "[libc] removed $nrem musl files"

echo "[libc] applying libc/overlay"
cp -r "$ROOT/libc/overlay/." "$SRC/"

echo "[libc] configure + make ($CC)"
cd "$SRC"
./configure --target=x86_64 --prefix="$SYSROOT" --disable-shared --disable-wrapper \
    CC="$CC" AR="${AR:-ar}" RANLIB="${RANLIB:-ranlib}" CFLAGS="-O2 -fno-pic -fno-pie -fno-stack-protector -fno-asynchronous-unwind-tables -fno-unwind-tables" \
    >/dev/null
make -j"$JOBS" >/dev/null
echo "[libc] checking the result"
bash "$ROOT/scripts/check-libc.sh" "$SRC" "$ROOT/libc/overlay"
rm -rf "$SYSROOT"
make install >/dev/null
cp "$ROOT/libc/oos.ld" "$SYSROOT/lib/oos.ld"
printf 'musl %s (sha256 %s)\n' "$VER" "$SHA256" > "$SYSROOT/VERSION"
echo "[libc] done: $SYSROOT"
ls -l "$SYSROOT/lib"
