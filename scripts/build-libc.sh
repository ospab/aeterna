#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Build the C library (musl) for ospab.os into sysroot/ (include/, lib/).
#
#   scripts/build-libc.sh            run in WSL/Linux; needs clang, ar, make, tar, curl (or curl.exe)
#
# Upstream: musl 1.2.5 (MIT), tarball sha256 pinned below. It is fetched into third_party/ and
# unpacked fresh into third_party/musl-src on every run, then libc/overlay/ is copied over it:
#   arch/x86_64/syscall_arch.h   Linux system call numbers go to __oos_syscall, not to SYSCALL
#   src/oos/oos_syscall.c        the operating system layer (docs/en/dev/c-programs.md)
#   src/oos/oos_cp.c             replaces syscall_cp.s and __set_thread_area.s
# Output (ignored by git): sysroot/include, sysroot/lib/{libc.a,crt1.o,crti.o,crtn.o,oos.ld}.
# Env: CC (default clang), OOS_JOBS, MUSL_TARBALL (path to a local musl-1.2.5.tar.gz).
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VER=1.2.5
SHA256=a9a118bbe84d8764da0ea0d28b3ab3fae8477fc7e4085d90102b8596fc7c75e4
URL="https://musl.libc.org/releases/musl-$VER.tar.gz"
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

echo "[libc] applying libc/overlay"
cp -r "$ROOT/libc/overlay/." "$SRC/"
rm -f "$SRC/src/thread/x86_64/syscall_cp.s" "$SRC/src/thread/x86_64/__set_thread_area.s"

echo "[libc] configure + make ($CC)"
cd "$SRC"
./configure --target=x86_64 --prefix="$SYSROOT" --disable-shared --disable-wrapper \
    CC="$CC" AR="${AR:-ar}" RANLIB="${RANLIB:-ranlib}" CFLAGS="-O2 -fno-pic -fno-pie -fno-stack-protector -fno-asynchronous-unwind-tables -fno-unwind-tables" \
    >/dev/null
make -j"$JOBS" >/dev/null
rm -rf "$SYSROOT"
make install >/dev/null
cp "$ROOT/libc/oos.ld" "$SYSROOT/lib/oos.ld"
printf 'musl %s (sha256 %s)\n' "$VER" "$SHA256" > "$SYSROOT/VERSION"
echo "[libc] done: $SYSROOT"
ls -l "$SYSROOT/lib"
