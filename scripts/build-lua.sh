#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Build Lua 5.4.7 (MIT) for ospab.os with scripts/oos-cc into apps/lua/out/lua and pack the
# package "lua" (apps/pkg/lua.toml) into apps/dist/. Run in WSL after scripts/build-libc.sh.
# The tarball (sha256 pinned) is fetched into third_party/ (ignored by git); no patches.
# Env: OOS_WORK (default /tmp/lua-src), NO_PACK=1 to skip packing.
set -e
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
VER=5.4.7
SHA256=9fbf5e28ef86c69858f6d3d34eccc32e911c1a28b4120ff3e84aaa70cfbf1e30
TP="$ROOT/third_party"
TARBALL="$TP/lua-$VER.tar.gz"
WORK="${OOS_WORK:-/tmp/lua-src}"
OUT="$ROOT/apps/lua/out"
mkdir -p "$TP" "$OUT"
if [ ! -f "$TARBALL" ]; then
    curl -fsSL -m 120 -o "$TARBALL" "https://www.lua.org/ftp/lua-$VER.tar.gz" \
        || curl.exe -fsSL -m 120 -o "$(wslpath -w "$TARBALL" 2>/dev/null || echo "$TARBALL")" "https://www.lua.org/ftp/lua-$VER.tar.gz" \
        || { echo "download failed; put lua-$VER.tar.gz into third_party/" >&2; exit 1; }
fi
echo "$SHA256  $TARBALL" | sha256sum -c - >/dev/null || { echo "bad sha256 of $TARBALL" >&2; exit 1; }
rm -rf "$WORK"; mkdir -p "$WORK"
tar xzf "$TARBALL" -C "$WORK" --strip-components=1
cd "$WORK/src"
objs=()
for f in *.c; do
    [ "$f" = luac.c ] && continue
    "$ROOT/scripts/oos-cc" -O2 -c -DLUA_USE_C89 "$f" -o "${f%.c}.o"
    objs+=("${f%.c}.o")
done
"$ROOT/scripts/oos-cc" -O2 "${objs[@]}" -o "$OUT/lua" -lm
echo "[lua] built $OUT/lua"
TMT="$ROOT/tools/tmt/bin/tmt.exe"; [ -x "$TMT" ] || TMT="$ROOT/tools/tmt/bin/tmt"
if [ -x "$TMT" ] && [ -z "$NO_PACK" ]; then
    mkdir -p "$ROOT/apps/dist"
    "$TMT" pack "$ROOT/apps/pkg/lua.toml" -o "$ROOT/apps/dist"
fi
