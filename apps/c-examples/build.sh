#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Build the C examples with scripts/oos-cc into apps/c-examples/out/, then pack the package
# c-examples into apps/dist/. Run in WSL after scripts/build-libc.sh.
set -e
HERE="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$HERE/../.." && pwd)"
CC="$ROOT/scripts/oos-cc"
mkdir -p "$HERE/out"
for pair in hello:c-hello cat:c-cat malloc_stress:c-malloc printf_float:c-printf qsort_demo:c-qsort strtime:c-strtime lsdir:c-ls pipe_spawn:c-pipe net:c-net file:c-file; do
    src="${pair%%:*}"; out="${pair##*:}"
    echo "[c-examples] $src.c -> out/$out"
    bash "$CC" -O2 -Wall "$HERE/$src.c" -o "$HERE/out/$out" -lm
done
EXE=tmt; case "$(uname -s)" in MINGW*|MSYS*|CYGWIN*) EXE=tmt.exe;; esac
TMT="$ROOT/tools/tmt/bin/$EXE"
if [ -x "$TMT" ] && [ -z "$NO_PACK" ]; then
    mkdir -p "$ROOT/apps/dist"
    "$TMT" pack "$ROOT/apps/pkg/c-examples.toml" -o "$ROOT/apps/dist"
fi
