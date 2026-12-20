#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
VERSION=1.51.0
REV=0
DESCRIPTION="libuv native event loop bring-up (static library)"
LICENSE=MIT
HOMEPAGE=https://libuv.org/
URL=https://dist.libuv.org/dist/v1.51.0/libuv-v1.51.0-dist.tar.gz
SHA256=2ceca1a7577633cf92794db5bf5512370f6cd45a5746d6e14f8c20aeab0a547b
TRY=libuv-smoke

build() {
    local source object header
    local -a objects=()
    local -a flags=(-O2 -D_GNU_SOURCE -D__ospab__ -ffunction-sections -fdata-sections
        -Werror=implicit-function-declaration -Iinclude -Isrc)
    local -a sources=(
        src/inet.c src/strscpy.c src/strtok.c src/timer.c src/uv-common.c
        src/uv-data-getter-setters.c src/version.c
        src/unix/async.c src/unix/core.c src/unix/loop.c src/unix/loop-watcher.c
        src/unix/poll.c src/unix/posix-hrtime.c src/unix/posix-poll.c src/unix/thread.c
    )

    for source in "${sources[@]}"; do
        object="${source%.c}.o"
        bash "$CC" "${flags[@]}" -c "$source" -o "$object"
        objects+=("$object")
    done
    "$AR" rcs libuv.a "${objects[@]}"
    bash "$CC" "${flags[@]}" "$PORT/smoke.c" libuv.a -o libuv-smoke

    put libuv.a /usr/lib/libuv.a
    put include/uv.h /usr/include/uv.h
    for header in include/uv/*.h; do
        put "$header" "/usr/$header"
    done
    put -x libuv-smoke /usr/bin/libuv-smoke
    put LICENSE /usr/share/licenses/libuv/LICENSE
    put LICENSE-extra /usr/share/licenses/libuv/LICENSE-extra
}
