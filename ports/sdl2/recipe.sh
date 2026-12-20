# SPDX-License-Identifier: AGPL-3.0-only
VERSION=2.32.10
REV=0
DESCRIPTION="SDL2 static library with AETERNA video, input and audio"
LICENSE=Zlib
HOMEPAGE=https://libsdl.org/
URL=https://github.com/libsdl-org/SDL/releases/download/release-2.32.10/SDL2-2.32.10.tar.gz
SHA256=5f5993c530f084535c65a6879e9b26ad441169b3e25d789d83287040a9ca5165
GUI=both
TRY='/usr/bin/sdl2-smoke'

build() {
    local headers
    install -D "$PORT/SDL_aeterna.h" src/SDL_aeterna.h
    install -D "$PORT/SDL_aeternavideo.c" src/video/aeterna/SDL_aeternavideo.c
    install -D "$PORT/SDL_aeternaaudio.c" src/audio/aeterna/SDL_aeternaaudio.c
    CC="bash $CC"
    oos_configure --build="$(gcc -dumpmachine)" --disable-shared --enable-static \
        --disable-hidapi --disable-loadso --disable-pthread-sem
    grep -q '^#define SDL_THREAD_PTHREAD 1' include/SDL_config.h \
        || die "sdl2: POSIX thread support is required"
    oos_make
    make DESTDIR="$DEST" install
    rm -f "$DEST/usr/lib/libSDL2.la" "$DEST/usr/lib/libSDL2main.la" \
        "$DEST/usr/lib/libSDL2_test.la"
    headers="$DEST/usr/include/SDL2"
    $CC $CFLAGS -I"$headers" "$PORT/smoke.c" "$DEST/usr/lib/libSDL2.a" -lm -o sdl2-smoke
    put -x sdl2-smoke /usr/bin/sdl2-smoke
    put LICENSE.txt /usr/share/licenses/sdl2/LICENSE.txt
}
