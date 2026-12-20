# Lua: built unchanged. LUA_USE_POSIX gives io.popen. LUA_USE_DLOPEN is not set: no plugins.

VERSION=5.4.7
REV=1
DESCRIPTION="Lua interpreter"
LICENSE=MIT
HOMEPAGE=https://www.lua.org/
URL=https://www.lua.org/ftp/lua-5.4.7.tar.gz
SHA256=9fbf5e28ef86c69858f6d3d34eccc32e911c1a28b4120ff3e84aaa70cfbf1e30
TRY='lua /usr/share/lua/demo.lua'

build() {
    local f
    cd src
    rm luac.c
    for f in *.c; do "$CC" $CFLAGS -DLUA_USE_POSIX -c "$f"; done
    "$CC" $CFLAGS ./*.o -o lua -lm
    put -x lua /usr/bin/lua
    put "$PORT/demo.lua" /usr/share/lua/demo.lua
    # Lua has no license file: the text is the last comment of lua.h.
    sed -n '/^\* Copyright (C)/,/^\*\*\*/p' lua.h > LICENSE
    put LICENSE /usr/share/licenses/lua
}
