# SPDX-License-Identifier: AGPL-3.0-only

VERSION=3.55.0
REV=1
DESCRIPTION="SQLite command-line shell and static SDK"
LICENSE=Public-Domain
HOMEPAGE=https://www.sqlite.org/
URL=https://www.sqlite.org/2026/sqlite-autoconf-3550000.tar.gz
SHA256=1d9c4569215c99f8e8e1c4a8aa405a89105de45bb1ce010a6bfba9dfa74049e8
TRY='sqlite3 /tmp/sqlite-smoke.db ".read /usr/share/sqlite/smoke.sql"'

build() {
    # Keep the Unix VFS and its POSIX locking and sync calls. AETERNA has
    # no shared file mappings for WAL, so use rollback journals.
    local options=(
        -DSQLITE_THREADSAFE=0
        -DSQLITE_OMIT_LOAD_EXTENSION
        -DSQLITE_OMIT_WAL
        -DSQLITE_MAX_MMAP_SIZE=0
        -DSQLITE_DEFAULT_SYNCHRONOUS=3
    )
    "$CC" $CFLAGS "${options[@]}" -c sqlite3.c -o sqlite3.o
    "$AR" rcs libsqlite3.a sqlite3.o
    "$CC" $CFLAGS "${options[@]}" -c shell.c -o shell.o
    "$CC" $CFLAGS shell.o libsqlite3.a -lm -o sqlite3
    "$CC" $CFLAGS -I. "$PORT/sdk-smoke.c" libsqlite3.a -lm -o sdk-smoke
    put -x sqlite3 /usr/bin/sqlite3
    put -x sdk-smoke /usr/libexec/sqlite/sdk-smoke
    put libsqlite3.a /usr/lib/libsqlite3.a
    put sqlite3.h /usr/include/sqlite3.h
    put sqlite3ext.h /usr/include/sqlite3ext.h
    put sqlite3.1 /usr/share/man/man1/sqlite3.1
    put "$PORT/smoke.sql" /usr/share/sqlite/smoke.sql
    put "$PORT/LICENSE" /usr/share/licenses/sqlite
}
