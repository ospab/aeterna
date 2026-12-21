VERSION=4.4.1
REV=0
DESCRIPTION="GNU Make (serial recipes)"
LICENSE=GPL-3.0-or-later
HOMEPAGE=https://www.gnu.org/software/make/
URL=https://ftp.gnu.org/gnu/make/make-4.4.1.tar.gz
SHA256=dd16fb1d67bfab79a72f5e8390735c49e3e8e70b4945a15ab1f81ddb78658fb3
TRY="make -C /tmp/dev-cycle -j1 CC=tcc CPPFLAGS='-I . -DREQUIRE_AETERNA' test"

# A child cannot exceed the parent's authority. The compiler's own package
# requests this same SDK directory; do not broaden access to other files.
RIGHTS=("read /usr/include")

build() {
    # Cross-configure cannot execute its posix_spawn test. Only use the cache
    # result after running spawn-probe.c on a guest with the matching kernel.
    [ "${OOS_MAKE_SPAWN_PROVED:-}" = yes ] ||
        die "make: run ports/make/spawn-probe.c in the target guest first"
    make_cv_synchronous_posix_spawn=yes \
        oos_configure --enable-posix-spawn --without-guile --disable-nls \
        --disable-load --disable-job-server
    grep -Eq '^#define[[:space:]]+USE_POSIX_SPAWN[[:space:]]+1$' src/config.h ||
        die "make: configure did not select posix_spawn"
    oos_make
    put -x make /usr/bin/make
    put COPYING /usr/share/licenses/make
}
