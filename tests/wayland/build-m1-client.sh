#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Build only the private client wire oracle, never an installed library or service.
set -euo pipefail
if [ "$#" -ne 4 ]; then
    echo "usage: $0 WAYLAND_1_24_TARBALL HOST_SCANNER NATIVE_LIBFFI_PREFIX OUTPUT" >&2
    exit 2
fi
root="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"
archive="$(realpath -e -- "$1")"
scanner="$(realpath -e -- "$2")"
ffi="$(realpath -e -- "$3")"
output="$(realpath -m -- "$4")"
[ ! -e "$output" ] || { echo "refusing to overwrite $output" >&2; exit 1; }
[ -f "$ffi/include/ffi.h" ] && [ -f "$ffi/lib/libffi.a" ] || {
    echo "native libffi prefix is incomplete" >&2; exit 1;
}
echo "82892487a01ad67b334eca83b54317a7c86a03a89cfadacfef5211f11a5d0536  $archive" | sha256sum -c
[ "$("$scanner" --version 2>&1)" = 'wayland-scanner 1.24.0' ] || {
    echo 'a host scanner built from Wayland 1.24.0 is required' >&2; exit 1;
}
work="$(mktemp -d)"
trap 'rm -rf -- "$work"' EXIT
mkdir "$work/src" "$work/gen"
tar -xf "$archive" -C "$work/src" --strip-components=1
src="$work/src/src"
gen="$work/gen"
xml="$work/src/protocol/wayland.xml"
# On AETERNA the MSG_CMSG_CLOEXEC flag is accepted on recvmsg. The oracle
# never exchanges ancillary data. No epoll or credentials shim is supplied.
printf '%s\n' '#define HAVE_BROKEN_MSG_CMSG_CLOEXEC 0' > "$work/src/config.h"
sed -e 's/@WAYLAND_VERSION_MAJOR@/1/' -e 's/@WAYLAND_VERSION_MINOR@/24/' \
    -e 's/@WAYLAND_VERSION_MICRO@/0/' -e 's/@WAYLAND_VERSION@/1.24.0/' \
    "$src/wayland-version.h.in" > "$gen/wayland-version.h"
"$scanner" -c client-header "$xml" "$gen/wayland-client-protocol-core.h"
"$scanner" client-header "$xml" "$gen/wayland-client-protocol.h"
"$scanner" public-code "$xml" "$gen/wayland-protocol.c"
cc="$root/scripts/oos-cc"
flags=(-O2 -ffunction-sections -fdata-sections -I "$src" -I "$gen" -I "$ffi/include")
for unit in wayland-client connection wayland-util wayland-os; do
    bash "$cc" "${flags[@]}" -c "$src/$unit.c" -o "$work/$unit.o"
done
bash "$cc" "${flags[@]}" -c "$gen/wayland-protocol.c" -o "$work/protocol.o"
# oos-cc uses --gc-sections: upstream OS routines only used by the server
# (including epoll and peer credentials) are not linked into this probe.
bash "$cc" -std=c17 -O2 -Wall -Wextra -Werror -I "$src" -I "$gen" \
    "$root/tests/wayland/m1-client-roundtrip.c" "$work/"*.o "$ffi/lib/libffi.a" \
    -o "$output"
