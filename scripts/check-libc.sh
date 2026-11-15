#!/usr/bin/env bash
# SPDX-License-Identifier: AGPL-3.0-only
# Check a built musl tree (called by scripts/build-libc.sh) for leftovers of the Linux layer:
#   1. no object refers to the old shim (__oos_syscall, __syscall_cp, __syscall_ret is fine);
#   2. no object contains a SYSCALL instruction unless its source file is in libc/overlay
#      (the only code allowed to talk to the kernel; they use <oos/sys.h>);
#   3. libc.a has no undefined symbol that no member defines (a removed musl file that something
#      still needs would otherwise show up as a link error in a program).
#
#   scripts/check-libc.sh <musl-tree> <overlay-dir>
set -e
TREE="$1"
OVERLAY="$2"
[ -d "$TREE/obj" ] && [ -d "$OVERLAY" ] || { echo "usage: check-libc.sh <musl-tree> <overlay-dir>" >&2; exit 2; }
NM="${NM:-nm}"
OBJDUMP="${OBJDUMP:-objdump}"
fail=0

cd "$TREE"
objs=$(find obj/src obj/crt -name '*.o' | sort)

# 1. old shim
for o in $objs; do
    if "$NM" "$o" 2>/dev/null | grep -qE ' [UT] (__oos_syscall|__syscall_cp_asm|__syscall_cp_c|__syscall_cp)$'; then
        echo "check-libc: $o refers to the Linux system call shim" >&2
        fail=1
    fi
done

# 2. SYSCALL instructions only in overlay sources
nsys=0
for o in $objs; do
    if "$OBJDUMP" -d "$o" 2>/dev/null | grep -qE '[[:space:]]syscall[[:space:]]*$'; then
        src="${o#obj/}"
        src="${src%.o}"
        if [ -e "$OVERLAY/$src.c" ] || [ -e "$OVERLAY/$src.s" ] || [ -e "$OVERLAY/$src.S" ]; then
            nsys=$((nsys + 1))
        else
            echo "check-libc: $o issues SYSCALL but $src is not an overlay file" >&2
            fail=1
        fi
    fi
done

# 3. unresolved symbols inside libc.a
if [ -f lib/libc.a ]; then
    "$NM" -g --defined-only lib/libc.a 2>/dev/null | awk 'NF==3 {print $3}' | sort -u > /tmp/libc-defined.$$
    "$NM" -g -u lib/libc.a 2>/dev/null | awk 'NF==2 && $1=="U" {print $2}' | sort -u > /tmp/libc-undef.$$
    missing=$(comm -13 /tmp/libc-defined.$$ /tmp/libc-undef.$$ | grep -vE '^(_GLOBAL_OFFSET_TABLE_|__init_array_start|__init_array_end|__fini_array_start|__fini_array_end|__preinit_array_start|__preinit_array_end|_DYNAMIC|__ehdr_start|__bss_start|_end|_edata|_etext|__dso_handle|_init|_fini|__tls_get_addr|__mul[dsx]c3)$' || true)
    rm -f /tmp/libc-defined.$$ /tmp/libc-undef.$$
    if [ -n "$missing" ]; then
        echo "check-libc: undefined symbols in libc.a:" >&2
        echo "$missing" | sed 's/^/    /' >&2
        fail=1
    fi
fi

if [ "$fail" != 0 ]; then
    echo "check-libc: FAILED" >&2
    exit 1
fi
echo "check-libc: ok ($nsys overlay objects use SYSCALL, no Linux shim, no unresolved symbols)"
