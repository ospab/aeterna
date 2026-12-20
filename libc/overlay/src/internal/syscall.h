/* SPDX-License-Identifier: MIT (derived from musl src/internal/syscall.h)
 *
 * ospab.os: replaces the musl header that routed Linux system call numbers. Here there are no
 * __syscall, syscall_cp or SYS_xxx names: a musl source file that still uses one does not
 * compile, which keeps the Linux layer out of the library. Every file that needs the kernel
 * includes <oos/sys.h> and calls oos_syscallN() with an ospab.os call number. */
#ifndef _INTERNAL_SYSCALL_H
#define _INTERNAL_SYSCALL_H

#include <features.h>
#include <errno.h>
#include <unistd.h>
#include <oos/sys.h>

typedef long syscall_arg_t;

hidden long __syscall_ret(unsigned long);
hidden void __procfdname(char *, unsigned);

/* musl code that opens a file by name: the library's open(). */
#define sys_open open

#endif
