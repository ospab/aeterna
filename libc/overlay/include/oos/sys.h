/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 ospab
 *
 * Raw ospab.os system calls. This is the only place in the C library where the SYSCALL
 * instruction is issued. The convention is the kernel's own (docs/en/syscall-abi.md):
 * number in RAX, arguments in RDI, RSI, RDX, R10, R8, result in RAX, negative = kernel error.
 * Numbers are the ones of core/syscall/mod.rs. No Linux numbers exist anywhere in this library.
 *
 * Normal programs use the POSIX functions; this header is for code that talks to the kernel
 * directly (or for adding a wrapper to the library, docs/en/dev/c-programs.md).
 */
#ifndef _OOS_SYS_H
#define _OOS_SYS_H

#include <errno.h>

#ifdef __cplusplus
extern "C" {
#endif

/* ---- call numbers ---- */
#define OOS_SYS_EXIT          0
#define OOS_SYS_WRITE         1
#define OOS_SYS_READ          2
#define OOS_SYS_OPEN          3
#define OOS_SYS_CLOSE         4
#define OOS_SYS_SEEK          5
#define OOS_SYS_MKDIR         6
#define OOS_SYS_REMOVE        7
#define OOS_SYS_RENAME        8
#define OOS_SYS_STAT          9
#define OOS_SYS_YIELD         20
#define OOS_SYS_SLEEP_MS      21
#define OOS_SYS_GETPID        22
#define OOS_SYS_WAITPID       32
#define OOS_SYS_MMAP          40
#define OOS_SYS_MUNMAP        41
#define OOS_SYS_MEM_FD_MAP_POSIX 249
#define OOS_SYS_UPTIME        51
#define OOS_SYS_CLOCK_NS      270
#define OOS_SYS_FS_READDIR    297
#define OOS_SYS_PROC_SIGNAL   300
#define OOS_SYS_SOCK_OPEN     340
#define OOS_SYS_CLOCK_UNIX    352
#define OOS_SYS_GETRANDOM     353
#define OOS_SYS_NET_RESOLVE   354
#define OOS_SYS_PIPE          400
#define OOS_SYS_DUP           401
#define OOS_SYS_DUP3          402
#define OOS_SYS_FCNTL         403
#define OOS_SYS_SPAWN         404
#define OOS_SYS_WAIT          405
#define OOS_SYS_GETPPID       406
#define OOS_SYS_WORKING_DIR   423
#define OOS_SYS_EVENT_COUNTER  424
#define OOS_SYS_TTY_CTL       408
#define OOS_SYS_ACCOUNT       411
#define OOS_SYS_SOCKET        412
#define OOS_SYS_SOCK_CTL      413
#define OOS_SYS_SOCK_WRITE    414
#define OOS_SYS_SOCK_READ     415
#define OOS_SYS_POLL          416
#define OOS_SYS_TRUNCATE      417
#define OOS_SYS_FILE_INFO     418
#define OOS_SYS_SET_TIMES     419
#define OOS_SYS_SOCKETPAIR    420
#define OOS_SYS_FILE_SYNC     421
#define OOS_SYS_PTY_CREATE    422
#define OOS_SYS_SET_FS_BASE   380
#define OOS_SYS_CLOCK_REAL_NS 381
#define OOS_SYS_FUTEX_WAIT    382
#define OOS_SYS_FUTEX_WAKE    383
#define OOS_SYS_THREAD_CREATE 384
#define OOS_SYS_THREAD_EXIT   385
#define OOS_SYS_THREAD_JOIN   386

/* ---- kernel error codes (negated in the result) ---- */
#define OOS_E_INVALID_SYSCALL  1
#define OOS_E_PERMISSION       2
#define OOS_E_INVALID_ARGUMENT 3
#define OOS_E_NOT_FOUND        4
#define OOS_E_BUSY             5
#define OOS_E_NO_MEMORY        6
#define OOS_E_NOT_SUPPORTED    7
#define OOS_E_IO               8
#define OOS_E_NO_PROCESS       9
#define OOS_E_BAD_ADDRESS      10
#define OOS_E_BAD_HANDLE       11
#define OOS_E_WRONG_TYPE       12
#define OOS_E_PEER_CLOSED      13
#define OOS_E_TABLE_FULL       14
#define OOS_E_TIMEOUT          15
#define OOS_E_WOULD_BLOCK      16
#define OOS_E_NO_CHILD         17

/* fcntl command of the kernel (not in POSIX): what a descriptor is.
 * 1 console, 2 file, 3 pipe read end, 4 pipe write end, 5 terminal, 6 socket, 7 one end of a
 * socketpair; negative = not open. */
#define OOS_F_KIND             1024
#define OOS_KIND_CONSOLE       1
#define OOS_KIND_FILE          2
#define OOS_KIND_PIPE_R        3
#define OOS_KIND_PIPE_W        4
#define OOS_KIND_TTY           5
#define OOS_KIND_SOCKET        6
#define OOS_KIND_PAIR          7
#define OOS_KIND_NULL          8
#define OOS_KIND_MEMORY_DATA 9
#define OOS_KIND_EVENT_COUNTER 10

/* descriptors of one process */
#define OOS_MAX_FDS            64

/* open() flag of the kernel call: close-on-exec on the new descriptor */
#define OOS_OPEN_CLOEXEC       8

/* ---- the instruction ---- */
static inline long oos_syscall0(long n)
{
	long r;
	__asm__ __volatile__("syscall" : "=a"(r) : "a"(n) : "rcx", "r11", "memory");
	return r;
}

static inline long oos_syscall1(long n, long a1)
{
	long r;
	__asm__ __volatile__("syscall" : "=a"(r) : "a"(n), "D"(a1) : "rcx", "r11", "memory");
	return r;
}

static inline long oos_syscall2(long n, long a1, long a2)
{
	long r;
	__asm__ __volatile__("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2)
	                     : "rcx", "r11", "memory");
	return r;
}

static inline long oos_syscall3(long n, long a1, long a2, long a3)
{
	long r;
	__asm__ __volatile__("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3)
	                     : "rcx", "r11", "memory");
	return r;
}

static inline long oos_syscall4(long n, long a1, long a2, long a3, long a4)
{
	long r;
	register long r10 __asm__("r10") = a4;
	__asm__ __volatile__("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10)
	                     : "rcx", "r11", "memory");
	return r;
}

static inline long oos_syscall5(long n, long a1, long a2, long a3, long a4, long a5)
{
	long r;
	register long r10 __asm__("r10") = a4;
	register long r8 __asm__("r8") = a5;
	__asm__ __volatile__("syscall" : "=a"(r) : "a"(n), "D"(a1), "S"(a2), "d"(a3), "r"(r10), "r"(r8)
	                     : "rcx", "r11", "memory");
	return r;
}

/* Kernel result (negative = error) to the POSIX convention: -1 with errno set. `fallback` is the
 * errno for codes that have no better match. */
static inline long oos_ret(long r, int fallback)
{
	if (r >= 0) return r;
	switch (-r) {
	case OOS_E_INVALID_SYSCALL: errno = ENOSYS; break;
	case OOS_E_PERMISSION: errno = EACCES; break;
	case OOS_E_INVALID_ARGUMENT: errno = EINVAL; break;
	case OOS_E_NOT_FOUND: errno = ENOENT; break;
	case OOS_E_BUSY: errno = EBUSY; break;
	case OOS_E_NO_MEMORY: errno = ENOMEM; break;
	case OOS_E_NOT_SUPPORTED: errno = ENOTSUP; break;
	case OOS_E_IO: errno = EIO; break;
	case OOS_E_NO_PROCESS: errno = ESRCH; break;
	case OOS_E_BAD_ADDRESS: errno = EFAULT; break;
	case OOS_E_BAD_HANDLE: errno = EBADF; break;
	case OOS_E_PEER_CLOSED: errno = EPIPE; break;
	case OOS_E_TABLE_FULL: errno = EMFILE; break;
	case OOS_E_TIMEOUT: errno = ETIMEDOUT; break;
	case OOS_E_WOULD_BLOCK: errno = EAGAIN; break;
	case OOS_E_NO_CHILD: errno = ECHILD; break;
	default: errno = fallback; break;
	}
	return -1;
}

#ifdef __cplusplus
}
#endif

#endif
