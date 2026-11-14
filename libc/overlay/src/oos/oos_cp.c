/* SPDX-License-Identifier: MIT
 * Replaces src/thread/x86_64/syscall_cp.s and __set_thread_area.s: no raw SYSCALL instruction,
 * no cancellation (programs have one thread and no signals). */
#include "pthread_impl.h"
#include "syscall.h"

long __oos_syscall(long, long, long, long, long, long, long);

long __syscall_cp_asm(volatile void *cancel, syscall_arg_t nr,
	syscall_arg_t u, syscall_arg_t v, syscall_arg_t w,
	syscall_arg_t x, syscall_arg_t y, syscall_arg_t z)
{
	return __oos_syscall(nr, u, v, w, x, y, z);
}

/* Referenced by the (unused) cancellation signal handler. */
void __cp_begin(void) {}
void __cp_end(void) {}
void __cp_cancel(void) {}

int __set_thread_area(void *p)
{
	return __oos_syscall(SYS_arch_prctl, 0x1002 /* ARCH_SET_FS */, (long)p, 0, 0, 0, 0) < 0 ? -1 : 0;
}
