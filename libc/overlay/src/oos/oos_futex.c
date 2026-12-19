/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 ospab
 */
#define _GNU_SOURCE
#include <stdint.h>
#include "pthread_impl.h"

/* The kernel keys both operations by the caller's address space and address. */
void __wake(volatile void *addr, int cnt, int priv)
{
	(void)priv;
	oos_syscall2(OOS_SYS_FUTEX_WAKE, (long)(uintptr_t)addr,
		cnt < 0 ? UINT32_MAX : (uint32_t)cnt);
}

void __futexwait(volatile void *addr, int val, int priv)
{
	(void)priv;
	/* Callers recheck the word after waking or a failed comparison. */
	oos_syscall3(OOS_SYS_FUTEX_WAIT, (long)(uintptr_t)addr,
		(uint32_t)val, -1L);
}
