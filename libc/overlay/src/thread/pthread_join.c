/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 ospab
 */
#define _GNU_SOURCE
#include <stdint.h>
#include "pthread_impl.h"

int __pthread_join(pthread_t td, void **result)
{
	if (td == __pthread_self()) return EDEADLK;

	void *value;
	long r = oos_syscall2(OOS_SYS_THREAD_JOIN, td->tid,
		(long)(uintptr_t)&value);
	if (r < 0) {
		int saved_errno = errno;
		oos_ret(r, EINVAL);
		int error = errno;
		errno = saved_errno;
		return error;
	}
	if (result) *result = value;
	if (td->map_base) __munmap(td->map_base, td->map_size);
	return 0;
}
weak_alias(__pthread_join, pthread_join);

int pthread_timedjoin_np(pthread_t td, void **result, const struct timespec *deadline)
{
	if (deadline) return ENOTSUP;
	return __pthread_join(td, result);
}

int pthread_tryjoin_np(pthread_t td, void **result)
{
	return ENOTSUP;
}
