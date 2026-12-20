/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 ospab
 */
#define _GNU_SOURCE
#include "pthread_impl.h"
#include <threads.h>

int pthread_detach(pthread_t td)
{
	return ENOTSUP;
}

int thrd_detach(thrd_t td)
{
	return thrd_error;
}
