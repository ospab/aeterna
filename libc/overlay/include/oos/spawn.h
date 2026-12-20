/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 ospab
 */
#ifndef _OOS_SPAWN_H
#define _OOS_SPAWN_H

#include <spawn.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Close every child descriptor at or above fromfd at this point in the plan.
 * The parent's descriptors are unchanged. Returns an error number or zero. */
int posix_spawn_file_actions_addclosefrom_np(posix_spawn_file_actions_t *fa, int fromfd);

#ifdef __cplusplus
}
#endif

#endif
