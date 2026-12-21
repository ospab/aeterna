/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 ospab
 *
 * Internal interfaces between the ospab.os files in src/oos/. */
#ifndef _OOS_PRIV_H
#define _OOS_PRIV_H

#include <stddef.h>
#include <oos/sys.h>

#define OOS_PATH_MAX 256       /* longest path the kernel takes */
#define OOS_DIRFD_BASE 1000    /* directory descriptors are numbers from here, kept by the library */
#define OOS_MAX_DIRS 8

/* Join `in` with the working directory, remove "." and "..". 0, or -errno. */
long __oos_resolve(const char *in, char *out);
/* 0 not found, 1 file, 2 directory; the size of a file in *size. `abs` is a resolved path. */
long __oos_resolve_from(const char *in, const char *base, char *out);
int __oos_kstat(const char *abs, unsigned long long *size);
int __oos_is_dirfd(long fd);
/* What a descriptor is (OOS_KIND_* of <oos/sys.h>); -1 if it is not open. */
long __oos_fdkind(int fd);
/* Entries of a directory descriptor in the layout of struct dirent; bytes, 0 at the end, -errno. */
long __oos_getdents(int fd, void *buf, size_t cap);
int __oos_dir_rewind(int fd);

#endif
