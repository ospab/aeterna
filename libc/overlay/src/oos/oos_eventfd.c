/* SPDX-License-Identifier: AGPL-3.0-only */
#define _GNU_SOURCE
#include <errno.h>
#include <sys/eventfd.h>
#include <unistd.h>
#include <oos/sys.h>

int eventfd(unsigned int initial, int flags)
{
	if (flags & ~(EFD_CLOEXEC | EFD_NONBLOCK | EFD_SEMAPHORE)) {
		errno = EINVAL;
		return -1;
	}
	long native = (flags & EFD_CLOEXEC ? 1 : 0) |
		(flags & EFD_NONBLOCK ? 2 : 0) | (flags & EFD_SEMAPHORE ? 4 : 0);
	return (int)oos_ret(oos_syscall2(OOS_SYS_EVENT_COUNTER, initial, native), EIO);
}

int eventfd_read(int fd, eventfd_t *value)
{
	return read(fd, value, sizeof *value) == (ssize_t)sizeof *value ? 0 : -1;
}

int eventfd_write(int fd, eventfd_t value)
{
	return write(fd, &value, sizeof value) == (ssize_t)sizeof value ? 0 : -1;
}
