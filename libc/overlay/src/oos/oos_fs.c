/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 ospab
 *
 * Files, directories and the terminal on ospab.os kernel calls (docs/en/syscall-abi.md).
 * Replaces the musl files that issued Linux system calls: unistd/{read,write,readv,writev,
 * pread,pwrite,preadv,pwritev,close,lseek,isatty,getcwd,chdir,access,faccessat,unlink,
 * unlinkat,rmdir,fsync,fdatasync,sync,...}, fcntl/{open,openat,fcntl}, stat/{fstat,fstatat,
 * mkdir,mkdirat,umask,chmod,fchmod,fchmodat,utimensat,futimesat}, stdio/{remove,rename},
 * unistd/renameat, misc/ioctl and the directory reading of dirent/readdir.
 *
 * Working directory: the kernel has none; the library keeps one string per process and joins
 * relative paths with it. Directories: opening one gives a descriptor numbered from
 * OOS_DIRFD_BASE that the library serves from kernel call 297 (fs_readdir).
 * Descriptors 0, 1 and 2 are the terminal.
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdarg.h>
#include <stdint.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <termios.h>
#include <unistd.h>
#include "libc.h"
#include "oos_priv.h"

#define DIRBUF 16384

#define K_STAT_FILE 1
#define K_STAT_DIR 2
#define K_STAT_NULL 3

/* ---- working directory and paths ---- */

/* Compatibility with kernels predating syscall 423. Those kernels cannot
 * inherit this fallback across an ELF launch. */
static char legacy_cwd[OOS_PATH_MAX] = "/";

static long read_cwd(char *buf)
{
	long r = oos_syscall3(OOS_SYS_WORKING_DIR, 0, (long)buf, OOS_PATH_MAX - 1);
	if (r == -OOS_E_INVALID_SYSCALL) {
		strcpy(buf, legacy_cwd);
		return (long)strlen(buf);
	}
	if (r < 0) return r == -OOS_E_PERMISSION ? -EACCES : -EIO;
	if (r == 0 || r >= OOS_PATH_MAX) return -EIO;
	buf[r] = '\0';
	return r;
}

long __oos_resolve_from(const char *in, const char *base, char *out)
{
	char tmp[2 * OOS_PATH_MAX];
	size_t n = 0;
	if (!in) return -EFAULT;
	if (in[0] == 0) return -ENOENT;
	if (in[0] != '/') {
		if (base) {
			n = strlen(base);
			if (n >= OOS_PATH_MAX) return -ENAMETOOLONG;
			memcpy(tmp, base, n);
		} else {
			long c = read_cwd(tmp);
			if (c < 0) return c;
			n = (size_t)c;
		}
		if (n && tmp[n - 1] != '/') tmp[n++] = '/';
	}
	size_t l = strlen(in);
	if (n + l + 1 > sizeof tmp) return -ENAMETOOLONG;
	memcpy(tmp + n, in, l + 1);

	size_t o = 0;
	out[o++] = '/';
	const char *p = tmp;
	while (*p) {
		while (*p == '/') p++;
		const char *s = p;
		while (*p && *p != '/') p++;
		size_t len = p - s;
		if (len == 0) break;
		if (len == 1 && s[0] == '.') continue;
		if (len == 2 && s[0] == '.' && s[1] == '.') {
			if (o > 1) {
				o--;
				while (o > 1 && out[o - 1] != '/') o--;
				if (o > 1) o--;
			}
			continue;
		}
		if (o > 1) out[o++] = '/';
		if (o + len >= OOS_PATH_MAX) return -ENAMETOOLONG;
		memcpy(out + o, s, len);
		o += len;
	}
	out[o] = 0;
	return 0;
}

long __oos_resolve(const char *in, char *out)
{
	return __oos_resolve_from(in, 0, out);
}

int __oos_kstat(const char *abs, unsigned long long *size)
{
	unsigned char buf[16];
	if (abs[0] == '/' && abs[1] == 0) { if (size) *size = 0; return K_STAT_DIR; }
	if (oos_syscall3(OOS_SYS_STAT, (long)abs, strlen(abs), (long)buf) != 0) return 0;
	if (size) {
		unsigned long long v = 0;
		for (int i = 7; i >= 0; i--) v = (v << 8) | buf[i];
		*size = v;
	}
	return buf[8] ? K_STAT_DIR : K_STAT_FILE;
}

/* ---- directory descriptors ---- */

struct dir_state {
	unsigned int refs;
	int loaded, step;
	long len, pos, ino;
	char path[OOS_PATH_MAX];
	char buf[DIRBUF];
};

/* A duplicate shares its open directory and enumeration state, not its FD flags.
 * Both tables are local to the single-threaded process, like the working directory. */
static struct dir_state dirs[OOS_MAX_DIRS];
static struct {
	struct dir_state *state;
	int flags;
} dirfds[OOS_MAX_DIRS];

int __oos_is_dirfd(long fd)
{
	return fd >= OOS_DIRFD_BASE && fd < OOS_DIRFD_BASE + OOS_MAX_DIRS;
}

static struct dir_state *dir_state_for(int fd)
{
	return __oos_is_dirfd(fd) ? dirfds[fd - OOS_DIRFD_BASE].state : 0;
}

static int dir_slot(int min)
{
	if (min < 0 || min >= OOS_DIRFD_BASE + OOS_MAX_DIRS) return -EINVAL;
	for (int i = min > OOS_DIRFD_BASE ? min - OOS_DIRFD_BASE : 0; i < OOS_MAX_DIRS; i++)
		if (!dirfds[i].state) return i;
	return -EMFILE;
}

static int dir_open(const char *abs, int flags)
{
	int slot = dir_slot(0);
	if (slot < 0) return slot;
	for (int i = 0; i < OOS_MAX_DIRS; i++) {
		if (!dirs[i].refs) {
			dirs[i].refs = 1;
			dirs[i].loaded = 0;
			dirs[i].len = dirs[i].pos = 0;
			dirs[i].step = 0;
			dirs[i].ino = 1;
			strcpy(dirs[i].path, abs);
			dirfds[slot].state = &dirs[i];
			dirfds[slot].flags = flags & O_CLOEXEC ? FD_CLOEXEC : 0;
			return OOS_DIRFD_BASE + slot;
		}
	}
	return -EMFILE;
}

static int dir_dup(struct dir_state *state, int min, int flags)
{
	int slot = dir_slot(min);
	if (slot < 0) return slot;
	state->refs++;
	dirfds[slot].state = state;
	dirfds[slot].flags = flags;
	return OOS_DIRFD_BASE + slot;
}

int __oos_dir_rewind(int fd)
{
	struct dir_state *state = dir_state_for(fd);
	if (!state) { errno = EBADF; return -1; }
	state->loaded = 0; state->pos = 0; state->step = 0; state->ino = 1;
	return 0;
}

static long dir_emit(struct dir_state *state, char *out, size_t cap, const char *name, size_t nlen, int is_dir)
{
	size_t rec = (19 + nlen + 1 + 7) & ~(size_t)7;
	if (rec > cap) return 0;
	struct dirent *e = (void *)out;
	e->d_ino = ++state->ino;
	e->d_off = state->ino;
	e->d_reclen = rec;
	e->d_type = is_dir ? DT_DIR : DT_REG;
	memcpy(e->d_name, name, nlen);
	e->d_name[nlen] = 0;
	return rec;
}

long __oos_getdents(int fd, void *vout, size_t cap)
{
	char *out = vout;
	struct dir_state *state = dir_state_for(fd);
	long total = 0;
	if (!state) return -EBADF;
	if (!state->loaded) {
		long r = oos_syscall4(OOS_SYS_FS_READDIR, (long)state->path, strlen(state->path),
		                      (long)state->buf, DIRBUF);
		if (r < 0) return -ENOENT;
		state->len = r;
		state->loaded = 1;
	}
	while (state->step < 2) {
		const char *nm = state->step == 0 ? "." : "..";
		long r = dir_emit(state, out + total, cap - total, nm, state->step + 1, 1);
		if (!r) return total ? total : -EINVAL;
		total += r;
		state->step++;
	}
	while (state->pos < state->len) {
		char *line = state->buf + state->pos;
		long e = state->pos;
		while (e < state->len && state->buf[e] != '\n') e++;
		size_t nlen = state->buf + e - line;
		int isdir = 0;
		if (nlen && line[nlen - 1] == '/') { isdir = 1; nlen--; }
		if (nlen == 0 || (nlen == 1 && line[0] == '.') || (nlen == 2 && line[0] == '.' && line[1] == '.')) {
			state->pos = e + 1;
			continue;
		}
		if (nlen > 255) nlen = 255;
		long r = dir_emit(state, out + total, cap - total, line, nlen, isdir);
		if (!r) return total ? total : -EINVAL;
		total += r;
		state->pos = e + 1;
	}
	return total;
}

/* Path relative to a directory descriptor (or the working directory for AT_FDCWD). */
static long at_resolve(int fd, const char *path, char *abs)
{
	if (!path) return -EFAULT;
	if (fd == AT_FDCWD || path[0] == '/') return __oos_resolve(path, abs);
	if (!__oos_is_dirfd(fd)) return -ENOTDIR;
	struct dir_state *state = dir_state_for(fd);
	if (!state) return -EBADF;
	char tmp[2 * OOS_PATH_MAX];
	size_t l = strlen(state->path), m = strlen(path);
	if (l + m + 2 > sizeof tmp) return -ENAMETOOLONG;
	memcpy(tmp, state->path, l);
	tmp[l] = '/';
	memcpy(tmp + l + 1, path, m + 1);
	return __oos_resolve(tmp, abs);
}

/* ---- open, close, read, write, seek ---- */

static long do_open(int dirfd, const char *path, int flags)
{
	char abs[OOS_PATH_MAX];
	long r = at_resolve(dirfd, path, abs);
	if (r < 0) return r;
	/* A program can reopen the terminal inherited on stdin.
	 * A pipe or the kernel console cannot provide terminal mode changes. */
	if (strcmp(abs, "/dev/tty") == 0) {
		if (__oos_fdkind(STDIN_FILENO) != OOS_KIND_TTY) return -ENXIO;
		if (flags & O_DIRECTORY) return -ENOTDIR;
		int cmd = flags & O_CLOEXEC ? F_DUPFD_CLOEXEC : F_DUPFD;
		int fd = fcntl(STDIN_FILENO, cmd, 0);
		return fd < 0 ? -errno : fd;
	}
	unsigned long long size = 0;
	int kind = __oos_kstat(abs, &size);
	int acc = flags & O_ACCMODE;
	int creat = flags & O_CREAT;

	if (kind == 0 && !creat) return -ENOENT;
	if (kind != 0 && creat && (flags & O_EXCL)) return -EEXIST;
	if (kind == K_STAT_DIR) {
		if (acc != O_RDONLY) return -EISDIR;
		return dir_open(abs, flags);
	}
	if (flags & O_DIRECTORY) return -ENOTDIR;

	long mode;
	if (acc == O_RDONLY) {
		if (kind == 0) { /* O_CREAT without write access: create an empty file */
			long t = oos_syscall3(OOS_SYS_OPEN, (long)abs, strlen(abs), 1);
			if (t < 0) return -EACCES;
			oos_syscall1(OOS_SYS_CLOSE, t);
		}
		mode = 0;
	} else {
		/* 1 empties the file, but such a descriptor cannot read */
		mode = acc == O_WRONLY && ((flags & O_TRUNC) || strcmp(abs, "/dev/null") == 0) ? 1 : 2;
		if (flags & O_APPEND) mode += 4;
	}
	if (flags & O_CLOEXEC) mode |= OOS_OPEN_CLOEXEC;
	r = oos_syscall3(OOS_SYS_OPEN, (long)abs, strlen(abs), mode);
	if (r < 0) return -EACCES;
	if (acc == O_RDWR && (flags & O_TRUNC) && size && oos_syscall3(OOS_SYS_TRUNCATE, 0, r, 0) < 0) {
		oos_syscall1(OOS_SYS_CLOSE, r);
		return -EIO;
	}
	return r;
}

static long ret(long r)
{
	if (r < 0) { errno = -r; return -1; }
	return r;
}

int open(const char *path, int flags, ...)
{
	return ret(do_open(AT_FDCWD, path, flags));
}

int openat(int dirfd, const char *path, int flags, ...)
{
	return ret(do_open(dirfd, path, flags));
}

int close(int fd)
{
	if (__oos_is_dirfd(fd)) {
		int i = fd - OOS_DIRFD_BASE;
		struct dir_state *state = dirfds[i].state;
		if (!state) { errno = EBADF; return -1; }
		dirfds[i].state = 0;
		dirfds[i].flags = 0;
		state->refs--;
		return 0;
	}
	return oos_ret(oos_syscall1(OOS_SYS_CLOSE, fd), EBADF) < 0 ? -1 : 0;
}

ssize_t read(int fd, void *buf, size_t n)
{
	if (__oos_is_dirfd(fd)) { errno = dir_state_for(fd) ? EISDIR : EBADF; return -1; }
	if (n == 0) return 0;
	return oos_ret(oos_syscall3(OOS_SYS_READ, fd, (long)buf, n), EBADF);
}

ssize_t write(int fd, const void *buf, size_t n)
{
	if (__oos_is_dirfd(fd)) { errno = dir_state_for(fd) ? EISDIR : EBADF; return -1; }
	if (n == 0) return 0;
	return oos_ret(oos_syscall3(OOS_SYS_WRITE, fd, (long)buf, n), EBADF);
}

ssize_t readv(int fd, const struct iovec *v, int cnt)
{
	ssize_t total = 0;
	for (int i = 0; i < cnt; i++) {
		if (!v[i].iov_len) continue;
		ssize_t r = read(fd, v[i].iov_base, v[i].iov_len);
		if (r < 0) return total ? total : r;
		total += r;
		if ((size_t)r < v[i].iov_len) break;
	}
	return total;
}

ssize_t writev(int fd, const struct iovec *v, int cnt)
{
	ssize_t total = 0;
	for (int i = 0; i < cnt; i++) {
		if (!v[i].iov_len) continue;
		ssize_t r = write(fd, v[i].iov_base, v[i].iov_len);
		if (r < 0) return total ? total : r;
		total += r;
		if ((size_t)r < v[i].iov_len) break;
	}
	return total;
}

off_t __lseek(int fd, off_t off, int whence)
{
	if (__oos_is_dirfd(fd)) {
		if (off == 0 && whence == SEEK_SET) return __oos_dir_rewind(fd);
		errno = EINVAL;
		return -1;
	}
	long r = oos_syscall3(OOS_SYS_SEEK, fd, off, whence);
	if (r == -OOS_E_INVALID_ARGUMENT) { errno = EINVAL; return -1; }
	/* the console and pipes cannot seek */
	if (r == -OOS_E_NOT_SUPPORTED) { errno = ESPIPE; return -1; }
	return oos_ret(r, EBADF);
}
weak_alias(__lseek, lseek);

/* pread and pwrite move the file offset and restore it: one process, one thread. */
static ssize_t pio(int fd, void *buf, size_t n, off_t off, int wr)
{
	if (__oos_is_dirfd(fd)) { errno = ESPIPE; return -1; }
	off_t cur = __lseek(fd, 0, SEEK_CUR);
	if (cur < 0) return -1;
	if (__lseek(fd, off, SEEK_SET) < 0) return -1;
	ssize_t r = wr ? write(fd, buf, n) : read(fd, buf, n);
	__lseek(fd, cur, SEEK_SET);
	return r;
}

ssize_t pread(int fd, void *buf, size_t n, off_t off) { return pio(fd, buf, n, off, 0); }
ssize_t pwrite(int fd, const void *buf, size_t n, off_t off) { return pio(fd, (void *)buf, n, off, 1); }

ssize_t preadv(int fd, const struct iovec *v, int cnt, off_t off)
{
	ssize_t total = 0;
	for (int i = 0; i < cnt; i++) {
		if (!v[i].iov_len) continue;
		ssize_t r = pread(fd, v[i].iov_base, v[i].iov_len, off + total);
		if (r < 0) return total ? total : r;
		total += r;
		if ((size_t)r < v[i].iov_len) break;
	}
	return total;
}

ssize_t pwritev(int fd, const struct iovec *v, int cnt, off_t off)
{
	ssize_t total = 0;
	for (int i = 0; i < cnt; i++) {
		if (!v[i].iov_len) continue;
		ssize_t r = pwrite(fd, v[i].iov_base, v[i].iov_len, off + total);
		if (r < 0) return total ? total : r;
		total += r;
		if ((size_t)r < v[i].iov_len) break;
	}
	return total;
}

/* ---- stat ---- */

static struct timespec to_timespec(long long ns)
{
	struct timespec t = { ns / 1000000000, ns % 1000000000 };
	if (t.tv_nsec < 0) { t.tv_nsec += 1000000000; t.tv_sec--; }
	return t;
}

/* Kernel call 418. `path` 0: `len` is a descriptor. */
static int info(const char *path, long len, struct stat *st)
{
	/* size, kind, number, mtime, atime, ctime */
	long long r[6] = { 0, K_STAT_DIR, 1, 0, 0, 0 };
	long e = oos_syscall3(OOS_SYS_FILE_INFO, (long)path, len, (long)r);
	if (e < 0 && !(path && len == 1 && path[0] == '/')) return oos_ret(e, EIO);
	memset(st, 0, sizeof *st);
	st->st_mode = r[1] == K_STAT_DIR ? (S_IFDIR | 0755) : (S_IFREG | 0644);
	if (r[1] == K_STAT_NULL) {
		st->st_mode = S_IFCHR | 0666;
		st->st_rdev = makedev(1, 3);
	}
	st->st_nlink = 1;
	st->st_size = r[0];
	st->st_blksize = 4096;
	st->st_blocks = (r[0] + 511) / 512;
	st->st_ino = r[2];
	st->st_dev = 1;
	st->st_mtim = to_timespec(r[3]);
	st->st_atim = to_timespec(r[4]);
	st->st_ctim = to_timespec(r[5]);
	return 0;
}

static int is_terminal(long kind)
{
	return kind == OOS_KIND_CONSOLE || kind == OOS_KIND_TTY;
}

int __fstat(int fd, struct stat *st)
{
	if (__oos_is_dirfd(fd)) {
		struct dir_state *state = dir_state_for(fd);
		if (!state) { errno = EBADF; return -1; }
		return info(state->path, strlen(state->path), st);
	}
	long kind = __oos_fdkind(fd);
	if (kind < 0) { errno = EBADF; return -1; }
	if (kind == OOS_KIND_FILE || kind == OOS_KIND_NULL) return info(0, fd, st);
	if (kind == OOS_KIND_MEMORY_DATA || kind == OOS_KIND_EVENT_COUNTER) { errno = ENOTSUP; return -1; }
	memset(st, 0, sizeof *st);
	if (is_terminal(kind)) st->st_mode = S_IFCHR | 0620;
	else if (kind == OOS_KIND_SOCKET || kind == OOS_KIND_PAIR) st->st_mode = S_IFSOCK | 0600;
	else st->st_mode = S_IFIFO | 0600;
	st->st_nlink = 1;
	st->st_blksize = is_terminal(kind) ? 1024 : 4096;
	return 0;
}
weak_alias(__fstat, fstat);

int __fstatat(int fd, const char *path, struct stat *st, int flag)
{
	if (path[0] == 0 && (flag & AT_EMPTY_PATH)) return __fstat(fd, st);
	char abs[OOS_PATH_MAX];
	long r = at_resolve(fd, path, abs);
	if (r < 0) return ret(r);
	return info(abs, strlen(abs), st);
}
weak_alias(__fstatat, fstatat);

/* ---- size and times ---- */

int truncate(const char *path, off_t size)
{
	char abs[OOS_PATH_MAX];
	long r = __oos_resolve(path, abs);
	if (r < 0) return ret(r);
	if (size < 0) { errno = EINVAL; return -1; }
	r = oos_syscall3(OOS_SYS_TRUNCATE, (long)abs, strlen(abs), size);
	if (r == -OOS_E_WRONG_TYPE) { errno = EISDIR; return -1; }
	return oos_ret(r, EIO);
}

int ftruncate(int fd, off_t size)
{
	if (size < 0 || __oos_is_dirfd(fd)) { errno = EINVAL; return -1; }
	/* EINVAL: no file, or not open for writing */
	return oos_ret(oos_syscall3(OOS_SYS_TRUNCATE, 0, fd, size), EINVAL);
}

int posix_fallocate(int fd, off_t off, off_t len)
{
	struct stat st;
	if (off < 0 || len <= 0) return EINVAL;
	if (fstat(fd, &st)) return errno;
	if (st.st_size >= off + len) return 0;
	return ftruncate(fd, off + len) ? errno : 0;
}

#define KEEP_TIME (-0x7fffffffffffffffLL - 1)

static long long to_ns(const struct timespec *t)
{
	if (t->tv_nsec == UTIME_OMIT) return KEEP_TIME;
	if (t->tv_nsec != UTIME_NOW) return t->tv_sec * 1000000000LL + t->tv_nsec;
	return oos_syscall0(OOS_SYS_CLOCK_REAL_NS);
}

/* `path` 0: the file of the descriptor `fd` (futimens). */
int utimensat(int fd, const char *path, const struct timespec t[2], int flag)
{
	static const struct timespec now[2] = { { 0, UTIME_NOW }, { 0, UTIME_NOW } };
	char abs[OOS_PATH_MAX];
	long p = 0, len = fd;
	if (!t) t = now;
	for (int i = 0; i < 2; i++)
		if (t[i].tv_nsec != UTIME_NOW && t[i].tv_nsec != UTIME_OMIT && (unsigned long)t[i].tv_nsec >= 1000000000) {
			errno = EINVAL;
			return -1;
		}
	if (path || __oos_is_dirfd(fd)) {
		long r = at_resolve(fd, path ? path : ".", abs);
		if (r < 0) return ret(r);
		p = (long)abs;
		len = strlen(abs);
	}
	return oos_ret(oos_syscall4(OOS_SYS_SET_TIMES, p, len, to_ns(t), to_ns(t + 1)), EINVAL);
}

int __futimesat(int fd, const char *path, const struct timeval t[2])
{
	struct timespec s[2];
	if (!t) return utimensat(fd, path, 0, 0);
	for (int i = 0; i < 2; i++) {
		if ((unsigned long)t[i].tv_usec >= 1000000) { errno = EINVAL; return -1; }
		s[i].tv_sec = t[i].tv_sec;
		s[i].tv_nsec = t[i].tv_usec * 1000;
	}
	return utimensat(fd, path, s, 0);
}
weak_alias(__futimesat, futimesat);

int faccessat(int fd, const char *path, int mode, int flag)
{
	struct stat st;
	return __fstatat(fd, path, &st, 0);
}

int access(const char *path, int mode) { return faccessat(AT_FDCWD, path, mode, 0); }

/* ---- names ---- */

static long do_unlink(int dirfd, const char *path, int want_dir)
{
	char abs[OOS_PATH_MAX];
	long r = at_resolve(dirfd, path, abs);
	if (r < 0) return r;
	int kind = __oos_kstat(abs, 0);
	if (!kind) return -ENOENT;
	if (want_dir && kind != K_STAT_DIR) return -ENOTDIR;
	if (!want_dir && kind == K_STAT_DIR) return -EISDIR;
	if (abs[1] == 0) return -EBUSY;
	return oos_syscall2(OOS_SYS_REMOVE, (long)abs, strlen(abs)) == 0 ? 0 : (want_dir ? -ENOTEMPTY : -EACCES);
}

int unlink(const char *path) { return ret(do_unlink(AT_FDCWD, path, 0)); }
int rmdir(const char *path) { return ret(do_unlink(AT_FDCWD, path, 1)); }
int unlinkat(int fd, const char *path, int flag) { return ret(do_unlink(fd, path, (flag & AT_REMOVEDIR) != 0)); }

int remove(const char *path)
{
	long r = do_unlink(AT_FDCWD, path, 0);
	if (r == -EISDIR) r = do_unlink(AT_FDCWD, path, 1);
	return ret(r);
}

static long do_mkdir(int dirfd, const char *path)
{
	char abs[OOS_PATH_MAX];
	long r = at_resolve(dirfd, path, abs);
	if (r < 0) return r;
	if (__oos_kstat(abs, 0)) return -EEXIST;
	return oos_syscall2(OOS_SYS_MKDIR, (long)abs, strlen(abs)) == 0 ? 0 : -ENOENT;
}

int mkdir(const char *path, mode_t mode) { return ret(do_mkdir(AT_FDCWD, path)); }
int mkdirat(int fd, const char *path, mode_t mode) { return ret(do_mkdir(fd, path)); }

static long do_rename(int fd1, const char *from, int fd2, const char *to)
{
	char a[OOS_PATH_MAX], b[OOS_PATH_MAX];
	long r = at_resolve(fd1, from, a);
	if (r < 0) return r;
	r = at_resolve(fd2, to, b);
	if (r < 0) return r;
	if (!__oos_kstat(a, 0)) return -ENOENT;
	return oos_syscall4(OOS_SYS_RENAME, (long)a, strlen(a), (long)b, strlen(b)) == 0 ? 0 : -EACCES;
}

int rename(const char *from, const char *to) { return ret(do_rename(AT_FDCWD, from, AT_FDCWD, to)); }
int renameat(int fd1, const char *from, int fd2, const char *to) { return ret(do_rename(fd1, from, fd2, to)); }

char *getcwd(char *buf, size_t size)
{
	char tmp[OOS_PATH_MAX];
	long n = read_cwd(tmp);
	if (n < 0) { errno = -n; return 0; }
	size_t l = (size_t)n + 1;
	if (!buf) return strdup(tmp);
	if (!size) { errno = EINVAL; return 0; }
	if (size < l) { errno = ERANGE; return 0; }
	memcpy(buf, tmp, l);
	return buf;
}

int chdir(const char *path)
{
	char abs[OOS_PATH_MAX];
	long r = __oos_resolve(path, abs);
	if (r < 0) return ret(r);
	r = oos_syscall3(OOS_SYS_WORKING_DIR, 1, (long)abs, strlen(abs));
	if (r != -OOS_E_INVALID_SYSCALL) {
		if (r == -OOS_E_WRONG_TYPE) { errno = ENOTDIR; return -1; }
		return oos_ret(r, EIO);
	}
	int kind = __oos_kstat(abs, 0);
	if (!kind) { errno = ENOENT; return -1; }
	if (kind != K_STAT_DIR) { errno = ENOTDIR; return -1; }
	strcpy(legacy_cwd, abs);
	return 0;
}

/* Attributes the kernel file systems do not have: accepted and ignored, as documented in
 * docs/en/dev/c-programs.md. */
int chmod(const char *p, mode_t m) { return 0; }
int fchmod(int fd, mode_t m) { return 0; }
int fchmodat(int fd, const char *p, mode_t m, int f) { return 0; }
int chown(const char *p, uid_t u, gid_t g) { return 0; }
int fchown(int fd, uid_t u, gid_t g) { return 0; }
int lchown(const char *p, uid_t u, gid_t g) { return 0; }
int fchownat(int fd, const char *p, uid_t u, gid_t g, int f) { return 0; }
int fsync(int fd)
{
	if (__oos_is_dirfd(fd)) {
		struct dir_state *state = dir_state_for(fd);
		if (!state) return ret(-EBADF);
		return oos_ret(oos_syscall2(OOS_SYS_FILE_SYNC, (long)state->path, strlen(state->path)), EIO);
	}
	return oos_ret(oos_syscall2(OOS_SYS_FILE_SYNC, 0, fd), EIO);
}

/* The storage backends commit data and metadata together. */
int fdatasync(int fd) { return fsync(fd); }
void sync(void) {}
mode_t umask(mode_t m) { return 022; }

/* ---- terminal ---- */

/* What a descriptor is (OOS_KIND_*), or -1 for a descriptor that is not open. Directory
 * descriptors (kept by this library) count as files. */
long __oos_fdkind(int fd)
{
	if (__oos_is_dirfd(fd)) return dir_state_for(fd) ? OOS_KIND_FILE : -1;
	long r = oos_syscall3(OOS_SYS_FCNTL, fd, OOS_F_KIND, 0);
	return r < 0 ? -1 : r;
}

int isatty(int fd)
{
	long k = __oos_fdkind(fd);
	if (is_terminal(k)) return 1;
	errno = k < 0 ? EBADF : ENOTTY;
	return 0;
}

/* operations and mode bits of tty_ctl */
enum { TTY_GET_MODE = 1, TTY_SET_MODE = 2, TTY_GET_SIZE = 6 };
enum { TTY_RAW = 1, TTY_NOECHO = 2 };

static void get_termios(int fd, long kind, struct termios *t)
{
	long mode = kind == OOS_KIND_TTY ? oos_syscall4(OOS_SYS_TTY_CTL, fd, TTY_GET_MODE, 0, 0) : 0;
	memset(t, 0, sizeof *t);
	t->c_iflag = ICRNL;
	t->c_oflag = OPOST | ONLCR;
	t->c_cflag = CS8 | CREAD | B38400;
	t->c_lflag = ISIG;
	if (!(mode & TTY_RAW)) t->c_lflag |= ICANON | (mode & TTY_NOECHO ? 0 : ECHO | ECHOE);
	t->c_cc[VINTR] = 3;
	t->c_cc[VEOF] = 4;
	t->c_cc[VERASE] = 127;
	t->c_cc[VMIN] = 1;
}

/* Of the settings the terminal has two: ICANON and ECHO. */
static long set_termios(int fd, const struct termios *t)
{
	long mode = (t->c_lflag & ICANON ? 0 : TTY_RAW) | (t->c_lflag & ECHO ? 0 : TTY_NOECHO);
	return oos_syscall4(OOS_SYS_TTY_CTL, fd, TTY_SET_MODE, mode, 0);
}

int ioctl(int fd, int req, ...)
{
	va_list ap;
	void *arg;
	va_start(ap, req);
	arg = va_arg(ap, void *);
	va_end(ap);
	long kind = __oos_fdkind(fd);
	if (kind < 0) { errno = EBADF; return -1; }
	if (is_terminal(kind)) switch ((unsigned)req) {
	case TIOCGWINSZ: {
		struct winsize *w = arg;
		long size = kind == OOS_KIND_TTY ? oos_syscall4(OOS_SYS_TTY_CTL, fd, TTY_GET_SIZE, 0, 0) : 0;
		if (size <= 0) size = 80 << 16 | 25;
		w->ws_col = size >> 16; w->ws_row = size; w->ws_xpixel = w->ws_ypixel = 0;
		return 0;
	}
	case TCGETS:
		get_termios(fd, kind, arg);
		return 0;
	case TCSETS: case TCSETSW: case TCSETSF:
		if (kind != OOS_KIND_TTY) break;
		return oos_ret(set_termios(fd, arg), EIO);
	}
	if (req == FIONBIO) {
		int fl = fcntl(fd, F_GETFL);
		return fl < 0 ? -1 : fcntl(fd, F_SETFL, *(int *)arg ? fl | O_NONBLOCK : fl & ~O_NONBLOCK);
	}
	errno = ENOTTY;
	return -1;
}

/* The kernel manages ordinary descriptors. Directory descriptors and their duplicate slots
 * stay in libc and do not enter the kernel's spawn descriptor map. */
int fcntl(int fd, int cmd, ...)
{
	long arg = 0;
	switch (cmd) {
	case F_DUPFD:
	case F_DUPFD_CLOEXEC:
	case F_SETFD:
	case F_SETFL: {
		va_list ap;
		va_start(ap, cmd);
		arg = va_arg(ap, int);
		va_end(ap);
		break;
	}
	case F_GETLK:
	case F_SETLK: {
		if (__oos_is_dirfd(fd)) return ret(dir_state_for(fd) ? -EINVAL : -EBADF);
		va_list ap;
		va_start(ap, cmd);
		arg = (long)va_arg(ap, struct flock *);
		va_end(ap);
		break;
	}
	case F_GETFD:
	case F_GETFL:
		break;
	default:
		errno = EINVAL;
		return -1;
	}
	if (__oos_is_dirfd(fd)) {
		int i = fd - OOS_DIRFD_BASE;
		struct dir_state *state = dirfds[i].state;
		if (!state) { errno = EBADF; return -1; }
		if (cmd == F_DUPFD || cmd == F_DUPFD_CLOEXEC)
			return ret(dir_dup(state, arg, cmd == F_DUPFD_CLOEXEC ? FD_CLOEXEC : 0));
		if (cmd == F_GETFD) return dirfds[i].flags;
		if (cmd == F_SETFD) dirfds[i].flags = arg & FD_CLOEXEC;
		if (cmd == F_GETFL) return O_RDONLY | O_DIRECTORY;
		return 0;
	}
	return oos_ret(oos_syscall3(OOS_SYS_FCNTL, fd, cmd, arg), EINVAL);
}
