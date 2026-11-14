/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 ospab
 *
 * The operating system layer of the C library for ospab.os.
 *
 * musl calls Linux system call numbers. __oos_syscall takes them and either serves them from
 * the ospab.os kernel calls (docs/en/syscall-abi.md) or returns -ENOSYS. Everything here is
 * plain C without libc calls, because libc itself sits on top of it.
 *
 * Working directory: the kernel has none, programs get one here (a string, per process).
 * Relative paths are joined with it before they go to the kernel.
 * Directories: opened with a fake descriptor (OOS_DIRFD_BASE + n), listed with kernel call 297.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stddef.h>
#include <stdint.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/uio.h>
#include <sys/utsname.h>
#include <termios.h>
#include <time.h>

/* ospab.os kernel call numbers */
#define K_EXIT      0
#define K_WRITE     1
#define K_READ      2
#define K_OPEN      3
#define K_CLOSE     4
#define K_SEEK      5
#define K_MKDIR     6
#define K_REMOVE    7
#define K_RENAME    8
#define K_STAT      9
#define K_YIELD     20
#define K_SLEEP     21
#define K_GETPID    22
#define K_MMAP      40
#define K_MUNMAP    41
#define K_CLOCK_NS  270
#define K_READDIR   297
#define K_REALTIME  381

#define PATH_MAX_OOS 256
#define OOS_DIRFD_BASE 1000
#define OOS_MAX_DIRS 8
#define DIRBUF 16384

static inline long ksys5(long n, long a, long b, long c, long d)
{
	long r;
	register long r10 __asm__("r10") = d;
	__asm__ __volatile__("syscall" : "=a"(r) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10)
	                     : "rcx", "r11", "memory");
	return r;
}
#define ksys1(n, a) ksys5(n, a, 0, 0, 0)
#define ksys2(n, a, b) ksys5(n, a, b, 0, 0)
#define ksys3(n, a, b, c) ksys5(n, a, b, c, 0)

/* ---- small helpers (no libc calls) ---- */

static size_t slen(const char *s) { size_t n = 0; while (s[n]) n++; return n; }

static void zero(void *p, size_t n) { char *c = p; while (n--) *c++ = 0; }

static void copy(void *d, const void *s, size_t n)
{
	char *a = d; const char *b = s;
	while (n--) *a++ = *b++;
}

static int is_user_ptr(const void *p) { return p != 0; }

/* ---- working directory and paths ---- */

static char cwd[PATH_MAX_OOS] = "/";

/* Join `in` with the working directory and remove "." and ".." and repeated slashes. */
static long resolve(const char *in, char *out)
{
	char tmp[2 * PATH_MAX_OOS];
	size_t n = 0;
	if (!is_user_ptr(in)) return -EFAULT;
	if (in[0] == 0) return -ENOENT;
	if (in[0] != '/') {
		size_t c = slen(cwd);
		if (c >= PATH_MAX_OOS) return -ENAMETOOLONG;
		copy(tmp, cwd, c);
		n = c;
		if (n && tmp[n - 1] != '/') tmp[n++] = '/';
	}
	size_t l = slen(in);
	if (n + l + 1 > sizeof tmp) return -ENAMETOOLONG;
	copy(tmp + n, in, l + 1);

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
				if (o > 1) o--; /* drop the trailing slash of the parent */
			}
			continue;
		}
		if (o > 1) out[o++] = '/';
		if (o + len >= PATH_MAX_OOS) return -ENAMETOOLONG;
		copy(out + o, s, len);
		o += len;
	}
	out[o] = 0;
	return 0;
}

/* Result: 0 not found, 1 file, 2 directory. Size in *size. */
static int kstat(const char *abs, unsigned long long *size)
{
	unsigned char buf[16];
	if (abs[0] == '/' && abs[1] == 0) { if (size) *size = 0; return 2; }
	if (ksys3(K_STAT, (long)abs, slen(abs), (long)buf) != 0) return 0;
	if (size) {
		unsigned long long v = 0;
		for (int i = 7; i >= 0; i--) v = (v << 8) | buf[i];
		*size = v;
	}
	return buf[8] ? 2 : 1;
}

/* ---- directory descriptors ---- */

static struct {
	int used;
	int loaded;
	long len;
	long pos;
	int step; /* 0 ".", 1 "..", 2 listing */
	long ino;
	char path[PATH_MAX_OOS];
	char buf[DIRBUF];
} dirs[OOS_MAX_DIRS];

static int dir_open(const char *abs)
{
	for (int i = 0; i < OOS_MAX_DIRS; i++) {
		if (!dirs[i].used) {
			dirs[i].used = 1;
			dirs[i].loaded = 0;
			dirs[i].len = dirs[i].pos = 0;
			dirs[i].step = 0;
			dirs[i].ino = 1;
			copy(dirs[i].path, abs, slen(abs) + 1);
			return OOS_DIRFD_BASE + i;
		}
	}
	return -EMFILE;
}

static int is_dirfd(long fd) { return fd >= OOS_DIRFD_BASE && fd < OOS_DIRFD_BASE + OOS_MAX_DIRS; }

struct oos_dirent64 {
	uint64_t d_ino;
	int64_t d_off;
	unsigned short d_reclen;
	unsigned char d_type;
	char d_name[];
};

static long dir_emit(int idx, char *out, size_t cap, const char *name, size_t nlen, int is_dir)
{
	size_t rec = (19 + nlen + 1 + 7) & ~(size_t)7;
	if (rec > cap) return 0;
	struct oos_dirent64 *e = (void *)out;
	e->d_ino = ++dirs[idx].ino;
	e->d_off = dirs[idx].ino;
	e->d_reclen = rec;
	e->d_type = is_dir ? 4 : 8;
	copy(e->d_name, name, nlen);
	e->d_name[nlen] = 0;
	return rec;
}

static long dir_getdents(int idx, char *out, size_t cap)
{
	long total = 0;
	if (!dirs[idx].loaded) {
		long r = ksys5(K_READDIR, (long)dirs[idx].path, slen(dirs[idx].path),
		               (long)dirs[idx].buf, DIRBUF);
		if (r < 0) return -ENOENT;
		dirs[idx].len = r;
		dirs[idx].loaded = 1;
	}
	while (dirs[idx].step < 2) {
		const char *nm = dirs[idx].step == 0 ? "." : "..";
		long r = dir_emit(idx, out + total, cap - total, nm, dirs[idx].step + 1, 1);
		if (!r) return total ? total : -EINVAL;
		total += r;
		dirs[idx].step++;
	}
	while (dirs[idx].pos < dirs[idx].len) {
		char *line = dirs[idx].buf + dirs[idx].pos;
		long e = dirs[idx].pos;
		while (e < dirs[idx].len && dirs[idx].buf[e] != '\n') e++;
		size_t nlen = dirs[idx].buf + e - line;
		int isdir = 0;
		if (nlen && line[nlen - 1] == '/') { isdir = 1; nlen--; }
		if (nlen == 0 || (nlen == 1 && line[0] == '.') || (nlen == 2 && line[0] == '.' && line[1] == '.')) {
			dirs[idx].pos = e + 1;
			continue;
		}
		if (nlen > 255) nlen = 255;
		long r = dir_emit(idx, out + total, cap - total, line, nlen, isdir);
		if (!r) return total ? total : -EINVAL;
		total += r;
		dirs[idx].pos = e + 1;
	}
	return total;
}

/* ---- files ---- */

static long do_open(const char *path, int flags)
{
	char abs[PATH_MAX_OOS];
	long r = resolve(path, abs);
	if (r < 0) return r;
	unsigned long long size;
	int kind = kstat(abs, &size);
	int acc = flags & O_ACCMODE;
	int creat = flags & O_CREAT;

	if (kind == 0 && !creat) return -ENOENT;
	if (kind != 0 && creat && (flags & O_EXCL)) return -EEXIST;
	if (kind == 2) {
		if (acc != O_RDONLY) return -EISDIR;
		return dir_open(abs);
	}
	if (flags & O_DIRECTORY) return -ENOTDIR;

	long mode;
	if (acc == O_RDONLY) {
		if (kind == 0) { /* O_CREAT without write access: create an empty file */
			long t = ksys3(K_OPEN, (long)abs, slen(abs), 1);
			if (t < 0) return -EACCES;
			ksys1(K_CLOSE, t);
		}
		mode = 0;
	} else if (flags & O_TRUNC) {
		mode = 1;
	} else {
		mode = 2;
		if (flags & O_APPEND) mode += 4;
	}
	if (mode == 1 && (flags & O_APPEND)) mode = 5;
	r = ksys3(K_OPEN, (long)abs, slen(abs), mode);
	if (r < 0) return -EACCES;
	return r;
}

static long do_close(long fd)
{
	if (is_dirfd(fd)) {
		int i = fd - OOS_DIRFD_BASE;
		if (!dirs[i].used) return -EBADF;
		dirs[i].used = 0;
		return 0;
	}
	if (fd >= 0 && fd < 3) return 0;
	return ksys1(K_CLOSE, fd) < 0 ? -EBADF : 0;
}

static long do_read(long fd, void *buf, size_t n)
{
	if (is_dirfd(fd)) return -EISDIR;
	if (n == 0) return 0;
	long r = ksys3(K_READ, fd, (long)buf, n);
	return r < 0 ? -EBADF : r;
}

static long do_write(long fd, const void *buf, size_t n)
{
	if (is_dirfd(fd)) return -EISDIR;
	if (n == 0) return 0;
	long r = ksys3(K_WRITE, fd, (long)buf, n);
	return r < 0 ? -EBADF : r;
}

static long do_seek(long fd, long off, int whence)
{
	if (is_dirfd(fd)) {
		int i = fd - OOS_DIRFD_BASE;
		if (off == 0 && whence == SEEK_SET) {
			dirs[i].loaded = 0; dirs[i].pos = 0; dirs[i].step = 0; dirs[i].ino = 1;
			return 0;
		}
		return -EINVAL;
	}
	if (fd >= 0 && fd < 3) return -ESPIPE;
	long r = ksys3(K_SEEK, fd, off, whence);
	if (r == -3) return -EINVAL;
	return r < 0 ? -EBADF : r;
}

static void fill_stat(struct stat *st, int kind, unsigned long long size)
{
	zero(st, sizeof *st);
	st->st_mode = kind == 2 ? (S_IFDIR | 0755) : (S_IFREG | 0644);
	st->st_nlink = 1;
	st->st_size = size;
	st->st_blksize = 4096;
	st->st_blocks = (size + 511) / 512;
	st->st_ino = 1;
}

static long do_fstat(long fd, struct stat *st)
{
	if (is_dirfd(fd)) { fill_stat(st, 2, 0); return 0; }
	if (fd >= 0 && fd < 3) {
		zero(st, sizeof *st);
		st->st_mode = S_IFCHR | 0620;
		st->st_nlink = 1;
		st->st_blksize = 1024;
		return 0;
	}
	long cur = ksys3(K_SEEK, fd, 0, 1);
	if (cur < 0) return -EBADF;
	long end = ksys3(K_SEEK, fd, 0, 2);
	ksys3(K_SEEK, fd, cur, 0);
	fill_stat(st, 1, end < 0 ? 0 : end);
	return 0;
}

static long do_stat(const char *path, struct stat *st)
{
	char abs[PATH_MAX_OOS];
	long r = resolve(path, abs);
	if (r < 0) return r;
	unsigned long long size = 0;
	int kind = kstat(abs, &size);
	if (!kind) return -ENOENT;
	fill_stat(st, kind, size);
	return 0;
}

static long do_unlink(const char *path, int want_dir)
{
	char abs[PATH_MAX_OOS];
	long r = resolve(path, abs);
	if (r < 0) return r;
	int kind = kstat(abs, 0);
	if (!kind) return -ENOENT;
	if (want_dir && kind != 2) return -ENOTDIR;
	if (!want_dir && kind == 2) return -EISDIR;
	if (abs[1] == 0) return -EBUSY;
	return ksys2(K_REMOVE, (long)abs, slen(abs)) == 0 ? 0 : (want_dir ? -ENOTEMPTY : -EACCES);
}

static long do_mkdir(const char *path)
{
	char abs[PATH_MAX_OOS];
	long r = resolve(path, abs);
	if (r < 0) return r;
	if (kstat(abs, 0)) return -EEXIST;
	return ksys2(K_MKDIR, (long)abs, slen(abs)) == 0 ? 0 : -ENOENT;
}

static long do_rename(const char *from, const char *to)
{
	char a[PATH_MAX_OOS], b[PATH_MAX_OOS];
	long r = resolve(from, a);
	if (r < 0) return r;
	r = resolve(to, b);
	if (r < 0) return r;
	if (!kstat(a, 0)) return -ENOENT;
	return ksys5(K_RENAME, (long)a, slen(a), (long)b, slen(b)) == 0 ? 0 : -EACCES;
}

/* ---- memory ---- */

static long do_mmap(void *addr, size_t len, int prot, int flags, int fd, long off)
{
	if (len == 0) return -EINVAL;
	if (flags & MAP_FIXED) return -ENOMEM;
	long r = ksys3(K_MMAP, 0, len, 0);
	if (r <= 0) return -ENOMEM;
	if (!(flags & MAP_ANONYMOUS)) {
		/* File mapping: private copy of the contents (read-only use is the common case). */
		if (is_dirfd(fd) || fd < 3) { ksys2(K_MUNMAP, r, len); return -ENODEV; }
		long cur = ksys3(K_SEEK, fd, 0, 1);
		if (cur < 0) { ksys2(K_MUNMAP, r, len); return -EBADF; }
		ksys3(K_SEEK, fd, off, 0);
		size_t got = 0;
		while (got < len) {
			long n = ksys3(K_READ, fd, r + got, len - got);
			if (n <= 0) break;
			got += n;
		}
		ksys3(K_SEEK, fd, cur, 0);
	}
	return r;
}

/* ---- time ---- */

static long do_clock_gettime(int clk, struct timespec *ts)
{
	long long ns;
	if (clk == CLOCK_REALTIME) {
		ns = ksys1(K_REALTIME, 0);
		if (ns <= 0) ns = ksys1(K_CLOCK_NS, 0);
	} else {
		ns = ksys1(K_CLOCK_NS, 0);
	}
	if (ns < 0) return -EINVAL;
	ts->tv_sec = ns / 1000000000LL;
	ts->tv_nsec = ns % 1000000000LL;
	return 0;
}

static long do_sleep(const struct timespec *req)
{
	if (req->tv_sec < 0 || req->tv_nsec < 0 || req->tv_nsec >= 1000000000L) return -EINVAL;
	unsigned long long ms = (unsigned long long)req->tv_sec * 1000 + (req->tv_nsec + 999999) / 1000000;
	if (ms == 0) { ksys1(K_YIELD, 0); return 0; }
	ksys1(K_SLEEP, ms);
	return 0;
}

static unsigned long long rng;

static long do_getrandom(unsigned char *buf, size_t n)
{
	unsigned long lo, hi;
	__asm__ __volatile__("rdtsc" : "=a"(lo), "=d"(hi));
	if (!rng) rng = ((unsigned long long)hi << 32 | lo) ^ (unsigned long long)ksys1(K_CLOCK_NS, 0) ^ 0x9E3779B97F4A7C15ULL;
	for (size_t i = 0; i < n; i++) {
		rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17;
		buf[i] = rng >> 24;
	}
	return n;
}

static void put(char *d, size_t cap, const char *s)
{
	size_t n = slen(s);
	if (n >= cap) n = cap - 1;
	copy(d, s, n);
	d[n] = 0;
}

static void say(const char *s) { ksys3(K_WRITE, 2, (long)s, slen(s)); }

/* ---- the entry ---- */

long __oos_syscall(long n, long a, long b, long c, long d, long e, long f)
{
	(void)f;
	switch (n) {
	case SYS_read: return do_read(a, (void *)b, c);
	case SYS_write: return do_write(a, (const void *)b, c);
	case SYS_readv: {
		const struct iovec *v = (const void *)b;
		long total = 0;
		for (long i = 0; i < c; i++) {
			if (!v[i].iov_len) continue;
			long r = do_read(a, v[i].iov_base, v[i].iov_len);
			if (r < 0) return total ? total : r;
			total += r;
			if ((size_t)r < v[i].iov_len) break;
		}
		return total;
	}
	case SYS_writev: {
		const struct iovec *v = (const void *)b;
		long total = 0;
		for (long i = 0; i < c; i++) {
			if (!v[i].iov_len) continue;
			long r = do_write(a, v[i].iov_base, v[i].iov_len);
			if (r < 0) return total ? total : r;
			total += r;
			if ((size_t)r < v[i].iov_len) break;
		}
		return total;
	}
	case SYS_pread64: case SYS_pwrite64: {
		if (is_dirfd(a) || a < 3) return -ESPIPE;
		long cur = ksys3(K_SEEK, a, 0, 1);
		if (cur < 0) return -EBADF;
		ksys3(K_SEEK, a, d, 0);
		long r = n == SYS_pread64 ? do_read(a, (void *)b, c) : do_write(a, (const void *)b, c);
		ksys3(K_SEEK, a, cur, 0);
		return r;
	}
	case SYS_open: return do_open((const char *)a, b);
	case SYS_openat:
		if (a != AT_FDCWD && ((const char *)b)[0] != '/') return -ENOSYS;
		return do_open((const char *)b, c);
	case SYS_close: return do_close(a);
	case SYS_lseek: return do_seek(a, b, c);
	case SYS_stat: case SYS_lstat: return do_stat((const char *)a, (struct stat *)b);
	case SYS_fstat: return do_fstat(a, (struct stat *)b);
	case SYS_newfstatat:
		if (((const char *)b)[0] == 0 && (d & AT_EMPTY_PATH)) return do_fstat(a, (struct stat *)c);
		if (a != AT_FDCWD && ((const char *)b)[0] != '/') return -ENOSYS;
		return do_stat((const char *)b, (struct stat *)c);
	case SYS_access: return do_stat((const char *)a, &(struct stat){0});
	case SYS_faccessat: case SYS_faccessat2:
		if (a != AT_FDCWD && ((const char *)b)[0] != '/') return -ENOSYS;
		return do_stat((const char *)b, &(struct stat){0});
	case SYS_getdents64:
		if (!is_dirfd(a)) return -ENOTDIR;
		return dir_getdents(a - OOS_DIRFD_BASE, (char *)b, c);
	case SYS_unlink: return do_unlink((const char *)a, 0);
	case SYS_rmdir: return do_unlink((const char *)a, 1);
	case SYS_unlinkat:
		if (a != AT_FDCWD && ((const char *)b)[0] != '/') return -ENOSYS;
		return do_unlink((const char *)b, (c & AT_REMOVEDIR) != 0);
	case SYS_mkdir: return do_mkdir((const char *)a);
	case SYS_mkdirat:
		if (a != AT_FDCWD && ((const char *)b)[0] != '/') return -ENOSYS;
		return do_mkdir((const char *)b);
	case SYS_rename: return do_rename((const char *)a, (const char *)b);
	case SYS_renameat: case SYS_renameat2:
		if ((a != AT_FDCWD && ((const char *)b)[0] != '/') || (c != AT_FDCWD && ((const char *)d)[0] != '/'))
			return -ENOSYS;
		return do_rename((const char *)b, (const char *)d);
	case SYS_getcwd: {
		size_t l = slen(cwd) + 1;
		if ((size_t)b < l) return -ERANGE;
		copy((char *)a, cwd, l);
		return l;
	}
	case SYS_chdir: {
		char abs[PATH_MAX_OOS];
		long r = resolve((const char *)a, abs);
		if (r < 0) return r;
		int kind = kstat(abs, 0);
		if (!kind) return -ENOENT;
		if (kind != 2) return -ENOTDIR;
		copy(cwd, abs, slen(abs) + 1);
		return 0;
	}
	case SYS_readlink: case SYS_readlinkat: return -EINVAL;
	case SYS_chmod: case SYS_fchmod: case SYS_fchmodat: case SYS_chown: case SYS_fchown:
	case SYS_lchown: case SYS_fchownat: case SYS_utimensat: case SYS_utimes: case SYS_futimesat:
	case SYS_fsync: case SYS_fdatasync: case SYS_flock: case SYS_sync: case SYS_syncfs:
		return 0;
	case SYS_umask: return 022;

	case SYS_ioctl:
		if (b == TIOCGWINSZ && a >= 0 && a < 3) {
			struct winsize { unsigned short r, c, x, y; } *w = (void *)c;
			w->r = 25; w->c = 80; w->x = w->y = 0;
			return 0;
		}
		if ((b == TCGETS) && a >= 0 && a < 3) { zero((void *)c, sizeof(struct termios)); return 0; }
		return -ENOTTY;
	case SYS_fcntl:
		switch (b) {
		case F_GETFD: case F_SETFD: case F_SETFL: return 0;
		case F_GETFL: return O_RDWR;
		default: return -ENOSYS;
		}
	case SYS_poll: {
		struct pollfd *p = (void *)a;
		long ready = 0;
		for (unsigned long i = 0; i < (unsigned long)b; i++) {
			p[i].revents = p[i].events & (POLLIN | POLLOUT);
			if (p[i].revents) ready++;
		}
		return ready;
	}

	case SYS_mmap: return do_mmap((void *)a, b, c, d, e, f);
	case SYS_munmap: ksys2(K_MUNMAP, a, b); return 0;
	case SYS_mremap: return -ENOMEM;
	case SYS_brk: return -ENOMEM;
	case SYS_mprotect: case SYS_madvise: case SYS_mlock: case SYS_munlock: case SYS_msync:
		return 0;

	case SYS_clock_gettime: return do_clock_gettime(a, (struct timespec *)b);
	case SYS_clock_getres:
		if (b) { ((struct timespec *)b)->tv_sec = 0; ((struct timespec *)b)->tv_nsec = 1000; }
		return 0;
	case SYS_nanosleep: return do_sleep((const struct timespec *)a);
	case SYS_clock_nanosleep: return do_sleep((const struct timespec *)c);
	case SYS_sched_yield: ksys1(K_YIELD, 0); return 0;
	case SYS_getrandom: return do_getrandom((unsigned char *)a, b);

	case SYS_exit: case SYS_exit_group: ksys1(K_EXIT, a); for (;;) {}
	case SYS_getpid: case SYS_gettid: return ksys1(K_GETPID, 0);
	case SYS_getppid: return 1;
	case SYS_getuid: case SYS_geteuid: case SYS_getgid: case SYS_getegid: return 0;
	case SYS_set_tid_address: return ksys1(K_GETPID, 0);
	case SYS_set_robust_list: return 0;
	case SYS_arch_prctl:
		if (a == 0x1002) return ksys1(380, b) < 0 ? -EINVAL : 0; /* ARCH_SET_FS */
		return -EINVAL;
	case SYS_futex:
		return (b & 127) == 1 ? 0 : -EAGAIN;
	case SYS_rt_sigaction: if (c) zero((void *)c, 32); return 0;
	case SYS_rt_sigprocmask: if (c) zero((void *)c, 8); return 0;
	case SYS_sigaltstack: if (b) zero((void *)b, 24); return 0;
	case SYS_tkill: case SYS_tgkill: case SYS_kill: {
		long sig = n == SYS_tgkill ? c : b;
		if (sig == 0) return 0;
		say("killed by signal\n");
		ksys1(K_EXIT, 128 + sig);
		for (;;) {}
	}
	case SYS_uname: {
		struct utsname *u = (void *)a;
		zero(u, sizeof *u);
		put(u->sysname, sizeof u->sysname, "ospab.os");
		put(u->nodename, sizeof u->nodename, "ospab");
		put(u->release, sizeof u->release, "0.1");
		put(u->version, sizeof u->version, "aeterna");
		put(u->machine, sizeof u->machine, "x86_64");
		return 0;
	}
	case SYS_getrlimit: case SYS_prlimit64: {
		long res = n == SYS_getrlimit ? a : b;
		struct rlimit *rl = (void *)(n == SYS_getrlimit ? b : d);
		if (rl) {
			rl->rlim_cur = rl->rlim_max = res == RLIMIT_STACK ? 60 * 1024 : RLIM_INFINITY;
		}
		return 0;
	}
	default:
		return -ENOSYS;
	}
}
