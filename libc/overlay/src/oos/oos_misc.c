/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 ospab
 *
 * Time, memory, process identity and signals on ospab.os kernel calls.
 * Replaces the musl files: time/{clock_gettime,clock_getres,clock_nanosleep,nanosleep},
 * mman/{mmap,munmap,mremap,mprotect,madvise,mlock,munlock,mlockall,munlockall,msync,
 * mincore,posix_madvise}, linux/{brk,sbrk,getrandom,getdents}, exit/{_Exit,abort},
 * unistd/{getpid,getppid,getuid,geteuid,getgid,getegid,getpgid,getpgrp,getsid,getgroups},
 * misc/{uname,getrlimit,setrlimit,getrusage,getpriority,setpriority}, sched/sched_yield,
 * signal/{sigaction,raise,kill,block,...} (no signals exist on ospab.os).
 */
#define _GNU_SOURCE
#include <dirent.h>
#include <errno.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sched.h>
#include <sys/mman.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/utsname.h>
#include <time.h>
#include <unistd.h>
#include "libc.h"
#include "oos_priv.h"

/* ---- time ---- */

int __clock_gettime(clockid_t clk, struct timespec *ts)
{
	long long ns;
	if (clk == CLOCK_REALTIME) {
		ns = oos_syscall0(OOS_SYS_CLOCK_REAL_NS);
		if (ns <= 0) ns = oos_syscall0(OOS_SYS_CLOCK_NS);
	} else {
		ns = oos_syscall0(OOS_SYS_CLOCK_NS);
	}
	if (ns < 0) { errno = EINVAL; return -1; }
	ts->tv_sec = ns / 1000000000LL;
	ts->tv_nsec = ns % 1000000000LL;
	return 0;
}
weak_alias(__clock_gettime, clock_gettime);

int clock_getres(clockid_t clk, struct timespec *ts)
{
	if (ts) { ts->tv_sec = 0; ts->tv_nsec = 1000; }
	return 0;
}

static int do_sleep(const struct timespec *req)
{
	if (req->tv_sec < 0 || req->tv_nsec < 0 || req->tv_nsec >= 1000000000L) return EINVAL;
	unsigned long long ms = (unsigned long long)req->tv_sec * 1000 + (req->tv_nsec + 999999) / 1000000;
	if (ms == 0) oos_syscall0(OOS_SYS_YIELD);
	else oos_syscall1(OOS_SYS_SLEEP_MS, ms);
	return 0;
}

int __clock_nanosleep(clockid_t clk, int flags, const struct timespec *req, struct timespec *rem)
{
	struct timespec rel;
	if (clk == CLOCK_THREAD_CPUTIME_ID) return EINVAL;
	if (flags & TIMER_ABSTIME) {
		struct timespec now;
		if (__clock_gettime(clk, &now)) return EINVAL;
		rel.tv_sec = req->tv_sec - now.tv_sec;
		rel.tv_nsec = req->tv_nsec - now.tv_nsec;
		if (rel.tv_nsec < 0) { rel.tv_sec--; rel.tv_nsec += 1000000000L; }
		if (rel.tv_sec < 0) return 0;
		req = &rel;
	}
	return do_sleep(req);
}
weak_alias(__clock_nanosleep, clock_nanosleep);

int nanosleep(const struct timespec *req, struct timespec *rem)
{
	int r = do_sleep(req);
	if (r) { errno = r; return -1; }
	return 0;
}

int sched_yield(void)
{
	oos_syscall0(OOS_SYS_YIELD);
	return 0;
}

/* ---- memory ---- */

void *__mmap(void *start, size_t len, int prot, int flags, int fd, off_t off)
{
	if (len == 0 || len >= PTRDIFF_MAX) { errno = len ? ENOMEM : EINVAL; return MAP_FAILED; }
	if (!(flags & MAP_ANONYMOUS) && __oos_fdkind(fd) == OOS_KIND_MEMORY_DATA) {
		/* Only the anonymous data descriptor has shared file-backed semantics. */
		if (flags != MAP_SHARED || start || (prot != PROT_READ && prot != (PROT_READ | PROT_WRITE))) {
			errno = ENOTSUP;
			return MAP_FAILED;
		}
		if (off < 0) { errno = EINVAL; return MAP_FAILED; }
		long result = oos_syscall4(OOS_SYS_MEM_FD_MAP_POSIX, fd, off, len, prot);
		if (result < 0) { oos_ret(result, ENODEV); return MAP_FAILED; }
		return (void *)result;
	}
	if (flags & MAP_FIXED) { errno = ENOMEM; return MAP_FAILED; }
	long r = oos_syscall3(OOS_SYS_MMAP, 0, len, 0);
	if (r <= 0) { errno = ENOMEM; return MAP_FAILED; }
	if (!(flags & MAP_ANONYMOUS)) {
		/* File mapping: a private copy of the contents (read-only use is the common case). */
		if (__oos_is_dirfd(fd) || fd < 3) {
			oos_syscall2(OOS_SYS_MUNMAP, r, len);
			errno = ENODEV;
			return MAP_FAILED;
		}
		long cur = oos_syscall3(OOS_SYS_SEEK, fd, 0, 1);
		if (cur < 0) {
			oos_syscall2(OOS_SYS_MUNMAP, r, len);
			errno = EBADF;
			return MAP_FAILED;
		}
		oos_syscall3(OOS_SYS_SEEK, fd, off, 0);
		size_t got = 0;
		while (got < len) {
			long n = oos_syscall3(OOS_SYS_READ, fd, r + got, len - got);
			if (n <= 0) break;
			got += n;
		}
		oos_syscall3(OOS_SYS_SEEK, fd, cur, 0);
	}
	return (void *)r;
}
weak_alias(__mmap, mmap);

int __munmap(void *start, size_t len)
{
	return oos_ret(oos_syscall2(OOS_SYS_MUNMAP, (long)start, len), EINVAL);
}
weak_alias(__munmap, munmap);

void *__mremap(void *old, size_t olen, size_t nlen, int flags, ...)
{
	errno = ENOMEM;
	return MAP_FAILED;
}
weak_alias(__mremap, mremap);

/* Protection, advice and locking: the kernel maps every page read/write and never swaps. */
int __mprotect(void *addr, size_t len, int prot) { return 0; }
weak_alias(__mprotect, mprotect);
int __madvise(void *addr, size_t len, int advice) { return 0; }
weak_alias(__madvise, madvise);
int posix_madvise(void *addr, size_t len, int advice) { return 0; }
int mlock(const void *addr, size_t len) { return 0; }
int munlock(const void *addr, size_t len) { return 0; }
int mlockall(int flags) { return 0; }
int munlockall(void) { return 0; }
int msync(void *addr, size_t len, int flags) { return 0; }

/* No program break: the allocator falls back to mmap. */
int brk(void *end) { errno = ENOMEM; return -1; }
void *sbrk(intptr_t inc)
{
	if (inc) { errno = ENOMEM; return (void *)-1; }
	errno = ENOMEM;
	return (void *)-1;
}

ssize_t getrandom(void *buf, size_t len, unsigned flags)
{
	size_t done = 0;
	while (done < len) {
		size_t n = len - done > 4096 ? 4096 : len - done;
		long r = oos_syscall2(OOS_SYS_GETRANDOM, (long)((char *)buf + done), n);
		if (r < 0) return done ? (ssize_t)done : oos_ret(r, EIO);
		done += n;
	}
	return done;
}

int getdents(int fd, struct dirent *buf, size_t len)
{
	long r = __oos_getdents(fd, buf, len);
	if (r < 0) { errno = -r; return -1; }
	return r;
}

/* ---- process ---- */

_Noreturn void _Exit(int ec)
{
	oos_syscall1(OOS_SYS_EXIT, ec);
	for (;;) {}
}

_Noreturn void abort(void)
{
	static const char m[] = "abort\n";
	oos_syscall3(OOS_SYS_WRITE, 2, (long)m, sizeof m - 1);
	_Exit(128 + SIGABRT);
}

pid_t getpid(void) { return oos_syscall0(OOS_SYS_GETPID); }
pid_t getppid(void) { return oos_syscall0(OOS_SYS_GETPPID); }
uid_t getuid(void) { return 0; }
uid_t geteuid(void) { return 0; }
gid_t getgid(void) { return 0; }
gid_t getegid(void) { return 0; }
pid_t getpgrp(void) { return getpid(); }
pid_t getpgid(pid_t pid) { return pid ? pid : getpid(); }
pid_t getsid(pid_t pid) { return pid ? pid : getpid(); }
int getgroups(int n, gid_t *list) { return 0; }

int uname(struct utsname *u)
{
	memset(u, 0, sizeof *u);
	strcpy(u->sysname, "ospab.os");
	strcpy(u->nodename, "ospab");
	strcpy(u->release, "0.1");
	strcpy(u->version, "aeterna");
	strcpy(u->machine, "x86_64");
	return 0;
}

int getrlimit(int res, struct rlimit *rl)
{
	rl->rlim_cur = rl->rlim_max = res == RLIMIT_STACK ? 1020 * 1024 : RLIM_INFINITY;
	return 0;
}
int setrlimit(int res, const struct rlimit *rl) { errno = EPERM; return -1; }

int getrusage(int who, struct rusage *ru)
{
	memset(ru, 0, sizeof *ru);
	return 0;
}

/* ---- signals: none exist. Handlers are accepted and never run. ---- */

int __libc_sigaction(int sig, const struct sigaction *restrict sa, struct sigaction *restrict old)
{
	if (old) memset(old, 0, sizeof *old);
	return 0;
}

int __sigaction(int sig, const struct sigaction *restrict sa, struct sigaction *restrict old)
{
	if (sig - 32U < 3 || sig - 1U >= _NSIG - 1) {
		errno = EINVAL;
		return -1;
	}
	return __libc_sigaction(sig, sa, old);
}
weak_alias(__sigaction, sigaction);

/* A signal that nothing can handle ends the program, as an unhandled signal does. */
int raise(int sig)
{
	static const char m[] = "killed by signal\n";
	if (sig == 0) return 0;
	if (sig + 0U >= _NSIG) { errno = EINVAL; return -1; }
	oos_syscall3(OOS_SYS_WRITE, 2, (long)m, sizeof m - 1);
	_Exit(128 + sig);
}

int kill(pid_t pid, int sig)
{
	if (sig + 0U >= _NSIG) { errno = EINVAL; return -1; }
	if (pid == getpid() || pid == 0) return raise(sig);
	if (sig == 0) return oos_ret(pid > 1 ? 0 : -OOS_E_NO_PROCESS, ESRCH) < 0 ? -1 : 0;
	return oos_ret(oos_syscall2(OOS_SYS_PROC_SIGNAL, pid, sig), ESRCH) < 0 ? -1 : 0;
}

int sigaltstack(const stack_t *restrict ss, stack_t *restrict old)
{
	if (old) memset(old, 0, sizeof *old);
	return 0;
}
int sigpending(sigset_t *set) { sigemptyset(set); return 0; }
int sigsuspend(const sigset_t *mask) { errno = ENOSYS; return -1; }
int sigtimedwait(const sigset_t *restrict mask, siginfo_t *restrict si, const struct timespec *restrict to)
{
	errno = ENOSYS;
	return -1;
}
int sigqueue(pid_t pid, int sig, const union sigval value) { errno = ENOSYS; return -1; }
int __sigsetjmp_tail(void *jb, int ret) { return ret; }

void __block_all_sigs(void *set) { if (set) memset(set, 0, _NSIG / 8); }
void __block_app_sigs(void *set) { if (set) memset(set, 0, _NSIG / 8); }
void __restore_sigs(void *set) {}
