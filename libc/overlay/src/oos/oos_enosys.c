/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 ospab
 *
 * POSIX functions that ospab.os cannot do. Each one fails with errno = ENOSYS (or returns ENOSYS,
 * for the functions that return an error number). They exist so that programs link and can
 * test the result. They replace the musl files listed under "processes", "scheduling, select",
 * "sockets" and the Linux-only interfaces in libc/removed.txt.
 *
 * To make one of them work, write it with oos_syscallN() in another file under src/oos/, put
 * the name of the musl file in libc/removed.txt if it is not there yet, and delete the stub here
 * (docs/en/dev/c-programs.md, "Adding a system call wrapper").
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <mqueue.h>
#include <poll.h>
#include <sched.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <sys/resource.h>
#include <sys/select.h>
#include <sys/sendfile.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/sysinfo.h>
#include <sys/time.h>
#include <sys/timex.h>
#include <sys/times.h>
#include "libc.h"
#include <sys/types.h>
#include <sys/wait.h>
#include <termios.h>
#include <time.h>
#include <unistd.h>

#define NOSYS(ty, name, params) ty name params { errno = ENOSYS; return (ty)-1; }
#define NOSYS_E(ty, name, params) ty name params { return ENOSYS; }

/* the generic entry: no Linux numbers exist */
long syscall(long n, ...) { errno = ENOSYS; return -1; }

/* processes */
NOSYS(pid_t, fork, (void))
pid_t _Fork(void) { errno = ENOSYS; return -1; }
NOSYS(pid_t, vfork, (void))
NOSYS(int, execve, (const char *p, char *const a[], char *const e[]))
NOSYS(int, fexecve, (int fd, char *const a[], char *const e[]))
NOSYS_E(int, posix_spawn, (pid_t *restrict pid, const char *restrict p,
	const posix_spawn_file_actions_t *fa, const posix_spawnattr_t *restrict at,
	char *const a[restrict], char *const e[restrict]))
NOSYS(int, waitid, (idtype_t t, id_t id, siginfo_t *si, int o))
NOSYS(pid_t, wait4, (pid_t pid, int *st, int o, struct rusage *ru))
NOSYS(FILE *, popen, (const char *cmd, const char *mode))
NOSYS(int, pclose, (FILE *f))
NOSYS(int, pipe, (int fd[2]))
NOSYS(int, pipe2, (int fd[2], int flags))
NOSYS(int, dup, (int fd))
NOSYS(int, dup2, (int a, int b))
NOSYS(int, dup3, (int a, int b, int f))
NOSYS(int, pause, (void))
NOSYS(int, setpgid, (pid_t p, pid_t g))
NOSYS(pid_t, setsid, (void))
NOSYS(int, setuid, (uid_t u))
NOSYS(int, seteuid, (uid_t u))
NOSYS(int, setgid, (gid_t g))
NOSYS(int, setegid, (gid_t g))
NOSYS(int, setreuid, (uid_t r, uid_t e))
NOSYS(int, setregid, (gid_t r, gid_t e))
NOSYS(int, setresuid, (uid_t r, uid_t e, uid_t s))
NOSYS(int, setresgid, (gid_t r, gid_t e, gid_t s))
NOSYS(int, getresuid, (uid_t *r, uid_t *e, uid_t *s))
NOSYS(int, getresgid, (gid_t *r, gid_t *e, gid_t *s))
NOSYS(int, setgroups, (size_t n, const gid_t *l))
NOSYS(int, sethostname, (const char *n, size_t l))
NOSYS(int, setdomainname, (const char *n, size_t l))
NOSYS(int, getpriority, (int w, id_t who))
NOSYS(int, setpriority, (int w, id_t who, int p))
NOSYS(int, acct, (const char *f))

/* sockets: the kernel has them (docs/en/syscall-abi.md), the library does not wrap them yet */
NOSYS(int, socket, (int d, int t, int p))
NOSYS(int, socketpair, (int d, int t, int p, int sv[2]))
NOSYS(int, accept, (int fd, struct sockaddr *restrict a, socklen_t *restrict l))
NOSYS(int, accept4, (int fd, struct sockaddr *restrict a, socklen_t *restrict l, int f))
NOSYS(int, bind, (int fd, const struct sockaddr *a, socklen_t l))
NOSYS(int, connect, (int fd, const struct sockaddr *a, socklen_t l))
NOSYS(int, listen, (int fd, int n))
NOSYS(int, shutdown, (int fd, int how))
NOSYS(int, getsockname, (int fd, struct sockaddr *restrict a, socklen_t *restrict l))
NOSYS(int, getpeername, (int fd, struct sockaddr *restrict a, socklen_t *restrict l))
NOSYS(int, getsockopt, (int fd, int lv, int n, void *restrict v, socklen_t *restrict l))
NOSYS(int, setsockopt, (int fd, int lv, int n, const void *v, socklen_t l))
NOSYS(ssize_t, recvfrom, (int fd, void *restrict b, size_t n, int f, struct sockaddr *restrict a,
	socklen_t *restrict l))
NOSYS(ssize_t, sendto, (int fd, const void *b, size_t n, int f, const struct sockaddr *a, socklen_t l))
NOSYS(ssize_t, recvmsg, (int fd, struct msghdr *m, int f))
NOSYS(ssize_t, sendmsg, (int fd, const struct msghdr *m, int f))
NOSYS(int, recvmmsg, (int fd, struct mmsghdr *m, unsigned n, unsigned f, struct timespec *t))
NOSYS(int, sendmmsg, (int fd, struct mmsghdr *m, unsigned n, unsigned f))
NOSYS(unsigned, if_nametoindex, (const char *n))
char *if_indextoname(unsigned i, char *n) { errno = ENXIO; return 0; }
NOSYS(pid_t, waitpid, (pid_t p, int *st, int o))

/* more file calls the kernel file systems cannot do */
NOSYS(int, link, (const char *a, const char *b))
NOSYS(int, linkat, (int fa, const char *a, int fb, const char *b, int f))
NOSYS(int, symlink, (const char *a, const char *b))
NOSYS(int, symlinkat, (const char *a, int fd, const char *b))
NOSYS(ssize_t, readlink, (const char *restrict p, char *restrict b, size_t l))
NOSYS(ssize_t, readlinkat, (int fd, const char *restrict p, char *restrict b, size_t l))
NOSYS(int, truncate, (const char *p, off_t l))
NOSYS(int, ftruncate, (int fd, off_t l))
NOSYS(int, fchdir, (int fd))
NOSYS(int, mknod, (const char *p, mode_t m, dev_t d))
NOSYS(int, mknodat, (int fd, const char *p, mode_t m, dev_t d))
NOSYS(int, statvfs, (const char *restrict p, struct statvfs *restrict b))
NOSYS(int, fstatvfs, (int fd, struct statvfs *b))
NOSYS_E(int, posix_fadvise, (int fd, off_t o, off_t l, int a))
NOSYS_E(int, posix_fallocate, (int fd, off_t o, off_t l))
NOSYS(int, flock, (int fd, int op))
NOSYS(ssize_t, sendfile, (int o, int i, off_t *off, size_t n))
NOSYS(int, mincore, (void *a, size_t l, unsigned char *v))
NOSYS(int, tcdrain, (int fd))
NOSYS(int, tcgetwinsize, (int fd, struct winsize *w))
NOSYS(int, tcsetwinsize, (int fd, const struct winsize *w))

/* waiting for events */
NOSYS(int, poll, (struct pollfd *f, nfds_t n, int t))
NOSYS(int, ppoll, (struct pollfd *f, nfds_t n, const struct timespec *t, const sigset_t *m))
NOSYS(int, select, (int n, fd_set *restrict r, fd_set *restrict w, fd_set *restrict e,
	struct timeval *restrict t))
NOSYS(int, pselect, (int n, fd_set *restrict r, fd_set *restrict w, fd_set *restrict e,
	const struct timespec *restrict t, const sigset_t *restrict m))

/* scheduling */
NOSYS(int, sched_get_priority_max, (int p))
NOSYS(int, sched_get_priority_min, (int p))
NOSYS(int, sched_getcpu, (void))
NOSYS(int, sched_getparam, (pid_t p, struct sched_param *s))
NOSYS(int, sched_getscheduler, (pid_t p))
NOSYS(int, sched_rr_get_interval, (pid_t p, struct timespec *t))
NOSYS(int, sched_setparam, (pid_t p, const struct sched_param *s))
NOSYS(int, sched_setscheduler, (pid_t p, int pol, const struct sched_param *s))
NOSYS(int, sched_getaffinity, (pid_t p, size_t n, cpu_set_t *s))
NOSYS(int, sched_setaffinity, (pid_t p, size_t n, const cpu_set_t *s))

/* timers and clocks */
NOSYS(int, clock_settime, (clockid_t c, const struct timespec *t))
NOSYS(int, settimeofday, (const struct timeval *t, const struct timezone *z))
NOSYS_E(int, clock_getcpuclockid, (pid_t p, clockid_t *c))
NOSYS(int, timer_create, (clockid_t c, struct sigevent *restrict e, timer_t *restrict t))
NOSYS(int, timer_delete, (timer_t t))
NOSYS(int, timer_getoverrun, (timer_t t))
NOSYS(int, timer_gettime, (timer_t t, struct itimerspec *v))
NOSYS(int, timer_settime, (timer_t t, int f, const struct itimerspec *restrict v,
	struct itimerspec *restrict o))
NOSYS(int, getitimer, (int w, struct itimerval *v))
NOSYS(int, setitimer, (int w, const struct itimerval *restrict v, struct itimerval *restrict o))
NOSYS(clock_t, times, (struct tms *t))

/* message queues, pseudo terminals, misc */
NOSYS(mqd_t, mq_open, (const char *n, int f, ...))
NOSYS(int, mq_close, (mqd_t q))
NOSYS(int, mq_unlink, (const char *n))
NOSYS(int, mq_notify, (mqd_t q, const struct sigevent *e))
NOSYS(int, mq_setattr, (mqd_t q, const struct mq_attr *restrict a, struct mq_attr *restrict o))
NOSYS(int, mq_timedsend, (mqd_t q, const char *m, size_t l, unsigned p, const struct timespec *t))
NOSYS(ssize_t, mq_timedreceive, (mqd_t q, char *restrict m, size_t l, unsigned *restrict p,
	const struct timespec *restrict t))
NOSYS(int, posix_openpt, (int flags))
int grantpt(int fd) { errno = ENOSYS; return -1; }
NOSYS(int, unlockpt, (int fd))
int __ptsname_r(int fd, char *buf, size_t len) { return ENOTTY; }
weak_alias(__ptsname_r, ptsname_r);
NOSYS(int, prctl, (int op, ...))
NOSYS(int, clock_adjtime, (clockid_t c, struct timex *t))
NOSYS(int, __dup3, (int a, int b, int f))

/* name services: the kernel resolves names itself (call 354); the C library does not ask */
int __res_msend(int n, const unsigned char *const *q, const int *ql, unsigned char *const *a,
	int *al, int alen)
{
	return -1;
}
int __res_msend_rc(int n, const unsigned char *const *q, const int *ql, unsigned char *const *a,
	int *al, int alen, const void *conf)
{
	return -1;
}
int __rtnetlink_enumerate(int link_af, int addr_af, int (*cb)(void *ctx, void *h), void *ctx)
{
	return -1;
}

/* system information (used by sysconf) */
int __lsysinfo(struct sysinfo *si) { __builtin_memset(si, 0, sizeof *si); return 0; }
NOSYS(int, sysinfo, (struct sysinfo *si))
