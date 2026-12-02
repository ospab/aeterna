/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 ospab
 *
 * Threads on ospab.os: a program has exactly one thread (docs/en/syscall-abi.md, "one thread per
 * process for now"). There is no futex, no clone, no signals. This file replaces the musl files
 * of src/thread that used Linux calls:
 *   __wait, __timedwait, pthread_create (fails with EAGAIN), pthread_cancel, pthread_kill,
 *   pthread_sigmask, pthread_mutex_{trylock,unlock,timedlock}, pthread_barrier_wait,
 *   pthread_cond_timedwait, pthread_*schedparam, pthread_mutexattr_set{protocol,robust},
 *   synccall, thrd_yield, __syscall_cp, __set_thread_area, syscall_cp.s, clone.s, __unmapself.s.
 * Locks work (they protect against re-entry); a wait that no other thread can end either times
 * out or yields forever, which is what a deadlock does on any system.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <threads.h>
#include <time.h>
#include "pthread_impl.h"
#include "stdio_impl.h"
#include "libc.h"

void __oos_yield(void)
{
	oos_syscall0(OOS_SYS_YIELD);
}

/* The thread pointer: the kernel keeps FS base per task (call 380). */
int __set_thread_area(void *p)
{
	return oos_syscall1(OOS_SYS_SET_FS_BASE, (long)p) < 0 ? -1 : 0;
}

/* Time left until `at` on clock `clk`: 0 = still waiting (ns left in *ns), ETIMEDOUT = past. */
static int until(clockid_t clk, const struct timespec *at, long long *ns)
{
	struct timespec now;
	if (at->tv_nsec < 0 || at->tv_nsec >= 1000000000L) return EINVAL;
	if (__clock_gettime(clk, &now)) return EINVAL;
	*ns = (at->tv_sec - now.tv_sec) * 1000000000LL + (at->tv_nsec - now.tv_nsec);
	return *ns <= 0 ? ETIMEDOUT : 0;
}

static void nap(long long ns)
{
	long long ms = (ns + 999999) / 1000000;
	oos_syscall1(OOS_SYS_SLEEP_MS, ms > 10 ? 10 : ms);
}

void __wait(volatile int *addr, volatile int *waiters, int val, int priv)
{
	if (waiters) a_inc(waiters);
	while (*addr == val) __oos_yield();
	if (waiters) a_dec(waiters);
}

int __timedwait_cp(volatile int *addr, int val, clockid_t clk, const struct timespec *at, int priv)
{
	long long ns;
	if (!at) {
		while (*addr == val) __oos_yield();
		return 0;
	}
	while (*addr == val) {
		int r = until(clk, at, &ns);
		if (r) return r;
		nap(ns);
	}
	return 0;
}

int __timedwait(volatile int *addr, int val, clockid_t clk, const struct timespec *at, int priv)
{
	return __timedwait_cp(addr, val, clk, at, priv);
}

/* ---- the single thread's bookkeeping that musl keeps in pthread_create.c ---- */

static void dummy_0(void) {}
weak_alias(dummy_0, __acquire_ptc);
weak_alias(dummy_0, __release_ptc);
weak_alias(dummy_0, __pthread_tsd_run_dtors);
weak_alias(dummy_0, __do_orphaned_stdio_locks);
weak_alias(dummy_0, __dl_thread_cleanup);
weak_alias(dummy_0, __membarrier_init);

void __tl_lock(void) {}
void __tl_unlock(void) {}
void __tl_sync(pthread_t td) {}

void __synccall(void (*func)(void *), void *ctx) { func(ctx); }

void __do_cleanup_push(struct __ptcb *cb)
{
	struct pthread *self = __pthread_self();
	cb->__next = self->cancelbuf;
	self->cancelbuf = cb;
}

void __do_cleanup_pop(struct __ptcb *cb)
{
	__pthread_self()->cancelbuf = cb->__next;
}

static volatile size_t dummy = 0;
weak_alias(dummy, __pthread_tsd_size);
static void *dummy_tsd[1] = { 0 };
weak_alias(dummy_tsd, __pthread_tsd_main);

static FILE *volatile dummy_file = 0;
weak_alias(dummy_file, __stdin_used);
weak_alias(dummy_file, __stdout_used);
weak_alias(dummy_file, __stderr_used);

_Noreturn void __pthread_exit(void *result)
{
	/* the only thread: the program ends */
	exit(0);
}
weak_alias(__pthread_exit, pthread_exit);

int __pthread_create(pthread_t *restrict res, const pthread_attr_t *restrict attrp,
	void *(*entry)(void *), void *restrict arg)
{
	return EAGAIN;
}
weak_alias(__pthread_create, pthread_create);

long __cancel(void)
{
	__pthread_exit(PTHREAD_CANCELED);
}

int pthread_cancel(pthread_t t) { return ENOSYS; }

int pthread_kill(pthread_t t, int sig)
{
	if (sig + 0U >= _NSIG) return EINVAL;
	if (t != __pthread_self()) return ESRCH;
	return sig ? raise(sig) : 0;
}

int pthread_sigmask(int how, const sigset_t *restrict set, sigset_t *restrict old)
{
	if (set && (unsigned)how - SIG_BLOCK > 2U) return EINVAL;
	if (old) sigemptyset(old);
	return 0;
}

int pthread_getschedparam(pthread_t t, int *restrict policy, struct sched_param *restrict param)
{
	return ENOSYS;
}
int pthread_setschedparam(pthread_t t, int policy, const struct sched_param *param) { return ENOSYS; }
int pthread_setschedprio(pthread_t t, int prio) { return ENOSYS; }

int pthread_mutexattr_setprotocol(pthread_mutexattr_t *a, int protocol)
{
	if (protocol == PTHREAD_PRIO_NONE) return 0;
	return protocol == PTHREAD_PRIO_INHERIT || protocol == PTHREAD_PRIO_PROTECT ? ENOTSUP : EINVAL;
}

int pthread_mutexattr_setrobust(pthread_mutexattr_t *a, int robust)
{
	if (robust + 0U > 1U) return EINVAL;
	if (robust) return ENOTSUP;
	a->__attr &= ~4;
	return 0;
}

void thrd_yield(void) { __oos_yield(); }

/* ---- mutexes: owner is the thread id, recursion count in _m_count ---- */

int __pthread_mutex_trylock_owner(pthread_mutex_t *m)
{
	int type = m->_m_type;
	int tid = __pthread_self()->tid;
	int own = m->_m_lock & 0x3fffffff;

	if (own == tid && (type & 3) == PTHREAD_MUTEX_RECURSIVE) {
		if ((unsigned)m->_m_count >= INT_MAX) return EAGAIN;
		m->_m_count++;
		return 0;
	}
	if (m->_m_lock) return EBUSY;
	m->_m_lock = tid;
	return 0;
}

int __pthread_mutex_trylock(pthread_mutex_t *m)
{
	if ((m->_m_type & 15) == PTHREAD_MUTEX_NORMAL)
		return a_cas(&m->_m_lock, 0, EBUSY) & EBUSY;
	return __pthread_mutex_trylock_owner(m);
}
weak_alias(__pthread_mutex_trylock, pthread_mutex_trylock);

int __pthread_mutex_unlock(pthread_mutex_t *m)
{
	int type = m->_m_type & 15;
	if (type != PTHREAD_MUTEX_NORMAL) {
		if ((m->_m_lock & 0x3fffffff) != __pthread_self()->tid) return EPERM;
		if ((type & 3) == PTHREAD_MUTEX_RECURSIVE && m->_m_count)
			return m->_m_count--, 0;
	}
	a_store(&m->_m_lock, 0);
	return 0;
}
weak_alias(__pthread_mutex_unlock, pthread_mutex_unlock);

int __pthread_mutex_timedlock(pthread_mutex_t *restrict m, const struct timespec *restrict at)
{
	int r;
	long long ns;
	if ((m->_m_type & 15) == PTHREAD_MUTEX_NORMAL && !a_cas(&m->_m_lock, 0, EBUSY))
		return 0;
	if ((m->_m_type & 3) == PTHREAD_MUTEX_ERRORCHECK
	    && (m->_m_lock & 0x3fffffff) == __pthread_self()->tid)
		return EDEADLK;
	for (;;) {
		r = __pthread_mutex_trylock(m);
		if (r != EBUSY) return r;
		if (at) {
			r = until(CLOCK_REALTIME, at, &ns);
			if (r) return r;
		}
		__oos_yield();
	}
}
weak_alias(__pthread_mutex_timedlock, pthread_mutex_timedlock);

/* ---- barriers and condition variables ---- */

int pthread_barrier_wait(pthread_barrier_t *b)
{
	int limit = b->_b_limit;
	if (!(limit & INT_MAX)) return PTHREAD_BARRIER_SERIAL_THREAD;
	for (;;) __oos_yield(); /* the other threads can never come */
}

int __private_cond_signal(pthread_cond_t *c, int n)
{
	return 0;
}

int __pthread_cond_timedwait(pthread_cond_t *restrict c, pthread_mutex_t *restrict m,
	const struct timespec *restrict ts)
{
	long long ns;
	int r;
	if (ts && (ts->tv_nsec < 0 || ts->tv_nsec >= 1000000000L)) return EINVAL;
	if ((m->_m_type & 15) != PTHREAD_MUTEX_NORMAL
	    && (m->_m_lock & 0x3fffffff) != __pthread_self()->tid)
		return EPERM;
	pthread_mutex_unlock(m);
	if (!ts) for (;;) __oos_yield(); /* nobody can signal */
	while (!(r = until(c->_c_clock, ts, &ns))) nap(ns);
	pthread_mutex_lock(m);
	return r;
}
weak_alias(__pthread_cond_timedwait, pthread_cond_timedwait);
