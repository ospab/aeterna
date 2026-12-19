/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 ospab
 *
 * Native joinable threads and synchronization for the musl overlay.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <pthread.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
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

void __wait(volatile int *addr, volatile int *waiters, int val, int priv)
{
	if (waiters) a_inc(waiters);
	while (*addr == val) __futexwait(addr, val, priv);
	if (waiters) a_dec(waiters);
}

int __timedwait_cp(volatile int *addr, int val, clockid_t clk, const struct timespec *at, int priv)
{
	long long ns, ms;
	long r;
	if (!at) {
		while (*addr == val) __futexwait(addr, val, priv);
		return 0;
	}
	while (*addr == val) {
		int expired = until(clk, at, &ns);
		if (expired) return expired;
		ms = ns / 1000000 + (ns % 1000000 != 0);
		r = oos_syscall3(OOS_SYS_FUTEX_WAIT, (long)addr, (unsigned)val, ms);
		if (r == -OOS_E_TIMEOUT) continue;
		if (r < 0 && r != -OOS_E_WOULD_BLOCK) return EINVAL;
	}
	return 0;
}

int __timedwait(volatile int *addr, int val, clockid_t clk, const struct timespec *at, int priv)
{
	return __timedwait_cp(addr, val, clk, at, priv);
}

/* ---- thread-list bookkeeping ---- */

static void dummy_0(void) {}
weak_alias(dummy_0, __acquire_ptc);
weak_alias(dummy_0, __release_ptc);
weak_alias(dummy_0, __pthread_tsd_run_dtors);
weak_alias(dummy_0, __do_orphaned_stdio_locks);
weak_alias(dummy_0, __dl_thread_cleanup);
weak_alias(dummy_0, __membarrier_init);

static unsigned tl_lock_depth;

void __tl_lock(void)
{
	int tid = __pthread_self()->tid;
	int owner;
	while ((owner = a_cas(&__thread_list_lock, 0, tid))) {
		if (owner == tid) {
			tl_lock_depth++;
			return;
		}
		__wait(&__thread_list_lock, 0, owner, 1);
	}
}

void __tl_unlock(void)
{
	if (tl_lock_depth) {
		tl_lock_depth--;
		return;
	}
	a_store(&__thread_list_lock, 0);
	__wake(&__thread_list_lock, 1, 1);
}

void __tl_sync(pthread_t td)
{
	__tl_lock();
	__tl_unlock();
}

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
	pthread_t self = __pthread_self();
	self->canceldisable = 1;
	self->cancelasync = 0;
	while (self->cancelbuf) {
		struct __ptcb *cb = self->cancelbuf;
		self->cancelbuf = cb->__next;
		cb->__f(cb->__x);
	}
	__pthread_tsd_run_dtors();

	__tl_lock();
	if (self->next == self) {
		__tl_unlock();
		exit(0);
	}
	__do_orphaned_stdio_locks();
	__dl_thread_cleanup();
	self->prev->next = self->next;
	self->next->prev = self->prev;
	libc.threads_minus_1--;
	__tl_unlock();

	/* Only a successful native join can authorize freeing this stack/TLS. */
	oos_syscall1(OOS_SYS_THREAD_EXIT, (long)(uintptr_t)result);
	a_crash();
	for (;;) {}
}
weak_alias(__pthread_exit, pthread_exit);

struct start_args {
	void *(*entry)(void *);
	void *arg;
	int c11;
	volatile int ready;
};

static _Noreturn void start_thread(void *p)
{
	struct start_args *start = p;
	__wait(&start->ready, 0, 0, 1);
	a_barrier();
	if (start->c11) {
		int (*entry)(void *) = (int (*)(void *))start->entry;
		__pthread_exit((void *)(intptr_t)entry(start->arg));
	}
	__pthread_exit(start->entry(start->arg));
}

static void init_file_lock(FILE *file)
{
	if (file && file->lock < 0) file->lock = 0;
}

int __pthread_create(pthread_t *restrict res, const pthread_attr_t *restrict attrp,
	void *(*entry)(void *), void *restrict arg)
{
	int c11 = attrp == __ATTRP_C11_THREAD;
	if (!libc.can_do_threads) return ENOSYS;
	if (c11) attrp = 0;
	if (attrp && (attrp->_a_detach || attrp->_a_sched)) return ENOTSUP;

	int saved_errno = errno;
	__acquire_ptc();
	size_t stack_size = attrp ? attrp->_a_stacksize : __default_stacksize;
	if (stack_size < PTHREAD_STACK_MIN) {
		__release_ptc();
		return EINVAL;
	}
	size_t owned_stack = attrp && attrp->_a_stackaddr ? 0 : stack_size;
	size_t limit = PTRDIFF_MAX;
	size_t tsd_size = __pthread_tsd_size;
	int error = EAGAIN;
	if (tsd_size > limit - sizeof(struct start_args) - 15) goto out;
	limit -= tsd_size + sizeof(struct start_args) + 15;
	if (libc.tls_size > limit || owned_stack > limit - libc.tls_size) goto out;

	size_t size = sizeof(struct start_args) + 15 + tsd_size + libc.tls_size + owned_stack;
	unsigned char *map = __mmap(0, size, PROT_READ | PROT_WRITE,
		MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (map == MAP_FAILED) goto out;

	struct start_args *start = (void *)map;
	unsigned char *tsd = map + sizeof(*start);
	pthread_t td = __copy_tls(tsd + tsd_size);
	uintptr_t stack_top = owned_stack ? (uintptr_t)(map + size) : attrp->_a_stackaddr;
	stack_top &= ~(uintptr_t)15;
	pthread_t self = __pthread_self();
	td->self = td;
	td->map_base = map;
	td->map_size = size;
	td->stack = (void *)stack_top;
	td->stack_size = owned_stack ? owned_stack
		: stack_size - (attrp->_a_stackaddr - stack_top);
	td->tsd = (void **)tsd;
	td->locale = &libc.global_locale;
	td->canary = self->canary;
	td->sysinfo = self->sysinfo;
	td->robust_list.head = &td->robust_list.head;
	td->detach_state = DT_JOINABLE;
	*start = (struct start_args){ .entry = entry, .arg = arg, .c11 = c11 };

	__tl_lock();
	long tid = oos_syscall4(OOS_SYS_THREAD_CREATE, (long)(uintptr_t)start_thread,
		(long)stack_top, (long)(uintptr_t)start, (long)(uintptr_t)TP_ADJ(td));
	if (tid < 0) {
		__tl_unlock();
		oos_ret(tid, EAGAIN);
		error = errno == ENOMEM ? EAGAIN : errno;
		__munmap(map, size);
		goto out;
	}

	if (!libc.threaded) {
		for (FILE *file = *__ofl_lock(); file; file = file->next)
			init_file_lock(file);
		__ofl_unlock();
		init_file_lock(__stdin_used);
		init_file_lock(__stdout_used);
		init_file_lock(__stderr_used);
		self->tsd = __pthread_tsd_main;
		libc.threaded = 1;
	}
	libc.need_locks = 1;
	libc.threads_minus_1++;
	td->tid = tid;
	td->prev = self;
	td->next = self->next;
	td->next->prev = td;
	self->next = td;
	*res = td;
	a_store(&start->ready, 1);
	__wake(&start->ready, 1, 1);
	__tl_unlock();
	error = 0;
out:
	__release_ptc();
	errno = saved_errno;
	return error;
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
	return a_cas(&m->_m_lock, 0, tid) ? EBUSY : 0;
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
	__wake(&m->_m_lock, 1, 1);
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
	int generation;
	if (limit < 0) return ENOTSUP; /* Cross-process futexes are not available. */
	if (!limit) return PTHREAD_BARRIER_SERIAL_THREAD;
	while (a_cas(&b->_b_lock, 0, 1))
		__wait(&b->_b_lock, &b->_b_waiters, 1, 1);
	generation = b->_b_waiters2;
	if (++b->_b_count == limit + 1) {
		b->_b_count = 0;
		a_inc(&b->_b_waiters2);
		a_store(&b->_b_lock, 0);
		__wake(&b->_b_lock, 1, 1);
		__wake(&b->_b_waiters2, -1, 1);
		return PTHREAD_BARRIER_SERIAL_THREAD;
	}
	a_store(&b->_b_lock, 0);
	__wake(&b->_b_lock, 1, 1);
	__wait(&b->_b_waiters2, 0, generation, 1);
	return 0;
}

int __private_cond_signal(pthread_cond_t *c, int n)
{
	if (c->_c_waiters) {
		a_inc(&c->_c_seq);
		__wake(&c->_c_seq, n, 1);
	}
	return 0;
}

int __pthread_cond_timedwait(pthread_cond_t *restrict c, pthread_mutex_t *restrict m,
	const struct timespec *restrict ts)
{
	int r, seq;
	if (ts && (ts->tv_nsec < 0 || ts->tv_nsec >= 1000000000L)) return EINVAL;
	if ((m->_m_type & 15) != PTHREAD_MUTEX_NORMAL
	    && (m->_m_lock & 0x3fffffff) != __pthread_self()->tid)
		return EPERM;
	seq = c->_c_seq;
	a_inc(&c->_c_waiters);
	pthread_mutex_unlock(m);
	r = __timedwait(&c->_c_seq, seq, c->_c_clock, ts, 1);
	a_dec(&c->_c_waiters);
	pthread_mutex_lock(m);
	return r;
}
weak_alias(__pthread_cond_timedwait, pthread_cond_timedwait);
