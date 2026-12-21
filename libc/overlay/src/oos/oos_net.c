/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 ospab
 *
 * Sockets, poll and select, and name resolution on ospab.os kernel calls
 * (docs/en/syscall-abi.md, "Sockets as descriptors").
 * Replaces the musl files network/{socket,socketpair,bind,connect,listen,accept,accept4,shutdown,
 * getsockname,getpeername,getsockopt,setsockopt,recvfrom,sendto,recvmsg,sendmsg,recvmmsg,sendmmsg,
 * res_msend} and select/{poll,ppoll,select,pselect}. recv, send, getaddrinfo, gethostbyname and
 * the rest of network/ are musl's own and use these.
 *
 * IPv4 only, UDP and TCP. There are no signals: writing to a closed connection gives EPIPE and
 * never SIGPIPE, and no call ends with EINTR.
 */
#define _GNU_SOURCE
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <netinet/tcp.h>
#include <poll.h>
#include <stdint.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <time.h>
#include "oos_priv.h"

/* operations of sock_ctl */
enum { BIND = 1, CONNECT, LISTEN, ACCEPT, SHUTDOWN, INFO, ERROR, RECV_MS, SEND_MS };
/* flags of sock_write and sock_read */
enum { IO_NONBLOCK = 1, IO_PEEK = 2 };
/* states in the record of INFO */
enum { ST_OPEN = 1, ST_LISTENING, ST_CONNECTED, ST_PEER_CLOSED, ST_CLOSED, ST_CONNECTING };

#define MAX_DATAGRAM 1472

static long ctl(int fd, int op, long a, long b)
{
	return oos_syscall4(OOS_SYS_SOCK_CTL, fd, op, a, b);
}

static int fail(int e)
{
	errno = e;
	return -1;
}

static long net_ret(long r)
{
	if (r >= 0) return r;
	switch (-r) {
	case OOS_E_BUSY: return fail(EADDRINUSE);
	case OOS_E_IO: return fail(ENETUNREACH);
	case OOS_E_WRONG_TYPE: return fail(ENOTSOCK);
	case OOS_E_PEER_CLOSED: return fail(ECONNRESET);
	case OOS_E_NOT_SUPPORTED: return fail(EOPNOTSUPP);
	}
	return oos_ret(r, EIO);
}

struct info {
	unsigned char kind, state, zero[2], local_ip[4];
	uint16_t local_port, peer_port;
	unsigned char peer_ip[4];
	uint32_t unacked;
};

static int get_info(int fd, struct info *i)
{
	return net_ret(ctl(fd, INFO, (long)i, 0)) < 0 ? -1 : 0;
}

/* Why the connection ended, as errno. */
static int last_error(int fd)
{
	switch (ctl(fd, ERROR, 0, 0)) {
	case 1: return ECONNREFUSED;
	case 2: return ECONNRESET;
	case 3: return ETIMEDOUT;
	}
	return 0;
}

/* ---- addresses ---- */

static int get_addr(const struct sockaddr *a, socklen_t l, long *ip, long *port)
{
	const struct sockaddr_in *in = (const void *)a;
	if (!a) return fail(EFAULT);
	if (l < sizeof(sa_family_t)) return fail(EINVAL);
	if (a->sa_family != AF_INET) return fail(EAFNOSUPPORT);
	if (l < sizeof *in) return fail(EINVAL);
	*ip = ntohl(in->sin_addr.s_addr);
	*port = ntohs(in->sin_port);
	return 0;
}

/* `ip` as in memory, `port` in network order. */
static void put_addr(struct sockaddr *restrict a, socklen_t *restrict l, const unsigned char *ip, uint16_t port)
{
	struct sockaddr_in in = { .sin_family = AF_INET, .sin_port = port };
	if (!a || !l) return;
	memcpy(&in.sin_addr, ip, 4);
	memcpy(a, &in, *l < sizeof in ? *l : sizeof in);
	*l = sizeof in;
}

/* The ends of a socketpair have no names. */
static int unnamed(int fd, struct sockaddr *a, socklen_t *l)
{
	sa_family_t f = AF_UNIX;
	if (__oos_fdkind(fd) != OOS_KIND_PAIR) return 0;
	memcpy(a, &f, *l < sizeof f ? *l : sizeof f);
	*l = sizeof f;
	return 1;
}

/* ---- sockets ---- */

static long kflags(int t)
{
	return (t & SOCK_CLOEXEC ? 1 : 0) | (t & SOCK_NONBLOCK ? 2 : 0);
}

int socket(int domain, int type, int proto)
{
	int t = type & ~(SOCK_CLOEXEC | SOCK_NONBLOCK);
	if (domain != AF_INET) return fail(EAFNOSUPPORT);
	if (t != SOCK_STREAM && t != SOCK_DGRAM) return fail(EPROTONOSUPPORT);
	if (proto && proto != (t == SOCK_STREAM ? IPPROTO_TCP : IPPROTO_UDP)) return fail(EPROTONOSUPPORT);
	return net_ret(oos_syscall2(OOS_SYS_SOCKET, t == SOCK_STREAM ? 2 : 1, kflags(type)));
}

int socketpair(int domain, int type, int proto, int sv[2])
{
	if (domain != AF_UNIX) return fail(EOPNOTSUPP);
	if ((type & ~(SOCK_CLOEXEC | SOCK_NONBLOCK)) != SOCK_STREAM || proto != 0)
		return fail(EPROTONOSUPPORT);
	return net_ret(oos_syscall2(OOS_SYS_SOCKETPAIR, (long)sv, kflags(type)));
}

int bind(int fd, const struct sockaddr *a, socklen_t l)
{
	long ip, port, r;
	if (get_addr(a, l, &ip, &port)) return -1;
	r = ctl(fd, BIND, ip, port);
	/* it has an address already */
	struct info i;
	if (r == -OOS_E_BUSY && !get_info(fd, &i) && i.local_port) return fail(EINVAL);
	return net_ret(r);
}

int connect(int fd, const struct sockaddr *a, socklen_t l)
{
	struct info i;
	long ip, port, r;
	if (get_addr(a, l, &ip, &port)) return -1;
	if (!ip) ip = INADDR_LOOPBACK;
	r = ctl(fd, CONNECT, ip, port);
	if (r >= 0) return 0;
	switch (-r) {
	case OOS_E_WOULD_BLOCK: return fail(EINPROGRESS);
	case OOS_E_PEER_CLOSED: return fail(ECONNREFUSED);
	case OOS_E_INVALID_ARGUMENT: return fail(port ? EINVAL : ECONNREFUSED);
	case OOS_E_BUSY: /* not the first call: how the connection is doing */
		if (get_info(fd, &i)) return -1;
		if (i.state == ST_CONNECTING) return fail(EALREADY);
		if (i.state == ST_CLOSED && last_error(fd)) return fail(last_error(fd));
		return fail(EISCONN);
	}
	return net_ret(r);
}

int listen(int fd, int backlog)
{
	struct info i;
	if (get_info(fd, &i)) return -1;
	if (i.kind != 2) return fail(EOPNOTSUPP);
	if (i.state == ST_LISTENING) return 0;
	/* without bind: a free port */
	if (i.state == ST_OPEN && !i.local_port && net_ret(ctl(fd, BIND, 0, 0)) < 0) return -1;
	return net_ret(ctl(fd, LISTEN, 0, 0));
}

int accept4(int fd, struct sockaddr *restrict a, socklen_t *restrict l, int flags)
{
	unsigned char from[8];
	uint16_t port;
	long r;
	if (flags & ~(SOCK_CLOEXEC | SOCK_NONBLOCK)) return fail(EINVAL);
	r = net_ret(ctl(fd, ACCEPT, (long)from, kflags(flags)));
	if (r < 0) return errno == ECONNRESET ? fail(ECONNABORTED) : -1;
	memcpy(&port, from + 4, 2);
	put_addr(a, l, from, port);
	return r;
}

int accept(int fd, struct sockaddr *restrict a, socklen_t *restrict l)
{
	return accept4(fd, a, l, 0);
}

int shutdown(int fd, int how)
{
	long r = ctl(fd, SHUTDOWN, how, 0);
	if (r == -OOS_E_INVALID_ARGUMENT && how >= 0 && how <= 2) return fail(ENOTCONN);
	return net_ret(r);
}

int getsockname(int fd, struct sockaddr *restrict a, socklen_t *restrict l)
{
	struct info i;
	if (unnamed(fd, a, l)) return 0;
	if (get_info(fd, &i)) return -1;
	put_addr(a, l, i.local_ip, htons(i.local_port));
	return 0;
}

int getpeername(int fd, struct sockaddr *restrict a, socklen_t *restrict l)
{
	struct info i;
	if (unnamed(fd, a, l)) return 0;
	if (get_info(fd, &i)) return -1;
	if (i.state != ST_CONNECTED && i.state != ST_PEER_CLOSED) return fail(ENOTCONN);
	put_addr(a, l, i.peer_ip, htons(i.peer_port));
	return 0;
}

/* ---- options ---- */

int getsockopt(int fd, int level, int name, void *restrict v, socklen_t *restrict l)
{
	static const struct timeval none;
	static const struct linger no_linger;
	struct info i = { .kind = 2, .state = ST_CONNECTED };
	int pair = __oos_fdkind(fd) == OOS_KIND_PAIR;
	int n;
	if (!pair && get_info(fd, &i)) return -1;
	if (level == SOL_SOCKET) switch (name) {
	case SO_ERROR: n = pair ? 0 : last_error(fd); break;
	case SO_TYPE: n = i.kind == 2 ? SOCK_STREAM : SOCK_DGRAM; break;
	case SO_DOMAIN: n = pair ? AF_UNIX : AF_INET; break;
	case SO_PROTOCOL: n = pair ? 0 : i.kind == 2 ? IPPROTO_TCP : IPPROTO_UDP; break;
	case SO_ACCEPTCONN: n = i.state == ST_LISTENING; break;
	case SO_SNDBUF: case SO_RCVBUF: n = 16384; break;
	case SO_REUSEADDR: case SO_KEEPALIVE: case SO_BROADCAST: case SO_OOBINLINE: n = 0; break;
	case SO_RCVTIMEO: case SO_SNDTIMEO:
		if (*l > sizeof none) *l = sizeof none;
		memcpy(v, &none, *l);
		return 0;
	case SO_LINGER:
		if (*l > sizeof no_linger) *l = sizeof no_linger;
		memcpy(v, &no_linger, *l);
		return 0;
	default: return fail(ENOPROTOOPT);
	} else if (level == IPPROTO_TCP && name == TCP_NODELAY) {
		n = 1; /* the kernel never waits for more data */
	} else if (level == IPPROTO_TCP && name == TCP_MAXSEG) {
		n = 1460;
	} else {
		return fail(ENOPROTOOPT);
	}
	if (*l > sizeof n) *l = sizeof n;
	memcpy(v, &n, *l);
	return 0;
}

int setsockopt(int fd, int level, int name, const void *v, socklen_t l)
{
	long kind = __oos_fdkind(fd);
	if (kind < 0) return fail(EBADF);
	if (kind != OOS_KIND_SOCKET && kind != OOS_KIND_PAIR) return fail(ENOTSOCK);
	if (level == SOL_SOCKET && (name == SO_RCVTIMEO || name == SO_SNDTIMEO)) {
		struct timeval t;
		if (l < sizeof t) return fail(EINVAL);
		memcpy(&t, v, sizeof t);
		if (t.tv_sec < 0 || t.tv_usec < 0 || t.tv_usec >= 1000000) return fail(EDOM);
		return net_ret(ctl(fd, name == SO_RCVTIMEO ? RECV_MS : SEND_MS,
		                   t.tv_sec * 1000 + (t.tv_usec + 999) / 1000, 0));
	}
	/* Accepted without an effect: the port of a closed listener is free at once, the buffers
	 * have a fixed size, there are no keep-alive packets and no delays. */
	if (level == SOL_SOCKET) switch (name) {
	case SO_REUSEADDR: case SO_REUSEPORT: case SO_KEEPALIVE: case SO_BROADCAST: case SO_LINGER:
	case SO_SNDBUF: case SO_RCVBUF: case SO_OOBINLINE: case SO_PRIORITY:
		return 0;
	}
	if (level == IPPROTO_TCP || level == IPPROTO_IP) return 0;
	return fail(ENOPROTOOPT);
}

/* ---- data ---- */

static int is_datagram(int fd)
{
	struct info i;
	return __oos_fdkind(fd) == OOS_KIND_SOCKET && !get_info(fd, &i) && i.kind == 1;
}

ssize_t sendto(int fd, const void *b, size_t n, int flags, const struct sockaddr *a, socklen_t l)
{
	unsigned char to[8] = { 0 };
	long ip, port, r;
	if (flags & MSG_OOB) return fail(EOPNOTSUPP);
	if (a) {
		const struct sockaddr_in *in = (const void *)a;
		if (get_addr(a, l, &ip, &port)) return -1;
		memcpy(to, &in->sin_addr, 4);
		memcpy(to + 4, &in->sin_port, 2);
	}
	r = oos_syscall5(OOS_SYS_SOCK_WRITE, fd, (long)b, n, flags & MSG_DONTWAIT ? IO_NONBLOCK : 0, a ? (long)to : 0);
	if (r == -OOS_E_PEER_CLOSED) return fail(last_error(fd) ? last_error(fd) : EPIPE);
	if (r == -OOS_E_INVALID_ARGUMENT) {
		if (!is_datagram(fd)) return fail(ENOTCONN);
		return fail(n > MAX_DATAGRAM ? EMSGSIZE : a ? EINVAL : EDESTADDRREQ);
	}
	return net_ret(r);
}

ssize_t recvfrom(int fd, void *restrict b, size_t n, int flags, struct sockaddr *restrict a, socklen_t *restrict l)
{
	unsigned char from[8] = { 0 };
	uint16_t port;
	size_t done = 0;
	long r;
	if (flags & MSG_OOB) return fail(EOPNOTSUPP);
	for (;;) {
		long kf = (flags & MSG_DONTWAIT ? IO_NONBLOCK : 0) | (flags & MSG_PEEK ? IO_PEEK : 0);
		r = oos_syscall5(OOS_SYS_SOCK_READ, fd, (long)b + done, n - done, kf, (long)from);
		if (r <= 0) break;
		done += r;
		if (!(flags & MSG_WAITALL) || (flags & MSG_PEEK) || done >= n || is_datagram(fd)) break;
	}
	if (r < 0 && !done) {
		if (r == -OOS_E_PEER_CLOSED) return fail(last_error(fd) ? last_error(fd) : ECONNRESET);
		if (r == -OOS_E_INVALID_ARGUMENT) return fail(ENOTCONN);
		return net_ret(r);
	}
	if (a && l) {
		memcpy(&port, from + 4, 2);
		if (is_datagram(fd)) put_addr(a, l, from, port);
		else *l = 0;
	}
	return done;
}

ssize_t sendmsg(int fd, const struct msghdr *m, int flags)
{
	/* A local pair has no ancillary-data channel. Never claim that it
	 * delivered an associated descriptor, or emit its payload alone. */
	if (m->msg_controllen && __oos_fdkind(fd) == OOS_KIND_PAIR)
		return fail(EOPNOTSUPP);
	const struct sockaddr *a = m->msg_name;
	ssize_t total = 0, r;
	if (m->msg_iovlen == 1)
		return sendto(fd, m->msg_iov->iov_base, m->msg_iov->iov_len, flags, a, a ? m->msg_namelen : 0);
	if (is_datagram(fd)) {
		char buf[MAX_DATAGRAM];
		size_t n = 0;
		for (int i = 0; i < m->msg_iovlen; i++) {
			if (m->msg_iov[i].iov_len > sizeof buf - n) return fail(EMSGSIZE);
			memcpy(buf + n, m->msg_iov[i].iov_base, m->msg_iov[i].iov_len);
			n += m->msg_iov[i].iov_len;
		}
		return sendto(fd, buf, n, flags, a, a ? m->msg_namelen : 0);
	}
	for (int i = 0; i < m->msg_iovlen; i++) {
		if (!m->msg_iov[i].iov_len) continue;
		r = sendto(fd, m->msg_iov[i].iov_base, m->msg_iov[i].iov_len, flags, 0, 0);
		if (r < 0) return total ? total : r;
		total += r;
		if ((size_t)r < m->msg_iov[i].iov_len) break;
	}
	return total;
}

ssize_t recvmsg(int fd, struct msghdr *m, int flags)
{
	struct sockaddr *a = m->msg_name;
	ssize_t total = 0, r;
	m->msg_controllen = 0;
	m->msg_flags = 0;
	if (is_datagram(fd)) {
		/* The kernel sends and takes no larger ones. */
		char buf[1500];
		size_t off = 0;
		r = recvfrom(fd, buf, sizeof buf, flags, a, a ? &m->msg_namelen : 0);
		if (r < 0) return r;
		for (int i = 0; i < m->msg_iovlen && off < r; i++) {
			size_t n = r - off < m->msg_iov[i].iov_len ? r - off : m->msg_iov[i].iov_len;
			memcpy(m->msg_iov[i].iov_base, buf + off, n);
			off += n;
		}
		if (off < r) m->msg_flags |= MSG_TRUNC;
		return off;
	}
	m->msg_namelen = 0;
	for (int i = 0; i < m->msg_iovlen; i++) {
		if (!m->msg_iov[i].iov_len) continue;
		/* Only the first part waits, unless all of it is wanted. */
		r = recvfrom(fd, m->msg_iov[i].iov_base, m->msg_iov[i].iov_len,
		             total && !(flags & MSG_WAITALL) ? flags | MSG_DONTWAIT : flags, 0, 0);
		if (r <= 0) return total ? total : r;
		total += r;
		if ((size_t)r < m->msg_iov[i].iov_len || (flags & MSG_PEEK)) break;
	}
	return total;
}

int sendmmsg(int fd, struct mmsghdr *m, unsigned n, unsigned flags)
{
	unsigned i;
	for (i = 0; i < n; i++) {
		ssize_t r = sendmsg(fd, &m[i].msg_hdr, flags);
		if (r < 0) return i ? i : -1;
		m[i].msg_len = r;
	}
	return i;
}

int recvmmsg(int fd, struct mmsghdr *m, unsigned n, unsigned flags, struct timespec *t)
{
	unsigned i;
	for (i = 0; i < n; i++) {
		ssize_t r = recvmsg(fd, &m[i].msg_hdr, (flags & ~MSG_WAITFORONE) | (i ? MSG_DONTWAIT : 0));
		if (r < 0) return i ? i : -1;
		m[i].msg_len = r;
	}
	return i;
}

/* ---- waiting ---- */

/* struct pollfd and the event bits are the ones of the kernel call. */
static int kpoll(struct pollfd *f, nfds_t n, long ms)
{
	return oos_ret(oos_syscall3(OOS_SYS_POLL, (long)f, n, ms), EINVAL);
}

int poll(struct pollfd *f, nfds_t n, int ms)
{
	return kpoll(f, n, ms);
}

static long to_ms(const struct timespec *t)
{
	if (!t) return -1;
	if (t->tv_sec > INT_MAX) return (long)INT_MAX * 1000;
	return t->tv_sec * 1000 + (t->tv_nsec + 999999) / 1000000;
}

static int bad_time(const struct timespec *t)
{
	return t && (t->tv_sec < 0 || t->tv_nsec < 0 || t->tv_nsec >= 1000000000);
}

int ppoll(struct pollfd *f, nfds_t n, const struct timespec *t, const sigset_t *mask)
{
	if (bad_time(t)) return fail(EINVAL);
	return kpoll(f, n, to_ms(t));
}

int pselect(int n, fd_set *restrict rd, fd_set *restrict wr, fd_set *restrict ex,
	const struct timespec *restrict t, const sigset_t *restrict mask)
{
	struct pollfd f[OOS_MAX_FDS];
	int cnt = 0, hits = 0;
	if (n < 0 || n > FD_SETSIZE || bad_time(t)) return fail(EINVAL);
	for (int i = 0; i < n; i++) {
		int ev = (rd && FD_ISSET(i, rd) ? POLLIN : 0) | (wr && FD_ISSET(i, wr) ? POLLOUT : 0);
		if (!ev && !(ex && FD_ISSET(i, ex))) continue;
		if (i >= OOS_MAX_FDS) return fail(EBADF);
		f[cnt].fd = i;
		f[cnt].events = ev;
		f[cnt++].revents = 0;
	}
	if (kpoll(f, cnt, to_ms(t)) < 0) return -1;
	for (int i = 0; i < cnt; i++)
		if (f[i].revents & POLLNVAL) return fail(EBADF);
	if (ex) FD_ZERO(ex);
	for (int i = 0; i < cnt; i++) {
		int fd = f[i].fd, ev = f[i].events, re = f[i].revents;
		if (ev & POLLIN) {
			if (re & (POLLIN | POLLHUP | POLLERR)) hits++;
			else FD_CLR(fd, rd);
		}
		if (ev & POLLOUT) {
			if (re & (POLLOUT | POLLERR)) hits++;
			else FD_CLR(fd, wr);
		}
	}
	return hits;
}

int select(int n, fd_set *restrict rd, fd_set *restrict wr, fd_set *restrict ex, struct timeval *restrict tv)
{
	struct timespec t;
	if (tv) {
		if (tv->tv_sec < 0 || tv->tv_usec < 0) return fail(EINVAL);
		t.tv_sec = tv->tv_sec + tv->tv_usec / 1000000;
		t.tv_nsec = tv->tv_usec % 1000000 * 1000;
	}
	return pselect(n, rd, wr, ex, tv ? &t : 0, 0);
}

/* ---- names ----
 *
 * The resolver of musl makes DNS packets and asks a server. Here the kernel resolves names, with
 * its cache and the rights of the program: the question is taken out of the packet, and the
 * answer is put into one. */

struct lookup {
	char name[256];
	int len;
	long result;
	unsigned char ip[4];
};

/* `last`: the lookup before this one; getaddrinfo asks for A and AAAA of the same name. */
static int answer(const unsigned char *q, int ql, unsigned char *a, int cap, struct lookup *last)
{
	char name[256];
	int n = 0, p = 12, rcode = 0, found = 0;

	if (ql < 17 || ql + 16 > cap) return 0;
	while (p < ql && q[p]) {
		int len = q[p++];
		if (len > 63 || p + len >= ql || n + len + 1 >= sizeof name) return 0;
		memcpy(name + n, q + p, len);
		n += len;
		name[n++] = '.';
		p += len;
	}
	if (p + 5 > ql) return 0;
	if (n) n--;
	int type = q[p + 1] << 8 | q[p + 2];
	p += 5;

	if (type == 1 || type == 28) {
		if (last->len != n || memcmp(last->name, name, n)) {
			memcpy(last->name, name, n);
			last->len = n;
			last->result = oos_syscall3(OOS_SYS_NET_RESOLVE, (long)name, n, (long)last->ip);
		}
		long r = last->result;
		if (r ==-OOS_E_NOT_FOUND) rcode = 3;
		else if (r == -OOS_E_PERMISSION) rcode = 5;
		else if (r < 0) rcode = 2;
		found = r == 0 && type == 1; /* no IPv6 */
	} else {
		rcode = 3;
	}
	memcpy(a, q, p);
	a[2] = 0x80 | (q[2] & 1);
	a[3] = 0x80 | rcode;
	memset(a + 6, 0, 6);
	if (found) {
		static const unsigned char rr[12] = { 0xc0, 12, 0, 1, 0, 1, 0, 0, 0, 60, 0, 4 };
		a[7] = 1;
		memcpy(a + p, rr, 12);
		memcpy(a + p + 12, last->ip, 4);
		p += 16;
	}
	return p;
}

int __res_msend_rc(int n, const unsigned char *const *q, const int *ql, unsigned char *const *a,
	int *al, int alen, const void *conf)
{
	struct lookup last = { .len = -1 };
	for (int i = 0; i < n; i++) al[i] = answer(q[i], ql[i], a[i], alen, &last);
	return 0;
}

int __res_msend(int n, const unsigned char *const *q, const int *ql, unsigned char *const *a,
	int *al, int alen)
{
	return __res_msend_rc(n, q, ql, a, al, alen, 0);
}
