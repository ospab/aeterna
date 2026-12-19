/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 ospab
 *
 * c-net: sockets of the C library.
 *   c-net            checks: TCP and UDP over loopback, poll, select, socketpair, errors
 *   c-net HOST       the first line of the answer of a web server, by name */
#include <arpa/inet.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <netinet/in.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/uio.h>
#include <time.h>
#include <unistd.h>

static int failed;

static void check(const char *what, int ok)
{
	int e = errno;
	if (ok) printf("ok    %s\n", what);
	else printf("FAIL  %s (errno %d, %s)\n", what, e, strerror(e));
	failed += !ok;
}

static int events(int fd, int want, int ms)
{
	struct pollfd p = { .fd = fd, .events = want };
	int r = poll(&p, 1, ms);
	return r < 0 ? -1 : p.revents;
}

static int fetch(const char *host)
{
	struct addrinfo hint = { .ai_family = AF_INET, .ai_socktype = SOCK_STREAM }, *list;
	char buf[1024];
	int r = getaddrinfo(host, "80", &hint, &list), fd;
	if (r) {
		printf("%s: %s\n", host, gai_strerror(r));
		return 1;
	}
	printf("%s is %s\n", host, inet_ntoa(((struct sockaddr_in *)list->ai_addr)->sin_addr));
	fd = socket(list->ai_family, list->ai_socktype, 0);
	if (fd < 0 || connect(fd, list->ai_addr, list->ai_addrlen)) {
		perror(fd < 0 ? "socket" : "connect");
		if (fd >= 0) close(fd);
		freeaddrinfo(list);
		return 1;
	}
	freeaddrinfo(list);
	if (dprintf(fd, "GET / HTTP/1.0\r\nHost: %s\r\n\r\n", host) < 0) {
		perror("send HTTP request");
		close(fd);
		return 1;
	}
	FILE *f = fdopen(fd, "r");
	if (!f) {
		perror("fdopen");
		close(fd);
		return 1;
	}
	if (!fgets(buf, sizeof buf, f) || strncmp(buf, "HTTP/", 5) || !strchr(buf, '\n')) {
		fprintf(stderr, "c-net: no complete HTTP status line\n");
		fclose(f);
		return 1;
	}
	fputs(buf, stdout);
	long n = 0;
	while ((r = fread(buf, 1, sizeof buf, f)) > 0) n += r;
	int failed = ferror(f);
	if (fclose(f) || failed) {
		fprintf(stderr, "c-net: error while receiving HTTP response\n");
		return 1;
	}
	printf("%ld more bytes\n", n);
	return 0;
}

static void tcp(void)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) }, b;
	socklen_t l = sizeof a;
	char buf[4096];
	int s = socket(AF_INET, SOCK_STREAM, 0), c, d, r, e, one = 1;

	check("socket", s > 2);
	check("setsockopt", !setsockopt(s, SOL_SOCKET, SO_REUSEADDR, &one, sizeof one));
	check("bind to a free port", !bind(s, (void *)&a, sizeof a) && !getsockname(s, (void *)&a, &l) && a.sin_port);
	check("listen", !listen(s, 5));
	check("no connection yet", events(s, POLLIN, 0) == 0);
	fcntl(s, F_SETFL, O_NONBLOCK);
	check("accept does not wait", accept(s, 0, 0) < 0 && errno == EAGAIN);
	fcntl(s, F_SETFL, 0);

	c = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK, 0);
	r = connect(c, (void *)&a, sizeof a);
	check("connect without waiting", !r || errno == EINPROGRESS);
	check("poll: connected", events(c, POLLOUT, 2000) & POLLOUT);
	l = sizeof e;
	check("SO_ERROR is 0", !getsockopt(c, SOL_SOCKET, SO_ERROR, &e, &l) && e == 0);
	check("second connect", connect(c, (void *)&a, sizeof a) < 0 && errno == EISCONN);
	check("poll: the listener has one", events(s, POLLIN, 2000) == POLLIN);
	l = sizeof b;
	d = accept(s, (void *)&b, &l);
	check("accept", d > 2 && b.sin_addr.s_addr == htonl(INADDR_LOOPBACK));
	l = sizeof a;
	struct sockaddr_in me;
	check("the names match", !getsockname(c, (void *)&me, &l) && me.sin_port == b.sin_port);

	check("recv does not wait", recv(c, buf, 1, 0) < 0 && errno == EAGAIN);
	check("write", write(d, "hello", 5) == 5);
	check("poll: data", events(c, POLLIN, 2000) & POLLIN);
	check("recv, peek", recv(c, buf, 5, MSG_PEEK) == 5 && recv(c, buf, 5, 0) == 5 && !memcmp(buf, "hello", 5));

	struct iovec v[2] = { { "ab", 2 }, { "cde", 3 } };
	struct msghdr m = { .msg_iov = v, .msg_iovlen = 2 };
	check("sendmsg", sendmsg(c, &m, 0) == 5);
	check("recv, all", recv(d, buf, 5, MSG_WAITALL) == 5 && !memcmp(buf, "abcde", 5));

	/* more than the buffers take */
	long sent = 0, got = 0;
	memset(buf, 'x', sizeof buf);
	while ((r = write(c, buf, sizeof buf)) > 0 && sent < 1 << 20) sent += r;
	check("a full connection does not take more", r < 0 && errno == EAGAIN && sent > 0);
	while (got < sent && (r = read(d, buf, sizeof buf)) > 0) got += r;
	check("all of it arrives", got == sent);

	struct timeval t = { 0, 200000 };
	struct timespec t0, t1;
	setsockopt(d, SOL_SOCKET, SO_RCVTIMEO, &t, sizeof t);
	clock_gettime(CLOCK_MONOTONIC, &t0);
	r = recv(d, buf, 1, 0);
	clock_gettime(CLOCK_MONOTONIC, &t1);
	long ms = (t1.tv_sec - t0.tv_sec) * 1000 + (t1.tv_nsec - t0.tv_nsec) / 1000000;
	check("SO_RCVTIMEO", r < 0 && errno == EAGAIN && ms >= 150 && ms < 1000);

	check("shutdown", !shutdown(c, SHUT_WR));
	check("the end of the stream", read(d, buf, 1) == 0);
	check("the other direction still works", write(d, "z", 1) == 1 && events(c, POLLIN, 2000) && read(c, buf, 1) == 1 && buf[0] == 'z');
	close(d);
	check("poll: closed", events(c, POLLIN, 2000) & (POLLIN | POLLHUP));
	check("the end here too", read(c, buf, 1) == 0);
	close(c);
	close(s);

	c = socket(AF_INET, SOCK_STREAM, 0);
	check("nobody listens now", connect(c, (void *)&a, sizeof a) < 0 && errno == ECONNREFUSED);
	close(c);
}

static void udp(void)
{
	struct sockaddr_in a = { .sin_family = AF_INET, .sin_addr.s_addr = htonl(INADDR_LOOPBACK) }, b;
	socklen_t l = sizeof a;
	char buf[64];
	int s = socket(AF_INET, SOCK_DGRAM, 0), c = socket(AF_INET, SOCK_DGRAM, 0);
	fd_set rd;
	struct timeval t = { 2, 0 };

	check("UDP bind", !bind(s, (void *)&a, sizeof a) && !getsockname(s, (void *)&a, &l) && a.sin_port);
	check("sendto", sendto(c, "ping", 4, 0, (void *)&a, sizeof a) == 4);
	FD_ZERO(&rd);
	FD_SET(s, &rd);
	FD_SET(c, &rd);
	check("select", select((s > c ? s : c) + 1, &rd, 0, 0, &t) == 1 && FD_ISSET(s, &rd) && !FD_ISSET(c, &rd));
	l = sizeof b;
	check("recvfrom", recvfrom(s, buf, sizeof buf, 0, (void *)&b, &l) == 4 && !memcmp(buf, "ping", 4));
	check("answer to the sender", sendto(s, "pong", 4, 0, (void *)&b, l) == 4 && recv(c, buf, sizeof buf, 0) == 4);
	check("too long", sendto(c, buf, 9000, 0, (void *)&a, sizeof a) < 0 && errno == EMSGSIZE);
	close(s);
	close(c);
}

int main(int argc, char **argv)
{
	int sv[2];
	char buf[8];
	if (argc > 1) return fetch(argv[1]);

	tcp();
	udp();

	check("socketpair", !socketpair(AF_UNIX, SOCK_STREAM, 0, sv));
	check("both directions", write(sv[0], "a", 1) == 1 && write(sv[1], "b", 1) == 1
	      && read(sv[1], buf, 8) == 1 && buf[0] == 'a' && read(sv[0], buf, 8) == 1 && buf[0] == 'b');
	close(sv[1]);
	check("the other end is gone", read(sv[0], buf, 8) == 0 && (events(sv[0], POLLIN, 0) & POLLHUP));
	close(sv[0]);

	check("no IPv6", socket(AF_INET6, SOCK_STREAM, 0) < 0 && errno == EAFNOSUPPORT);
	check("a closed descriptor", events(40, POLLIN, 0) == POLLNVAL);
	check("not a socket", recv(1, buf, 1, 0) < 0 && errno == ENOTSOCK);
	printf(failed ? "%d FAILED\n" : "all passed\n", failed);
	return failed != 0;
}
