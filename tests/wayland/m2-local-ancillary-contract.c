/* SPDX-License-Identifier: AGPL-3.0-only */
/* Optional local socket ancillary semantic test, not an implementation. */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdio.h>
#include <string.h>
#include <sys/socket.h>
#include <unistd.h>

static int read_plain(int fd, unsigned char *buf, size_t n)
{
	union {
		struct cmsghdr align;
		unsigned char bytes[CMSG_SPACE(sizeof(int))];
	} control;
	struct iovec iov = { .iov_base = buf, .iov_len = n };
	struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
		.msg_control = control.bytes, .msg_controllen = sizeof control.bytes };
	return recvmsg(fd, &msg, MSG_DONTWAIT) == (ssize_t)n
	    && msg.msg_controllen == 0 && !(msg.msg_flags & MSG_CTRUNC);
}

static int run(int expect_old)
{
	int pair[2], pipefd[2], result = 1;
	if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC | SOCK_NONBLOCK, 0, pair) != 0) {
		perror("socketpair"); return 1;
	}
	if (pipe2(pipefd, O_CLOEXEC) != 0) {
		perror("pipe2"); close(pair[0]); close(pair[1]); return 1;
	}

	unsigned char marker = 0x31, got[2];
	union {
		struct cmsghdr align;
		unsigned char bytes[CMSG_SPACE(sizeof(int))];
	} control = { 0 };
	struct iovec iov = { .iov_base = &marker, .iov_len = 1 };
	struct msghdr msg = { .msg_iov = &iov, .msg_iovlen = 1,
		.msg_control = control.bytes, .msg_controllen = sizeof control.bytes };
	struct cmsghdr *cmsg = CMSG_FIRSTHDR(&msg);
	cmsg->cmsg_level = SOL_SOCKET;
	cmsg->cmsg_type = SCM_RIGHTS;
	cmsg->cmsg_len = CMSG_LEN(sizeof(int));
	memcpy(CMSG_DATA(cmsg), &pipefd[0], sizeof(int));
	errno = 0;
	ssize_t sent = sendmsg(pair[0], &msg, MSG_DONTWAIT | MSG_NOSIGNAL);
	int saved = errno;
	if (expect_old) {
		if (sent != 1 || !read_plain(pair[1], got, 1) || got[0] != marker) goto done;
		puts("Old local ancillary: successful send only put the payload on the stream");
	} else {
		struct pollfd reader = { pair[1], POLLIN, 0 };
		if (sent != -1 || saved != EOPNOTSUPP || poll(&reader, 1, 0) != 0)
			goto done;
		puts("Local ancillary unsupported: rejected before any payload was queued");
	}
	if (fcntl(pipefd[0], F_GETFD) != FD_CLOEXEC) goto done;

	/* Verify unaffected multi-iov data and normal receive with a control buffer. */
	marker = 0x51;
	unsigned char end = 0x52;
	struct iovec plain[] = { iov, { .iov_base = &end, .iov_len = 1 } };
	msg = (struct msghdr){ .msg_iov = plain, .msg_iovlen = 2 };
	if (sendmsg(pair[0], &msg, MSG_DONTWAIT | MSG_NOSIGNAL) != 2
	    || !read_plain(pair[1], got, 2) || got[0] != marker || got[1] != end)
		goto done;
	puts("Plain local sendmsg/recvmsg still works and reports no ancillary data");
	result = 0;
done:
	if (result) fputs("Local ancillary fixture failed\n", stderr);
	close(pipefd[0]); close(pipefd[1]);
	close(pair[0]); close(pair[1]);
	return result;
}

int main(int argc, char **argv)
{
	if (argc == 1) return run(0);
	if (argc == 2 && !strcmp(argv[1], "--expect-old")) return run(1);
	return 2;
}
