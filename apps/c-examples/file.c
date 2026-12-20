/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 ospab
 *
 * c-file [DIR]: size and times of files. Works on DIR/c-file.tmp (default: /tmp). */
#include <errno.h>
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/stat.h>
#include <sys/time.h>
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

int main(int argc, char **argv)
{
	const char *dir = argc > 1 ? argv[1] : "/tmp";
	char path[200], other[200], buf[100];
	struct stat st, st2;
	struct timespec t[2] = { { 0, UTIME_OMIT }, { 1600000000, 0 } };
	struct winsize w;
	time_t now = time(0);

	mkdir(dir, 0755);
	snprintf(path, sizeof path, "%s/c-file.tmp", dir);
	snprintf(other, sizeof other, "%s/c-file2.tmp", dir);

	int fd = open(path, O_RDWR | O_CREAT | O_TRUNC, 0644);
	check("create", fd > 2 && write(fd, "0123456789", 10) == 10);
	check("fstat: size", !fstat(fd, &st) && st.st_size == 10 && S_ISREG(st.st_mode));
	/* FAT counts in steps of two seconds */
	check("fstat: changed just now", st.st_mtime >= now - 3 && st.st_mtime <= now + 3);
	check("ftruncate: shorter", !ftruncate(fd, 4) && !fstat(fd, &st) && st.st_size == 4);
	check("ftruncate: longer", !ftruncate(fd, 5000) && !fstat(fd, &st) && st.st_size == 5000);
	memset(buf, 'x', sizeof buf);
	check("zeros behind the old end", pread(fd, buf, 10, 0) == 10 && !memcmp(buf, "0123\0\0\0\0\0\0", 10));
	check("futimens", !futimens(fd, t) && !fstat(fd, &st) && st.st_mtime == 1600000000);
	close(fd);
	check("stat: the same file", !stat(path, &st2) && st2.st_ino == st.st_ino && st2.st_mtime == st.st_mtime);

	fd = open(other, O_WRONLY | O_CREAT, 0644);
	close(fd);
	check("another file has another number", !stat(other, &st2) && st2.st_ino != st.st_ino);
	check("truncate by name", !truncate(path, 1) && !stat(path, &st) && st.st_size == 1);
	check("utimes: now", !utimes(path, 0) && !stat(path, &st) && st.st_mtime >= now - 3);
	fd = open(path, O_RDONLY);
	check("a file open for reading", ftruncate(fd, 0) < 0 && errno == EINVAL);
	close(fd);
	check("no such file", truncate("/tmp/not there", 0) < 0 && errno == ENOENT);
	check("stat of /", !stat("/", &st) && S_ISDIR(st.st_mode));
	unlink(path);
	unlink(other);

	if (isatty(1) && !ioctl(1, TIOCGWINSZ, &w)) printf("terminal: %d x %d\n", w.ws_col, w.ws_row);
	printf(failed ? "%d FAILED\n" : "all passed\n", failed);
	return failed != 0;
}
