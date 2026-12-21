/* SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 ospab
 *
 * Pipes, descriptor duplication, processes: pipe, pipe2, dup, dup2, dup3, posix_spawn,
 * posix_spawnp, waitpid, wait4, popen, pclose (docs/en/syscall-abi.md, "Processes and
 * descriptors"; docs/en/dev/c-programs.md, "Processes").
 *
 * There is no fork and no exec: a process is started by the kernel call `spawn` (404), which
 * loads an ELF file and gives the child exactly the descriptors named in a map. posix_spawn
 * builds that map: the descriptors of the caller without FD_CLOEXEC, changed by the file
 * actions (addclose, adddup2, addopen, addclosefrom) in the order they were added.
 *
 * Replaces: stdio/popen.c (popen, pclose), unistd/{dup,dup2,dup3,pipe,pipe2}.c,
 * process/{posix_spawn,waitid}.c (waitid stays a stub), process/waitpid.c, linux/wait4.c,
 * internal/emulate_wait4.c.
 * addchdir changes only the child's path-based working directory and affects later actions.
 * Not implemented: addfchdir (ENOSYS), spawn attributes (ignored), signals (none exist).
 */
#define _GNU_SOURCE
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <oos/spawn.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/resource.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <unistd.h>
#include "stdio_impl.h"
#include "libc.h"
#include "oos_priv.h"
#include "../process/fdop.h"

extern char **__environ;

#define MAXFD OOS_MAX_FDS
#define FDOP_CLOSEFROM 6 /* AETERNA extension to the musl file-action list. */
#define SPAWN_CWD 4

/* ---- pipes and duplicates ---- */

static int do_pipe(int fd[2], int flags)
{
	unsigned int out[2];
	long kf = 0, r;
	if (flags & ~(O_CLOEXEC | O_NONBLOCK)) { errno = EINVAL; return -1; }
	if (flags & O_CLOEXEC) kf |= 1;
	if (flags & O_NONBLOCK) kf |= 2;
	r = oos_syscall2(OOS_SYS_PIPE, (long)out, kf);
	if (r < 0) return oos_ret(r, EMFILE);
	fd[0] = out[0];
	fd[1] = out[1];
	return 0;
}

int pipe(int fd[2]) { return do_pipe(fd, 0); }
int pipe2(int fd[2], int flags) { return do_pipe(fd, flags); }

int dup(int fd)
{
	return oos_ret(oos_syscall1(OOS_SYS_DUP, fd), EBADF);
}

int dup2(int a, int b)
{
	if (a == b) {
		long r = oos_syscall3(OOS_SYS_FCNTL, a, F_GETFD, 0);
		return r < 0 ? oos_ret(r, EBADF) : b;
	}
	return oos_ret(oos_syscall3(OOS_SYS_DUP3, a, b, 0), EBADF);
}

int __dup3(int a, int b, int flags)
{
	if (a == b || (flags & ~O_CLOEXEC)) { errno = EINVAL; return -1; }
	return oos_ret(oos_syscall3(OOS_SYS_DUP3, a, b, (flags & O_CLOEXEC) ? 1 : 0), EBADF);
}
weak_alias(__dup3, dup3);

/* ---- wait ---- */

pid_t waitpid(pid_t pid, int *status, int options)
{
	int st = 0;
	/* pid > 0: that child; anything else (-1, 0, a process group): any child */
	long r = oos_syscall3(OOS_SYS_WAIT, pid > 0 ? pid : -1, (long)&st, options & WNOHANG);
	if (r < 0) return oos_ret(r, ECHILD);
	if (r > 0 && status) *status = st;
	return r;
}

pid_t wait4(pid_t pid, int *status, int options, struct rusage *ru)
{
	if (ru) memset(ru, 0, sizeof *ru);
	return waitpid(pid, status, options);
}

/* ---- posix_spawn ---- */

struct oos_spawn_req {
	unsigned long long path_ptr, path_len;
	unsigned long long argv_ptr, argv_len, argc;
	unsigned long long envp_ptr, envp_len, envc;
	unsigned long long fdmap_ptr, fdmap_count;
	unsigned long long flags, caps;
};

/* The strings of v one after the other, each with its NUL. */
static char *pack(char *const v[], unsigned long long *len, unsigned long long *count)
{
	size_t n = 0, c = 0, o = 0;
	char *b;
	if (v) for (; v[c]; c++) n += strlen(v[c]) + 1;
	b = malloc(n ? n : 1);
	if (!b) return 0;
	if (v) for (size_t i = 0; i < c; i++) {
		size_t l = strlen(v[i]) + 1;
		memcpy(b + o, v[i], l);
		o += l;
	}
	*len = n;
	*count = c;
	return b;
}

static int spawn_errno(long r)
{
	switch (-r) {
	case OOS_E_NOT_FOUND: return ENOENT;
	case OOS_E_WRONG_TYPE: return ENOTDIR;
	case OOS_E_INVALID_ARGUMENT: return ENOEXEC; /* not an ELF file (or a bad request) */
	case OOS_E_PERMISSION: return EACCES;
	case OOS_E_NO_MEMORY: return ENOMEM;
	case OOS_E_BAD_HANDLE: return EBADF;
	case OOS_E_TABLE_FULL: return EAGAIN;
	case OOS_E_BAD_ADDRESS: return EFAULT;
	default: return EIO;
	}
}

/* Start `abs` (an absolute path) with the packed strings and the descriptor map. 0 or errno. */
static int spawn_abs(pid_t *pid, const char *abs, const struct oos_spawn_req *tmpl, const char *cwd)
{
	struct oos_spawn_req rq = *tmpl;
	rq.path_ptr = (unsigned long long)abs;
	rq.path_len = strlen(abs);
	if (cwd) rq.flags |= SPAWN_CWD;
	long r = oos_syscall3(OOS_SYS_SPAWN, (long)&rq, (long)cwd, cwd ? strlen(cwd) : 0);
	if (r < 0) return spawn_errno(r);
	*pid = r;
	return 0;
}

static int spawn_one(pid_t *pid, const char *path, const struct oos_spawn_req *tmpl, const char *cwd)
{
	char abs[OOS_PATH_MAX];
	long r = __oos_resolve_from(path, cwd, abs);
	if (r < 0) return -r;
	return spawn_abs(pid, abs, tmpl, cwd);
}

/* posix_spawnp: the file is searched in $PATH. */
static int spawn_search(pid_t *pid, const char *file, const struct oos_spawn_req *tmpl, const char *cwd)
{
	const char *path = getenv("PATH");
	size_t fl = strlen(file);
	int seen_acces = 0;
	if (!fl) return ENOENT;
	if (strchr(file, '/')) return spawn_one(pid, file, tmpl, cwd);
	if (!path) path = "/usr/bin:/bin";
	for (const char *p = path, *z; ; p = z + 1) {
		char buf[OOS_PATH_MAX];
		size_t l;
		z = strchr(p, ':');
		if (!z) z = p + strlen(p);
		l = z - p;
		if (l + fl + 2 <= sizeof buf) {
			int e;
			memcpy(buf, p, l);
			if (l) buf[l++] = '/';
			memcpy(buf + l, file, fl + 1);
			e = spawn_one(pid, buf, tmpl, cwd);
			if (e == EACCES) seen_acces = 1;
			else if (e != ENOENT && e != ENOTDIR) return e;
		}
		if (!*z) break;
	}
	return seen_acces ? EACCES : ENOENT;
}

int posix_spawn_file_actions_addclosefrom_np(posix_spawn_file_actions_t *fa, int fromfd)
{
	if (fromfd < 0) return EBADF;
	struct fdop *op = malloc(sizeof *op);
	if (!op) return ENOMEM;
	op->cmd = FDOP_CLOSEFROM;
	op->fd = fromfd;
	if ((op->next = fa->__actions)) op->next->prev = op;
	op->prev = 0;
	fa->__actions = op;
	return 0;
}

int posix_spawn(pid_t *restrict res, const char *restrict path,
	const posix_spawn_file_actions_t *fa, const posix_spawnattr_t *restrict attr,
	char *const argv[restrict], char *const envp[restrict])
{
	/* The model of the child's table while the actions run: parent descriptor each child
	 * descriptor comes from (-1: closed) and whether it survives exec (no FD_CLOEXEC). */
	int par[MAXFD], tmp[MAXFD], ntmp = 0, err = 0;
	unsigned char keep[MAXFD];
	char cwd[OOS_PATH_MAX], abs[OOS_PATH_MAX];
	const char *action_cwd = 0;
	int replace_cwd = 0;
	struct oos_spawn_req rq;
	int map[2 * MAXFD];
	char *av = 0, *ev = 0;
	pid_t pid = 0;

	for (int i = 0; i < MAXFD; i++) {
		long f = oos_syscall3(OOS_SYS_FCNTL, i, F_GETFD, 0);
		par[i] = f >= 0 ? i : -1;
		keep[i] = f >= 0 && !(f & FD_CLOEXEC);
	}

	struct fdop *op = fa ? fa->__actions : 0;
	/* Snapshot the calling directory before an ordered plan with addchdir.
	 * The buffers belong to this call, not the process or its other threads. */
	for (struct fdop *scan = op; scan; scan = scan->next) {
		if (scan->cmd != FDOP_CHDIR) continue;
		if (!getcwd(cwd, sizeof cwd)) return errno;
		action_cwd = cwd;
		break;
	}
	if (op) while (op->next) op = op->next; /* the list is newest first */
	for (; op && !err; op = op->prev) {
		switch (op->cmd) {
		case FDOP_CLOSE:
			if (op->fd >= 0 && op->fd < MAXFD) par[op->fd] = -1;
			break;
		case FDOP_CLOSEFROM:
			for (int i = op->fd; i < MAXFD; i++) {
				par[i] = -1;
				keep[i] = 0;
			}
			break;
		case FDOP_DUP2:
			if (op->srcfd < 0 || op->srcfd >= MAXFD || op->fd < 0 || op->fd >= MAXFD ||
			    par[op->srcfd] < 0) {
				err = EBADF;
				break;
			}
			par[op->fd] = par[op->srcfd];
			keep[op->fd] = 1; /* dup2 clears close-on-exec */
			break;
		case FDOP_CHDIR: {
			struct stat st;
			long r = __oos_resolve_from(op->path, action_cwd, abs);
			if (r < 0) { err = -r; break; }
			if (stat(abs, &st) < 0) { err = errno; break; }
			if (!S_ISDIR(st.st_mode)) { err = ENOTDIR; break; }
			strcpy(cwd, abs);
			replace_cwd = 1;
			break;
		}
		case FDOP_OPEN: {
			int t;
			const char *open_path = op->path;
			if (op->fd < 0 || op->fd >= MAXFD) { err = EBADF; break; }
			if (action_cwd && open_path[0] != '/') {
				long r = __oos_resolve_from(open_path, action_cwd, abs);
				if (r < 0) { err = -r; break; }
				open_path = abs;
			}
			t = open(open_path, op->oflag | O_CLOEXEC, op->mode);
			if (t < 0) { err = errno; break; }
			if (t >= MAXFD) { close(t); err = EMFILE; break; }
			tmp[ntmp++] = t; /* closed again when the child has been started */
			par[op->fd] = t;
			keep[op->fd] = !(op->oflag & O_CLOEXEC);
			break;
		}
		default: /* addfchdir requires a real directory descriptor identity */
			err = ENOSYS;
		}
	}

	if (!err) {
		int n = 0;
		for (int i = 0; i < MAXFD; i++) {
			if (par[i] >= 0 && keep[i]) {
				map[2 * n] = i;
				map[2 * n + 1] = par[i];
				n++;
			}
		}
		memset(&rq, 0, sizeof rq);
		av = pack(argv, &rq.argv_len, &rq.argc);
		ev = pack(envp, &rq.envp_len, &rq.envc);
		if (!av || !ev) {
			err = ENOMEM;
		} else {
			rq.argv_ptr = (unsigned long long)av;
			rq.envp_ptr = (unsigned long long)ev;
			rq.fdmap_ptr = (unsigned long long)map;
			rq.fdmap_count = n;
			/* posix_spawnp (musl) marks the attributes with the exec function */
			if (attr && attr->__fn) err = spawn_search(&pid, path, &rq, replace_cwd ? cwd : 0);
			else err = spawn_one(&pid, path, &rq, replace_cwd ? cwd : 0);
		}
	}

	free(av);
	free(ev);
	while (ntmp) close(tmp[--ntmp]);
	if (!err && res) *res = pid;
	return err;
}

/* ---- popen, pclose ---- */

FILE *popen(const char *cmd, const char *mode)
{
	int p[2], op, e;
	pid_t pid;
	FILE *f;
	posix_spawn_file_actions_t fa;

	if (*mode == 'r') {
		op = 0;
	} else if (*mode == 'w') {
		op = 1;
	} else {
		errno = EINVAL;
		return 0;
	}

	if (pipe2(p, O_CLOEXEC)) return NULL;
	f = fdopen(p[op], mode);
	if (!f) {
		close(p[0]);
		close(p[1]);
		return NULL;
	}

	e = ENOMEM;
	if (!posix_spawn_file_actions_init(&fa)) {
		/* the pipes of the other popen streams must not reach the child */
		for (FILE *l = *__ofl_lock(); l; l = l->next)
			if (l->pipe_pid && posix_spawn_file_actions_addclose(&fa, l->fd))
				goto fail;
		if (!posix_spawn_file_actions_adddup2(&fa, p[1 - op], 1 - op)) {
			if (!(e = posix_spawn(&pid, "/bin/sh", &fa, 0,
			    (char *[]){ "sh", "-c", (char *)cmd, 0 }, __environ))) {
				posix_spawn_file_actions_destroy(&fa);
				f->pipe_pid = pid;
				if (!strchr(mode, 'e'))
					fcntl(p[op], F_SETFD, 0);
				close(p[1 - op]);
				__ofl_unlock();
				return f;
			}
		}
fail:
		__ofl_unlock();
		posix_spawn_file_actions_destroy(&fa);
	}
	fclose(f);
	close(p[1 - op]);

	errno = e;
	return 0;
}

int pclose(FILE *f)
{
	int status;
	pid_t pid = f->pipe_pid;
	fclose(f);
	while (waitpid(pid, &status, 0) == -1) {
		if (errno != EINTR) return -1;
	}
	return status;
}
