# C programs

ospab.os has a C library, so C software can be built for ring 3: a program is compiled with
`scripts/oos-cc`, linked statically against musl, packed with `tmt` and installed like any other
package. This page tells how to build, what the library supports and what it does not.

## The library

| | |
|---|---|
| Library | musl 1.2.5 (MIT license), `libc.a` with `libm` inside; headers are musl's |
| Link | static only, no dynamic loader, no PIE, load address 4 MiB |
| OS layer | native: every musl file that made a system call is replaced by code under `libc/overlay/` that calls the ospab.os kernel directly (`<oos/sys.h>`). There is no Linux system call layer |
| Start files | `crt1.o`, `crti.o`, `crtn.o` from musl; arguments, `environ`, TLS, constructors, `atexit`, `exit` |
| Linker script | `libc/oos.ld` (installed as `sysroot/lib/oos.ld`) |

Why musl: it is small, written for static linking, complete enough for CPython (POSIX stdio, locale
stubs, `printf` and `strtod` with long double, `qsort`, `regex`, `iconv`, `dirent`, `time`, math), and its
license (MIT) is compatible with AGPL-3.0. The OS-independent part of musl is used as it is (string,
stdio buffering, `printf`, `scanf`, `malloc`, math, `qsort`, `regex`, time formatting, locale). The
part that talks to the operating system is not musl's: the files that issue Linux system calls
are deleted (`libc/removed.txt`) and replaced by files that use the ospab.os calls. relibc (Rust)
needs a nightly build of a large crate and has fewer users; picolibc and newlib lack `dirent`, `stat`,
`time zones`, `locale` and `iconv` that CPython needs.

On AETERNA, run `python3 -V` to check the native CPython package. This package runs CPython 3.14.11
as `/usr/bin/python3`; its standard library stays at `/usr/lib/python3.14`.
Use the full path if your program needs `sys.executable`: it can be empty after a bare command launch.

## How the library is built

```
musl 1.2.5 tarball  ->  delete the files in libc/removed.txt  ->  copy libc/overlay/ over it  ->  make
                                                                                     ->  scripts/check-libc.sh
```

| Path (under `libc/overlay/`) | What |
|---|---|
| `include/oos/sys.h` | `oos_syscall0` to `oos_syscall5`: the SYSCALL instruction with the kernel's convention, the call numbers (`OOS_SYS_*`), the kernel error codes (`OOS_E_*`), and `oos_ret()`, which turns a kernel error into `errno`. Installed as `<oos/sys.h>`; the only place with the instruction |
| `src/internal/syscall.h` | Replaces musl's header. It has no `__syscall`, `syscall_cp` or `SYS_xxx`, so a musl file that still used them would not compile |
| `arch/x86_64/bits/syscall.h.in` | Empty. `<sys/syscall.h>` has no Linux numbers |
| `src/oos/oos_fs.c` | Files, directories, working directory, `stat`, `ioctl`, `fcntl`, `isatty`: `open`, `openat`, `close`, `read`, `write`, `readv`, `writev`, `pread`, `pwrite`, `lseek`, `fstat`, `fstatat`, `access`, `mkdir`, `unlink`, `rmdir`, `rename`, `remove`, `getcwd`, `chdir` and the directory reading behind `readdir` |
| `src/oos/oos_misc.c` | Time (`clock_gettime`, `nanosleep`), memory (`mmap`, `munmap`, `mremap`, `brk`), `getrandom`, `_Exit`, `abort`, process identity, `uname`, `getrlimit`, signals (accepted, never delivered) |
| `src/oos/oos_thread.c` | One thread: `__set_thread_area` (call 380), mutexes, condition variables and barriers without futex, `pthread_create` fails with `EAGAIN` |
| `src/oos/oos_proc.c` | Pipes, duplicates and processes: `pipe`, `pipe2`, `dup`, `dup2`, `dup3`, `posix_spawn` (with the file actions), `posix_spawnp`, `waitpid`, `wait4`, `popen`, `pclose` |
| `src/oos/oos_net.c` | Sockets, `poll`, `select`, and the step of musl's resolver that asks a server: the kernel answers instead |
| `src/oos/oos_enosys.c` | Functions the kernel cannot do: `fork`, `exec*`, `syscall()`, scheduling, timers. They return -1 with `errno` = `ENOSYS` |
| `src/stdio`, `src/env`, `src/malloc`, `src/dirent`, `src/conf`, `src/time/__map_file.c` | Copies of musl files with the system call lines changed to library calls or to `oos_syscallN` |
| `libc/removed.txt` | The musl files that are deleted. Every file in it made a Linux system call |

`scripts/check-libc.sh` runs at the end of `scripts/build-libc.sh` and fails the build if an object
refers to the old shim, if an object outside `libc/overlay/` contains a SYSCALL instruction, or if
`libc.a` has an undefined symbol that nothing defines.

### Add a system call wrapper

1. Find the kernel call in `core/syscall/mod.rs` and [System call ABI](../syscall-abi.md). If the
   number is not in `include/oos/sys.h`, add an `OOS_SYS_*` constant.
2. Write the function in a file under `libc/overlay/src/oos/` (or add it to `oos_misc.c`):

   ```c
   #include <oos/sys.h>
   int example(int arg)
   {
       return oos_ret(oos_syscall1(OOS_SYS_EXAMPLE, arg), EINVAL) < 0 ? -1 : 0;
   }
   ```

   `oos_ret(r, e)` returns `r` when it is not negative, otherwise sets `errno` (from the kernel code,
   or `e` when no code fits) and returns -1. The convention allows up to five arguments.
3. If the name exists in `libc/overlay/src/oos/oos_enosys.c`, delete the stub there. If a musl
   file defines the same name, add its path to `libc/removed.txt`. For a musl internal name (such as
   `__fstat`) define that name and `weak_alias` the public one, as `oos_fs.c` does.
4. Run `scripts/build-libc.sh`. The check tells if something is undefined or defined twice.

## Build the library

In WSL or Linux (needs `clang`, `lld`, `ar`, `make`, `tar`, `curl`):

```
scripts/build-libc.sh
```

The script fetches `musl-1.2.5.tar.gz` into `third_party/`, checks its sha256, unpacks it, deletes the
files of `libc/removed.txt`, copies `libc/overlay/` over it, builds and runs `scripts/check-libc.sh`. The result is in `sysroot/` (`include/`, `lib/`). `third_party/`
and `sysroot/` are ignored by git. `OOS_WORK=/tmp/musl-src` builds in the Linux file system, which
is about three times faster than on a mounted Windows drive.

## Compile a program

```
scripts/oos-cc hello.c -o hello
scripts/oos-cc -O2 -c part.c -o part.o      # compile only (-c, -S, -E)
scripts/oos-cc a.o b.o -o prog -lm          # link
```

`oos-cc` calls `clang --target=x86_64-unknown-none-elf` with the sysroot headers, `-fno-pic`, the
musl start files, the linker script and `lld`. Set `OOS_CC` to use another compiler. Other
compilers' options pass through. `-lm` is accepted (math is in `libc.a`).

Pack the binary like any package. In the manifest (`apps/pkg/c-examples.toml`):

```
[[files]]
src = "../c-examples/out/c-hello"
dest = "/usr/bin/c-hello"
```

`apps/c-examples/build.sh` builds the examples and packs them.

## Run it

```
# curl -o /tmp/c.tmt http://10.0.2.2:8000/c-examples-0.1.0.tmt
# tomato install /tmp/c.tmt
# c-hello foo bar
```

(Packages on the installation medium (`/packages`) are only for the installer; the live system
does not see them. See [Your first program](first-program.md) for serving a package.)

The exit status of `main` is the exit status of the process.

## What works

| Area | Notes |
|---|---|
| stdio | `printf` family with floats and `long double`, `scanf`, `fopen`/`fread`/`fwrite`/`fseek`/`ftell`, `fgets`, buffering; stdout is line buffered |
| Files | `open` flags `O_RDONLY`, `O_WRONLY`, `O_RDWR`, `O_CREAT`, `O_TRUNC`, `O_APPEND`, `O_EXCL`, `O_DIRECTORY`; `lseek`, `pread`, `pwrite`, `stat`, `fstat`, `access`, `unlink`, `rename`, `mkdir`, `rmdir`, `truncate`, `ftruncate`, `posix_fallocate`, `utimensat`, `futimens`, `utimes` |
| Directories | `opendir`, `readdir`, `rewinddir`, `closedir`, `scandir`; up to 8 directory descriptors including duplicates, names of up to 16 KiB per listing |
| Working directory | `getcwd`, `chdir`. It is kept inside the program (see below) |
| Memory | `malloc`, `calloc`, `realloc`, `free`, `posix_memalign`, `mmap` (anonymous; a file mapping is a private copy), `munmap` |
| Strings, ctype, `qsort`, `bsearch`, `strtol`, `strtod`, `regex`, `iconv`, locale | complete, from musl (only the C/UTF-8 locale) |
| Math | all of `libm`, long double included |
| Time | `time`, `gettimeofday`, `clock_gettime` (`CLOCK_REALTIME` is the wall clock, the others are monotonic), `nanosleep`, `sleep`, `usleep`, `strftime`, `gmtime`, `localtime` (UTC), `mktime`, `timegm` |
| Process | `argc`/`argv`, `exit`, `atexit`, `abort`, constructors (`init_array`), `getpid`, `getppid`, `getenv`, `setenv`, `putenv`, `environ` (what the parent passed), `rand`, `getrandom` |
| Descriptors | `pipe`, `pipe2` (`O_CLOEXEC`, `O_NONBLOCK`), `dup`, `dup2`, `dup3`, `fcntl` (`F_DUPFD`, `F_DUPFD_CLOEXEC`, `F_GETFD`, `F_SETFD`, `F_GETFL`, `F_SETFL`), `O_CLOEXEC` in `open`. `fstat` of a pipe says `S_IFIFO`, of the console `S_IFCHR`; `lseek` on them gives `ESPIPE` |
| Processes | `posix_spawn` and `posix_spawnp` (file actions `addclose`, `adddup2`, `addopen`), `waitpid`, `wait`, `wait3`, `wait4` (the resource usage is zero), `popen`, `pclose`. See "Processes" below |
| Network | IPv4: `socket` (TCP, UDP), `bind`, `connect`, `listen`, `accept`, `accept4`, `shutdown`, `send`, `recv`, `sendto`, `recvfrom`, `sendmsg`, `recvmsg`, `getsockname`, `getpeername`, `getsockopt`, `setsockopt`, `getaddrinfo`, `gethostbyname`. See "Network" below |
| Waiting | `poll`, `ppoll`, `select`, `pselect` for files, pipes, sockets and the terminal; `O_NONBLOCK`, `FIONBIO` |
| Terminal | `isatty` is true for a descriptor that refers to the console or a terminal. `TIOCGWINSZ` gives the size of a terminal (80 x 25 on the kernel console). `tcsetattr` knows `ICANON` and `ECHO` in a terminal and fails on the kernel console |
| TLS | `__thread` variables work in the main thread (musl sets the FS base through system call 380) |
| Signals | `signal` and `sigaction` accept handlers and never call them; `raise` and `kill` on oneself end the process with status 128 + signal |

### Working directory

The kernel stores the process's absolute working-directory path. `chdir`
validates that the path names an existing directory. An ordinary child inherits
this path at spawn; the `PWD` environment variable does not set it. Directory
selection does not grant access to the directory or to files below it. A
program must still have permission for each file operation.

The implementation normalizes paths lexically. It does not keep a directory
inode open across a rename, deletion, or mount replacement. Symlinks,
`fchdir` and spawn actions that change only the child's working directory
remain unsupported. Builds using older kernels keep the former process-local
libc directory, which is not inherited.

### Null device

`/dev/null` is a character device, not a file in RAM. Reads return EOF and
writes discard the data. A seek with a supported origin returns zero. Opening
it still uses the normal file rights and capability checks. A package that
needs to write to the device can request just `write /dev/null`, not access to
all of `/dev`. Test with the native `tests/dev-cycle/null-probe.c`.

## What is missing

These return -1 with `errno` = `ENOSYS` (or do nothing, where noted):

- `fork`, `vfork`, `execve` and the `exec*` family, `fexecve`, `waitid`: there is no fork, and
  a process cannot replace its own image. Start a program with `posix_spawn` instead (below).
- `system` and `popen` call `posix_spawn("/bin/sh", "-c", ...)`. The image always has
  `/bin/sh` (the ring-3 shell, see [Shell](../shell.md)), whichever console runs.
  Lua's `os.execute` and `io.popen` use the same calls.
- Threads: `pthread_create` fails with `EAGAIN`. Locks work in one thread. `futex` is a stub.
- Signals are not delivered. `sigprocmask`, `sigaltstack` and `alarm`-style timers do nothing.
- IPv6, Unix sockets with a name, raw sockets, `getifaddrs`, `if_nametoindex`.
- `symlink`, `readlink`, `link`, `fchdir`, `statvfs`, `mknod`, timers (`setitimer`, `timer_create`),
  `clock_settime`, scheduling calls, message queues, pseudo terminals. `chmod`, `chown` and `fsync`
  are accepted and have no effect. `epoll` is not there at all: a program that calls it does not link.
- `dlopen`: no dynamic loading.
- Passwd and group databases, `getpwnam`.
- `brk` and `sbrk` fail; `malloc` uses `mmap`. `mremap` fails (`realloc` copies).
- `syscall()` fails with `ENOSYS`; `<sys/syscall.h>` has no numbers. A program that wants a
  kernel call uses `<oos/sys.h>`.

Differences from Unix that programs notice:

- `fcntl(F_DUPFD)` and `fcntl(F_DUPFD_CLOEXEC)` duplicate a directory descriptor within the
  process. The descriptors share the listing position, but each has its own `FD_CLOEXEC` flag
  and can be closed separately. Directory descriptors do not pass through `posix_spawn`.
  The `c-ls` file exercise checks the shared position, flags and closing the original.
- The kernel has no working directory. A program starts in `/` and keeps its own; the shell's
  directory is not passed. Relative paths are joined with it inside the library. `chdir` affects
  only that program.
- `stat` gives the size, the times, and whether the path is a directory. Mode is 0644 for files and
  0755 for directories. The inode number is made of the path: a renamed file gets another one. FAT
  keeps only the time of the last change, in steps of two seconds.
- The kernel reports one error (-1) for most file failures. The library chooses `ENOENT`,
  `EEXIST`, `EISDIR`, `ENOTDIR`, `ENOTEMPTY`, `EACCES` or `EBADF` from what it checked first.
- `clock()` counts from boot, not from the start of the program.
- `getrandom` calls kernel call 353 (RDRAND). It fails with `ENOTSUP` on a CPU without RDRAND
  (QEMU needs `-cpu max`). There is no `/dev/urandom`.
- The stack is 1 MiB (`getrlimit(RLIMIT_STACK)` says 1020 KiB) and does not grow. Do not put big arrays on it.
- Files written to the RAM layer reach the disk with a delay; `fsync` does nothing.
- Paths are at most 255 characters.

## Processes

A program starts another one with `posix_spawn`. The kernel loads the ELF file and gives the
child exactly the descriptors that `posix_spawn` lists: all descriptors of the caller without
`FD_CLOEXEC`, changed by the file actions in the order they were added (`addclose`, `adddup2`,
`addopen`). The child gets the arguments and the environment that were passed, no signal state,
and starts in `/` (the working directory is not passed). The spawn attributes are accepted and
ignored. `posix_spawnp` looks for the file in `$PATH` (default `/usr/bin:/bin`).

Mind the usual rule for pipes: make them with `pipe2(fds, O_CLOEXEC)` and let `adddup2` put the
child's ends on 0 and 1 (it clears the flag). With plain `pipe` the child inherits the other
ends too and never sees the end of its input.

```c
int in[2], out[2];
pipe2(in, O_CLOEXEC); pipe2(out, O_CLOEXEC);
posix_spawn_file_actions_t fa;
posix_spawn_file_actions_init(&fa);
posix_spawn_file_actions_adddup2(&fa, in[0], 0);
posix_spawn_file_actions_adddup2(&fa, out[1], 1);
pid_t pid;
posix_spawn(&pid, "/usr/bin/c-cat", &fa, NULL, (char *[]){ "c-cat", NULL }, environ);
close(in[0]); close(out[1]);              /* the child has its own copies */
write(in[1], "hello\n", 6); close(in[1]); /* end of input for the child */
/* read(out[0], ...) until 0, then: */
int status; waitpid(pid, &status, 0);     /* WEXITSTATUS(status) */
```

`waitpid` collects children started by this process (`pid` -1 or 0 means any child). It returns
-1 with `ECHILD` when there is none. A child that the kernel ended (a fault) shows as
`WIFSIGNALED` with signal 9. There are no signals and no `SIGPIPE`: a write to a pipe with no
reader returns -1 with `EPIPE`. A complete example is `apps/c-examples/pipe_spawn.c`
(package `c-examples`, program `c-pipe`).

## Network

A socket is a descriptor: `read`, `write`, `close`, `fdopen`, `poll` and `O_NONBLOCK` work on it, and
a child of `posix_spawn` can get it. The example is `apps/c-examples/net.c` (`c-net`).
Run `c-net --local-pair` to check two processes exchanging bytes over an inherited nonblocking socket,
including `poll`, hangup and EOF, without IP traffic.

- The program needs the right to use the network. If the user says no, `connect` and `getaddrinfo`
  fail ([Rights](../rights.md)).
- Names are resolved by the kernel: `/etc/hosts`, its cache, then DNS. There are only IPv4 addresses.
- There are no signals. Writing to a closed connection gives `EPIPE` and no `SIGPIPE`; no call
  ends with `EINTR`.
- A datagram has at most 1472 bytes; a longer one gives `EMSGSIZE`.
- Most options of `setsockopt` are accepted and change nothing. `SO_RCVTIMEO` and `SO_SNDTIMEO`
  work. Data is sent at once, as with `TCP_NODELAY`.
- `socketpair(AF_UNIX, SOCK_STREAM)` works. Descriptors cannot be passed through it.
- The whole system has 64 sockets and 32 TCP connections.

## System calls added for the library

| Number | Name | What |
|---|---|---|
| 380 | `set_fs_base(addr)` | Sets the thread pointer (FS base) of the process; the kernel restores it on every switch |
| 381 | `clock_real_ns()` | Wall clock, nanoseconds since 1970-01-01 UTC |
| 400 to 406 | `pipe`, `dup`, `dup3`, `fcntl`, `spawn`, `wait`, `getppid` | Pipes, descriptors and processes: [System call ABI](../syscall-abi.md), "Processes and descriptors" |
| 412 to 416, 420 | `socket`, `sock_ctl`, `sock_write`, `sock_read`, `poll`, `socketpair` | Sockets as descriptors, waiting |
| 417 to 419 | `truncate`, `file_info`, `set_times` | Size and times of files |

The loader also passes `AT_PHDR`, `AT_PHENT` and `AT_PHNUM` in the auxiliary vector now, so
that the library finds the TLS segment. Details: [System call ABI](../syscall-abi.md).

## Example: Lua

`ports/port.sh build lua` builds Lua 5.4.7 (MIT) without patches into the package `lua`
([Port recipes](ports.md)):

```
# lua -e "print(1+1)"
2
# lua /usr/share/lua/demo.lua
```

Run it in WSL after `scripts/build-libc.sh`. The standard library works except `require` of C
modules (no `dlopen`). `os.execute` and `io.popen` start `/bin/sh`, which the default image has.

## Compile in ospab.os: tcc

The package `tcc` is TinyCC 0.9.27 (LGPL-2.1) with the headers and the static C library. It
compiles C inside ospab.os, without a PC:

```
# tcc -o /tmp/hello /usr/share/tcc/hello.c
# /tmp/hello
Hello from tcc on ospab.os: fib(20) = 6765, pi = 3.1416 (27 chars, 1 args)
```

- Every program is linked statically; `-static` is not needed. tcc defines `__ospab__`.
- Paths: headers in `/usr/include` and `/usr/lib/tcc/include`, the library and the start files in
  `/usr/lib`, the runtime of tcc in `/usr/lib/tcc/libtcc1.a`.
- tcc may read `/usr/include`. Your sources and the output file outside `/tmp` are asked for, as
  for any program ([Rights](../rights.md)).
- `tcc -run` does not work: it needs memory that is writable and executable.

tcc builds itself from its source, which the package carries in `/usr/share/tcc/src`:

```
# tcc -o /tmp/tcc /usr/share/tcc/src/tcc.c
# rights allow /tmp/tcc read /usr/include
# /tmp/tcc -o /tmp/tcc2 /usr/share/tcc/src/tcc.c
```

The second and the third generation are the same file. A program outside `/usr/bin` has no
rights of its own, so the new compiler needs `rights allow` for the headers.

The recipe `ports/tcc` has three patches. Two of them fix static linking in 0.9.27: calls through
`R_X86_64_PLT32`, which clang emits, got PLT slots that were never filled, and the GOT was filled
after the relocation sections were dropped.

## Files

| Path | What |
|---|---|
| `libc/overlay/` | Files copied over the musl tree (see "How the library is built") |
| `libc/removed.txt` | musl files that are deleted before the build |
| `libc/oos.ld` | Linker script |
| `scripts/build-libc.sh`, `scripts/check-libc.sh`, `scripts/oos-cc` | Build the library, check it, compile |
| `ports/` | Recipes for programs of others |
| `apps/c-examples/` | Example programs and `build.sh` |
| `third_party/`, `sysroot/` | Downloaded sources and build output, not in git |
