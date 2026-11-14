# C programs

ospab.os has a C library, so C software can be built for ring 3: a program is compiled with
`scripts/oos-cc`, linked statically against musl, packed with `tmt` and installed like any other
package. This page tells how to build, what the library supports and what it does not.

## The library

| | |
|---|---|
| Library | musl 1.2.5 (MIT license), `libc.a` with `libm` inside; headers are musl's |
| Link | static only, no dynamic loader, no PIE, load address 4 MiB |
| OS layer | `libc/overlay/src/oos/oos_syscall.c`: musl's Linux system call numbers are translated into ospab.os calls |
| Start files | `crt1.o`, `crti.o`, `crtn.o` from musl; arguments, `environ`, TLS, constructors, `atexit`, `exit` |
| Linker script | `libc/oos.ld` (installed as `sysroot/lib/oos.ld`) |

Why musl: it is small, written for static linking, complete enough for CPython (POSIX stdio, locale
stubs, `printf` and `strtod` with long double, `qsort`, `regex`, `iconv`, `dirent`, `time`, math), and its
license (MIT) is compatible with AGPL-3.0. A port needs only the layer that turns Linux system call
numbers into the calls of this kernel, so the library itself stays unmodified (`syscall_arch.h` and
two assembly files are replaced). relibc (Rust) needs a nightly build of a large crate and has fewer
users; picolibc and newlib lack `dirent`, `stat`, `time zones`, `locale` and `iconv` that CPython needs.

## Build the library

In WSL or Linux (needs `clang`, `lld`, `ar`, `make`, `tar`, `curl`):

```
scripts/build-libc.sh
```

The script fetches `musl-1.2.5.tar.gz` into `third_party/`, checks its sha256, unpacks it, copies
`libc/overlay/` over it and builds. The result is in `sysroot/` (`include/`, `lib/`). `third_party/`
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
| Files | `open` flags `O_RDONLY`, `O_WRONLY`, `O_RDWR`, `O_CREAT`, `O_TRUNC`, `O_APPEND`, `O_EXCL`, `O_DIRECTORY`; `lseek`, `pread`, `pwrite`, `stat`, `fstat`, `access`, `unlink`, `rename`, `mkdir`, `rmdir` |
| Directories | `opendir`, `readdir`, `rewinddir`, `closedir`, `scandir`; at most 8 open at once, names of up to 16 KiB per listing |
| Working directory | `getcwd`, `chdir`. It is kept inside the program (see below) |
| Memory | `malloc`, `calloc`, `realloc`, `free`, `posix_memalign`, `mmap` (anonymous; a file mapping is a private copy), `munmap` |
| Strings, ctype, `qsort`, `bsearch`, `strtol`, `strtod`, `regex`, `iconv`, locale | complete, from musl (only the C/UTF-8 locale) |
| Math | all of `libm`, long double included |
| Time | `time`, `gettimeofday`, `clock_gettime` (`CLOCK_REALTIME` is the wall clock, the others are monotonic), `nanosleep`, `sleep`, `usleep`, `strftime`, `gmtime`, `localtime` (UTC), `mktime`, `timegm` |
| Process | `argc`/`argv`, `exit`, `atexit`, `abort`, constructors (`init_array`), `getpid`, `getenv`, `setenv`, `putenv`, `environ` (empty at start), `rand`, `getrandom` |
| Terminal | `isatty` is true for descriptors 0, 1 and 2; `TIOCGWINSZ` reports 80 x 25 |
| TLS | `__thread` variables work in the main thread (musl sets the FS base through system call 380) |
| Signals | `signal` and `sigaction` accept handlers and never call them; `raise` and `kill` on oneself end the process with status 128 + signal |

## What is missing

These return -1 with `errno` = `ENOSYS` (or do nothing, where noted):

- `fork`, `vfork`, `exec*`, `system`, `popen`, `wait*`, `posix_spawn`: the kernel has no process
  creation for ring 3 programs.
- Threads: `pthread_create` fails with `EAGAIN`. Locks work in one thread. `futex` is a stub.
- Signals are not delivered. `sigprocmask`, `sigaltstack` and `alarm`-style timers do nothing.
- Sockets: not mapped yet. The kernel has them ([System call ABI](../syscall-abi.md), "Sockets");
  `socket`, `connect` and so on return `ENOSYS`.
- `dup`, `dup2`, `pipe`, `select`, `epoll`, `ftruncate`, `truncate`, `symlink`, `readlink`,
  `link`, `chmod` (accepted, no effect), `utimes` (accepted, no effect).
- `poll` reports every descriptor ready.
- `dlopen`: no dynamic loading.
- Passwd and group databases, `getpwnam`, networking name services (`getaddrinfo`).
- `brk` and `sbrk` fail; `malloc` uses `mmap`. `mremap` fails (`realloc` copies).

Differences from Unix that programs notice:

- The kernel has no working directory. A program starts in `/` and keeps its own; the shell's
  directory is not passed. Relative paths are joined with it inside the library. `chdir` affects
  only that program.
- `stat` gives the size and whether the path is a directory. Mode is 0644 for files and 0755 for
  directories, times are 0, inode numbers are made up.
- The kernel reports one error (-1) for most file failures. The library chooses `ENOENT`,
  `EEXIST`, `EISDIR`, `ENOTDIR`, `ENOTEMPTY`, `EACCES` or `EBADF` from what it checked first.
- `clock()` counts from boot, not from the start of the program.
- `getrandom` takes its bytes from the time stamp counter and the clock: good for hash seeds, not
  for keys. There is no `/dev/urandom`.
- The stack is 64 KiB (`getrlimit(RLIMIT_STACK)` says 60 KiB). Do not put big arrays on it.
- Files written to the RAM layer reach the disk with a delay; `fsync` does nothing.
- Paths are at most 255 characters.

## System calls added for the library

| Number | Name | What |
|---|---|---|
| 380 | `set_fs_base(addr)` | Sets the thread pointer (FS base) of the process; the kernel restores it on every switch |
| 381 | `clock_real_ns()` | Wall clock, nanoseconds since 1970-01-01 UTC |

The loader also passes `AT_PHDR`, `AT_PHENT` and `AT_PHNUM` in the auxiliary vector now, so
that the library finds the TLS segment. Details: [System call ABI](../syscall-abi.md).

## Example: Lua

`scripts/build-lua.sh` builds Lua 5.4.7 (MIT) without patches into the package `lua`:

```
# lua -e "print(1+1)"
2
# lua /usr/share/lua/demo.lua
```

Run it in WSL after `scripts/build-libc.sh`. The standard library works except `os.execute` and
`io.popen` (no processes) and `require` of C modules (no `dlopen`).

## Files

| Path | What |
|---|---|
| `libc/overlay/` | Files copied over the musl tree: `syscall_arch.h`, `src/oos/oos_syscall.c`, `src/oos/oos_cp.c` |
| `libc/oos.ld` | Linker script |
| `scripts/build-libc.sh`, `scripts/oos-cc`, `scripts/build-lua.sh` | Build the library, compile, build Lua |
| `apps/c-examples/` | Example programs and `build.sh` |
| `third_party/`, `sysroot/` | Downloaded sources and build output, not in git |
