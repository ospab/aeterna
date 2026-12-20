# Runtime port milestones

These are acceptance tests, not a list of working ports. [ROADMAP](../../../ROADMAP.md)
places full Rust `std` after stage 3. Do not mark the runtime complete just because it builds on a host.

## Shared platform work

The C runtime already has files, pipes, process spawn and wait, clocks, IPv4 sockets,
`poll` and `select`. The loader starts static ELF executables. The target still has one user
thread per process and `pthread_create` returns `EAGAIN`. SMP does not change this limit.
See [C programs](c-programs.md) and the [system call ABI](../syscall-abi.md).

For native threads, first test two threads in the same process, each with its own stack and
thread-local storage, sharing data and a descriptor. Test join, thread exit with a sibling
still running, and blocking wait and wake without a lost wakeup. Run on one and two vCPUs.
Do not make the pthread stub report success.

## CPython

- First, package a pinned upstream interpreter and its standard library as a Tomato `.tmt`.
  In the guest run `python3 --version`, `python3 -c`, import `encodings` and `json`, and
  round-trip a UTF-8 file. Check a failing script's exit status. Document disabled modules.
- Then test `threading`, `socket` and `selectors`, and a child process with redirected pipes
  independently. A passing interpreter does not imply these features work.
- Build extension modules against target libraries. Use existing zlib for `zlib`; consider
  SQLite for `sqlite3` and libffi for `_ctypes`. Static built-in modules do not prove that the
  dynamic loader or third-party wheels work.

## Rust `std`, Tokio and the compiler

- The current `x86_64-unknown-oos` target builds `core` and `alloc`. Add and test the OS
  part of `std` against the native ABI, not by using the Linux target. Start with arguments,
  file I/O, monotonic time and process exit, then add threads and other platform facilities.
- A first Tokio test can use a current-thread runtime with a timer and a channel. The network
  test is separate: a compatible Mio readiness backend must wake a task on TCP traffic and
  on a timer. An AETERNA backend can use native facilities; Linux `epoll` is not a requirement
  if a different backend provides the needed behavior.
- Self-hosting is a separate test. Run `rustc`, the linker and Cargo in the guest; build and run
  a vendored workspace offline. Next, rebuild the kernel from source in the guest and boot
  that output. Host cross-compilation is not self-hosting.

`libuv` is useful for Node.js and other event loops. It is not a prerequisite for CPython,
Rust `std` or Tokio. Recipes and patches for external sources belong in `ports/`; test apps
written for the OS follow [`apps/README.md`](../../../apps/README.md). See [Port recipes](ports.md).
