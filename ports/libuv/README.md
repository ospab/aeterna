# libuv on AETERNA

This port builds the libuv 1.51.0 Unix event loop as a static library.
The initial scope is loop lifecycle, timers, idle/prepare/check watchers,
readable/writable descriptor watchers, and pipe-backed async notifications
sent from the loop thread. It uses native `poll(2)` and
`clock_gettime(CLOCK_MONOTONIC)`. A finite poll with no descriptors lets a
timer-only loop sleep. The poll backend has no event descriptor to expose
through `uv_backend_fd()`.

Build with the AETERNA sysroot and a separate work/output directory from
other port builds. The standard runner verifies the pinned SHA-256 before
applying the port patch. It uses the official `libuv-v1.51.0-dist.tar.gz`.

```sh
OOS_SYSROOT=/path/to/sysroot OOS_WORK=/tmp/aeterna-libuv-work \
  OOS_OUT=/tmp/aeterna-libuv-out bash ports/port.sh build libuv
```

The package installs `/usr/lib/libuv.a`, public headers, the upstream
licenses, and `/usr/bin/libuv-smoke`. Build clients with `scripts/oos-cc`,
add the installed header directory to the include path, define
`__ospab__`, and pass the static archive after the client objects.
The compiler wrapper's section garbage collection keeps code for unused
APIs out of the executable.

After booting an ISO that includes the package, run `libuv-smoke`.
The guest must print `libuv-smoke 1.51.0: timer, pipe readiness, close OK`.
The program checks a blocking timer with no registered descriptors, checks
that a nonblocking iteration leaves work pending, observes a real byte on a
pipe, and requires the close callbacks and loop teardown to complete.

## Platform limits

- The native libc's `pthread_create` returns `EAGAIN`. Upstream's worker pool
  aborts if it cannot start a worker. The recipe omits the pool and its
  request producers, including queued work, asynchronous filesystem
  operations, and async name resolution. Cross-thread async notifications
  have no native thread implementation to exercise.
- AETERNA lacks POSIX signal delivery. Signal and process handles are
  excluded. `uv_loop_fork()` and `UV_LOOP_BLOCK_SIGNAL` return
  `UV_ENOSYS`; process support needs guest child-exit notification and
  upstream fork/exec compatibility work.
- The kernel poll ABI reports basic readable/writable readiness, errors,
  hangups, and invalid descriptors. `uv_poll_start()` rejects
  `UV_DISCONNECT` and `UV_PRIORITIZED` with `UV_ENOTSUP`.
- TCP/UDP and stream handles, filesystem watchers, TTY handles, dynamic
  loading, and the remaining OS-specific APIs are outside this first slice.
  Upstream headers retain declarations for APIs omitted from the archive;
  applications using those entry points can fail at link time.
