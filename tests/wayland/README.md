# Wayland M1: inherited socket and upstream round-trip probe

This is a noninstalled test, not a compositor, service or authentication path.
It publishes no globals. It starts one explicit child through a private
socketpair, checks that the original endpoints did not leak into that child,
and never uses claimed identities to grant authority. The installed host
libwayland test demonstrates the public API and the exact callback path;
the AETERNA test separately demonstrates transport and checks the admission
blocker. A successful admission *probe* exit does not mean Wayland is working.

Upstream source inspected: Wayland 1.24.0 official tarball,
SHA-256 `82892487a01ad67b334eca83b54317a7c86a03a89cfadacfef5211f11a5d0536`.
The portability blockers are independent: the server's event loop uses
epoll/timerfd/signalfd, and `wl_client_create` rejects a failure of
`wl_os_socket_peercred` before establishing its Wayland connection.
On Linux a preconnected socketpair reports the creator's credentials, not
that of the program to which the other FD is passed. Don't substitute the
child's argv, guessed UID/GID, or the launcher's PID for socket credentials.

From the repository root, against a host installed upstream library and
the configured headers from the pinned release:

```sh
cc -std=c17 -O2 -Wall -Wextra -Werror -DWITH_LIBWAYLAND \
  -I/path/to/wayland-1.24.0/src tests/wayland/m1-inherited-sync.c \
  -l:libwayland-server.so.0 -l:libwayland-client.so.0 -o /tmp/wl-sync-host
timeout 15s /tmp/wl-sync-host
```

With a built AETERNA C SDK, use `scripts/oos-cc` to build the separate native
admission probe (without `WITH_LIBWAYLAND`):

```sh
scripts/oos-cc -std=c17 -O2 -Wall -Wextra -Werror \
  tests/wayland/m1-inherited-sync.c -o wladmit
```

Run `/mnt/probe/wladmit` from the exact integration ISO in an offline QEMU
guest using disposable read-only virtual media (no real or writable disks).
Await two distinct PIDs, working inherited socket and child, and the explicit
`SO_PEERCRED returns ENOPROTOOPT` blocker. No changes are made to kernel,
desktop runtime, system rights, socket behavior or package configuration.

## Launch capability, separate from Unix peer credentials

`m1-launch-admission.c` checks the narrower property available now: the
launcher creates a fresh connected socket pair, the kernel installs only
the intended endpoint in an explicitly started child, and the launcher
tracks and reaps that particular child. This is connection admission by
possession of a private endpoint. It is not proof of the identity of the
sender of each message, especially if a child can pass its endpoint on.
The two-byte handshake negotiates readiness; it contains no credentials.

For a Desktop implementation, use a fixed, normal installed client ELF
under the parent's existing Spawn and filesystem rights. In
`user/liboos/src/process.rs`, `spawn_with` can set `inherit: false`, give the
client only its transport and required stdio, and explicitly reduce the
child's capabilities (nonzero mask; zero inherits defaults). For a minimal
client which needs only the supplied transport and memory, the Serial-only
mask avoids granting Spawn, Network, device or framebuffer access. Do not
put this path behind a public listener, accept arbitrary launch paths, or
grant ability to switch users. Do not expose this capability as Wayland's
`wl_client_get_credentials`.

* `core/syscall/sockfd.rs::pair` creates the two descriptors.
  `core/fd.rs::Kind::Pair` stores only two pipe ends and descriptors may
  reference the same open-file object through duplication/inheritance.
* `core/syscall/process.rs::spawn`, `core/proc.rs::spawn` and
  `core/fd.rs::FdTable::from_pairs` enforce existing launch requirements and
  install the selected endpoint. The launcher can associate its own
  connection with that launch record, not infer Unix peer credentials.
* In `libc/overlay/src/oos/oos_misc.c`, caller PID/PPID are kernel queries,
  but UID/GID are placeholders. PID strings sent by a peer are not trusted;
  those UID/GID placeholders must never stand in for credential fields.

For a deliberately experimental no-globals libwayland server, a separately
named, capability-only admission path would need to retain the trusted
launch association and not expose bogus credentials. It must not bypass
the admission checks of the general `wl_client_create` API. A future general
Wayland listener requires a real kernel-backed local identity interface.
The fixture neither implements a new constructor nor claims an upstream
Wayland server is ready.

Run the fixture on the host:

```sh
cc -std=c17 -O2 -Wall -Wextra -Werror tests/wayland/m1-launch-admission.c -o /tmp/wl-launch
timeout 10s /tmp/wl-launch
```

With a built AETERNA C SDK, repeat the same compile with `scripts/oos-cc`
instead of `cc`, name the binary `wllaunch`, and boot it from an offline
QEMU disposable read-only test disk. Expect three PASS lines: granted launch
channel, missing endpoint rejected, closed connection rejected.

## POSIX shared mapping gate (separate from M1)

`m2-posix-shared-map.c` tests the shared-storage semantics required by
`wl_shm`, not whether `mmap` returned a non-error pointer. The client and
the parent independently map the same ordinary file in a temporary
directory. The child signals that it really observed the original byte;
only then does the parent overwrite the last byte in its own mapping and
signal the child to reread. The parent compares its own updated value, the
child's reported value and a direct read of the backing file. An ordinary
Linux control requires all three values to change from 42 to 88. No
`msync` is necessary to observe shared storage before testing durability.

From the repository root:

```sh
cc -std=c17 -O2 -Wall -Wextra -Werror tests/wayland/m2-posix-shared-map.c -o /tmp/wl-map
timeout 10s /tmp/wl-map
scripts/oos-cc -std=c17 -O2 -Wall -Wextra -Werror tests/wayland/m2-posix-shared-map.c -o wlmap
```

On exact `cece058`, run `/mnt/probe/wlmap --expect-private` using an offline
QEMU guest with a read-only test image. This option succeeds **only if** it
reproduces the known current blocker (88/42/42, not 88/88/88), and is not
the release acceptance mode. Both modes use a short-lived file under
`/tmp` and unlink it. Nothing is written to the read-only virtual test
media. The fixture does not test FD transfer, native handle-sharing,
graphics output, or libwayland itself.

The current `libc/overlay/src/oos/oos_misc.c::__mmap` allocates pages and
reads file contents into the caller's mapping; `MAP_SHARED` does not
change that path. The file-descriptor interface must operate on genuinely
shared backing storage, with correct rights, size and lifetime. Keep
native `liboos::mem::MemoryRegion` as a distinct capability API until the
POSIX FD bridge really provides those guarantees. Until then, no
`wl_shm` global should be advertised based on a successful `mmap` call.
