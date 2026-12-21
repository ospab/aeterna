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
