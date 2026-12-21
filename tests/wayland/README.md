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

## Client-only wire oracle (partial, not M1 sign-off)

`m1-client-roundtrip.c` uses genuine libwayland-client in an independently
started child. The parent is a small test oracle, **not** libwayland-server.
It accepts exactly a `wl_display.sync` request, answers with
`wl_callback.done` and `wl_display.delete_id`, and separately tests that
closing the stream after the request leaves the client without a callback.
It supplies no identities, listens nowhere, and implements no globals, file
descriptor transfer or window operations.

Run the host control with libwayland-client built from the pinned source:

```sh
cc -std=c17 -O2 -Wall -Wextra -Werror \
  -I/path/to/wayland-1.24.0/src -I/path/to/host-build/src \
  tests/wayland/m1-client-roundtrip.c \
  -L/path/to/host-build/src -Wl,-rpath,/path/to/host-build/src \
  -lwayland-client -o /tmp/wl-client-sync
timeout 12s /tmp/wl-client-sync
```

To build the oracle for AETERNA, use the matching native C SDK, the
upstream 1.24.0 tarball and a host `wayland-scanner` built from that release.
The libffi recipe's `scan` mode stages the pinned native static archive
without packing or installing anything:

```sh
OOS_WORK=/tmp/wayland-m1-ports bash ports/port.sh scan libffi
bash tests/wayland/build-m1-client.sh /path/to/wayland-1.24.0.tar.xz \
  /path/to/host-build/src/wayland-scanner \
  /tmp/wayland-m1-ports/libffi/dest/usr /tmp/wlclim1
```

The target link uses the upstream client units, generated protocol code,
native libffi and process-local pthread support. It does not link the
server event loop, fake any identities or install a Wayland service.
Run `/mnt/probe/wlclim1` from matching offline AETERNA in QEMU using
disposable read-only test media. A native pass covers client marshalling
and dispatch over an inherited stream only.

## Nonblocking event counter gate (not the Wayland event loop)

This tests only the nonblocking POSIX-shaped `eventfd` used by the
Wayland server's termination path: readiness, draining, saturation,
descriptor ownership and a write from a separately spawned process.
An upstream server still needs epoll and genuine peer credentials.

```sh
cc -std=c17 -O2 -Wall -Wextra -Werror tests/wayland/m2-event-counter.c -o /tmp/wlevfd
timeout 12 /tmp/wlevfd
bash scripts/oos-cc -std=c17 -O2 -Wall -Wextra -Werror -DREQUIRE_AETERNA_EVENTFD \
  tests/wayland/m2-event-counter.c -o /tmp/wlevfd-oos
```

For the second test, build the matching kernel and C SDK and launch the
ELF by absolute path in offline AETERNA QEMU from disposable read-only
media. Wait for `EVENT-COUNTER PASS (nonblocking only)` and successful
child and parent exits. Blocking and semaphore modes remain unsupported.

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

## Positive native region control and a future FD-backed seam

The built-in `selftest=mem` group already tests the **native** sharing API.
On exact `cece058`, boot offline from the verified original ISO and press
`e` on the Live entry, append ` selftest=mem` and press Enter. This is a
one-time in-memory command-line edit; no disk or writable virtual media is
needed. The relevant expected serial evidence:

- `[memtest client] all checks passed`
- `[RING3] mem share: client exit Some(0), server exit Some(42)`
- `[RING3] mem: write to read-only map killed: pass`
- `[RING3] mem frames: 0 not returned after the mem tests`

`src/main.rs` creates a kernel Channel and launches two ring-3 processes
with opposite bootstrap endpoint rights. `user/memtest/src/main.rs` checks
a zero-initialized two-page MemoryRegion, sends separate writable and
read-only duplicates by native handle IPC, verifies live updates in both
directions, and verifies that a mapping remains after the receiver closes
its handle. It rejects a writable map from a read-only handle and an
interior address unmap; the distinct write-to-read-only process checks the
actual hardware page permission. This exercises the real implementation,
not a new mock or a userspace backing file.

**Original bridge design (the limited implementation is below):** make a distinct anonymous
shared-memory FD backed by a ref-counted MemoryRegion of an immutable size,
rather than treating a pathname-backed file or a copied map as a shared
object. A dedicated open-file kind could hold an object reference and an
attenuated access mask; converting an allowed FD to a mapping must look up
that reference and mask within the current process's kernel FD table.
Never interpret an integer supplied by the receiver as an object ID or
reuse a generic file's pathname to find the backing pages. The starting
page and view extent, including any page-rounding, must be checked against
the backing size before allocating address space. The native object
already owns the pages and pins a reference for each full view
(`core/object.rs::mem_map`/ `mem_unmap`); a future ranged FD view needs
its own tracked extent and TLB teardown before dropping its reference.
Deny unsupported resize/protection combinations rather than acknowledging
an operation with no effect. Wayland should not advertise resize or claim
general file mapping from this initial object design.

Before using the FD bridge for `wl_shm`, prove that a later exported
read-only view cannot be mapped writable, independently mapped overlapping
ranges agree only on their intersection, out-of-bounds offset/length is
rejected with no partial state, and closing an FD leaves existing views
alive until their final unmap/exit without leaking frames. These are future
tests at the POSIX FD seam. The current native control does not check
arbitrary offset/length views or POSIX shared mapping, and moving a native
Channel handle is not `SCM_RIGHTS` support.

## Opt-in native data descriptor (not POSIX memfd)

Syscall 247 exports a view of existing anonymous MemoryRegion authority to a
close-on-exec descriptor. Exports require TRANSFER, and an export cannot
upgrade the original handle or become executable. Duplication and explicitly
inherited descriptors share the same open-file object; it holds one
MemoryRegion reference until final close or reaping. Each mapping through 248
pins its own reference until unmap or reaping, with the same checked bounds
and NX policy as the native handle range API. The FD comes from the current
process's own FD table and has no pathname, socket or ordinary file
read/write/seek/metadata interface.

Build `m2-native-shared-fd.c` with `scripts/oos-cc` against the matching SDK
and run the resulting `wlfd` from a disposable read-only disk in an offline
QEMU guest of the matching kernel. It verifies CLOEXEC on export, initially
sole FD ownership after closing the original MemoryRegion handle and
unmapping the initial view, survival through dup and original FD close,
explicit inherited spawn, a child update occurring after both processes
close their respective descriptors, and parent lifetime after child exit.
The opt-in boot `selftest=mem` also exercises write-right attenuation,
forbids export without TRANSFER, and checks for final frames or object leaks.

This bridge does not change public file `mmap(MAP_SHARED)`, add Unix
`SCM_RIGHTS`, add a general memfd implementation, enable upstream
libwayland, or provide Wayland peer credentials.

## POSIX shared views of opt-in data descriptors

The C library routes `mmap(NULL, len, prot, MAP_SHARED, fd, off)` through
native syscall 249 only when `fd` is the exported anonymous MemoryData type.
The data descriptor still comes solely from native export, and must already
have the requested read or read/write rights. Offsets must be page-aligned,
lengths nonzero, and the rounded extent must fit the backing object. The
kernel sets NX independently of libc. `MAP_PRIVATE`, fixed mapping, address
hints and executable protections on this descriptor are unsupported. No
support is added for shared regular-file mappings, resizable files,
`SCM_RIGHTS` or upstream Wayland. In particular this is not a general
`memfd_create` ABI; existing memory protection or resize calls are not
enhanced by this step.

`munmap` of a typed view must cover the whole rounded extent; partial and
mixed-range removals are rejected without changing the existing mapping.
The VMA owns its backing reference after its descriptor closes. Legacy
`munmap` drops none of these tracked views through its page-table walk,
even if another thread publishes one between classification and the walk.
The guard uses a software page-table flag only on this new mapping type,
so it does not change legacy unmap handling for other pages.

Build `m2-posix-memory-fd.c` with `scripts/oos-cc` against the matching C SDK.
Run the resulting `wlposix` in an offline native guest from read-only media.
It uses native export and explicit child FD inheritance but public `mmap`
and `munmap` for both data views. The parent checks partial unmap rejection
and a short-length mapping; the child updates shared data after its last
descriptor closes, and both full mappings are removed using `munmap`.
Also rerun `m2-posix-shared-map.c --expect-private` to confirm that the original
regular-file snapshot behavior was unchanged by this narrowly typed path.
