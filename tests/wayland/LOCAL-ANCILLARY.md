# Local descriptor transfer boundary (design and negative test)

This stage **does not implement SCM_RIGHTS**. Only an unsupported operation
changes: on the local AETERNA stream socketpair, `sendmsg` refuses a
nonempty outgoing ancillary buffer with `EOPNOTSUPP` before it submits
the associated bytes. Existing byte-only `sendmsg`/`recvmsg` and IP
paths are unchanged. A receive buffer alone is not an ancillary request
to reject: an ordinary receive can advertise space for optional control
messages and correctly return zero control bytes.

## What exists today

- `core/fd.rs::Kind::Pair` and `new_pair` are two opposing byte pipes;
  `core/syscall/sockfd.rs::send/recv` append/remove bytes and own no
  descriptor attachments. A libc side-channel on the two pipes would miss
  `read`, `recv`, partial sends, concurrent users and endpoint teardown.
- `core/object.rs::pack/unpack` and `ipc_send` move native rights-bearing
  handles, not POSIX FDs. Each handle must have TRANSFER. A dequeued parcel
  with insufficient receiver slots is discarded with references released;
  some failures after `ipc_call` has packed a parcel consume the moved
  references. Those semantics must not be used as POSIX `SCM_RIGHTS`
  send rollback: the sender must retain its descriptors, and ancillary data
  must be coupled to bytes, not a separately delivered message.
- `core/object.rs::MemoryFd` plus `core/fd.rs::Kind::MemoryData` already
  carry immutable-size anonymous backing under reduced rights. Explicit
  spawn inheritance and dup share the open-file Arc. This is a plausible
  first eligible FD kind because it has no path or socket graph. It does
  not imply a receive operation or bestow any VFS/Net/process capability.
- The deny-only worker profile rejects socket/socketpair/IPC entry points
  and accepts only distinct one-way inherited pipes. No alternative entry
  or authority should be added for those workers under this design.

## Gate for any future implementation

An initial implementation, if justified, should support only an explicitly
eligible typed data FD over an existing **local** pair, never a service
listener, a network socket, a process handle, a device or another socket.
Adding socket FDs to eligible types introduces potential queue-owner
reference cycles and needs a separate lifetime design. No PID/UID/GID,
path, token, or credentials from the ancillary payload is an authorization
source. The local pair and existing FD rights are the only authorities.

Use a kernel-owned bounded queue associating FD copies with specific positions
in the byte stream. Validate all source FDs against the current FD table and
hold one reference for each accepted attachment, without removing or
upgrading any sender descriptor. Reserve space for bytes and attachments
before publishing anything; on full queue, peer close, bad FD or any
pre-publication failure, release temporary references and leave the stream
and sender unchanged. Define ordering across separate writes and message
boundaries before adding support for partial nonblocking writes.

On receive, install a fresh per-receiver descriptor only when its byte
position is consumed, using an authoritative receiver FD table and atomic
CLOEXEC when requested. A failed copyout or unavailable resources must
not leak descriptors or leave partially published data/control records.
Handle intentional control truncation, generic byte-only `read` consumers,
and peer/endpoint teardown by explicitly dropping undelivered references.
Peek must not silently duplicate a descriptor, and a queue must not retain
a newly moved FD on a cancellation. A design that cannot preserve those
invariants without a broader socket rework should stay unsupported.

Before any compatibility claim, compare with a platform reference and run
native tests for ordered byte-associated transfers, explicit scope rejection,
sender ownership after success/failure, one-time receive, default vs atomic
CLOEXEC, partial write/retry, truncation, full receiver table/copyout failure,
read-without-control and peer closure. No such transfer is added here.

## Native precondition test

Build `m2-local-ancillary-contract.c` with `scripts/oos-cc` against each C
SDK and run in the same offline AETERNA boot, using a local nonblocking pair.
The old SDK's `--expect-old` mode should report it sent the payload alone;
the guarded SDK with no option should report that no associated byte was
queued. Both runs must show that ordinary data-only message I/O still
works and that the original sender descriptor stays valid. The fixture
exchanges no FD, reads no credentials and performs no network I/O.
