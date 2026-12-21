# AETERNA Desktop: supervised Wayland endpoint contract (M1 design)

**Status:** design, not an installed service. The launch-admission fixture
tests only descriptor possession, readiness and failure behavior. It does
not link or run native libwayland, create a window, or prove that
`wl_display.sync` works in AETERNA.

## Authority and identity

Desktop owns the caller's display session, creates a fresh local stream
pair for each launch, and keeps one server endpoint. The operating system
selects and starts a fixed approved program under existing path and
execution rules. Only that specific launch gets the other endpoint through
the explicit child descriptor map; neither end is published in a socket
namespace or environment inherited by other applications.

The **admission authority is possession of this private endpoint**, plus
Desktop's own record of which successful spawn it created the pair for.
The returned child PID may be used for bounded lifecycle management while
the task is still that launch; it is not an account identifier or a wire
credential. No raw FD number, path, PID, UID, GID, user name, process-supplied
role, or success marker grants a caller additional rights. The handshake
asks whether the endpoint is ready; its bytes are not a secret.

This is not per-message sender provenance. If an endpoint is duplicated or
transferred, the possessor obtains access to its connected stream. Use no
ambient FD inheritance and the least capability mask that a probe needs;
do not include Spawn, external network, framebuffer, device, filesystem
write, or session-control rights for a pure M1 probe. The client marks its
endpoint close-on-exec immediately after taking ownership. Duplication is
not an authentication primitive, and a launch token recorded by Desktop
must never be accepted from the wire as an identity. A kernel mechanism
that seals the role or records the actual sender would be needed for a
stronger claim.

The supervised path neither replaces nor disables upstream
`wl_client_create` credential checks. In particular:
- No success for `SO_PEERCRED` from synthetic `getuid/getgid` values,
  launcher attributes or a child-supplied PID. Linux socketpair credentials
  label the creator at creation; they do not follow the handoff.
- A port that cannot represent **unavailable Unix credentials** in its
  internal client object may not create one for the capability-only path.
  Upstream `wl_client_get_credentials` has no error return. An experimental
  supervised API must be separate, access its typed launch context instead,
  and prevent use through any API which promises Unix credentials.
- No named listener, TCP fallback, program-supplied executable path or
  impersonation. External-session or public Wayland clients are out of
  scope until kernel identity and endpoint access rules are designed.

## Launch lifecycle and wire boundary

1. **Created:** both endpoints are private, nonblocking and close-on-exec.
   Select a free child FD without consulting any untrusted environment.
2. **Waiting:** explicitly map the child endpoint to that FD via the
   existing spawn path, without any implicit descriptors. Close the local
   child end immediately, even on failure. Create a connection record only
   after spawn succeeds. Use a typed internal token unique to this
   connection for callback ownership; do not key retained authority on a
   reusable raw descriptor index or PID.
3. **Accepted:** receive exactly a bounded version-specific readiness
   prelude on that pair and respond once. Both sides use a fixed monotonic
   deadline. The launcher owns the endpoint until transfer to one
   protocol consumer; consume exactly the prelude, leaving all subsequent
   bytes for the Wayland stream. The client must wait for acceptance before
   sending wayland traffic. No unrelated process may inherit the endpoint.
4. **Protocol active (future):** instantiate only the registered supervised
   connection; no globals in M1. Use one bounded nonblocking poll source
   per connection. Never hold a Desktop input/drawing lock across a
   blocking I/O call. Protocol progress, disconnect and cleanup must not
   require a full-screen redraw. Unsupported data and unimplemented
   features fail closed; M1 must not claim ancillary FD support.
5. **Closed:** EOF, timeout, invalid prelude, spawn failure, refusal,
   child exit or session closure closes the descriptors and drops all state
   for that connection. Reap only the intended child. A window or callback
   owned by an older launch may not survive to a new one. Do not retain a
   partial or ambiguously initialized connection as a fallback.

## Evidence required

- Existing small fixture: real kernel spawn, exact endpoint listed in the
  child table, success with the private connection, intentional no-endpoint
  launch rejected, and server close before acceptance rejected. A separate
  native test confirms that `SO_PEERCRED` is missing; that result must not
  be presented as native Wayland compatibility.
- Future native protocol acceptance: build from a pinned genuine
  libwayland source, boot exact AETERNA candidate offline, show an
  independently started client obtaining the real `wl_callback.done` in
  response to its `wl_display.sync`, and return successful exit on both
  sides. Also run a denied/closed launch so no callback arrives and no
  resources are retained. Confirm a fresh connection starts unaffected.
- `wl_shm`, descriptor transfer, windows, protocol input, standard toolkit
  launch and normal Wayland discovery are separate milestones. Do not mark
  any of them based on the private-launch fixture or M1 sync.
