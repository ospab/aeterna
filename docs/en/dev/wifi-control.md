# Wi-Fi connection control

`liboos::wifi` contains the connection state for one interface. The future
system service owns it. Desktop and the console must not each maintain a
separate copy of connection state or drive authentication.

The read side publishes immutable snapshots. A selectable network is an
opaque ID scoped to an interface and to one published scan generation.
Reusing an earlier selection is an error. Cached scan output is for display;
it never authorizes or starts a scan, and cannot start a connection.

The control service must authorize a client before accepting any state-changing
request (scan, connect, cancel or disconnect). A service-issued endpoint must
be private to that client; if passed to another process, use the normal
rights-limited handle or explicit inherited-descriptor rules. Do not rely on
an interface name, network ID, process-supplied UID, or a request ID as proof
of authority. A request accepted by the service does not mean the driver
completed it. Driver events include the interface and attempt ID, and the
service ignores stale events. Cancellation stays pending until the backend
confirms completion. A local address does not imply Internet access.

Credentials belong only in the authorized private request path, not in
arguments, environment variables, procfs, history or logs. Do not include
them in formatted error output. UI and service should hold them only for the
operation, with the established credential library responsible for handling
authentication. Never infer configuration or authentication from the
display-only security tag in cached scan output.

The kernel dispatch foundation requires a real session user, the networking
capability and command-scoped system approval. It supplies fixed approval text
without SSIDs or credentials and erases its borrowed credential buffer on any
return. The transport must clear its own copies separately. It must run the
approval step in the original caller's context, never a service worker's,
and must not hold any network or driver lock while waiting for approval.

The current tree has no live control endpoint or AX210 association backend.
The host-tested state and dispatch modules are not a connection implementation
by themselves.
