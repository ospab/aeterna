# SPDX-License-Identifier: AGPL-3.0-only
# Copyright (c) 2026 ospab
"""AETERNA socket ABI smoke. No external targets or name lookups."""

import errno
import socket
import sys

assert sys.platform == "aeterna", sys.platform
assert not socket.has_ipv6
assert not hasattr(socket.socket, "sendmsg")
assert not hasattr(socket.socket, "recvmsg")
assert not hasattr(socket, "send_fds")
assert not hasattr(socket, "recv_fds")
assert not hasattr(socket, "AF_PACKET")

values = socket.getaddrinfo(None, 0, socket.AF_UNSPEC, socket.SOCK_STREAM,
                            0, socket.AI_PASSIVE | socket.AI_NUMERICSERV)
assert values and all(v[0] == socket.AF_INET and v[4] == ("0.0.0.0", 0) for v in values), values
assert socket.getnameinfo(("127.0.0.1", 1234), socket.NI_NUMERICHOST | socket.NI_NUMERICSERV) == ("127.0.0.1", "1234")

try:
    socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
except OSError as exc:
    assert exc.errno == errno.EAFNOSUPPORT, exc
else:
    raise AssertionError("standalone Unix sockets must not be advertised as working")

a, b = socket.socketpair()
with a, b:
    a.settimeout(1)
    b.settimeout(1)
    assert a.family == b.family == socket.AF_UNIX
    assert a.getsockname() == b.getpeername() == ""
    assert not a.get_inheritable() and not b.get_inheritable()
    a.sendall(b"pair")
    assert b.recv(4) == b"pair"
    b.sendall(b"pong")
    assert a.recv(4) == b"pong"
    # This assertion requires the narrow SDK SO_PROTOCOL correction as well.
    assert a.getsockopt(socket.SOL_SOCKET, socket.SO_PROTOCOL) == 0

print("AETERNA socketpair and numeric IPv4 lookup passed", flush=True)

# The harness may opt into guest-only IPv4 after granting its ordinary network
# right. Run the VM with no NIC; connect/send only to its own numeric loopback.
if sys.argv[1:] == ["--loopback"]:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.settimeout(2)
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as client:
            client.settimeout(2)
            client.connect(listener.getsockname())
            incoming, peer = listener.accept()
            assert peer[0] == "127.0.0.1", peer
            with incoming:
                incoming.settimeout(2)
                client.sendall(b"tcp")
                assert incoming.recv(3) == b"tcp"
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as receiver:
        receiver.settimeout(2)
        receiver.bind(("127.0.0.1", 0))
        with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sender:
            sender.settimeout(2)
            assert sender.sendto(b"udp", receiver.getsockname()) == 3
            payload, peer = receiver.recvfrom(4)
            assert payload == b"udp" and peer[0] == "127.0.0.1", (payload, peer)
    print("AETERNA loopback IPv4 TCP and UDP passed", flush=True)
