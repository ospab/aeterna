#!/usr/bin/env python3
"""Relay localhost test bytes through QEMU guestfwd; never terminate TLS."""
import os
import selectors
import socket
import sys


with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=8) as conn:
    conn.settimeout(None)
    with selectors.DefaultSelector() as selector:
        selector.register(0, selectors.EVENT_READ)
        selector.register(conn, selectors.EVENT_READ)
        while True:
            ready = selector.select(15)
            if not ready:
                break
            eof = False
            for key, _ in ready:
                if key.fileobj == conn:
                    data = conn.recv(65536)
                    if not data:
                        eof = True
                        break
                    while data:
                        data = data[os.write(1, data):]
                else:
                    data = os.read(0, 65536)
                    if data:
                        conn.sendall(data)
                    else:
                        selector.unregister(0)
                        conn.shutdown(socket.SHUT_WR)
            if eof:
                break
