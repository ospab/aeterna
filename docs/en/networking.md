# Networking and OSTP

## The network stack

At boot the first supported network card is brought up and configured by DHCP. If DHCP fails,
the address falls back to link-local `169.254.1.1` and the boot log shows a warning.

Protocols: Ethernet, ARP, IPv4, ICMP, UDP, TCP, DHCP, DNS (with `/etc/resolv.conf`, Cloudflare
and Google as defaults), NTP, and a TLS 1.3 client used by `curl`, `tomato` and `ostp`.

```
# ip addr          addresses (lo and eth0), the DHCP fallback is flagged
# ip link          link state, driver, packet and byte counters
# ip route         default route, connected subnet, loopback
# ping -c 3 1.1.1.1
# nslookup ospab.org
# curl https://ipinfo.io
# ntpdate          set the clock from NTP
# ip a             addresses; ip link: counters; ip r: routes
# testbox netdiag  network card diagnostics (testbox package)
```

Supported cards are listed in [Hardware](hardware.md).

## OSTP

[OSTP](https://github.com/ospab/ostp) is the ospab stealth transport. The client is the package
`ostp` (`tomato install ostp`, version 0.2.0 and later). It is built from the OSTP project's own
crates (`ostp-session` on `ostp-core`, without `std`), so it speaks the same protocol as the
desktop client: the same handshake, framing, flow control, and the UDP and UoT carriers.

```
# ostp connect 'ostp://KEY@host:port?type=udp' &    open a session in the background
# ostp connect 1 &                                  ... or with a kept subscription (number or name)
# ostp status                                       server, carrier, round trip, counters
# ostp ping                                         round trip through the session
# ostp proxy on                                     route curl, surf and tomato through the session
# curl https://ipinfo.io                            now goes through the server
# ostp proxy off                                    connect directly again
# ostp disconnect                                   end the session
# ostp sub add https://host/sub/TOKEN [name]        fetch a subscription and keep it
# ostp sub list                                     kept subscriptions (the URL is shown cut)
# ostp sub update [name | number]                   fetch again
# ostp sub remove <name | number>
```

How it works: `ostp connect` runs the session and, while it runs, a local proxy on
`127.0.0.1:1088` that speaks SOCKS5 and HTTP CONNECT (the same address as the desktop client).
Without `&` it runs in the foreground until Ctrl+C. `status`, `ping` and `disconnect` talk to the
running session over UDP `127.0.0.1:1089`. The session uses the socket calls
([System call ABI](syscall-abi.md), "Sockets").

`ostp proxy on` writes `http_proxy=127.0.0.1:1088` to `/etc/proxy.conf`; the kernel's HTTP
clients (`curl`, `surf`, `tomato`, subscription downloads) then open every connection with HTTP
CONNECT through that proxy, and the name is resolved by the OSTP server, not here. Nothing turns
the proxy on by itself, and `ostp proxy off` removes the file. While the file exists and no
session runs, those clients fail with a message that says so.

Nothing reconnects by itself either. When the server stops answering, `ostp connect` reports
"no answer from the server for 10 s" and keeps the session for up to 5 minutes; after that, or
when a UoT connection closes, it says why and exits. Connecting again is your decision.

Links: UDP (`type=udp`) and plain UoT (`type=uot`). Links with TLS (`tls=1`) or a web-server path
(`path=`) are reported as unsupported: there is no TLS client in ring 3 yet. IPv4 servers only.
Subscriptions are fetched over https only, as on the desktop: the URL is a credential. They are
kept in `/etc/ostp/subscriptions.json`.

The keys come from the CPU's RDRAND instruction (`getrandom`, syscall 353). Without RDRAND
`connect` refuses (in QEMU use `-cpu max`). The handshake carries the time, and the server refuses
a clock that is minutes off: set it with `ntpdate` if needed.

### The built-in client

Older builds have a client inside the kernel, the shell command `ostp` described below. Once the
package is installed, `/usr/bin/ostp` is found first and the built-in one is no longer reached by
that name.

```
# ostp import ostp://KEY@host:port          save a share link
# ostp import https://host/sub/TOKEN        save a subscription (all its servers)
# ostp sub                                  show the subscription: servers, traffic, refresh
# ostp sub update                           refresh it
# ostp list                                 saved servers; * marks the selected one
# ostp use 2                                select another server (reconnects if connected)
# ostp connect                              connect to the selected server
# ostp status                               session state, transport, counters
# ostp ping -c 3                            ping through the tunnel
# ostp dns example.com                      DNS through the tunnel
# ostp get example.com /                    HTTP request relayed through the server
# ostp close                                disconnect
# ostp check                                validate the saved configuration
# ostp gk -n 2                              generate access keys
```

The configuration is stored in `/etc/ostp/config.json`. On an installed system it survives a
reboot once it has been written to disk (`sync`, or automatically after a few seconds).

Transports: UDP and UoT (UDP over TCP). Links that require TLS are reported as unsupported. While
the console waits for input it keeps an established session alive with keepalives. If the session
dies, the next `ostp` command reconnects.

The handshake takes its random numbers from the CPU's RDRAND instruction. On a CPU without RDRAND
`connect` refuses unless you pass `--weak-rng` (in QEMU use `-cpu max`).

You do not have to type a long link by hand. In VMware use Ctrl+V or `ostp import $(clip)`, see
[Shell and tools](shell.md).

Not yet: routing all system traffic through the tunnel (a tunnel network interface).
