# Networking and OSTP

## The network stack

At boot the first supported network card is brought up and configured by DHCP. If DHCP fails,
the address falls back to link-local `169.254.1.1` and the boot log shows a warning.

Protocols: Ethernet, ARP, IPv4, ICMP, UDP, TCP, DHCP, DNS (with `/etc/resolv.conf`, Cloudflare
and Google as defaults), NTP, and a TLS 1.2 client used by `curl`, `tomato`, `surf` and
`ostp` subscription downloads. Programs get sockets through system calls 340 to 354 and, as
descriptors, 412 to 420 ([System call ABI](syscall-abi.md)). C programs use the usual functions
([C programs](dev/c-programs.md), "Network").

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

## USB tethering

A phone can share its mobile data or Wi-Fi over the USB cable. This is the way to get a network
on a laptop whose only network card is Wi-Fi (not supported).

1. Connect the phone with a data cable (a charge-only cable does not work).
2. On an Android phone: Settings > Network > Hotspot & tethering > USB tethering.
3. The phone reconnects with a network function. After a few seconds the console prints
   `[net] USB RNDIS: 192.168.x.x` (or `USB CDC-NCM`), and `ip a` shows the address.

The driver is part of the xHCI driver (`src/xhci/usbnet.rs`). It supports:

| Protocol | Interface class | Typical device |
|---|---|---|
| RNDIS | E0/01/03, 02/02/FF, EF/04/01 | most Android phones |
| CDC-NCM | 02/0D | Pixel and other newer Android phones, USB Ethernet adapters |
| CDC-ECM | 02/06 | Linux USB gadgets, USB Ethernet adapters |

Notes:

- Only a USB network adapter on an xHCI controller is used, one at a time.
- A device plugged in after boot is set up only on a root port of the controller, not behind
  a hub. Devices behind hubs are found at boot.
- The adapter is used when no other network card has a working link. Unplugging it switches
  the network off; plugging it in again repeats DHCP.
- Unsupported USB devices are listed on the serial log as
  `[XHCI] slot N: interface I class CC/SS/PP (not driven)`; send that line in a bug report.
- QEMU: `-device qemu-xhci,id=x -netdev user,id=n0 -device usb-net,netdev=n0,bus=x.0` (RNDIS).
  `device_add` / `device_del` in the monitor test plugging and unplugging.

## Kernel log: dmesg and netconsole

Everything the kernel writes to the serial console also goes into a 1 MiB ring in memory. This
works without a serial port, so it is the log to use on laptops.

```
# dmesg                    the whole log since boot (the last 1 MiB)
# dmesg | grep USB-NET     filter it
# dmesg | tail -40         the end
# dmesg > /tmp/boot.log    save it
# dmesg -e                 the short event list (the old dmesg)
```

netconsole sends the same log to another computer over UDP: first everything logged since boot,
then new lines while the console waits for input. The target must be on the same network, for
example a PC on the Wi-Fi of the phone that gives the USB tethering.

On the PC (Windows), in the repository folder:

```
powershell -ExecutionPolicy Bypass -File tools\netconsole.ps1
```

The script prints the PC's IPv4 addresses, shows what arrives and appends it to
`netconsole-<date>.log`. Windows Firewall must allow inbound UDP 6666; Windows may ask on the
first run, or as administrator:

```
New-NetFirewallRule -DisplayName "ospab netconsole" -Direction Inbound -Protocol UDP -LocalPort 6666 -Action Allow
```

On Linux or macOS: `nc -klu 6666`.

On ospab.os:

```
# netconsole 192.168.1.50        send to this address, port 6666
# netconsole 192.168.1.50:7000   another port
# netconsole                     status: target, bytes and packets sent
# netconsole off
```

The target is kept in `/etc/netconsole.conf`. The kernel command line option
`netconsole=IP[:PORT]` turns it on from boot; the log is sent as soon as the network is up.
At a kernel panic the part not sent yet goes out before the halt. Packets go from UDP port 6665. If more
than 1 MiB is logged before it is sent, the oldest part is lost and a
`[netconsole] N bytes lost` line says so. Use the PC's address on the local network, not
a public one.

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

The kernel has no OSTP client of its own. The one that older builds had (the built-in shell
command `ostp` and operations 1-5, 7 and 8 of system call 280) is removed.

You do not have to type a long link by hand. In VMware use Ctrl+V or
`ostp sub add $(clip)`, see [Shell and tools](shell.md).

Not yet: routing all system traffic through the tunnel (a tunnel network interface).
