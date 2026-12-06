/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab
netconsole: the kernel log over UDP.

Everything written to the serial console is kept in the log ring (src/klog.rs). When a
target is set, `flush` sends the text that has not been sent yet as UDP datagrams (source
port 6665, target port 6666 by default), so the receiver also gets the log from before the
network came up. Plain text, one or more lines per datagram, compatible with
`nc -klu 6666` and tools/netconsole.ps1.

Target: kernel parameter `netconsole=IP[:PORT]`, else /etc/netconsole.conf (one line
`IP[:PORT]`), or the `netconsole` command.

`flush` runs from safe points only: the console input path (xhci::poll), after the network
comes up, and at the end of a kernel panic (best effort). It never runs from the serial
write path itself.
*/

use core::sync::atomic::{AtomicBool, AtomicU16, AtomicU32, AtomicUsize, Ordering};

pub const DEFAULT_PORT: u16 = 6666;
const SRC_PORT: u16 = 6665;
pub const CONF: &str = "/etc/netconsole.conf";
const CHUNK: usize = 1400;
const MAX_PACKETS: usize = 64;

static TARGET: AtomicU32 = AtomicU32::new(0);
/// 0 = off.
static PORT: AtomicU16 = AtomicU16::new(0);
/// Log position up to which text has been sent.
static SENT: AtomicUsize = AtomicUsize::new(0);
static BUSY: AtomicBool = AtomicBool::new(false);
static LOADED: AtomicBool = AtomicBool::new(false);
/// Send the header line before the next text.
static HEADER: AtomicBool = AtomicBool::new(false);
static PACKETS: AtomicU32 = AtomicU32::new(0);

/// Parse `IP[:PORT]`.
pub fn parse_target(s: &str) -> Option<([u8; 4], u16)> {
    let s = s.trim();
    let (ip, port) = match s.split_once(':') {
        Some((i, p)) => (i, p.parse::<u16>().ok().filter(|&p| p != 0)?),
        None => (s, DEFAULT_PORT),
    };
    Some((super::resolver::parse_ipv4(ip)?, port))
}

/// Start sending to `ip:port`. With `from_start`, the whole log still in the ring is sent.
pub fn set(ip: [u8; 4], port: u16, from_start: bool) {
    LOADED.store(true, Ordering::Release);
    TARGET.store(u32::from_be_bytes(ip), Ordering::Relaxed);
    if from_start {
        SENT.store(crate::klog::log_first(), Ordering::Relaxed);
    }
    HEADER.store(true, Ordering::Relaxed);
    PORT.store(port, Ordering::Release);
}

pub fn off() {
    LOADED.store(true, Ordering::Release);
    PORT.store(0, Ordering::Release);
}

/// (target, port, sent position, packets sent). Port 0 = off.
pub fn status() -> ([u8; 4], u16, usize, u32) {
    load_config();
    (
        TARGET.load(Ordering::Relaxed).to_be_bytes(),
        PORT.load(Ordering::Acquire),
        SENT.load(Ordering::Relaxed),
        PACKETS.load(Ordering::Relaxed),
    )
}

/// First use: kernel parameter, then the config file.
fn load_config() {
    if LOADED.swap(true, Ordering::AcqRel) {
        return;
    }
    let p = crate::arch::x86_64::boot::cmdline_get("netconsole");
    let t = if !p.is_empty() {
        parse_target(p)
    } else {
        crate::fs::read_file(CONF)
            .and_then(|d| core::str::from_utf8(&d).ok().and_then(|t| t.lines().next().and_then(parse_target)))
    };
    if let Some((ip, port)) = t {
        TARGET.store(u32::from_be_bytes(ip), Ordering::Relaxed);
        SENT.store(crate::klog::log_first(), Ordering::Relaxed);
        HEADER.store(true, Ordering::Relaxed);
        PORT.store(port, Ordering::Release);
        crate::arch::x86_64::serial::write_str("[netconsole] sending the kernel log to ");
        let mut b = [0u8; 16];
        let n = super::format_ip(ip, &mut b);
        crate::arch::x86_64::serial::write_bytes(&b[..n]);
        crate::arch::x86_64::serial::write_str("\r\n");
    }
}

/// Send what has been logged since the last call (up to MAX_PACKETS datagrams).
/// Returns the number of bytes sent.
pub fn flush() -> usize {
    // Not in the middle of other network code (a command polling for replies).
    if super::NET_BUSY.load(Ordering::Acquire) != 0 {
        return 0;
    }
    flush_now()
}

/// Last attempt from the panic handler: ignores what the interrupted code was doing.
pub fn flush_panic() {
    BUSY.store(false, Ordering::Release);
    for _ in 0..16 {
        if flush_now() == 0 {
            break;
        }
    }
}

fn flush_now() -> usize {
    if !super::is_up() {
        return 0;
    }
    load_config();
    let port = PORT.load(Ordering::Acquire);
    if port == 0 || SENT.load(Ordering::Relaxed) >= crate::klog::log_total() {
        return 0;
    }
    if BUSY.swap(true, Ordering::Acquire) {
        return 0;
    }
    let ip = TARGET.load(Ordering::Relaxed).to_be_bytes();
    let mut sent_bytes = 0usize;
    let mut buf = [0u8; CHUNK];
    if HEADER.swap(false, Ordering::Relaxed) {
        let h = alloc::format!("[netconsole] ospab.os v{} #{} {} {}, log from byte {}\n",
            env!("OSPAB_VERSION"), env!("OSPAB_BUILD"), env!("OSPAB_COMMIT"), env!("OSPAB_BUILD_DATE"),
            SENT.load(Ordering::Relaxed));
        super::udp::send_datagram(ip, SRC_PORT, port, h.as_bytes());
    }
    for _ in 0..MAX_PACKETS {
        let from = SENT.load(Ordering::Relaxed);
        let first = crate::klog::log_first();
        if from < first {
            let note = alloc::format!("\n[netconsole] {} bytes lost (log ring overwritten)\n", first - from);
            super::udp::send_datagram(ip, SRC_PORT, port, note.as_bytes());
        }
        let (start, mut n) = crate::klog::log_read(from, &mut buf);
        if n == 0 {
            break;
        }
        if n == CHUNK {
            // Cut after the last full line when there is one.
            if let Some(p) = buf[..n].iter().rposition(|&b| b == b'\n') {
                if p > 0 {
                    n = p + 1;
                }
            }
        }
        // The USB adapter drops a frame when it has no free TX buffer; keep the chunk
        // for the next flush instead of losing it.
        let drops = crate::xhci::usbnet::drops().1;
        super::udp::send_datagram(ip, SRC_PORT, port, &buf[..n]);
        if crate::xhci::usbnet::drops().1 != drops {
            break;
        }
        PACKETS.fetch_add(1, Ordering::Relaxed);
        SENT.store(start + n, Ordering::Relaxed);
        sent_bytes += n;
    }
    BUSY.store(false, Ordering::Release);
    sent_bytes
}
