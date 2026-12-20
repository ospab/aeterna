/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab
dmesg and netconsole: the kernel log (src/klog.rs) on screen, in pipes and over UDP.
Output goes through plum's io, so `dmesg | grep USB` and `dmesg > file` work.
*/

use alloc::format;
use alloc::string::String;

use crate::klog;
use crate::net::netconsole as nc;
use crate::userspace::plum::io;

/// `dmesg [-e]`: the kernel log (everything written to the serial console since boot,
/// the last 1 MiB); `-e`: the short event list.
pub fn cmd_dmesg(args: &str) {
    match args.trim() {
        "" => {}
        "-e" => return events(),
        _ => {
            io::err("usage: dmesg [-e]   (filter with a pipe: dmesg | grep USB, dmesg | tail -40)\n");
            return;
        }
    }
    let first = klog::log_first();
    let mut buf = alloc::vec![0u8; klog::log_total() - first];
    let (start, n) = klog::log_read(first, &mut buf);
    let text = String::from_utf8_lossy(&buf[..n]);
    // A ring that wrapped starts mid-line: skip to the next full line.
    let text: &str = if start > 0 {
        match text.find('\n') { Some(p) => &text[p + 1..], None => &text }
    } else {
        &text
    };
    io::out(text);
    if !text.is_empty() && !text.ends_with('\n') {
        io::out("\n");
    }
}

fn events() {
    let mut buf = [klog::Event::empty_pub(); 128];
    let count = klog::last_events(&mut buf, 128);
    if count == 0 {
        io::out("(no events recorded)\n");
        return;
    }
    for ev in &buf[..count] {
        io::out(&format!("[{:<6}] {}\n", ev.source.label().trim_end(), ev.message()));
    }
}

/// `netconsole [IP[:PORT] | off]`: send the kernel log over UDP.
pub fn cmd_netconsole(args: &str) {
    let a = args.trim();
    if a.is_empty() {
        let (ip, port, sent, packets) = nc::status();
        if port == 0 {
            io::out("netconsole: off. Usage: netconsole <IP>[:PORT] | off   (help netconsole)\n");
        } else {
            io::out(&format!("netconsole: sending to {}.{}.{}.{}:{}, {} of {} log bytes sent in {} packets{}\n",
                ip[0], ip[1], ip[2], ip[3], port, sent, klog::log_total(), packets,
                if crate::net::is_up() { "" } else { " (network is down: waiting)" }));
        }
        return;
    }
    if a == "off" {
        nc::off();
        crate::fs::remove(nc::CONF);
        io::out("netconsole: off\n");
        return;
    }
    let (ip, port) = match nc::parse_target(a) {
        Some(t) => t,
        None => {
            io::err("netconsole: expected IP or IP:PORT, e.g. netconsole 192.168.1.50\n");
            return;
        }
    };
    nc::set(ip, port, true);
    let line = format!("{}.{}.{}.{}:{}\n", ip[0], ip[1], ip[2], ip[3], port);
    crate::fs::write_file(nc::CONF, line.as_bytes());
    io::out("netconsole: sending the kernel log to ");
    io::out(&line);
    if !crate::net::is_up() {
        io::out("The network is down; the log is sent once it comes up (help net).\n");
        return;
    }
    let mut total = 0;
    for _ in 0..64 {
        let n = nc::flush();
        if n == 0 {
            break;
        }
        total += n;
    }
    io::out(&format!("{} bytes of log sent; new lines follow while the console waits for input.\n", total));
}
