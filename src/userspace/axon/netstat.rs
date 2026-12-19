/*
 * netstat — network interface and ARP cache status for AETERNA
 *
 * Standalone logical unit.  No scheduler dependencies.
 * Usage: netstat
 */

extern crate alloc;
use alloc::format;
use alloc::string::String;

#[path = "../../../user/coreutils/src/netstat_format.rs"]
mod netstat_format;

const FG: u32     = 0x00FFFFFF;
const FG_OK: u32  = 0x0000FF00;
const FG_ERR: u32 = 0x00FF4444;
const FG_DIM: u32 = 0x00AAAAAA;
const FG_HL: u32  = 0x00FFCC00;
const BG: u32     = 0x00000000;

fn puts(s: &str) { crate::userspace::plum::io::out_c(s, FG); }
fn ok(s: &str)   { crate::userspace::plum::io::out_c(s, FG_OK); }
fn err(s: &str)  { crate::userspace::plum::io::err(s); }
fn dim(s: &str)  { crate::userspace::plum::io::out_c(s, FG_DIM); }
fn hl(s: &str)   { crate::userspace::plum::io::out_c(s, FG_HL); }

fn draw_mac(mac: &[u8; 6], color: u32) {
    let hex = b"0123456789abcdef";
    for i in 0..6 {
        { let mut cb = [0u8; 4]; crate::userspace::plum::io::out_c((hex[(mac[i] >> 4) as usize] as char).encode_utf8(&mut cb), color); };
        { let mut cb = [0u8; 4]; crate::userspace::plum::io::out_c((hex[(mac[i] & 0xF) as usize] as char).encode_utf8(&mut cb), color); };
        if i < 5 { puts(":"); }
    }
}

/// Use the same interface view as ring 3; bare netstat keeps the full legacy report.
pub fn run(args: &[String]) {
    let report = netstat_format::report(args, || {
        let snapshot = crate::fs::read_file(netstat_format::PROC_PATH)
            .ok_or(netstat_format::SourceError::Unavailable)?;
        // Match liboos::fs::read_proc's single-snapshot bound.
        if snapshot.len() >= 64 * 1024 {
            return Err(netstat_format::SourceError::TooLarge);
        }
        Ok(snapshot)
    });
    match report {
        Some(r) => {
            use crate::userspace::plum::io;
            if !r.stdout.is_empty() {
                io::out(&r.stdout);
            }
            if !r.stderr.is_empty() {
                io::err(&r.stderr);
            }
            io::set_status(r.status);
        }
        None => legacy(),
    }
}

fn legacy() {
    use crate::net;

    if !net::is_up() {
        err("netstat: no NIC initialized\n");
        return;
    }

    let mac = unsafe { net::OUR_MAC };
    let ip  = unsafe { net::OUR_IP };
    let rx  = net::rx_packets();
    let tx  = net::tx_packets();
    let nic = net::nic_name();

    // ── Interface table ────────────────────────────────────────────────
    hl("  Interface    MAC                  IP              Link    RX        TX\n");
    dim("  -------------------------------------------------------------------------\n");

    puts("  ");
    puts(nic);
    for _ in 0..(13usize.saturating_sub(nic.len())) { puts(" "); }

    draw_mac(&mac, FG);
    puts("  ");

    let ip_s = format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3]);
    puts(&ip_s);
    for _ in 0..(16usize.saturating_sub(ip_s.len())) { puts(" "); }

    if net::link_up() {
        ok("Up");
        puts("      ");
    } else {
        crate::userspace::plum::io::out_c("Down", FG_ERR);
        puts("    ");
    }
    let rx_s = format!("{}", rx);
    puts(&rx_s);
    for _ in 0..(10usize.saturating_sub(rx_s.len())) { puts(" "); }
    puts(&format!("{}", tx));
    puts("\n\n");

    // ── ARP cache ─────────────────────────────────────────────────────
    hl("  ARP Cache:\n");
    dim("  IP              MAC\n");
    dim("  ---------------------------------\n");

    let mut cache = [([0u8; 4], [0u8; 6]); 16];
    let n = net::arp::cache_entries(&mut cache);
    let entries = &cache[..n];
    if entries.is_empty() {
        dim("  (no fresh entries)\n");
    }
    for (cip, cmac) in entries {
        puts(&format!("  {}.{}.{}.{}  ", cip[0], cip[1], cip[2], cip[3]));
        draw_mac(cmac, FG_DIM);
        puts("\n");
    }

    let gw = unsafe { net::GATEWAY_IP };
    if gw == [0; 4] {
        dim("Default gateway: not configured\n");
        return;
    }
    puts(&format!("Default gateway: {}.{}.{}.{}  ", gw[0], gw[1], gw[2], gw[3]));
    let is_resolved = |mac: &[u8; 6]| *mac != [0; 6] && *mac != [0xFF; 6];
    if let Some((_, mac)) = entries.iter().find(|(ip, mac)| *ip == gw && is_resolved(mac)) {
        draw_mac(mac, FG_DIM);
        puts("  (ARP cache)\n");
    } else {
        let last = unsafe { net::GATEWAY_MAC };
        if is_resolved(&last) {
            draw_mac(&last, FG_DIM);
            dim("  (last known; no fresh ARP entry)\n");
        } else {
            dim("(ARP unresolved)\n");
        }
    }
}
