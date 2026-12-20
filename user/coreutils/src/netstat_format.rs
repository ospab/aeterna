// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Shared netstat interface-view arguments and rendering. The legacy view is separate.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

/// Procfs file providing the active driver and network stack counters.
pub(crate) const PROC_PATH: &str = "/proc/net/dev";
pub(crate) const WIFI_PROC_PATH: &str = "/proc/net/wifi";
pub(crate) const WIFI_SCAN_PROC_PATH: &str = "/proc/net/wifi-scan";
// Version 1 rows contain an interface identifier and exactly one state, not an SSID.
const WIFI_HEADER: &str = "# aeterna-wifi-status v1";
const WIFI_SCAN_HEADER: &str = "# aeterna-wifi-scan v1";
const HEADER: &str = "# iface: rx_bytes rx_packets tx_bytes tx_packets link";
const USAGE: &str = "usage: netstat [-i | --interfaces | --wifi | --wifi-scan-results | --help]\n";
const HELP: &str = concat!(
    "usage: netstat [-i | --interfaces | --wifi | --wifi-scan-results | --help]\n",
    "  no options      show the full interface, ARP cache and default gateway view\n",
    "  -i, --interfaces show the reported NIC link and stack RX/TX counters\n",
    "  --wifi           show Wi-Fi status when the driver reports it\n",
    "  --wifi-scan-results show cached Wi-Fi networks without starting a scan\n",
    "  -h, --help      show this help\n",
);

/// Failure to read the procfs snapshot.
pub(crate) enum SourceError {
    /// The file could not be opened or read.
    Unavailable,
    /// The snapshot exceeded the supported one-read size.
    TooLarge,
}

/// Output streams and exit status for the interface view or argument handling.
pub(crate) struct Report {
    pub(crate) stdout: String,
    pub(crate) stderr: String,
    pub(crate) status: i32,
}

fn listing(snapshot: &[u8]) -> Option<String> {
    if !snapshot.ends_with(b"\n") {
        return None;
    }
    let mut rows = core::str::from_utf8(snapshot).ok()?.lines();
    if rows.next()? != HEADER {
        return None;
    }
    let mut out = String::new();
    for row in rows {
        let (driver, counters) = row.rsplit_once(':')?;
        if driver.is_empty() || driver.chars().any(|c| c.is_control()) {
            return None;
        }
        let mut f = counters.split_whitespace();
        let rx_bytes: u64 = f.next()?.parse().ok()?;
        let rx_packets: u64 = f.next()?.parse().ok()?;
        let tx_bytes: u64 = f.next()?.parse().ok()?;
        let tx_packets: u64 = f.next()?.parse().ok()?;
        let link = f.next()?;
        if !matches!(link, "up" | "down") || f.next().is_some() {
            return None;
        }
        writeln!(out, "NIC driver: {driver}  link: {link}").ok()?;
        writeln!(out, "  Stack RX: {rx_packets} packets, {rx_bytes} bytes").ok()?;
        writeln!(out, "  Stack TX: {tx_packets} packets, {tx_bytes} bytes").ok()?;
    }
    if out.is_empty() {
        out.push_str("No initialized network interface reported.\n");
    }
    Some(out)
}

fn diagnostic(stderr: String, status: i32) -> Report {
    Report { stdout: String::new(), stderr, status }
}

fn wifi_listing(snapshot: &[u8]) -> Option<String> {
    if !snapshot.ends_with(b"\n") || snapshot.contains(&b'\r') {
        return None;
    }
    let mut rows = core::str::from_utf8(snapshot).ok()?.lines();
    if rows.next()? != WIFI_HEADER {
        return None;
    }
    let mut seen = Vec::new();
    let mut out = String::new();
    for row in rows {
        let (name, state) = row.split_once(' ')?;
        if !(1..=15).contains(&name.len())
            || !name.as_bytes()[0].is_ascii_alphanumeric()
            || !name.bytes().all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-' | b'.'))
            || seen.contains(&name)
            || !matches!(state, "unavailable" | "disconnected" | "connecting" | "connected")
        {
            return None;
        }
        seen.push(name);
        writeln!(out, "Wi-Fi interface: {name}  state: {state}").ok()?;
    }
    if out.is_empty() {
        out.push_str("No initialized Wi-Fi interface reported.\n");
    }
    Some(out)
}

fn hex_digit(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte - b'0'),
        b'a'..=b'f' => Some(byte - b'a' + 10),
        _ => None,
    }
}

fn wifi_scan_listing(snapshot: &[u8]) -> Option<String> {
    if !snapshot.ends_with(b"\n") || !snapshot.is_ascii() || snapshot.contains(&b'\r') {
        return None;
    }
    let mut rows = core::str::from_utf8(snapshot).ok()?.lines();
    if rows.next()? != WIFI_SCAN_HEADER {
        return None;
    }
    let mut seen = alloc::collections::BTreeSet::new();
    let mut out = String::new();
    for row in rows {
        let mut fields = row.split(' ');
        let bssid = fields.next()?;
        if bssid.len() != 17 || !bssid.bytes().enumerate().all(|(i, b)| {
            if i % 3 == 2 { b == b':' } else { hex_digit(b).is_some() }
        }) {
            return None;
        }
        let frequency: u16 = fields.next()?.parse().ok()?;
        let rssi: i8 = fields.next()?.parse().ok()?;
        let security = fields.next()?;
        let ssid = fields.next()?;
        if !(2300..=7200).contains(&frequency) || !(-127..=0).contains(&rssi)
            || !matches!(security, "open" | "owe" | "wpa2-personal" | "wpa3-personal"
                | "wpa2-wpa3-personal" | "enterprise" | "other")
            || !seen.insert((bssid, frequency)) || fields.next().is_some()
        {
            return None;
        }
        write!(out, "{bssid}  {frequency} MHz  {rssi} dBm  {security}  ").ok()?;
        if ssid == "-" {
            out.push_str("<hidden>\n");
            continue;
        }
        if ssid.is_empty() || ssid.len() > 64 || ssid.len() % 2 != 0 {
            return None;
        }
        out.push('"');
        for pair in ssid.as_bytes().chunks_exact(2) {
            let byte = (hex_digit(pair[0])? << 4) | hex_digit(pair[1])?;
            if matches!(byte, b' '..=b'~') && !matches!(byte, b'"' | b'\\') {
                out.push(char::from(byte));
            } else {
                write!(out, "\\x{byte:02x}").ok()?;
            }
        }
        out.push_str("\"\n");
    }
    if out.is_empty() {
        out.push_str("No cached Wi-Fi scan results reported.\n");
    }
    Some(out)
}

/// Use at most one procfs read. None selects the existing full view without reading procfs.
pub(crate) fn report(args: &[String], read: impl FnOnce(&str) -> Result<Vec<u8>, SourceError>) -> Option<Report> {
    let path = match args {
        [] => return None,
        [arg] if arg == "-h" || arg == "--help" => {
            return Some(Report { stdout: String::from(HELP), stderr: String::new(), status: 0 });
        }
        [arg] if arg == "-i" || arg == "--interfaces" => PROC_PATH,
        [arg] if arg == "--wifi" => WIFI_PROC_PATH,
        [arg] if arg == "--wifi-scan-results" => WIFI_SCAN_PROC_PATH,
        _ => return Some(diagnostic(format!("netstat: unsupported arguments\n{USAGE}"), 2)),
    };

    let snapshot = match read(path) {
        Ok(snapshot) => snapshot,
        Err(SourceError::Unavailable) if path == WIFI_PROC_PATH => {
            return Some(diagnostic(format!("netstat: Wi-Fi status unavailable ({path})\n"), 1));
        }
        Err(SourceError::Unavailable) if path == WIFI_SCAN_PROC_PATH => {
            return Some(diagnostic(format!("netstat: cached Wi-Fi scan results unavailable ({path})\n"), 1));
        }
        Err(SourceError::Unavailable) => return Some(diagnostic(format!("netstat: cannot read {path}\n"), 1)),
        Err(SourceError::TooLarge) => return Some(diagnostic(format!("netstat: {path} snapshot too large\n"), 1)),
    };
    let output = match path {
        WIFI_PROC_PATH => wifi_listing(&snapshot),
        WIFI_SCAN_PROC_PATH => wifi_scan_listing(&snapshot),
        _ => listing(&snapshot),
    };
    Some(match output {
        Some(stdout) => Report { stdout, stderr: String::new(), status: 0 },
        None => diagnostic(format!("netstat: invalid {path} snapshot\n"), 1),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exercise(arg: &str, body: &str) -> Report {
        report(&[String::from(arg)], |path| {
            assert_eq!(path, PROC_PATH);
            Ok(format!("{HEADER}\n{body}").into_bytes())
        }).unwrap()
    }

    #[test]
    fn reports_names_link_and_stack_counters_without_truncation() {
        let r = exercise("-i", "USB: example driver: 18446744073709551615 0 42 17 up\n");
        assert_eq!(r.status, 0);
        assert!(r.stderr.is_empty());
        assert!(r.stdout.contains("USB: example driver  link: up"));
        assert!(r.stdout.contains("Stack RX: 0 packets, 18446744073709551615 bytes"));
        assert!(r.stdout.contains("Stack TX: 17 packets, 42 bytes"));
    }

    #[test]
    fn distinguishes_no_reported_interface_from_link_down() {
        let none = exercise("--interfaces", "");
        assert_eq!(none.status, 0);
        assert!(none.stdout.contains("No initialized network interface reported"));
        let down = exercise("-i", "Intel e1000: 0 0 0 0 down\n");
        assert_eq!(down.status, 0);
        assert!(down.stdout.contains("link: down"));
    }

    #[test]
    fn malformed_or_truncated_input_never_returns_a_partial_report() {
        for body in [
            "driver: 1 1 1 1 up",
            "driver: 1 1 1 1 up\nother: unknown 0 0 0 down\n",
            "driver: 1 1 1 1 unknown\n",
            "driver: 1 1 1 1 up extra\n",
        ] {
            let r = exercise("-i", body);
            assert_eq!(r.status, 1, "{body:?}");
            assert!(r.stdout.is_empty() && r.stderr.contains("invalid /proc/net/dev"));
        }
    }

    #[test]
    fn bare_help_and_unknown_arguments_do_not_read_procfs() {
        assert!(report(&[], |_| panic!("legacy mode reads procfs")).is_none());
        let help = report(&[String::from("--help")], |_| panic!("help reads procfs")).unwrap();
        assert_eq!(help.status, 0);
        assert!(help.stdout.contains("--interfaces") && help.stderr.is_empty());
        let bad = report(&[String::from("-i"), String::from("-a")],
            |_| panic!("invalid arguments read procfs")).unwrap();
        assert_eq!(bad.status, 2);
        assert!(bad.stdout.is_empty() && bad.stderr.contains("unsupported"));
    }

    #[test]
    fn wifi_status_distinguishes_unavailable_empty_and_connected() {
        let args = [String::from("--wifi")];
        let missing = report(&args, |path| {
            assert_eq!(path, WIFI_PROC_PATH);
            Err(SourceError::Unavailable)
        }).unwrap();
        assert_eq!(missing.status, 1);
        assert!(missing.stdout.is_empty() && missing.stderr.contains("Wi-Fi status unavailable"));
        let empty = report(&args, |_| Ok(format!("{WIFI_HEADER}\n").into_bytes())).unwrap();
        assert_eq!(empty.status, 0);
        assert!(empty.stdout.contains("No initialized Wi-Fi interface"));
        let valid = report(&args, |_| {
            Ok(format!("{WIFI_HEADER}\nwlan0 disconnected\nwlan1 connected\n").into_bytes())
        }).unwrap();
        assert_eq!(valid.status, 0);
        assert!(valid.stdout.contains("wlan0  state: disconnected"));
        assert!(valid.stdout.contains("wlan1  state: connected"));
    }

    #[test]
    fn wifi_malformed_or_oversized_snapshot_is_not_displayed() {
        let args = [String::from("--wifi")];
        for body in ["wlan0 connected", "wlan0 connected\nwlan0 disconnected\n",
            "wlan0 connected ExtraSSID\n", "wlan0 unknown\n", "x\x1b connected\n",
            "wlan0 connected\r\n", "wlan0\tconnected\n"] {
            let result = report(&args, |_| Ok(format!("{WIFI_HEADER}\n{body}").into_bytes())).unwrap();
            assert_eq!(result.status, 1, "{body:?}");
            assert!(result.stdout.is_empty());
        }
        let oversized = report(&args, |_| Err(SourceError::TooLarge)).unwrap();
        assert_eq!(oversized.status, 1);
        assert!(oversized.stderr.contains("snapshot too large"));
    }

    #[test]
    fn wifi_scan_results_are_cached_and_escape_all_nonprintable_bytes() {
        let args = [String::from("--wifi-scan-results")];
        let result = report(&args, |path| {
            assert_eq!(path, WIFI_SCAN_PROC_PATH);
            Ok(format!("{WIFI_SCAN_HEADER}\n02:00:00:00:00:01 2412 -34 wpa2-personal 411b0a225cff\n02:00:00:00:00:02 6115 -68 wpa3-personal -\n").into_bytes())
        }).unwrap();
        assert_eq!(result.status, 0);
        assert!(result.stdout.contains("2412 MHz  -34 dBm"));
        assert!(result.stdout.contains(r#""A\x1b\x0a\x22\x5c\xff""#));
        assert!(result.stdout.contains("6115 MHz  -68 dBm  wpa3-personal  <hidden>"));
        assert_eq!(result.stdout.lines().count(), 2);
    }

    #[test]
    fn wifi_scan_rejects_malformed_rows_and_does_not_conflate_missing_and_empty() {
        let args = [String::from("--wifi-scan-results")];
        let empty = report(&args, |_| Ok(format!("{WIFI_SCAN_HEADER}\n").into_bytes())).unwrap();
        assert_eq!(empty.status, 0);
        assert!(empty.stdout.contains("No cached Wi-Fi scan results"));
        let missing = report(&args, |_| Err(SourceError::Unavailable)).unwrap();
        assert_eq!(missing.status, 1);
        assert!(missing.stdout.is_empty() && missing.stderr.contains("results unavailable"));
        for row in [
            "wrong 2412 -34 open 41",
            "02:00:00:00:00:01 1 -34 open 41",
            "02:00:00:00:00:01 2412 3 open 41",
            "02:00:00:00:00:01 2412 -34 wlan0 41",
            "02:00:00:00:00:01 2412 -34 open 4",
            "02:00:00:00:00:01 2412 -34 open 41 extra",
            "02:00:00:00:00:01 2412 -34 open 41\n02:00:00:00:00:01 2412 -35 open 41",
        ] {
            let result = report(&args, |_| Ok(format!("{WIFI_SCAN_HEADER}\n{row}\n").into_bytes())).unwrap();
            assert_eq!(result.status, 1, "{row:?}");
            assert!(result.stdout.is_empty());
        }
    }
}
