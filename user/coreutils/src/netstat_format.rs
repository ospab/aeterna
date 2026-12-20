// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Shared netstat interface-view arguments and rendering. The legacy view is separate.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

/// Procfs file providing the active driver and network stack counters.
pub(crate) const PROC_PATH: &str = "/proc/net/dev";
const HEADER: &str = "# iface: rx_bytes rx_packets tx_bytes tx_packets link";
const USAGE: &str = "usage: netstat [-i | --interfaces | --help]\n";
const HELP: &str = concat!(
    "usage: netstat [-i | --interfaces | --help]\n",
    "  no options      show the full interface, ARP cache and default gateway view\n",
    "  -i, --interfaces show the reported NIC link and stack RX/TX counters\n",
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

/// Use at most one procfs read. None selects the existing full view without reading procfs.
pub(crate) fn report(args: &[String], read: impl FnOnce() -> Result<Vec<u8>, SourceError>) -> Option<Report> {
    match args {
        [] => return None,
        [arg] if arg == "-h" || arg == "--help" => {
            return Some(Report { stdout: String::from(HELP), stderr: String::new(), status: 0 });
        }
        [arg] if arg == "-i" || arg == "--interfaces" => {}
        _ => return Some(diagnostic(format!("netstat: unsupported arguments\n{USAGE}"), 2)),
    }

    let snapshot = match read() {
        Ok(snapshot) => snapshot,
        Err(SourceError::Unavailable) => return Some(diagnostic(format!("netstat: cannot read {PROC_PATH}\n"), 1)),
        Err(SourceError::TooLarge) => return Some(diagnostic(format!("netstat: {PROC_PATH} snapshot too large\n"), 1)),
    };
    Some(match listing(&snapshot) {
        Some(stdout) => Report { stdout, stderr: String::new(), status: 0 },
        None => diagnostic(format!("netstat: invalid {PROC_PATH} snapshot\n"), 1),
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exercise(arg: &str, body: &str) -> Report {
        report(&[String::from(arg)], || Ok(format!("{HEADER}\n{body}").into_bytes())).unwrap()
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
        assert!(report(&[], || panic!("legacy mode reads procfs")).is_none());
        let help = report(&[String::from("--help")], || panic!("help reads procfs")).unwrap();
        assert_eq!(help.status, 0);
        assert!(help.stdout.contains("--interfaces") && help.stderr.is_empty());
        let bad = report(&[String::from("-i"), String::from("-a")],
            || panic!("invalid arguments read procfs")).unwrap();
        assert_eq!(bad.status, 2);
        assert!(bad.stdout.is_empty() && bad.stderr.contains("unsupported"));
    }
}
