/*
 * SPDX-License-Identifier: AGPL-3.0-only
 * Copyright (c) 2026 ospab
 */

//! Process listing from a single live procfs snapshot.

use alloc::string::String;
use core::fmt::Write;

use crate::userspace::plum::io;

const HEADER: &str = "PID STATE PRIO THREADS CPU_TICKS MEM_KB NAME";
const USAGE: &str = "usage: ps [aux]\n";

fn listing(snapshot: &[u8], extended: bool) -> Option<String> {
    let mut lines = core::str::from_utf8(snapshot).ok()?.lines();
    if lines.next()? != HEADER {
        return None;
    }

    let mut out = String::new();
    if extended {
        writeln!(out, "{:>5} {:>12} {:<8} {:<6} {:>15}  NAME",
            "PID", "CPU_TICKS", "STATE", "PRIO", "CHARGED_KiB").ok()?;
    } else {
        writeln!(out, "{:>5} {:>12} {:<8} NAME", "PID", "CPU_TICKS", "STATE").ok()?;
    }
    for line in lines {
        let mut fields = line.splitn(7, ' ');
        let pid: u32 = fields.next()?.parse().ok()?;
        let state = fields.next()?;
        let prio = fields.next()?;
        let _: u32 = fields.next()?.parse().ok()?;
        let cpu_ticks: u64 = fields.next()?.parse().ok()?;
        let mem_kib: u64 = fields.next()?.parse().ok()?;
        let name = fields.next()?;
        if state.is_empty() || prio.is_empty() || name.is_empty() {
            return None;
        }
        if extended {
            writeln!(out, "{pid:>5} {cpu_ticks:>12} {state:<8} {prio:<6} {mem_kib:>15}  {name}").ok()?;
        } else {
            writeln!(out, "{pid:>5} {cpu_ticks:>12} {state:<8} {name}").ok()?;
        }
    }
    Some(out)
}

/// Print a live process snapshot. `aux` adds priority and charged memory.
pub fn run(args: &[String]) {
    let extended = match args {
        [] => false,
        [arg] if arg == "aux" => true,
        [arg] if arg == "-h" || arg == "--help" => {
            io::out(USAGE);
            io::out("aux  include priority and memory charged by the kernel (KiB)\n");
            return;
        }
        _ => {
            io::err("ps: unsupported arguments\n");
            io::err(USAGE);
            io::set_status(2);
            return;
        }
    };

    let Some(snapshot) = crate::fs::read_file("/proc/processes") else {
        io::err("ps: cannot read /proc/processes\n");
        io::set_status(1);
        return;
    };
    match listing(&snapshot, extended) {
        Some(text) => io::out(&text),
        None => {
            io::err("ps: invalid /proc/processes snapshot\n");
            io::set_status(1);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    #[test]
    fn reports_one_snapshot_without_truncating_large_fields_or_names() {
        let snapshot = format!("{HEADER}\n1234567 running norm 1 18446744073709551615 12345678 thread with spaces\n");
        let text = listing(snapshot.as_bytes(), true).unwrap();
        assert!(text.contains("CHARGED_KiB"));
        assert!(text.contains("18446744073709551615"));
        assert!(text.contains("12345678"));
        assert!(text.contains("thread with spaces"));
        assert!(!listing(snapshot.as_bytes(), false).unwrap().contains("12345678 "));
    }

    #[test]
    fn rejects_missing_or_invalid_counters() {
        assert!(listing(b"", true).is_none());
        let snapshot = format!("{HEADER}\n4 waiting norm 1 180 unknown test\n");
        assert!(listing(snapshot.as_bytes(), true).is_none());
    }
}
