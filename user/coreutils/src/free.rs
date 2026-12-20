// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use liboos::fs::{read_proc, ProcReadError};

use crate::{eprint, puts};

const PROC_PATH: &str = "/proc/meminfo";
const USAGE: &str = "usage: free [--help]\n";
const HELP: &str = concat!(
    "usage: free [--help]\n",
    "Show physical allocator and kernel heap usage from /proc/meminfo.\n",
);
const KEYS: [&str; 6] = [
    "MemTotal", "MemUsed", "MemFree", "HeapTotal", "HeapUsed", "HeapFree",
];

struct Memory {
    physical: [u64; 3],
    heap: [u64; 3],
}

fn parse(snapshot: &[u8]) -> Option<Memory> {
    if !snapshot.ends_with(b"\n") {
        return None;
    }
    let mut values = [None; KEYS.len()];
    let rows = core::str::from_utf8(snapshot).ok()?.lines();
    for (key, value) in rows.filter_map(|line| line.split_once(':')) {
        let Some(index) = KEYS.iter().position(|&k| k == key) else {
            continue;
        };
        let mut fields = value.split_ascii_whitespace();
        let raw = fields.next()?;
        // The historic "kB" label in procfs means units of 1024 bytes.
        if !raw.bytes().all(|b| b.is_ascii_digit()) || fields.next()? != "kB" || fields.next().is_some() {
            return None;
        }
        if values[index].replace(raw.parse::<u64>().ok()?).is_some() {
            return None;
        }
    }
    let [Some(mt), Some(mu), Some(mf), Some(ht), Some(hu), Some(hf)] = values else {
        return None;
    };
    // Keep counters as published. Separate rounding of heap fields can make their sum differ.
    Some(Memory {
        physical: [mt, mu, mf],
        heap: [ht, hu, hf],
    })
}

fn size(kib: u64) -> String {
    let (unit, label) = if kib >= 1024 * 1024 {
        (1024 * 1024, "GiB")
    } else if kib >= 1024 {
        (1024, "MiB")
    } else if kib != 0 {
        return format!("{kib} KiB");
    } else {
        return String::from("0 B");
    };
    // Format one decimal digit without multiplying the entire counter by ten.
    format!("{}.{} {label}", kib / unit, (kib % unit) * 10 / unit)
}

fn row(out: &mut String, name: &str, [total, used, free]: [u64; 3]) {
    let _ = writeln!(
        out,
        "{name:<6} {:>12} {:>12} {:>12}",
        size(total),
        size(used),
        size(free)
    );
}

fn report(
    args: &[String],
    read: impl FnOnce() -> Result<Vec<u8>, ProcReadError>,
) -> Result<String, (String, i32)> {
    match args {
        [] => {}
        [arg] if arg == "--help" => return Ok(String::from(HELP)),
        _ => return Err((format!("free: unsupported arguments\n{USAGE}"), 2)),
    }
    let snapshot = match read() {
        Ok(snapshot) => snapshot,
        Err(ProcReadError::TooLarge) => {
            return Err((format!("free: {PROC_PATH} snapshot too large\n"), 1));
        }
        Err(_) => return Err((format!("free: cannot read {PROC_PATH}\n"), 1)),
    };
    let memory =
        parse(&snapshot).ok_or_else(|| (format!("free: invalid {PROC_PATH} snapshot\n"), 1))?;
    let mut out = format!("{:<6} {:>12} {:>12} {:>12}\n", "", "total", "used", "free");
    row(&mut out, "Mem:", memory.physical);
    if memory.heap != [0; 3] {
        row(&mut out, "Heap:", memory.heap);
    }
    out.push_str("Mem = 4 KiB frames managed by the physical allocator; the kernel heap\n");
    out.push_str("is carved out of those frames at boot, so it counts as used in Mem.\n");
    Ok(out)
}

/// Report memory from one procfs read in ring 3.
pub(crate) fn run(args: &[String]) -> i32 {
    match report(args, || read_proc(PROC_PATH)) {
        Ok(output) => {
            puts(&output);
            0
        }
        Err((diagnostic, status)) => {
            eprint(&diagnostic);
            status
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // Reordered fields, an ignored extra counter, and independently rounded heap fields.
    const SAMPLE: &str = concat!(
        "MemFree: 0 kB\nMemTotal: 1572864 kB\nUnrelated: 42\n",
        "MemUsed: 1572864 kB\nHeapTotal: 1024 kB\nHeapUsed: 511 kB\nHeapFree: 512 kB\n",
    );

    #[test]
    fn reports_one_read_in_binary_units_without_recalculating_counters() {
        let mut reads = 0;
        let output = report(&[], || {
            reads += 1;
            Ok(SAMPLE.as_bytes().to_vec())
        })
        .unwrap();
        assert_eq!(reads, 1);
        assert!(output.lines().any(|line| line
            .split_whitespace()
            .eq(["Mem:", "1.5", "GiB", "1.5", "GiB", "0", "B"])));
        assert!(output.lines().any(|line| line
            .split_whitespace()
            .eq(["Heap:", "1.0", "MiB", "511", "KiB", "512", "KiB"])));
        assert!(output.contains("counts as used in Mem"));
        assert_eq!(size(u64::MAX), "17592186044415.9 GiB");
    }

    #[test]
    fn a_fully_uninitialized_heap_does_not_create_a_row() {
        let snapshot = SAMPLE
            .replace("HeapTotal: 1024", "HeapTotal: 0")
            .replace("HeapUsed: 511", "HeapUsed: 0")
            .replace("HeapFree: 512", "HeapFree: 0");
        let output = report(&[], || Ok(snapshot.into_bytes())).unwrap();
        assert!(output.contains("Mem:"));
        assert!(!output.contains("Heap:"));
    }

    #[test]
    fn required_counters_must_be_complete_and_well_formed() {
        for snapshot in [
            String::from(SAMPLE.trim_end()),
            SAMPLE.replace("MemFree: 0 kB\n", ""),
            SAMPLE.replace("MemFree: 0 kB", "MemFree: 0 KiB"),
            SAMPLE.replace("HeapUsed: 511 kB", "HeapUsed: 511 kB extra"),
            SAMPLE.replace("HeapFree: 512 kB", "HeapFree: +512 kB"),
            SAMPLE.replace("MemFree: 0 kB", "MemFree: 18446744073709551616 kB"),
            format!("{SAMPLE}MemFree: 0 kB\n"),
        ] {
            let (err, status) = report(&[], || Ok(snapshot.into_bytes())).unwrap_err();
            assert_eq!(status, 1);
            assert!(err.contains("invalid /proc/meminfo"));
        }
        assert!(report(&[], || Ok(alloc::vec![0xff, b'\n'])).is_err());
    }

    #[test]
    fn help_and_invalid_arguments_do_not_read_procfs() {
        let help = report(&[String::from("--help")], || panic!("help reads procfs")).unwrap();
        assert!(help.starts_with(USAGE));
        let (err, status) =
            report(&[String::from("-h")], || panic!("invalid arguments read procfs")).unwrap_err();
        assert_eq!(status, 2);
        assert!(err.starts_with("free: unsupported arguments"));
    }

    #[test]
    fn source_errors_do_not_become_zeroes() {
        for (error, message) in [
            (ProcReadError::TooLarge, "snapshot too large"),
            (ProcReadError::Io(-1), "cannot read"),
        ] {
            let (err, status) = report(&[], || Err(error)).unwrap_err();
            assert_eq!(status, 1);
            assert!(err.contains(message));
        }
    }
}
