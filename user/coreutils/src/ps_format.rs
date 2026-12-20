// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Shared argument handling and output for the ring 3 and kernel versions of ps.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;

const HEADER: &str = "PID STATE PRIO THREADS CPU_TICKS MEM_KB NAME";
/// The live task snapshot, with the same format in both shells.
pub(crate) const PROC_PATH: &str = "/proc/processes";
const USAGE: &str = "usage: ps [aux] [-A | -e | -p PID[,PID] | --pid PID[,PID]]\n";
const HELP: &str = concat!(
    "usage: ps [aux] [-A | -e | -p PID[,PID] | --pid PID[,PID]]\n",
    "  -A, -e     show all visible tasks (the default)\n",
    "  -p, --pid  filter by decimal PIDs; repeat to select more PIDs\n",
    "  aux        include priority and memory charged by the kernel (KiB)\n",
    "  -h, --help show this help\n",
    "Exit status 1 means no requested PID matched or the snapshot could not be read.\n",
);

/// Failure to read the snapshot through the calling shell's file interface.
pub(crate) enum SourceError {
    /// The file could not be read.
    Unavailable,
    /// The snapshot exceeded the bounded procfs read.
    TooLarge,
}

/// The command's output streams and exit status.
pub(crate) struct Report {
    pub(crate) stdout: String,
    pub(crate) stderr: String,
    pub(crate) status: i32,
}

#[derive(Default)]
struct Options {
    extended: bool,
    pids: Vec<u32>,
}

fn add_pids(pids: &mut Vec<u32>, list: &str) -> Result<(), &'static str> {
    for pid in list.split(',') {
        if pid.is_empty() || !pid.bytes().all(|b| b.is_ascii_digit()) {
            return Err("invalid PID list");
        }
        pids.push(pid.parse().map_err(|_| "invalid PID list")?);
    }
    Ok(())
}

fn options(args: &[String]) -> Result<Options, &'static str> {
    let mut opt = Options::default();
    let mut all = false;
    let mut args = args.iter().map(String::as_str);
    while let Some(arg) = args.next() {
        match arg {
            "aux" if !opt.extended => opt.extended = true,
            "-A" | "-e" => all = true,
            "-p" | "--pid" => {
                let list = args.next().ok_or("missing PID list")?;
                add_pids(&mut opt.pids, list)?;
            }
            _ => {
                if let Some(list) = arg.strip_prefix("--pid=") {
                    add_pids(&mut opt.pids, list)?;
                } else {
                    return Err("unsupported arguments");
                }
            }
        }
    }
    if all && !opt.pids.is_empty() {
        return Err("cannot combine -A or -e with a PID filter");
    }
    opt.pids.sort_unstable();
    opt.pids.dedup();
    Ok(opt)
}

fn listing(snapshot: &[u8], opt: &Options) -> Option<(String, usize)> {
    if !snapshot.ends_with(b"\n") {
        return None;
    }
    let mut lines = core::str::from_utf8(snapshot).ok()?.lines();
    if lines.next()? != HEADER {
        return None;
    }

    let mut out = String::new();
    if opt.extended {
        writeln!(out, "{:>5} {:>12} {:<8} {:<6} {:>15}  NAME",
            "PID", "CPU_TICKS", "STATE", "PRIO", "CHARGED_KiB").ok()?;
    } else {
        writeln!(out, "{:>5} {:>12} {:<8} NAME", "PID", "CPU_TICKS", "STATE").ok()?;
    }
    let mut rows = 0;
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
        if !opt.pids.is_empty() && opt.pids.binary_search(&pid).is_err() {
            continue;
        }
        rows += 1;
        if opt.extended {
            writeln!(out, "{pid:>5} {cpu_ticks:>12} {state:<8} {prio:<6} {mem_kib:>15}  {name}").ok()?;
        } else {
            writeln!(out, "{pid:>5} {cpu_ticks:>12} {state:<8} {name}").ok()?;
        }
    }
    Some((out, rows))
}

fn diagnostic(text: String, status: i32) -> Report {
    Report { stdout: String::new(), stderr: text, status }
}

/// Prepare the report from at most one procfs read. Help and bad arguments do not read procfs.
pub(crate) fn report(args: &[String], read: impl FnOnce() -> Result<Vec<u8>, SourceError>) -> Report {
    if matches!(args, [arg] if arg == "-h" || arg == "--help") {
        return Report { stdout: String::from(HELP), stderr: String::new(), status: 0 };
    }
    let opt = match options(args) {
        Ok(opt) => opt,
        Err(msg) => return diagnostic(format!("ps: {msg}\n{USAGE}"), 2),
    };
    let snapshot = match read() {
        Ok(snapshot) => snapshot,
        Err(SourceError::Unavailable) => return diagnostic(format!("ps: cannot read {PROC_PATH}\n"), 1),
        Err(SourceError::TooLarge) => return diagnostic(format!("ps: {PROC_PATH} snapshot too large\n"), 1),
    };
    match listing(&snapshot, &opt) {
        Some((_, 0)) if !opt.pids.is_empty() => diagnostic(String::new(), 1),
        Some((stdout, _)) => Report { stdout, stderr: String::new(), status: 0 },
        None => diagnostic(format!("ps: invalid {PROC_PATH} snapshot\n"), 1),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn exercise(args: &[&str], body: &str) -> Report {
        let args = args.iter().map(|s| String::from(*s)).collect::<Vec<_>>();
        report(&args, || Ok(format!("{HEADER}\n{body}").into_bytes()))
    }

    #[test]
    fn reports_one_snapshot_without_truncating_large_fields_or_names() {
        let body = "1234567 running norm 1 18446744073709551615 12345678 thread with spaces\n";
        let r = exercise(&["aux"], body);
        assert_eq!(r.status, 0);
        assert!(r.stderr.is_empty());
        assert!(r.stdout.contains("CHARGED_KiB"));
        assert!(r.stdout.contains("18446744073709551615"));
        assert!(r.stdout.contains("12345678"));
        assert!(r.stdout.contains("thread with spaces"));
        assert!(!exercise(&[], body).stdout.contains("12345678 "));
    }

    #[test]
    fn rejects_incomplete_and_invalid_counters() {
        for body in ["4 waiting norm 1 180 unknown test\n", "4 waiting norm 1 180 5 test"] {
            let r = exercise(&["aux"], body);
            assert_eq!(r.status, 1);
            assert!(r.stdout.is_empty());
            assert!(r.stderr.contains("invalid /proc/processes"));
        }
    }

    #[test]
    fn explicit_all_aliases_match_the_default_listing() {
        let body = "4 waiting norm 1 180 9 worker\n";
        let bare = exercise(&[], body).stdout;
        for flag in ["-A", "-e"] {
            assert_eq!(exercise(&[flag], body).stdout, bare);
        }
    }

    #[test]
    fn exact_pid_selection_includes_requested_rows_once() {
        let body = "7 ready norm 1 12 4 selected\n70 waiting norm 1 40 8 prefix only\n107 running norm 1 33 4 second selected\n";
        let r = exercise(&["aux", "-p", "7,107", "--pid=107", "--pid", "255"], body);
        assert_eq!(r.status, 0);
        assert_eq!(r.stdout.lines().count(), 3);
        assert!(r.stdout.contains("CHARGED_KiB"));
        assert!(r.stdout.contains("second selected"));
        assert!(!r.stdout.contains("prefix only"));
        let r = exercise(&["--pid", "1"], body);
        assert_eq!(r.status, 1);
        assert!(r.stdout.is_empty() && r.stderr.is_empty());
    }

    #[test]
    fn help_and_bad_arguments_do_not_read_procfs() {
        let help = report(&[String::from("--help")], || panic!("help reads procfs"));
        assert_eq!(help.status, 0);
        assert!(help.stdout.contains("--pid") && help.stderr.is_empty());
        for args in [
            &["-p"][..],
            &["--pid="],
            &["-p", "7,,8"],
            &["-p", "+7"],
            &["-p", "4294967296"],
            &["-A", "-p", "7"],
            &["-ef"],
            &["-f"],
        ] {
            let args = args.iter().map(|s| String::from(*s)).collect::<Vec<_>>();
            let r = report(&args, || panic!("bad arguments read procfs"));
            assert_eq!(r.status, 2, "{args:?}");
            assert!(r.stdout.is_empty() && r.stderr.starts_with("ps: "), "{args:?}");
        }
    }
}
