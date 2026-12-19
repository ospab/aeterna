// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;
use core::fmt::Write;
use core::num::NonZeroU64;
use liboos::fs::{read_proc, ProcReadError};

use crate::{eprint, puts};

const PROC_PATH: &str = "/proc/stat";
const USAGE: &str = "usage: uptime [--help]\n";
const HELP: &str = concat!(
    "usage: uptime [--help]\n",
    "Show time since boot and the live scheduler task count from /proc/stat.\n",
);

struct Uptime {
    ticks: u64,
    hz: NonZeroU64,
    tasks: u64,
}

fn parse(snapshot: &[u8]) -> Option<Uptime> {
    if !snapshot.ends_with(b"\n") {
        return None;
    }
    let (mut ticks, mut hz, mut tasks) = (None, None, None);
    for line in core::str::from_utf8(snapshot).ok()?.lines() {
        let mut fields = line.split_ascii_whitespace();
        let field = match fields.next() {
            Some("ticks") => &mut ticks,
            Some("hz") => &mut hz,
            // These are live scheduler tasks, not Linux's cumulative fork count.
            Some("processes") => &mut tasks,
            _ => continue,
        };
        let raw = fields.next()?;
        if !raw.bytes().all(|b| b.is_ascii_digit()) || fields.next().is_some() {
            return None;
        }
        if field.replace(raw.parse::<u64>().ok()?).is_some() {
            return None;
        }
    }
    Some(Uptime {
        ticks: ticks?,
        hz: NonZeroU64::new(hz?)?,
        tasks: tasks?,
    })
}

fn render(Uptime { ticks, hz, tasks }: Uptime) -> String {
    let seconds = ticks / hz.get();
    let (days, hours, minutes) = (seconds / 86_400, seconds / 3_600 % 24, seconds / 60 % 60);
    let mut out = String::from("up ");
    if days > 0 {
        let _ = write!(out, "{days}d ");
    }
    if days > 0 || hours > 0 {
        let _ = write!(out, "{hours}h ");
    }
    let task_label = if tasks == 1 { "task" } else { "tasks" };
    let _ = writeln!(
        out,
        "{minutes}m {}s  ({ticks} ticks at {hz} Hz, {tasks} scheduler {task_label})",
        seconds % 60
    );
    out
}

fn report(
    args: &[String],
    read: impl FnOnce() -> Result<Vec<u8>, ProcReadError>,
) -> Result<String, (String, i32)> {
    match args {
        [] => {}
        [arg] if arg == "--help" => return Ok(String::from(HELP)),
        _ => return Err((format!("uptime: unsupported arguments\n{USAGE}"), 2)),
    }
    let snapshot = match read() {
        Ok(snapshot) => snapshot,
        Err(ProcReadError::TooLarge) => {
            return Err((format!("uptime: {PROC_PATH} snapshot too large\n"), 1));
        }
        Err(_) => return Err((format!("uptime: cannot read {PROC_PATH}\n"), 1)),
    };
    parse(&snapshot)
        .map(render)
        .ok_or_else(|| (format!("uptime: invalid {PROC_PATH} snapshot\n"), 1))
}

/// Report uptime and scheduler task count from one procfs read in ring 3.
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

    fn sample(ticks: u64, hz: u64, tasks: u64) -> String {
        format!("cpu 77 88\nprocesses {tasks}\ncpus 2\nhz {hz}\nticks {ticks}\nscheduler_ticks 999999999\n")
    }

    #[test]
    fn rounds_down_using_reported_clock_not_total_scheduler_ticks() {
        for (ticks, hz, seconds) in [(0, 100, 0), (99, 100, 0), (100, 100, 1), (250, 200, 1)] {
            let out = report(&[], || Ok(sample(ticks, hz, 1).into_bytes())).unwrap();
            assert_eq!(out, format!("up 0m {seconds}s  ({ticks} ticks at {hz} Hz, 1 scheduler task)\n"));
        }
    }

    #[test]
    fn one_snapshot_formats_days_and_does_not_cap_task_count() {
        let mut reads = 0;
        let out = report(&[], || {
            reads += 1;
            Ok(sample(9_006_100, 100, 73).into_bytes())
        }).unwrap();
        assert_eq!(reads, 1);
        assert_eq!(out, "up 1d 1h 1m 1s  (9006100 ticks at 100 Hz, 73 scheduler tasks)\n");
    }

    #[test]
    fn rejects_invalid_missing_duplicate_or_truncated_fields() {
        for snapshot in [
            "ticks 100\nhz 0\nprocesses 1\n",
            "scheduler_ticks 100\nhz 100\nprocesses 1\n",
            "ticks 100\nhz 100\n",
            "ticks 100\nhz 100\nprocesses 1",
            "ticks 100\nhz 100\nprocesses\n",
            "ticks 100\nhz 1k\nprocesses 1\n",
            "ticks 100\nhz 100\nprocesses 1 extra\n",
            "ticks 18446744073709551616\nhz 100\nprocesses 1\n",
            "ticks 100\nhz 100\nprocesses 1\nprocesses 2\n",
        ] {
            let (err, status) = report(&[], || Ok(snapshot.as_bytes().to_vec())).unwrap_err();
            assert_eq!(status, 1);
            assert!(err.contains("invalid /proc/stat"), "{snapshot:?}");
        }
        assert!(report(&[], || Ok(alloc::vec![0xff, b'\n'])).is_err());
    }

    #[test]
    fn help_and_bad_arguments_do_not_read_procfs() {
        let help = report(&[String::from("--help")], || panic!("help reads procfs")).unwrap();
        assert!(help.starts_with(USAGE));
        let (err, status) =
            report(&[String::from("-p")], || panic!("invalid arguments read procfs")).unwrap_err();
        assert_eq!(status, 2);
        assert!(err.starts_with("uptime: unsupported arguments"));
    }

    #[test]
    fn reports_procfs_errors_without_synthesizing_data() {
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
