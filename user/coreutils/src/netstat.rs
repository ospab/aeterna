// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab

use alloc::string::String;
use liboos::fs::{read_proc, ProcReadError};

use crate::netstat_format::{self, SourceError, PROC_PATH};
use crate::{bridge, eprint, puts};

/// Read interface counters in ring 3. Bare netstat uses the bridge for the full view.
pub(crate) fn run(args: &[String]) -> i32 {
    let report = netstat_format::report(args, || read_proc(PROC_PATH).map_err(|err| match err {
        ProcReadError::TooLarge => SourceError::TooLarge,
        _ => SourceError::Unavailable,
    }));
    let Some(r) = report else {
        return bridge("netstat", args);
    };
    if !r.stdout.is_empty() {
        puts(&r.stdout);
    }
    if !r.stderr.is_empty() {
        eprint(&r.stderr);
    }
    r.status
}
