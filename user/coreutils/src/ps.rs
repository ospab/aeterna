// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab

use alloc::string::String;
use liboos::fs::{read_proc, ProcReadError};

use crate::{eprint, puts};
use crate::ps_format::{self, SourceError, PROC_PATH};

/// Read process information through ring 3 file syscalls, without the command bridge.
pub(crate) fn run(args: &[String]) -> i32 {
    let r = ps_format::report(args, || read_proc(PROC_PATH).map_err(|err| match err {
        ProcReadError::TooLarge => SourceError::TooLarge,
        _ => SourceError::Unavailable,
    }));
    if !r.stdout.is_empty() {
        puts(&r.stdout);
    }
    if !r.stderr.is_empty() {
        eprint(&r.stderr);
    }
    r.status
}
