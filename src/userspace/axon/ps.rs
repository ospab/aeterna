// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab

use alloc::string::String;

use crate::userspace::plum::io;

#[path = "../../../user/coreutils/src/ps_format.rs"]
mod ps_format;

/// Kernel-console fallback: use the same snapshot format and command behavior as ring 3 ps.
pub fn run(args: &[String]) {
    let r = ps_format::report(args, || {
        let snapshot = crate::fs::read_file(ps_format::PROC_PATH)
            .ok_or(ps_format::SourceError::Unavailable)?;
        // Match liboos::fs::read_proc's single-snapshot bound.
        if snapshot.len() >= 64 * 1024 {
            return Err(ps_format::SourceError::TooLarge);
        }
        Ok(snapshot)
    });
    if !r.stdout.is_empty() {
        io::out(&r.stdout);
    }
    if !r.stderr.is_empty() {
        io::err(&r.stderr);
    }
    io::set_status(r.status);
}
