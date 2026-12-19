// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Optional terminal welcome. Read live system data; do not read or record login names.
#![no_std]
#![no_main]

use liboos::println;

liboos::entry!(main);

fn main(args: liboos::Args) -> i32 {
    match (args.get(1), args.len()) {
        (None, _) => {}
        (Some("--help" | "-h"), 2) => {
            println!("Usage: live-welcome");
            println!("Show the installed AETERNA version, uptime, and project links.");
            return 0;
        }
        _ => {
            let _ = liboos::write(2, b"Usage: live-welcome [--help]\n");
            return 2;
        }
    }

    println!("Welcome to AETERNA!");
    let version = liboos::fs::read_proc("/proc/version").ok();
    let version = version.as_deref().and_then(|bytes| core::str::from_utf8(bytes).ok());
    match version.map(str::trim).filter(|text| !text.is_empty()) {
        Some(text) => println!("{}", text),
        None => println!("Installed version: unavailable"),
    }
    let seconds = liboos::uptime_ticks() / 100;
    println!("Uptime: {}h {:02}m {:02}s", seconds / 3600, seconds / 60 % 60, seconds % 60);
    println!("Project: https://github.com/ospab/aeterna");
    println!("Changes: changelog (or https://github.com/ospab/aeterna/releases)");
    println!("Previous login: unavailable (not recorded by AETERNA)");
    0
}
