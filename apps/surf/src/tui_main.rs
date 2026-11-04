// SPDX-License-Identifier: AGPL-3.0-only
//! Surf TUI standalone binary entry point.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use liboos::println;

liboos::entry!(main);

fn main(args: liboos::Args) -> i32 {
    let mut initial_url: Option<String> = None;
    let mut dump_mode = false;

    for arg in args.iter().skip(1) {
        if arg == "-d" || arg == "--dump" {
            dump_mode = true;
        } else if arg == "-h" || arg == "--help" {
            println!("Usage: surf-tui [options] [url]");
            println!("Terminal web browser for ospab.os.");
            println!();
            println!("Options:");
            println!("  -d, --dump   Dump rendered text to stdout and exit");
            println!("  -h, --help   Show this help message");
            println!();
            println!("Built-in protocols: doc://, about:, file://, http://, https://");
            return 0;
        } else if !arg.starts_with('-') && initial_url.is_none() {
            initial_url = Some(String::from(arg));
        }
    }

    let url = initial_url.unwrap_or_else(|| String::from("about:home"));

    if dump_mode {
        surf::tui_app::dump_url(&url, 80);
    } else {
        surf::tui_app::run_interactive(&url, 80, 22);
    }

    0
}
