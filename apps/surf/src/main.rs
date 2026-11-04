// SPDX-License-Identifier: AGPL-3.0-only
//! Surf browser ring-3 executable entry point.

#![no_std]
#![no_main]

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::string::String;
use liboos::println;
use oos_ui::app::AppHost;
use oos_ui::session::Session;
use oos_ui::theme::DARK;

liboos::entry!(main);

fn main(args: liboos::Args) -> i32 {
    let mut initial_url: Option<String> = None;
    let mut tui_mode = false;
    let mut dump_mode = false;

    for arg in args.iter().skip(1) {
        if arg == "-t" || arg == "--tui" {
            tui_mode = true;
        } else if arg == "-d" || arg == "--dump" {
            dump_mode = true;
        } else if arg == "-h" || arg == "--help" {
            println!("Usage: surf [options] [url]");
            println!("Sovereign web and document browser for ospab.os.");
            println!();
            println!("Options:");
            println!("  -t, --tui    Run in terminal/TUI mode");
            println!("  -d, --dump   Dump rendered text to stdout and exit");
            println!("  -h, --help   Show this help message");
            return 0;
        } else if !arg.starts_with('-') && initial_url.is_none() {
            initial_url = Some(String::from(arg));
        }
    }

    if dump_mode {
        let url = initial_url.unwrap_or_else(|| String::from("about:home"));
        surf::tui_app::dump_url(&url, 80);
        return 0;
    }

    if tui_mode {
        let url = initial_url.unwrap_or_else(|| String::from("about:home"));
        surf::tui_app::run_interactive(&url, 80, 22);
        return 0;
    }

    let theme = DARK;
    let mut text = oos_ui::fonts::default_text_engine();
    let mut session = Session::new(1024, 768);

    let app = surf::Surf::new();
    session.add_app(
        Box::new(AppHost::new(Box::new(app), initial_url.as_deref())),
        VecDeque::new(),
    );

    let painted = session.frame(0, &mut text, &theme);
    let px: usize = painted.iter().map(|r| r.area() as usize).sum();

    println!("surf: browser initialized, {} px rendered", px);
    0
}
