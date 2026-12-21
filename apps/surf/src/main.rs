// SPDX-License-Identifier: AGPL-3.0-only
//! `surf`: the console version of the Surf web browser. The desktop version is the `Surf`
//! application in the library, started from the desktop.

#![no_std]
#![no_main]

extern crate alloc;

liboos::entry!(main);

fn main(args: liboos::Args) -> i32 {
    // For the desktop version: `surf --fetch URL`.
    let mut a = args.iter().skip(1);
    match (a.next(), a.next()) {
        (Some("--fetch"), Some(url)) => return surf::net::fetch_to_stdout(url),
        (Some("--fetch-style"), Some(url)) => return surf::net::fetch_style_to_stdout(url),
        _ => {}
    }
    surf::tui::run(args)
}
