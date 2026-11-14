// SPDX-License-Identifier: AGPL-3.0-only
//! `surf`: the console version of the Surf web browser. The desktop version is the `Surf`
//! application in the library, started from the desktop.

#![no_std]
#![no_main]

extern crate alloc;

liboos::entry!(main);

fn main(args: liboos::Args) -> i32 {
    surf::tui::run(args)
}
