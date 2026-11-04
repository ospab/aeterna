// SPDX-License-Identifier: AGPL-3.0-only
//! tomato-gui as a ring-3 program.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use liboos::println;
use oos_ui::app::AppHost;
use oos_ui::session::Session;
use oos_ui::theme::DARK;

liboos::entry!(main);

fn main(args: liboos::Args) -> i32 {
    for arg in args.iter().skip(1) {
        if arg == "-h" || arg == "--help" {
            println!("tomato-gui: Tomato App Store for ospab.os");
            println!("Usage: tomato-gui");
            return 0;
        }
    }

    let theme = DARK;
    let mut text = oos_ui::fonts::default_text_engine();
    let mut session = Session::new(800, 600);
    session.add_app(
        Box::new(AppHost::new(Box::new(tomato_gui_lib::TomatoGuiApp::default()), None)),
        VecDeque::new(),
    );
    let mut painted = 0usize;
    for frame in 0..4u64 {
        let rects = session.frame(frame * 16, &mut text, &theme);
        painted += rects.iter().map(|r| r.area() as usize).sum::<usize>();
    }
    println!("tomato-gui: {} windows, {} px painted in 4 frames", session.desktop.windows.len(), painted);
    if session.desktop.windows.is_empty() { 1 } else { 0 }
}
