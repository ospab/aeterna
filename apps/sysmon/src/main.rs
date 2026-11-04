// SPDX-License-Identifier: AGPL-3.0-only
//! sysmon: System Monitor CLI and Ring-3 host for ospab.os.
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
    let mut show_summary = true;
    let mut show_procs = true;
    let mut run_gui = false;

    for arg in args.iter().skip(1) {
        match arg {
            "-s" | "--summary" => {
                show_summary = true;
                show_procs = false;
            }
            "-p" | "--proc" | "--tasks" => {
                show_summary = false;
                show_procs = true;
            }
            "-g" | "--gui" => {
                run_gui = true;
            }
            "-h" | "--help" => {
                println!("sysmon - System Monitor for ospab.os");
                println!("Usage: sysmon [OPTIONS]");
                println!("  -s, --summary    Show CPU and Memory summary only");
                println!("  -p, --proc       Show Process/Task list only");
                println!("  -g, --gui        Run GUI version");
                println!("  -h, --help       Show this help message");
                return 0;
            }
            _ => {}
        }
    }

    if run_gui {
        // Run against an in-process session
        let theme = DARK;
        let mut text = oos_ui::fonts::default_text_engine();
        let mut session = Session::new(800, 600);
        session.add_app(
            Box::new(AppHost::new(Box::new(sysmon_lib::SysmonApp::default()), None)),
            VecDeque::new(),
        );
        let mut painted = 0usize;
        for frame in 0..4u64 {
            let rects = session.frame(frame * 16, &mut text, &theme);
            painted += rects.iter().map(|r| r.area() as usize).sum::<usize>();
        }
        println!("sysmon-gui: rendered {} px in 4 frames", painted);
        return 0;
    }

    // CLI mode: print directly to stdout
    println!("=== ospab.os System Monitor ===");

    if show_summary {
        if let Some(data) = liboos::fs::read_file("/proc/cpuinfo") {
            let s = String::from_utf8_lossy(&data);
            for line in s.lines() {
                if line.starts_with("model name") || line.starts_with("cpu MHz") || line.starts_with("cpus online") {
                    println!("  {}", line.trim());
                }
            }
        }

        if let Some(data) = liboos::fs::read_file("/proc/meminfo") {
            let s = String::from_utf8_lossy(&data);
            let mut total = 0u64;
            let mut free = 0u64;
            let mut used = 0u64;
            for line in s.lines() {
                let mut parts = line.split_whitespace();
                let k = parts.next().unwrap_or("");
                let v = parts.next().unwrap_or("0").parse::<u64>().unwrap_or(0);
                match k {
                    "MemTotal:" => total = v,
                    "MemFree:" => free = v,
                    "MemUsed:" => used = v,
                    _ => {}
                }
            }
            println!(
                "  Memory: {} MB / {} MB used ({} MB free)",
                used / 1024,
                total / 1024,
                free / 1024
            );
        }

        let sec = liboos::screen::clock_ns() / 1_000_000_000;
        println!("  Uptime: {}m {}s", sec / 60, sec % 60);
        println!();
    }

    if show_procs {
        if let Some(data) = liboos::fs::read_file("/proc/tasks") {
            let s = String::from_utf8_lossy(&data);
            println!("{}", s.trim_end());
        } else {
            println!("  [Could not read /proc/tasks]");
        }
    }

    0
}
