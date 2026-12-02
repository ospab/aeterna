// SPDX-License-Identifier: AGPL-3.0-only
//! sysmon: full-screen text-style system monitor (like htop) for ospab.os.
//! `sysmon` runs it, `sysmon --once` prints one report to the console and exits.
//! The desktop version is `SysmonApp` in the library.
#![no_std]
#![no_main]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use liboos::println;
use liboos::screen::{self, Framebuffer};
use oos_ui::canvas::Canvas;
use oos_ui::color::Color;
use oos_ui::geom::Rect;
use oos_ui::theme::MONO;
use sysmon_lib::data::{fmt_bytes, fmt_uptime, kill, Monitor, Sort, HISTORY};

liboos::entry!(main);

const FG: Color = Color::hex(0xECEDEF);
const DIM: Color = Color::hex(0x9EA3AB);
const BG: Color = Color::hex(0x0C0D10);
const PANEL: Color = Color::hex(0x141518);
const ACCENT: Color = Color::hex(0x8AAEFF);
const GREEN: Color = Color::hex(0x56C28F);
const AMBER: Color = Color::hex(0xE0A84A);
const RED: Color = Color::hex(0xFF8F8F);
const SEL: Color = Color::hex(0x2A3550);

fn read(p: &str) -> Option<Vec<u8>> {
    liboos::fs::read_file(p)
}

fn pct(pm: u32) -> String {
    format!("{:>3}.{}%", pm / 10, pm % 10)
}

fn once() -> i32 {
    let mut m = Monitor::new();
    m.update(0, &mut read);
    // Second sample 1 s later so the rates are real.
    screen::sleep_ms(1000);
    m.update(screen::clock_ns() / 1_000_000, &mut read);
    m.sort(Sort::Cpu);
    println!("{} @ {} MHz", m.cpu_model, m.cpu_mhz);
    println!("up {}  cpu {}  mem {}/{} MiB  heap {}/{} KiB", fmt_uptime(m.uptime_s), pct(m.cpu_pm).trim(),
        m.mem_used_kb / 1024, m.mem_total_kb / 1024, m.heap_used_kb, m.heap_total_kb);
    if let Some(n) = &m.net {
        println!("net {} {}  rx {} ({}/s)  tx {} ({}/s)", n.iface, if n.link_up { "up" } else { "down" },
            fmt_bytes(n.rx_bytes), fmt_bytes(n.rx_bps), fmt_bytes(n.tx_bytes), fmt_bytes(n.tx_bps));
    } else {
        println!("net: no interface up");
    }
    for d in &m.disks {
        println!("disk {} {} MB  read {} ({}/s)  write {} ({}/s)", d.name, d.size_mb,
            fmt_bytes(d.sectors_read * 512), fmt_bytes(d.read_bps),
            fmt_bytes(d.sectors_written * 512), fmt_bytes(d.write_bps));
    }
    println!("{:>5} {:<8} {:>6} {:>8} {:>4}  NAME", "PID", "STATE", "CPU%", "MEM KiB", "THR");
    for p in &m.procs {
        println!("{:>5} {:<8} {:>3}.{} {:>8} {:>4}  {}", p.pid, p.state, p.cpu_pm / 10, p.cpu_pm % 10, p.mem_kb, p.threads, p.name);
    }
    0
}

struct Screen {
    fb: Framebuffer,
    back: oos_ui::Surface,
    text: oos_ui::text::TextEngine,
    cw: i32,
    lh: i32,
}

impl Screen {
    fn cols(&self) -> usize {
        (self.back.width / self.cw) as usize
    }
    fn rows(&self) -> usize {
        (self.back.height / self.lh) as usize
    }
    fn put(&mut self, col: i32, row: i32, s: &str, color: Color) {
        let mut c = Canvas::new(self.back.view_mut());
        self.text.draw_mono(&mut c, col * self.cw, row * self.lh, MONO, 16, color, s);
    }
    fn fill(&mut self, col: i32, row: i32, w: i32, h: i32, color: Color) {
        let mut c = Canvas::new(self.back.view_mut());
        c.fill_rect(Rect::new(col * self.cw, row * self.lh, w * self.cw, h * self.lh), color);
    }
    /// Horizontal bar of `w` cells, filled `pm`/1000.
    fn bar(&mut self, col: i32, row: i32, w: i32, pm: u32, color: Color) {
        let mut c = Canvas::new(self.back.view_mut());
        let (x, y, ww, h) = (col * self.cw, row * self.lh + 3, w * self.cw, self.lh - 6);
        c.fill_rect(Rect::new(x, y, ww, h), PANEL);
        c.fill_rect(Rect::new(x, y, ww * pm.min(1000) as i32 / 1000, h), color);
    }
    /// Graph over `w` x `h` cells, newest sample on the right.
    fn graph(&mut self, col: i32, row: i32, w: i32, h: i32, hist: &[u64], max: u64, color: Color) {
        let mut c = Canvas::new(self.back.view_mut());
        let (x, y, ww, hh) = (col * self.cw, row * self.lh, w * self.cw, h * self.lh);
        c.fill_rect(Rect::new(x, y, ww, hh), PANEL);
        let bw = (ww / HISTORY as i32).max(1);
        let start = HISTORY.saturating_sub(hist.len()) as i32;
        let max = max.max(1);
        for (i, &v) in hist.iter().enumerate() {
            let bh = (v.min(max) * hh as u64 / max) as i32;
            if bh > 0 && x + (start + i as i32 + 1) * bw <= x + ww {
                c.fill_rect(Rect::new(x + (start + i as i32) * bw, y + hh - bh, bw, bh), color);
            }
        }
    }
    fn present(&self) {
        // SAFETY: the only slice over the framebuffer.
        let px = unsafe { self.fb.pixels() };
        let stride = self.fb.stride();
        let (fw, fh) = (self.fb.width as i32, self.fb.height as i32);
        let w = self.back.width.min(fw) as usize;
        for y in 0..self.back.height.min(fh) as usize {
            let src = &self.back.data[y * self.back.width as usize..][..w];
            let dst = &mut px[y * stride..][..w];
            for (d, &s) in dst.iter_mut().zip(src) {
                *d = self.fb.rgb((s >> 16) as u8, (s >> 8) as u8, s as u8);
            }
        }
        screen::flush();
    }
}

fn draw(s: &mut Screen, m: &Monitor, sort: Sort, sel: Option<u32>, confirm: Option<(u32, &str)>, msg: &str) {
    s.back.clear(BG.0);
    let cols = s.cols() as i32;
    let rows = s.rows() as i32;
    let half = (cols / 2).max(30);

    // Header.
    s.put(0, 0, "sysmon", ACCENT);
    let model = format!("{} @ {} MHz   up {}", m.cpu_model, m.cpu_mhz, fmt_uptime(m.uptime_s));
    s.put(8, 0, &model, DIM);

    // CPU graph (left) and bars (right).
    s.put(0, 1, &format!("CPU {}", pct(m.cpu_pm)), FG);
    let cpu: Vec<u64> = m.cpu_hist.iter().map(|&v| v as u64).collect();
    s.graph(0, 2, half - 2, 5, &cpu, 1000, ACCENT);

    let x = half;
    s.put(x, 1, &format!("Mem {}/{} MiB", m.mem_used_kb / 1024, m.mem_total_kb / 1024), FG);
    s.bar(x + 24, 1, (cols - x - 26).max(4), m.mem_pct_pm(), GREEN);
    match &m.net {
        Some(n) => {
            s.put(x, 2, &format!("Net {} {}", n.iface, if n.link_up { "up" } else { "down" }), FG);
            s.put(x, 3, &format!("  rx {:>10}/s  total {}", fmt_bytes(n.rx_bps), fmt_bytes(n.rx_bytes)), ACCENT);
            s.put(x, 4, &format!("  tx {:>10}/s  total {}", fmt_bytes(n.tx_bps), fmt_bytes(n.tx_bytes)), AMBER);
        }
        None => s.put(x, 2, "Net  no interface up", DIM),
    }
    let (mut r, mut w) = (0u64, 0u64);
    for d in &m.disks {
        r += d.read_bps;
        w += d.write_bps;
    }
    s.put(x, 5, &format!("Disk {} disk(s)  read {}/s  write {}/s", m.disks.len(), fmt_bytes(r), fmt_bytes(w)), FG);
    s.put(x, 6, &format!("Tasks {}   heap {}/{} KiB", m.procs.len(), m.heap_used_kb, m.heap_total_kb), DIM);

    // Process table.
    let top = 8;
    let head = format!("{:>5} {:<8} {:>6} {:>9} {:>4}  {}", "PID", "STATE", "CPU%", "MEM KiB", "THR", "NAME");
    s.fill(0, top, cols, 1, SEL);
    s.put(0, top, &head, FG);
    let mark = match sort { Sort::Cpu => 15, Sort::Mem => 24, Sort::Pid => 3 };
    s.put(mark, top, "v", AMBER);
    let visible = (rows - top - 3).max(1) as usize;
    let sel_idx = sel.and_then(|p| m.procs.iter().position(|x| x.pid == p)).unwrap_or(0);
    let first = if sel_idx >= visible { sel_idx + 1 - visible } else { 0 };
    for (i, p) in m.procs.iter().enumerate().skip(first).take(visible) {
        let row = top + 1 + (i - first) as i32;
        let hot = Some(p.pid) == sel || (sel.is_none() && i == 0);
        if hot {
            s.fill(0, row, cols, 1, SEL);
        }
        let line = format!("{:>5} {:<8} {:>3}.{} {:>9} {:>4}  {}", p.pid, p.state, p.cpu_pm / 10, p.cpu_pm % 10, p.mem_kb, p.threads, p.name);
        let color = if p.cpu_pm >= 500 { RED } else if p.cpu_pm >= 100 { AMBER } else { FG };
        s.put(0, row, &line, color);
    }

    // Bottom lines.
    match confirm {
        Some((pid, name)) => s.put(0, rows - 2, &format!("Kill {} ({})? y = yes, any other key = no", pid, name), RED),
        None => s.put(0, rows - 2, msg, AMBER),
    }
    s.put(0, rows - 1, "Up/Down select  c cpu  m mem  p pid  k kill  q quit", DIM);
    s.present();
}

fn main(args: liboos::Args) -> i32 {
    for a in args.iter().skip(1) {
        match a {
            "--once" | "-1" => return once(),
            "-h" | "--help" => {
                println!("sysmon: system monitor");
                println!("  sysmon          full-screen monitor (q quits)");
                println!("  sysmon --once   print one report and exit");
                println!("Keys: Up/Down select, c/m/p sort by CPU/memory/PID, k kill, q quit.");
                return 0;
            }
            _ => {}
        }
    }
    let fb = match screen::acquire() {
        Ok(f) => f,
        Err(e) => {
            println!("sysmon: cannot get the screen (error {}); try `sysmon --once`", e);
            return 1;
        }
    };
    if screen::kbd_raw(true) < 0 {
        screen::release();
        println!("sysmon: raw keyboard is busy");
        return 1;
    }
    let mut text = oos_ui::fonts::default_text_engine();
    let cw = text.mono_advance(MONO, 16);
    let lh = text.metrics(MONO, 16).height;
    let mut s = Screen {
        fb,
        back: oos_ui::Surface::new(fb.width as i32, fb.height as i32),
        text,
        cw,
        lh,
    };

    let mut mon = Monitor::new();
    let mut sort = Sort::Cpu;
    let mut sel: Option<u32> = None;
    let mut confirm: Option<(u32, String)> = None;
    let mut msg = String::new();
    let mut last = 0u64;
    let mut dirty = true;

    loop {
        let now = screen::clock_ns() / 1_000_000;
        if mon.samples == 0 || now.saturating_sub(last) >= 1000 {
            last = now;
            mon.update(now, &mut read);
            mon.sort(sort);
            dirty = true;
        }
        let mut quit = false;
        while let Some(ev) = screen::key_event() {
            if !ev.pressed {
                continue;
            }
            dirty = true;
            if let Some((pid, _)) = confirm.take() {
                if !ev.extended && ev.code == 0x15 {
                    msg = match kill(pid, 9) {
                        0 => format!("process {} killed", pid),
                        -2 => String::from("not allowed"),
                        _ => format!("cannot kill {}: kernel task or gone", pid),
                    };
                    last = 0;
                } else {
                    msg = String::from("cancelled");
                }
                continue;
            }
            let idx = sel.and_then(|p| mon.procs.iter().position(|x| x.pid == p)).unwrap_or(0);
            match (ev.extended, ev.code) {
                (false, 0x10) | (false, 0x01) => quit = true, // q, Esc
                (false, 0x2E) => { sort = Sort::Cpu; mon.sort(sort); }
                (false, 0x32) => { sort = Sort::Mem; mon.sort(sort); }
                (false, 0x19) => { sort = Sort::Pid; mon.sort(sort); }
                (true, 0x48) => sel = mon.procs.get(idx.saturating_sub(1)).map(|p| p.pid),
                (true, 0x50) => sel = mon.procs.get((idx + 1).min(mon.procs.len().saturating_sub(1))).map(|p| p.pid),
                (true, 0x49) => sel = mon.procs.get(idx.saturating_sub(10)).map(|p| p.pid),
                (true, 0x51) => sel = mon.procs.get((idx + 10).min(mon.procs.len().saturating_sub(1))).map(|p| p.pid),
                (false, 0x25) => {
                    if let Some(p) = mon.procs.get(idx) {
                        confirm = Some((p.pid, p.name.clone()));
                        msg.clear();
                    }
                }
                _ => {}
            }
        }
        if quit {
            break;
        }
        if dirty {
            if sel.is_none() {
                sel = mon.procs.first().map(|p| p.pid);
            }
            let c = confirm.as_ref().map(|(p, n)| (*p, n.as_str()));
            draw(&mut s, &mon, sort, sel, c, &msg);
            dirty = false;
        }
        screen::sleep_ms(30);
    }
    screen::kbd_raw(false);
    screen::release();
    0
}
