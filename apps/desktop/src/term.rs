// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Terminal: `/bin/sh` on a terminal of its own (`liboos::tty`), like the console.
//!
//! The window is the console server of that terminal: keys go through the line discipline
//! (cooked or raw, as the program sets it) and the output to [`Vt`]. A launch argument is a
//! command line that is typed into the shell.

use alloc::string::String;
use alloc::vec::Vec;

use liboos::process::{self, Fd, SpawnOptions};
use liboos::tty;
use oos_ui::app::prelude::*;

use crate::vt::Vt;

const PAD: i32 = 10;

pub struct Terminal {
    win: WinId,
    node: NodeId,
    vt: Vt,
    pty: Option<Pty>,
    /// Lines scrolled back.
    back: usize,
    /// Window colour the text was last drawn for (it changes with the theme).
    bg: Option<Color>,
}

struct Pty {
    slave: Fd,
    to: Fd,
    from: Fd,
    pid: u32,
    /// The line being edited in cooked mode.
    line: Vec<u8>,
}

impl Terminal {
    pub fn new() -> Terminal { Terminal { win: 0, node: 0, vt: Vt::new(80, 24), pty: None, back: 0, bg: None } }

    fn open(&mut self) -> Result<Pty, i64> {
        let t = tty::create()?;
        let (slave, to, from) = (Fd::from_raw(t.slave), Fd::from_raw(t.to_clients), Fd::from_raw(t.from_clients));
        let _ = to.set_nonblocking(true);
        let _ = from.set_nonblocking(true);
        let s = slave.as_raw();
        tty::set_size(s, self.vt.cols as u32, self.vt.rows as u32);
        let env = crate::user::env();
        let pid = process::spawn_with(&SpawnOptions {
            path: "/bin/sh",
            args: &["/bin/sh"],
            env: &env.iter().map(String::as_str).collect::<Vec<_>>(),
            fd_map: &[(0, s), (1, s), (2, s)],
            inherit: false,
            caps: 0,
        })?;
        Ok(Pty { slave, to, from, pid, line: Vec::new() })
    }

    /// One typed byte through the line discipline.
    fn key(&mut self, b: u8) {
        let Some(p) = &mut self.pty else { return };
        let s = p.slave.as_raw();
        let mode = tty::mode(s).max(0) as u32;
        let raw = mode & tty::MODE_RAW != 0;
        let echo = !raw && mode & tty::MODE_NOECHO == 0;
        if b == 3 {
            let killed = tty::interrupt(s);
            if !raw {
                p.line.clear();
                self.vt.write(b"^C\n");
            } else if killed <= 0 {
                let _ = p.to.write(&[3]);
            }
            return;
        }
        if raw {
            // What was typed before the program switched to raw mode comes first.
            p.line.push(b);
            let _ = p.to.write(&core::mem::take(&mut p.line));
            return;
        }
        let mut rub = 0;
        match b {
            b'\n' => {
                p.line.push(b'\n');
                let _ = p.to.write(&core::mem::take(&mut p.line));
                if echo { self.vt.write(b"\n"); }
            }
            4 if p.line.is_empty() => { tty::send_eof(s); }
            4 => { let _ = p.to.write(&core::mem::take(&mut p.line)); }
            0x7F => rub = p.line.pop().is_some() as usize,
            0x15 => { rub = p.line.len(); p.line.clear(); }
            0x17 => {
                while p.line.last() == Some(&b' ') { p.line.pop(); rub += 1; }
                while p.line.last().is_some_and(|&c| c != b' ') { p.line.pop(); rub += 1; }
            }
            b'\t' | 0x20..=0x7E if p.line.len() < 1024 => {
                p.line.push(b);
                if echo { self.vt.write(&[b]); }
            }
            _ => {}
        }
        if echo { for _ in 0..rub { self.vt.write(b"\x08 \x08"); } }
    }

    /// A key that programs get as an escape sequence, in raw mode only.
    fn seq(&mut self, s: &[u8]) {
        if let Some(p) = &self.pty {
            if tty::mode(p.slave.as_raw()).max(0) as u32 & tty::MODE_RAW != 0 { let _ = p.to.write(s); }
        }
    }

    fn paste(&mut self, s: &str) {
        for b in s.bytes().filter(|b| *b == b'\n' || *b == b'\t' || (0x20..0x7F).contains(b)) { self.key(b); }
    }

    fn scroll(&mut self, cx: &mut Ctx, lines: usize) {
        self.back = lines;
        let node = self.node;
        if let Some(ui) = cx.ui(self.win) { ui.set_terminal_scroll(node, lines); }
    }
}

impl Drop for Terminal {
    fn drop(&mut self) {
        // The window is gone: end what runs in it. The shell gets an end of input.
        if let Some(p) = &self.pty {
            tty::interrupt(p.slave.as_raw());
            tty::send_eof(p.slave.as_raw());
            crate::job::forget(p.pid);
        }
    }
}

impl Application for Terminal {
    fn info(&self) -> AppInfo { AppInfo::new("org.ospab.terminal", "Terminal", Icon::Terminal) }

    fn start(&mut self, cx: &mut Ctx, arg: Option<&str>) {
        let (cw, ch) = cx.mono_cell();
        let size = (80 * cw + 2 * PAD, 24 * ch + 2 * PAD + cx.theme().metrics.titlebar_h);
        let mut ui = Ui::new(Axis::Column, cx.theme().color.bg1);
        let root = ui.root();
        self.node = ui.terminal(root, Vec::new());
        ui.padding(self.node, Insets::all(PAD));
        let title = match arg { Some(a) => alloc::format!("{} — Terminal", a), None => String::from("Terminal") };
        self.win = cx.open_window(WindowSpec::new(&title, size.0, size.1).min_size(320, 160), ui);
        match self.open() {
            Ok(p) => {
                if let Some(a) = arg {
                    let _ = p.to.write(a.as_bytes());
                    let _ = p.to.write(b"\n");
                }
                self.pty = Some(p);
            }
            Err(e) => self.vt.write(alloc::format!("Cannot start /bin/sh (error {}).\n", e).as_bytes()),
        }
    }

    fn event(&mut self, cx: &mut Ctx, win: WinId, ev: &AppEvent) {
        match ev {
            AppEvent::CloseRequested => cx.close_window(win),
            AppEvent::Key(Event::KeyDown { key, mods, text }) => {
                if mods.shift && matches!(key, Key::PageUp | Key::PageDown) {
                    let page = self.vt.rows.saturating_sub(2);
                    let to = if *key == Key::PageUp { self.back + page } else { self.back.saturating_sub(page) };
                    return self.scroll(cx, to);
                }
                self.scroll(cx, 0);
                match *key {
                    Key::Char(c) if mods.ctrl && mods.shift && c.eq_ignore_ascii_case(&'v') => { let s = cx.clipboard(); self.paste(&s); }
                    Key::Char(c) if mods.ctrl => match c.to_ascii_lowercase() {
                        l @ 'a'..='z' => self.key(l as u8 - b'a' + 1),
                        '[' => self.seq(b"\x1b"),
                        _ => {}
                    },
                    Key::Enter => self.key(b'\n'),
                    Key::Backspace => self.key(0x7F),
                    Key::Tab => self.key(b'\t'),
                    Key::Escape => self.seq(b"\x1b"),
                    Key::Up => self.seq(b"\x1b[A"),
                    Key::Down => self.seq(b"\x1b[B"),
                    Key::Right => self.seq(b"\x1b[C"),
                    Key::Left => self.seq(b"\x1b[D"),
                    Key::Home => self.seq(b"\x1b[H"),
                    Key::End => self.seq(b"\x1b[F"),
                    Key::Delete => self.seq(b"\x1b[3~"),
                    Key::PageUp => self.seq(b"\x1b[5~"),
                    Key::PageDown => self.seq(b"\x1b[6~"),
                    _ => if let Some(c) = text.filter(|c| c.is_ascii() && !c.is_control()) { self.key(c as u8); },
                }
            }
            _ => {}
        }
    }

    fn tick(&mut self, cx: &mut Ctx) {
        let win = self.win;
        let (c, r) = cx.grid_size(win, self.node);
        // Before the first layout the widget has no size.
        if c > 10 && r > 3 && (c, r) != (self.vt.cols, self.vt.rows) {
            self.vt.resize(c, r);
            if let Some(p) = &self.pty { tty::set_size(p.slave.as_raw(), c as u32, r as u32); }
        }
        let mut ended = false;
        if let Some(p) = &self.pty {
            // At most 32 KiB per frame, so a program that never stops writing does not stop the desk.
            let mut buf = [0u8; 4096];
            for _ in 0..8 {
                match p.from.read(&mut buf) {
                    Ok(n) if n > 0 => self.vt.write(&buf[..n]),
                    _ => { ended = matches!(process::wait(Some(p.pid), true), Ok(Some(_)) | Err(_)); break; }
                }
            }
        }
        if ended {
            // `exit`: the window goes with the shell.
            self.pty = None;
            cx.close_window(win);
            return;
        }
        let p = cx.theme().color;
        if self.vt.dirty || self.bg != Some(p.bg1) {
            self.bg = Some(p.bg1);
            let (lines, cur) = self.vt.spans(&p);
            let node = self.node;
            if let Some(ui) = cx.ui(win) { ui.set_terminal(node, lines, Some(cur)); }
        }
    }
}
