// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! consoled: the console server (ROADMAP stage 3, item 15).
//!
//! It owns the keyboard (raw scancodes, `kbd_mode`) and the framebuffer (`screen_acquire`),
//! draws a text terminal with the kernel's 8x16 font, runs the line discipline and serves
//! one terminal (`liboos::tty`). The shell `/bin/sh` is started on the slave side as its
//! fds 0, 1 and 2 and started again when it exits.
//!
//! Cooked mode (default): typed characters are echoed and edited (Backspace, Ctrl+U,
//! Ctrl+W); Enter hands the line to the reader; Ctrl+D on an empty line is end of input;
//! Ctrl+C kills the terminal's foreground processes. Raw mode (the shell sets it): every key
//! is passed as bytes (arrows as ESC [ A..D), no echo; Ctrl+C kills the foreground set, or,
//! when there is none, is passed as byte 3.
//!
//! Output understands: printable UTF-8, \n \r \b \t \x0c, and the ANSI sequences CSI m (16
//! colours), K, J, H/f, A B C D, G, s/u (ignored), ?25h/l (ignored).
//!
//! Option: `--shell PATH` (default /bin/sh).
#![no_std]
#![no_main]

extern crate alloc;

use alloc::string::String;
use alloc::vec::Vec;

use liboos::process::{self, Fd, SpawnOptions};
use liboos::screen::{self, Framebuffer};
use liboos::tty;

#[path = "../../../arch/x86_64/font.rs"]
#[allow(dead_code)]
mod font;

liboos::entry!(main);

const PALETTE: [(u8, u8, u8); 16] = [
    (0, 0, 0), (205, 49, 49), (13, 188, 121), (229, 229, 16),
    (36, 114, 200), (188, 63, 188), (17, 168, 205), (204, 204, 204),
    (102, 102, 102), (241, 76, 76), (35, 209, 139), (245, 245, 67),
    (59, 142, 234), (214, 112, 214), (41, 184, 219), (255, 255, 255),
];
const DEFAULT_FG: u8 = 7;
const DEFAULT_BG: u8 = 0;

#[derive(Clone, Copy, PartialEq)]
struct Cell {
    ch: char,
    fg: u8,
    bg: u8,
}

enum Esc {
    None,
    Esc,
    Csi(Vec<u32>, bool, bool), // params, private '?', has a digit in the current param
}

struct Term {
    fb: Framebuffer,
    scale: u32,
    cols: usize,
    rows: usize,
    cells: Vec<Cell>,
    dirty: Vec<bool>,
    /// What is on the screen now. Only cells that differ are drawn.
    shown: Vec<Option<Cell>>,
    cx: usize,
    cy: usize,
    fg: u8,
    bg: u8,
    bold: bool,
    reverse: bool,
    esc: Esc,
    utf: u32,
    utf_left: u8,
    last_cursor: (usize, usize),
    saved: (usize, usize),
}

impl Term {
    fn new(fb: Framebuffer) -> Term {
        let scale = if fb.width >= 2560 { 2 } else { 1 };
        let cols = (fb.width / (8 * scale)) as usize;
        let rows = (fb.height / (16 * scale)) as usize;
        let blank = Cell { ch: ' ', fg: DEFAULT_FG, bg: DEFAULT_BG };
        Term {
            fb,
            scale,
            cols,
            rows,
            cells: alloc::vec![blank; cols * rows],
            dirty: alloc::vec![true; rows],
            shown: alloc::vec![None; cols * rows],
            cx: 0,
            cy: 0,
            fg: DEFAULT_FG,
            bg: DEFAULT_BG,
            bold: false,
            reverse: false,
            esc: Esc::None,
            utf: 0,
            utf_left: 0,
            last_cursor: (0, 0),
            saved: (0, 0),
        }
    }

    fn blank(&self) -> Cell {
        Cell { ch: ' ', fg: DEFAULT_FG, bg: self.bg_eff() }
    }

    fn bg_eff(&self) -> u8 {
        if self.reverse { self.fg } else { self.bg }
    }

    fn clear_all(&mut self) {
        let b = self.blank();
        for c in self.cells.iter_mut() {
            *c = b;
        }
        for d in self.dirty.iter_mut() {
            *d = true;
        }
        self.cx = 0;
        self.cy = 0;
    }

    fn scroll(&mut self) {
        let cols = self.cols;
        self.cells.copy_within(cols.., 0);
        let b = self.blank();
        let n = self.cells.len();
        for c in &mut self.cells[n - cols..] {
            *c = b;
        }
        for d in self.dirty.iter_mut() {
            *d = true;
        }
    }

    fn newline(&mut self) {
        self.cx = 0;
        if self.cy + 1 >= self.rows {
            self.scroll();
        } else {
            self.cy += 1;
        }
    }

    fn put(&mut self, ch: char) {
        if self.cx >= self.cols {
            self.newline();
        }
        let (mut fg, mut bg) = (self.fg, self.bg);
        if self.bold && fg < 8 {
            fg += 8;
        }
        if self.reverse {
            core::mem::swap(&mut fg, &mut bg);
        }
        let i = self.cy * self.cols + self.cx;
        self.cells[i] = Cell { ch, fg, bg };
        self.dirty[self.cy] = true;
        self.cx += 1;
    }

    fn erase_line(&mut self, mode: u32) {
        let (from, to) = match mode {
            0 => (self.cx, self.cols),
            1 => (0, (self.cx + 1).min(self.cols)),
            _ => (0, self.cols),
        };
        let b = self.blank();
        for x in from..to {
            self.cells[self.cy * self.cols + x] = b;
        }
        self.dirty[self.cy] = true;
    }

    fn erase_screen(&mut self, mode: u32) {
        let b = self.blank();
        match mode {
            0 => {
                self.erase_line(0);
                for y in self.cy + 1..self.rows {
                    for x in 0..self.cols {
                        self.cells[y * self.cols + x] = b;
                    }
                    self.dirty[y] = true;
                }
            }
            1 => {
                self.erase_line(1);
                for y in 0..self.cy {
                    for x in 0..self.cols {
                        self.cells[y * self.cols + x] = b;
                    }
                    self.dirty[y] = true;
                }
            }
            _ => {
                let (x, y) = (self.cx, self.cy);
                self.clear_all();
                if mode == 2 {
                    self.cx = x;
                    self.cy = y;
                }
            }
        }
    }

    fn sgr(&mut self, params: &[u32]) {
        if params.is_empty() {
            self.sgr(&[0]);
            return;
        }
        for &p in params {
            match p {
                0 => {
                    self.fg = DEFAULT_FG;
                    self.bg = DEFAULT_BG;
                    self.bold = false;
                    self.reverse = false;
                }
                1 => self.bold = true,
                22 => self.bold = false,
                7 => self.reverse = true,
                27 => self.reverse = false,
                30..=37 => self.fg = (p - 30) as u8,
                39 => self.fg = DEFAULT_FG,
                40..=47 => self.bg = (p - 40) as u8,
                49 => self.bg = DEFAULT_BG,
                90..=97 => self.fg = (p - 90 + 8) as u8,
                100..=107 => self.bg = (p - 100 + 8) as u8,
                _ => {}
            }
        }
    }

    fn csi(&mut self, params: &[u32], fin: u8) {
        let p = |i: usize, d: u32| params.get(i).copied().filter(|&v| v != 0).unwrap_or(d) as usize;
        match fin {
            b'm' => self.sgr(params),
            b'K' => self.erase_line(params.first().copied().unwrap_or(0)),
            b'J' => self.erase_screen(params.first().copied().unwrap_or(0)),
            b'H' | b'f' => {
                self.cy = (p(0, 1) - 1).min(self.rows - 1);
                self.cx = (p(1, 1) - 1).min(self.cols - 1);
            }
            b'A' => self.cy = self.cy.saturating_sub(p(0, 1)),
            b'B' => self.cy = (self.cy + p(0, 1)).min(self.rows - 1),
            b'C' => self.cx = (self.cx + p(0, 1)).min(self.cols - 1),
            b'D' => self.cx = self.cx.saturating_sub(p(0, 1)),
            b'G' => self.cx = (p(0, 1) - 1).min(self.cols - 1),
            b's' => self.saved = (self.cx, self.cy),
            b'u' => {
                self.cx = self.saved.0;
                self.cy = self.saved.1;
            }
            _ => {}
        }
    }

    fn byte(&mut self, b: u8) {
        match core::mem::replace(&mut self.esc, Esc::None) {
            Esc::Esc => {
                if b == b'[' {
                    self.esc = Esc::Csi(Vec::new(), false, false);
                }
                return;
            }
            Esc::Csi(mut params, mut private, mut digit) => {
                match b {
                    b'0'..=b'9' => {
                        if !digit {
                            params.push(0);
                            digit = true;
                        }
                        let l = params.len() - 1;
                        params[l] = params[l].saturating_mul(10).saturating_add((b - b'0') as u32);
                        self.esc = Esc::Csi(params, private, digit);
                    }
                    b';' => {
                        if !digit {
                            params.push(0);
                        }
                        self.esc = Esc::Csi(params, private, false);
                    }
                    b'?' => {
                        private = true;
                        self.esc = Esc::Csi(params, private, digit);
                    }
                    0x40..=0x7E => {
                        if !private {
                            self.csi(&params, b);
                        }
                    }
                    _ => self.esc = Esc::Csi(params, private, digit),
                }
                return;
            }
            Esc::None => {}
        }
        if self.utf_left > 0 {
            if b & 0xC0 == 0x80 {
                self.utf = (self.utf << 6) | (b & 0x3F) as u32;
                self.utf_left -= 1;
                if self.utf_left == 0 {
                    self.put(char::from_u32(self.utf).unwrap_or('?'));
                }
                return;
            }
            self.utf_left = 0;
        }
        match b {
            0x1B => self.esc = Esc::Esc,
            b'\n' => self.newline(),
            b'\r' => self.cx = 0,
            0x08 => self.cx = self.cx.saturating_sub(1),
            b'\t' => {
                let n = 8 - self.cx % 8;
                for _ in 0..n {
                    self.put(' ');
                }
            }
            0x0C => self.clear_all(),
            0x07 => {}
            0x20..=0x7E => self.put(b as char),
            0xC0..=0xDF => {
                self.utf = (b & 0x1F) as u32;
                self.utf_left = 1;
            }
            0xE0..=0xEF => {
                self.utf = (b & 0x0F) as u32;
                self.utf_left = 2;
            }
            0xF0..=0xF7 => {
                self.utf = (b & 0x07) as u32;
                self.utf_left = 3;
            }
            _ => {}
        }
    }

    fn write(&mut self, data: &[u8]) {
        for &b in data {
            self.byte(b);
        }
    }

    fn color(&self, i: u8) -> u32 {
        let (r, g, b) = PALETTE[(i & 15) as usize];
        self.fb.rgb(r, g, b)
    }

    fn draw_cell(&self, x: usize, y: usize, c: Cell, invert: bool) {
        let (fg, bg) = if invert { (c.bg, c.fg) } else { (c.fg, c.bg) };
        let (fg, bg) = (self.color(fg), self.color(bg));
        let glyph = font::get_char_bitmap(c.ch).unwrap();
        let s = self.scale as usize;
        let stride = self.fb.stride();
        let px = self.fb.addr;
        for row in 0..16usize {
            let bits = glyph[row];
            for sy in 0..s {
                let base = (y * 16 * s + row * s + sy) * stride + x * 8 * s;
                for col in 0..8usize {
                    let v = if bits & (0x80 >> col) != 0 { fg } else { bg };
                    for sx in 0..s {
                        unsafe { px.add(base + col * s + sx).write_volatile(v) };
                    }
                }
            }
        }
    }

    /// Draw the rows that changed, then the cursor, and tell the display.
    fn render(&mut self) {
        let cur = (self.cx.min(self.cols - 1), self.cy);
        // Redraw the cursor rows only when the cursor moved: redrawing them on every poll
        // (cell, then the inverted cell, straight on screen) made the cursor flicker.
        if cur != self.last_cursor {
            if self.last_cursor.1 < self.rows {
                self.dirty[self.last_cursor.1] = true;
            }
            self.dirty[cur.1] = true;
        }
        let (mut first, mut last) = (usize::MAX, 0);
        for y in 0..self.rows {
            if self.dirty[y] {
                self.dirty[y] = false;
                first = first.min(y);
                last = y;
                for x in 0..self.cols {
                    let i = y * self.cols + x;
                    if self.shown[i] != Some(self.cells[i]) {
                        self.draw_cell(x, y, self.cells[i], false);
                        self.shown[i] = Some(self.cells[i]);
                    }
                }
            }
        }
        if first == usize::MAX {
            return;
        }
        let at = cur.1 * self.cols + cur.0;
        self.draw_cell(cur.0, cur.1, self.cells[at], true);
        self.shown[at] = None; // drawn inverted
        self.last_cursor = cur;
        let ch = 16 * self.scale;
        screen::flush_rect(0, first as u32 * ch, self.fb.width, (last - first + 1) as u32 * ch);
    }
}

// ─── Keyboard ───────────────────────────────────────────────────────────────

const NORMAL: &[u8; 58] = b"\0\x1b1234567890-=\x08\tqwertyuiop[]\n\0asdfghjkl;'`\0\\zxcvbnm,./\0*\0 ";
const SHIFTED: &[u8; 58] = b"\0\x1b!@#$%^&*()_+\x08\tQWERTYUIOP{}\n\0ASDFGHJKL:\"~\0|ZXCVBNM<>?\0*\0 ";

struct Keys {
    shift: bool,
    ctrl: bool,
    caps: bool,
}

impl Keys {
    /// Bytes for one raw event, or None for modifiers and releases.
    fn translate(&mut self, ev: screen::KeyEvent, out: &mut Vec<u8>) {
        let sc = ev.code;
        let ext = ev.extended;
        let release = !ev.pressed;
        match (sc, ext) {
            (0x2A, false) | (0x36, false) => {
                self.shift = !release;
                return;
            }
            (0x1D, _) => {
                self.ctrl = !release;
                return;
            }
            (0x3A, false) => {
                if !release {
                    self.caps = !self.caps;
                }
                return;
            }
            _ => {}
        }
        if release {
            return;
        }
        if ext {
            let seq: &[u8] = match sc {
                0x48 => b"\x1b[A",
                0x50 => b"\x1b[B",
                0x4D => b"\x1b[C",
                0x4B => b"\x1b[D",
                0x47 => b"\x1b[H",
                0x4F => b"\x1b[F",
                0x53 => b"\x1b[3~",
                0x49 => b"\x1b[5~",
                0x51 => b"\x1b[6~",
                0x52 => b"\x1b[2~",
                0x1C => b"\n",
                0x35 => b"/",
                _ => return,
            };
            out.extend_from_slice(seq);
            return;
        }
        if (sc as usize) >= NORMAL.len() {
            return;
        }
        let mut c = if self.shift { SHIFTED[sc as usize] } else { NORMAL[sc as usize] };
        if c == 0 {
            return;
        }
        if self.caps && c.is_ascii_alphabetic() {
            c = if self.shift { c.to_ascii_lowercase() } else { c.to_ascii_uppercase() };
        }
        if self.ctrl {
            match c.to_ascii_lowercase() {
                l @ b'a'..=b'z' => c = l - b'a' + 1,
                b'[' => c = 0x1B,
                b'\\' => c = 0x1C,
                b']' => c = 0x1D,
                b' ' => c = 0,
                _ => return,
            }
        }
        if c == 0x08 {
            c = 0x7F; // Backspace sends DEL, like a terminal
        }
        out.push(c);
    }
}

// ─── Line discipline ────────────────────────────────────────────────────────

struct Console {
    term: Term,
    keys: Keys,
    slave: i32,
    to_clients: Fd,
    from_clients: Fd,
    line: Vec<u8>,
}

impl Console {
    fn send(&self, data: &[u8]) {
        // Non-blocking: keys are dropped if the client does not read and the pipe is full.
        let _ = self.to_clients.write(data);
    }

    fn key(&mut self, b: u8) {
        let mode = tty::mode(self.slave);
        let raw = mode >= 0 && mode as u32 & tty::MODE_RAW != 0;
        let echo = !(mode >= 0 && mode as u32 & tty::MODE_NOECHO != 0) && !raw;
        if b == 0x03 {
            let killed = tty::interrupt(self.slave);
            if raw && killed <= 0 {
                self.send(&[3]);
            } else if !raw {
                self.line.clear();
                self.term.write(b"^C\n");
            }
            return;
        }
        if raw {
            self.send(&[b]);
            return;
        }
        match b {
            b'\n' => {
                if echo {
                    self.term.write(b"\n");
                }
                self.line.push(b'\n');
                let l = core::mem::take(&mut self.line);
                self.send(&l);
            }
            0x04 => {
                if self.line.is_empty() {
                    tty::send_eof(self.slave);
                } else {
                    let l = core::mem::take(&mut self.line);
                    self.send(&l);
                }
            }
            0x7F | 0x08 => {
                if self.line.pop().is_some() && echo {
                    self.term.write(b"\x08 \x08");
                }
            }
            0x15 => {
                let n = self.line.len();
                self.line.clear();
                if echo {
                    for _ in 0..n {
                        self.term.write(b"\x08 \x08");
                    }
                }
            }
            0x17 => {
                while self.line.last() == Some(&b' ') {
                    self.line.pop();
                    if echo {
                        self.term.write(b"\x08 \x08");
                    }
                }
                while self.line.last().map_or(false, |&c| c != b' ') {
                    self.line.pop();
                    if echo {
                        self.term.write(b"\x08 \x08");
                    }
                }
            }
            0x0C => {
                if echo {
                    self.term.write(b"\x0c");
                }
            }
            0x1B => {} // cursor keys are not used in cooked mode
            b'\t' | 0x20..=0x7E => {
                if self.line.len() < 1024 {
                    self.line.push(b);
                    if echo {
                        self.term.write(&[b]);
                    }
                }
            }
            _ => {}
        }
    }
}

// ─── System dialog ──────────────────────────────────────────────────────────
//
// A command wants to change the system (docs/en/accounts.md, "Changes of the system"). The
// shell that runs it waits inside the system call, so the console server asks: it owns the
// keyboard and the screen. The keys go to the dialog, not to the shell.

use liboos::rights::{self, Approval, Answer};

enum Stage {
    Name,
    Password,
    Confirm,
}

struct Dialog {
    id: u32,
    stage: Stage,
    /// Whose password: the user of the session if they are an administrator.
    name: String,
    /// The name is asked: the user of the session is not an administrator.
    ask_name: bool,
    input: String,
    tries: u32,
}

impl Dialog {
    fn start(q: rights::Question, term: &mut Term) -> Dialog {
        term.write(alloc::format!("\n\x1b[1;33m{} wants to change the system: {}.\x1b[0m\n", q.program, q.what).as_bytes());
        let mut d = Dialog { id: q.id, stage: Stage::Confirm, name: String::new(), ask_name: false, input: String::new(), tries: 0 };
        match q.system {
            Some(Approval::Password(user)) => {
                let admin = liboos::account::users().iter().any(|(n, a)| *a && *n == user);
                d.ask_name = !admin;
                d.name = if admin { user } else { String::new() };
                d.prompt(term);
            }
            _ => term.write(b"Allow it? [y/N] "),
        }
        d
    }

    fn prompt(&mut self, term: &mut Term) {
        self.input.clear();
        if self.ask_name && self.name.is_empty() {
            self.stage = Stage::Name;
            term.write(b"Administrator (Esc: cancel): ");
        } else {
            self.stage = Stage::Password;
            term.write(alloc::format!("Password of {} (Esc: cancel): ", self.name).as_bytes());
        }
    }

    /// One key. True: the dialog is over.
    fn key(&mut self, b: u8, term: &mut Term) -> bool {
        if b == 0x1B || b == 0x03 {
            term.write(b"\nCancelled.\n");
            rights::answer(self.id, Answer::No);
            return true;
        }
        if let Stage::Confirm = self.stage {
            let yes = matches!(b, b'y' | b'Y');
            term.write(if yes { b"yes\n" } else { b"no\n" });
            rights::answer(self.id, if yes { Answer::Once } else { Answer::No });
            return true;
        }
        match b {
            0x7F | 0x08 => {
                if self.input.pop().is_some() {
                    term.write(b"\x08 \x08");
                }
            }
            b'\n' | b'\r' => {
                term.write(b"\n");
                if let Stage::Name = self.stage {
                    if self.input.is_empty() {
                        term.write(b"Cancelled.\n");
                        rights::answer(self.id, Answer::No);
                        return true;
                    }
                    self.name = core::mem::take(&mut self.input);
                    self.prompt(term);
                    return false;
                }
                term.render();
                if rights::approve(self.id, &self.name, &self.input).is_ok() {
                    term.write(b"Approved.\n");
                    return true;
                }
                self.tries += 1;
                term.write(b"\x1b[31mWrong name or password of an administrator.\x1b[0m\n");
                if self.tries >= 3 {
                    rights::answer(self.id, Answer::No);
                    return true;
                }
                if self.ask_name {
                    self.name.clear();
                }
                self.prompt(term);
            }
            0x20..=0x7E if self.input.len() < 64 => {
                self.input.push(b as char);
                term.write(if let Stage::Password = self.stage { &b"*"[..] } else { core::slice::from_ref(&b) });
            }
            _ => {}
        }
        false
    }
}

// ─── Start ──────────────────────────────────────────────────────────────────

fn log(msg: &str) {
    liboos::println!("[consoled] {}", msg);
}

fn main(args: liboos::Args) -> i32 {
    let watchdog = args.getenv("SEED_WATCHDOG_FD")
        .and_then(|fd| fd.parse::<i32>().ok())
        .filter(|&fd| fd >= 3)
        .map(Fd::from_raw);
    let test_hang = watchdog.is_some() && args.getenv("SEED_CONSOLE_WATCHDOG_TEST") == Some("1");
    let mut shell = String::from("/bin/sh");
    let mut it = args.iter().skip(1);
    while let Some(a) = it.next() {
        if a == "--shell" {
            if let Some(p) = it.next() {
                shell = String::from(p);
            }
        }
    }
    let fb = match screen::acquire() {
        Ok(f) => f,
        Err(e) => {
            log("cannot take the screen");
            return if e < 0 { 1 } else { 2 };
        }
    };
    if screen::kbd_raw(true) < 0 {
        log("cannot take the keyboard");
        screen::release();
        return 1;
    }
    let t = match tty::create() {
        Ok(t) => t,
        Err(_) => {
            log("cannot create the terminal");
            screen::release();
            return 1;
        }
    };
    let to_clients = Fd::from_raw(t.to_clients);
    let from_clients = Fd::from_raw(t.from_clients);
    let _ = to_clients.set_nonblocking(true);
    let _ = from_clients.set_nonblocking(true);

    let mut term = Term::new(fb);
    term.clear_all();
    tty::set_size(t.slave, term.cols as u32, term.rows as u32);
    let mut con = Console {
        term,
        keys: Keys { shift: false, ctrl: false, caps: false },
        slave: t.slave,
        to_clients,
        from_clients,
        line: Vec::new(),
    };
    log("console started");

    let mut child: Option<u32> = None;
    let mut started = 0u64;
    let mut quick_exits = 0u32;
    let mut next_start = 0u64;
    let mut first = true;
    let mut buf = alloc::vec![0u8; 4096];
    let mut evbytes: Vec<u8> = Vec::new();
    let mut dialog: Option<Dialog> = None;
    let mut next_look = 0u64;
    let mut next_heartbeat = 0u64;

    loop {
        // Keep the shell running.
        let now = liboos::uptime_ticks();
        if let Some(pid) = child {
            if let Ok(Some(_)) = process::wait(Some(pid), true) {
                child = None;
                tty::set_foreground(con.slave, &[]);
                tty::set_mode(con.slave, 0);
                if now - started < 300 {
                    quick_exits += 1;
                } else {
                    quick_exits = 0;
                }
                if quick_exits >= 5 {
                    con.term.write(b"\x1b[0m\nconsoled: the shell keeps failing; giving up\n");
                    con.term.render();
                    log("the shell keeps failing; giving up");
                    break;
                }
                next_start = now + 20;
                con.line.clear();
                con.term.write(b"\x1b[0m");
            }
        }
        if child.is_none() && now >= next_start {
            let sl = con.slave;
            let env = ["TERM=ospab", "HOME=/home/live", "PATH=/bin:/usr/bin:/sbin", "PWD=/"];
            let res = process::spawn_with(&SpawnOptions {
                path: &shell,
                // The shell asks who is there; `-`: also where the first login is automatic.
                args: &[&shell, "--login", "-"][..if first { 2 } else { 3 }],
                env: &env,
                fd_map: &[(0, sl), (1, sl), (2, sl)],
                inherit: false,
                caps: 0,
            });
            match res {
                Ok(pid) => {
                    child = Some(pid);
                    started = now;
                    if first {
                        first = false;
                        tty::set_ready(con.slave);
                    }
                }
                Err(e) => {
                    log("cannot start the shell");
                    quick_exits += 1;
                    next_start = now + 100;
                    let _ = e;
                    if quick_exits >= 3 {
                        screen::release();
                        return 1;
                    }
                }
            }
        }

        let mut busy = false;
        // A change of the system asks here.
        if dialog.as_ref().is_some_and(|d| !rights::is_open(d.id)) {
            // The command was ended meanwhile.
            dialog = None;
            con.term.write(b"\n");
        } else if dialog.is_none() && now >= next_look {
            next_look = now + 5;
            if let Some(q) = rights::take(rights::Taker::Console) {
                dialog = Some(Dialog::start(q, &mut con.term));
                busy = true;
            }
        }
        // Keys.
        loop {
            let ev = screen::key_event();
            let ev = match ev {
                Some(e) => e,
                None => break,
            };
            busy = true;
            evbytes.clear();
            con.keys.translate(ev, &mut evbytes);
            if let Some(d) = dialog.as_mut() {
                if let Some(&b) = evbytes.first() {
                    if d.key(b, &mut con.term) {
                        dialog = None;
                    }
                }
                continue;
            }
            for i in 0..evbytes.len() {
                let b = evbytes[i];
                // An escape sequence goes to the reader whole.
                if b == 0x1B && evbytes.len() > 1 {
                    let raw = tty::mode(con.slave) as u32 & tty::MODE_RAW != 0;
                    if raw {
                        con.send(&evbytes[i..]);
                    }
                    break;
                }
                con.key(b);
            }
        }
        // Output of the clients.
        // At most 16 KiB per pass, so a client that never stops writing cannot starve the
        // keyboard and the screen.
        for _ in 0..4 {
            match con.from_clients.read(&mut buf) {
                Ok(n) if n > 0 => {
                    busy = true;
                    con.term.write(&buf[..n]);
                }
                _ => break,
            }
        }
        con.term.render();
        if let Some(fd) = &watchdog {
            let now = liboos::uptime_ticks();
            if now >= next_heartbeat {
                let _ = fd.write(b"\x01");
                next_heartbeat = now + 25;
            }
            if test_hang && child.is_some() && now.saturating_sub(started) >= 100 {
                liboos::println!("[consoled] watchdog self-test: hanging pid {}", liboos::getpid());
                loop {
                    screen::sleep_ms(1000);
                }
            }
        }
        if !busy {
            screen::sleep_ms(10);
        }
    }
    screen::release();
    1
}
