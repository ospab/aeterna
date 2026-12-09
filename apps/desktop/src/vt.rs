// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Screen of a terminal window: a grid of cells with a scrollback, driven by the bytes that
//! programs write. Understands the same sequences as consoled: printable UTF-8, \n \r \b \t
//! \x0c, CSI m (16 colours, bold, reverse), K, J, H/f, A B C D, G, s/u. No system calls here,
//! so the module is tested on the host (gui/examples/mockups.rs includes it).

use alloc::collections::VecDeque;
use alloc::string::String;
use alloc::vec::Vec;

use oos_ui::theme::Palette;
use oos_ui::ui::Span;

const SCROLLBACK: usize = 2000;
/// Colour numbers 0..=15 are the ANSI ones, these two the colours of the theme.
const FG: u8 = 16;
const BG: u8 = 17;

#[derive(Clone, Copy, PartialEq)]
struct Cell {
    ch: char,
    fg: u8,
    bg: u8,
}

const BLANK: Cell = Cell { ch: ' ', fg: FG, bg: BG };

enum Esc {
    None,
    Start,
    /// Parameters, private ('?'), a digit of the current parameter was seen.
    Csi(Vec<u32>, bool, bool),
}

pub struct Vt {
    pub cols: usize,
    pub rows: usize,
    /// Scrollback and then the `rows` lines of the screen.
    lines: VecDeque<Vec<Cell>>,
    cx: usize,
    cy: usize,
    fg: u8,
    bg: u8,
    bold: bool,
    reverse: bool,
    esc: Esc,
    utf: u32,
    utf_left: u8,
    saved: (usize, usize),
    /// Something changed since the last [`Vt::spans`].
    pub dirty: bool,
}

impl Vt {
    pub fn new(cols: usize, rows: usize) -> Vt {
        let mut lines = VecDeque::new();
        lines.resize(rows, Vec::new());
        Vt {
            cols, rows, lines, cx: 0, cy: 0, fg: FG, bg: BG, bold: false, reverse: false,
            esc: Esc::None, utf: 0, utf_left: 0, saved: (0, 0), dirty: true,
        }
    }

    /// Change the size. Text stays where it is; lines that no longer fit go to the scrollback.
    pub fn resize(&mut self, cols: usize, rows: usize) {
        if (cols, rows) == (self.cols, self.rows) { return; }
        // Empty lines below the cursor are given up first, so the prompt stays in sight.
        while self.rows > rows && self.cy + 1 < self.rows && self.lines.back().is_some_and(|l| l.is_empty()) {
            self.lines.pop_back();
            self.rows -= 1;
        }
        if self.rows > rows {
            self.cy = self.cy.saturating_sub(self.rows - rows);
        }
        while self.rows < rows {
            // A taller window shows lines from the scrollback again.
            if self.lines.len() > self.rows { self.cy += 1; } else { self.lines.push_back(Vec::new()); }
            self.rows += 1;
        }
        self.rows = rows;
        self.cols = cols;
        self.cx = self.cx.min(cols);
        self.dirty = true;
    }

    fn line(&mut self, y: usize) -> &mut Vec<Cell> {
        let i = self.lines.len() - self.rows + y;
        &mut self.lines[i]
    }

    fn newline(&mut self) {
        self.cx = 0;
        if self.cy + 1 < self.rows {
            self.cy += 1;
        } else {
            self.lines.push_back(Vec::new());
            if self.lines.len() > SCROLLBACK + self.rows { self.lines.pop_front(); }
        }
    }

    fn put(&mut self, ch: char) {
        if self.cx >= self.cols { self.newline(); }
        let (mut fg, mut bg) = (self.fg, self.bg);
        if self.bold && fg < 8 { fg += 8; }
        if self.reverse { core::mem::swap(&mut fg, &mut bg); }
        let x = self.cx;
        let l = self.line(self.cy);
        if l.len() <= x { l.resize(x + 1, BLANK); }
        l[x] = Cell { ch, fg, bg };
        self.cx += 1;
    }

    /// Clear the cells `from..to` of screen line `y`.
    fn erase(&mut self, y: usize, from: usize, to: usize) {
        let blank = Cell { bg: if self.reverse { self.fg } else { self.bg }, ..BLANK };
        let l = self.line(y);
        if blank == BLANK && to >= l.len() {
            l.truncate(from);
        } else {
            if l.len() < to { l.resize(to, BLANK); }
            l[from..to].fill(blank);
        }
    }

    fn sgr(&mut self, params: &[u32]) {
        let params = if params.is_empty() { &[0][..] } else { params };
        for &p in params {
            match p {
                0 => { self.fg = FG; self.bg = BG; self.bold = false; self.reverse = false; }
                1 => self.bold = true,
                22 => self.bold = false,
                7 => self.reverse = true,
                27 => self.reverse = false,
                30..=37 => self.fg = (p - 30) as u8,
                39 => self.fg = FG,
                40..=47 => self.bg = (p - 40) as u8,
                49 => self.bg = BG,
                90..=97 => self.fg = (p - 82) as u8,
                100..=107 => self.bg = (p - 92) as u8,
                _ => {}
            }
        }
    }

    fn csi(&mut self, params: &[u32], end: u8) {
        let p = |i: usize| params.get(i).copied().filter(|&v| v != 0).unwrap_or(1) as usize;
        let first = params.first().copied().unwrap_or(0);
        let (cx, cy, cols, rows) = (self.cx, self.cy, self.cols, self.rows);
        match end {
            b'm' => self.sgr(params),
            b'K' => match first {
                0 => self.erase(cy, cx, cols),
                1 => self.erase(cy, 0, (cx + 1).min(cols)),
                _ => self.erase(cy, 0, cols),
            },
            b'J' => {
                let (from, to) = match first {
                    0 => { self.erase(cy, cx, cols); (cy + 1, rows) }
                    1 => { self.erase(cy, 0, (cx + 1).min(cols)); (0, cy) }
                    _ => (0, rows),
                };
                for y in from..to { self.erase(y, 0, cols); }
            }
            b'H' | b'f' => { self.cy = (p(0) - 1).min(rows - 1); self.cx = (p(1) - 1).min(cols - 1); }
            b'A' => self.cy = cy.saturating_sub(p(0)),
            b'B' => self.cy = (cy + p(0)).min(rows - 1),
            b'C' => self.cx = (cx + p(0)).min(cols - 1),
            b'D' => self.cx = cx.saturating_sub(p(0)),
            b'G' => self.cx = (p(0) - 1).min(cols - 1),
            b's' => self.saved = (cx, cy),
            b'u' => { self.cx = self.saved.0.min(cols); self.cy = self.saved.1.min(rows - 1); }
            _ => {}
        }
    }

    fn byte(&mut self, b: u8) {
        match core::mem::replace(&mut self.esc, Esc::None) {
            Esc::Start => {
                if b == b'[' { self.esc = Esc::Csi(Vec::new(), false, false); }
                return;
            }
            Esc::Csi(mut params, private, digit) => {
                match b {
                    b'0'..=b'9' => {
                        if !digit { params.push(0); }
                        if let Some(l) = params.last_mut() { *l = l.saturating_mul(10).saturating_add((b - b'0') as u32); }
                        self.esc = Esc::Csi(params, private, true);
                    }
                    b';' => {
                        if !digit { params.push(0); }
                        self.esc = Esc::Csi(params, private, false);
                    }
                    b'?' => self.esc = Esc::Csi(params, true, digit),
                    0x40..=0x7E => if !private { self.csi(&params, b) },
                    _ => self.esc = Esc::Csi(params, private, digit),
                }
                return;
            }
            Esc::None => {}
        }
        if self.utf_left > 0 {
            if b & 0xC0 == 0x80 {
                self.utf = self.utf << 6 | (b & 0x3F) as u32;
                self.utf_left -= 1;
                if self.utf_left == 0 { self.put(char::from_u32(self.utf).unwrap_or('?')); }
                return;
            }
            self.utf_left = 0;
        }
        match b {
            0x1B => self.esc = Esc::Start,
            b'\n' => self.newline(),
            b'\r' => self.cx = 0,
            0x08 => self.cx = self.cx.min(self.cols).saturating_sub(1),
            b'\t' => for _ in 0..8 - self.cx % 8 { self.put(' ') },
            0x0C => {
                for y in 0..self.rows { self.erase(y, 0, self.cols); }
                self.cx = 0;
                self.cy = 0;
            }
            0x20..=0x7E => self.put(b as char),
            0xC0..=0xDF => { self.utf = (b & 0x1F) as u32; self.utf_left = 1; }
            0xE0..=0xEF => { self.utf = (b & 0x0F) as u32; self.utf_left = 2; }
            0xF0..=0xF7 => { self.utf = (b & 0x07) as u32; self.utf_left = 3; }
            _ => {}
        }
    }

    pub fn write(&mut self, data: &[u8]) {
        for &b in data { self.byte(b); }
        self.dirty |= !data.is_empty();
    }

    /// The whole text with colours, for the terminal widget, and the cursor as (line, column).
    pub fn spans(&mut self, p: &Palette) -> (Vec<Vec<Span>>, (usize, usize)) {
        self.dirty = false;
        let color = |i: u8| match i { FG => p.text, BG => p.bg1, i => p.ansi[i as usize] };
        // Lines below the cursor that were never written are left out: the widget shows the end
        // of the text, and a short text belongs at the top. Not if there is a scrollback: its
        // lines would fill the place, e.g. after `clear`.
        let top = self.lines.len() - self.rows;
        let mut end = self.lines.len();
        while top == 0 && end > self.cy + 1 && self.lines[end - 1].is_empty() { end -= 1; }
        let out = self.lines.iter().take(end).map(|l| {
            let mut v: Vec<Span> = Vec::new();
            let mut last = None;
            for c in l {
                if last != Some((c.fg, c.bg)) {
                    last = Some((c.fg, c.bg));
                    let mut s = Span::new("", color(c.fg));
                    if c.bg != BG { s.bg = Some(color(c.bg)); }
                    v.push(s);
                }
                if let Some(s) = v.last_mut() { s.text.push(c.ch); }
            }
            v
        }).collect();
        (out, (top + self.cy, self.cx.min(self.cols.saturating_sub(1))))
    }

    /// The last `n` lines as plain text.
    #[allow(dead_code)]
    pub fn text(&self) -> String {
        let mut s = String::new();
        for l in &self.lines {
            for c in l { s.push(c.ch); }
            while s.ends_with(' ') { s.pop(); }
            s.push('\n');
        }
        s
    }
}

/// Check of the parser, run by the host preview.
#[allow(dead_code)]
pub fn self_check() {
    let mut v = Vt::new(10, 3);
    v.write(b"one\ntwo\x1b[31mred\x1b[0m\r\x1b[Kx\nlong line 12");
    assert_eq!(v.text(), "one\nx\nlong line\n12\n");
    v.write(b"\x1b[2J\x1b[Htop\x1b[3;5Hend\x08\x08\x1b[KZ");
    assert_eq!(v.text(), "one\ntop\n\n    eZ\n");
    v.write("\x0c\u{c6}\u{2014}\tq".as_bytes());
    assert_eq!(v.text(), "one\n\u{c6}\u{2014}      q\n\n\n");
    // Cut to two rows and back: the prompt stays, nothing is lost.
    let mut v = Vt::new(20, 4);
    v.write(b"a\nb\nc\n$ ");
    v.resize(20, 2);
    v.write(b"ls");
    v.resize(30, 5);
    assert_eq!(v.text(), "a\nb\nc\n$ ls\n\n");
    for i in 0..SCROLLBACK * 2 { v.write(&[b'0' + (i % 10) as u8, b'\n']); }
    assert_eq!(v.lines.len(), SCROLLBACK + 5);
}
