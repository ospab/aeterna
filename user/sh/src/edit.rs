// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! The interactive line editor: cursor keys, history, Tab completion, Ctrl+A/E/U/K/W/L.
//! The terminal is in raw mode while a line is edited (`liboos::tty`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use liboos::tty;

use crate::{abspath, sh, var_get, wr};

enum Key {
    Char(char),
    Up,
    Down,
    Left,
    Right,
    Home,
    End,
    Delete,
    Eof,
}

struct Input {
    buf: Vec<u8>,
    pos: usize,
}

impl Input {
    fn byte(&mut self) -> Option<u8> {
        if self.pos >= self.buf.len() {
            self.buf.resize(64, 0);
            let n = liboos::read(0, &mut self.buf);
            if n <= 0 {
                self.buf.clear();
                self.pos = 0;
                return None;
            }
            self.buf.truncate(n as usize);
            self.pos = 0;
        }
        let b = self.buf[self.pos];
        self.pos += 1;
        Some(b)
    }

    fn key(&mut self) -> Key {
        let b = match self.byte() {
            Some(b) => b,
            None => return Key::Eof,
        };
        if b == 0x1B {
            // Escape sequences arrive whole in one read.
            if self.pos < self.buf.len() && self.buf[self.pos] == b'[' {
                self.pos += 1;
                let mut num = 0u32;
                while let Some(c) = self.byte() {
                    match c {
                        b'0'..=b'9' => num = num * 10 + (c - b'0') as u32,
                        b'A' => return Key::Up,
                        b'B' => return Key::Down,
                        b'C' => return Key::Right,
                        b'D' => return Key::Left,
                        b'H' => return Key::Home,
                        b'F' => return Key::End,
                        b'~' => {
                            return match num {
                                1 | 7 => Key::Home,
                                4 | 8 => Key::End,
                                3 => Key::Delete,
                                _ => Key::Char('\0'),
                            }
                        }
                        _ => return Key::Char('\0'),
                    }
                }
            }
            return Key::Char('\0');
        }
        if b < 0x80 {
            return Key::Char(b as char);
        }
        // UTF-8
        let need = if b >= 0xF0 { 3 } else if b >= 0xE0 { 2 } else { 1 };
        let mut v = (b as u32) & (0x3F >> need);
        for _ in 0..need {
            match self.byte() {
                Some(c) => v = (v << 6) | (c & 0x3F) as u32,
                None => break,
            }
        }
        Key::Char(char::from_u32(v).unwrap_or('?'))
    }
}

struct Editor {
    prompt: String,
    plen: usize,
    cols: usize,
    line: Vec<char>,
    pos: usize,
    cur_row: usize,
}

impl Editor {
    fn redraw(&mut self) {
        let mut s = String::new();
        if self.cur_row > 0 {
            s.push_str(&format!("\x1b[{}A", self.cur_row));
        }
        s.push('\r');
        s.push_str("\x1b[J");
        s.push_str(&self.prompt);
        let text: String = self.line.iter().collect();
        s.push_str(&text);
        let total = self.plen + self.line.len();
        if total > 0 && total % self.cols == 0 {
            s.push_str("\r\n");
        }
        let end_row = total / self.cols;
        let target = self.plen + self.pos;
        let (pr, pc) = (target / self.cols, target % self.cols);
        if end_row > pr {
            s.push_str(&format!("\x1b[{}A", end_row - pr));
        }
        s.push_str(&format!("\x1b[{}G", pc + 1));
        self.cur_row = pr;
        wr(1, &s);
    }

    fn insert(&mut self, c: char) {
        self.line.insert(self.pos, c);
        self.pos += 1;
    }
}

/// Read one line. None at end of input (Ctrl+D on an empty line, or the terminal went away).
pub fn read_line(prompt: &str, plen: usize) -> Option<String> {
    let old_mode = tty::mode(0);
    tty::set_mode(0, tty::MODE_RAW);
    let (cols, _) = tty::size(0);
    let mut ed = Editor { prompt: String::from(prompt), plen, cols: (cols as usize).max(20), line: Vec::new(), pos: 0, cur_row: 0 };
    let mut inp = Input { buf: Vec::new(), pos: 0 };
    let mut hist_idx = sh().history.len();
    let mut saved_line: Vec<char> = Vec::new();
    let mut last_tab = false;
    ed.redraw();
    let result = loop {
        let key = inp.key();
        let was_tab = last_tab;
        last_tab = false;
        match key {
            Key::Eof => break None,
            Key::Char('\n') | Key::Char('\r') => {
                ed.pos = ed.line.len();
                ed.redraw();
                wr(1, "\n");
                break Some(ed.line.iter().collect());
            }
            Key::Char('\x04') => {
                if ed.line.is_empty() {
                    wr(1, "\n");
                    break None;
                }
                if ed.pos < ed.line.len() {
                    ed.line.remove(ed.pos);
                }
            }
            Key::Char('\x03') => {
                wr(1, "^C\n");
                break Some(String::new());
            }
            Key::Char('\x7f') | Key::Char('\x08') => {
                if ed.pos > 0 {
                    ed.pos -= 1;
                    ed.line.remove(ed.pos);
                }
            }
            Key::Delete => {
                if ed.pos < ed.line.len() {
                    ed.line.remove(ed.pos);
                }
            }
            Key::Left | Key::Char('\x02') => ed.pos = ed.pos.saturating_sub(1),
            Key::Right | Key::Char('\x06') => {
                if ed.pos < ed.line.len() {
                    ed.pos += 1;
                }
            }
            Key::Home | Key::Char('\x01') => ed.pos = 0,
            Key::End | Key::Char('\x05') => ed.pos = ed.line.len(),
            Key::Char('\x15') => {
                ed.line.drain(..ed.pos);
                ed.pos = 0;
            }
            Key::Char('\x0b') => ed.line.truncate(ed.pos),
            Key::Char('\x17') => {
                let mut p = ed.pos;
                while p > 0 && ed.line[p - 1] == ' ' {
                    p -= 1;
                }
                while p > 0 && ed.line[p - 1] != ' ' {
                    p -= 1;
                }
                ed.line.drain(p..ed.pos);
                ed.pos = p;
            }
            Key::Char('\x0c') => {
                wr(1, "\x1b[2J\x1b[H");
                ed.cur_row = 0;
            }
            Key::Up => {
                if hist_idx > 0 {
                    if hist_idx == sh().history.len() {
                        saved_line = ed.line.clone();
                    }
                    hist_idx -= 1;
                    ed.line = sh().history[hist_idx].chars().collect();
                    ed.pos = ed.line.len();
                }
            }
            Key::Down => {
                if hist_idx < sh().history.len() {
                    hist_idx += 1;
                    ed.line = if hist_idx == sh().history.len() { saved_line.clone() } else { sh().history[hist_idx].chars().collect() };
                    ed.pos = ed.line.len();
                }
            }
            Key::Char('\t') => {
                last_tab = true;
                complete(&mut ed, was_tab);
            }
            Key::Char(c) if c >= ' ' => ed.insert(c),
            Key::Char(_) => {}
        }
        ed.redraw();
    };
    tty::set_mode(0, if old_mode >= 0 { old_mode as u32 } else { 0 });
    result
}

// ─── Tab completion ─────────────────────────────────────────────────────────

fn complete(ed: &mut Editor, show_list: bool) {
    let before: String = ed.line[..ed.pos].iter().collect();
    let start = before.rfind(|c: char| c == ' ' || c == ';' || c == '|' || c == '&' || c == '(').map_or(0, |i| i + 1);
    let word = &before[start..];
    let is_cmd = before[..start].trim_end_matches(|c: char| c == ' ').is_empty()
        || before[..start].trim_end().ends_with(|c: char| c == ';' || c == '|' || c == '&' || c == '(');
    let mut cands: Vec<String> = Vec::new();
    let (dirpart, prefix) = match word.rfind('/') {
        Some(i) => (&word[..i + 1], &word[i + 1..]),
        None => ("", word),
    };
    if is_cmd && dirpart.is_empty() {
        for b in BUILTINS {
            if b.starts_with(prefix) {
                cands.push(String::from(*b));
            }
        }
        let path = var_get("PATH").unwrap_or_else(|| String::from("/bin"));
        for d in path.split(':').filter(|d| !d.is_empty()) {
            if let Some(es) = liboos::fs::read_dir(d) {
                for e in es {
                    if !e.is_dir && e.name.starts_with(prefix) && !cands.contains(&e.name) {
                        cands.push(e.name);
                    }
                }
            }
        }
    } else {
        let dir = if dirpart.is_empty() {
            var_get("PWD").unwrap_or_else(|| String::from("/"))
        } else {
            abspath(if dirpart.starts_with('~') { dirpart } else { dirpart })
        };
        if let Some(es) = liboos::fs::read_dir(&dir) {
            for e in es {
                if e.name.starts_with(prefix) && (!e.name.starts_with('.') || prefix.starts_with('.')) {
                    cands.push(if e.is_dir { format!("{}/", e.name) } else { e.name });
                }
            }
        }
    }
    cands.sort();
    cands.dedup();
    if cands.is_empty() {
        return;
    }
    let common = {
        let mut c = cands[0].clone();
        for x in &cands[1..] {
            let n = c.chars().zip(x.chars()).take_while(|(a, b)| a == b).count();
            c = c.chars().take(n).collect();
        }
        c
    };
    let single = cands.len() == 1;
    if single || common.chars().count() > prefix.chars().count() {
        let mut ins: String = String::from(dirpart);
        ins.push_str(&common);
        if single && !common.ends_with('/') {
            ins.push(' ');
        }
        let tail: Vec<char> = ed.line[ed.pos..].to_vec();
        ed.line.truncate(start_chars(&before, start));
        ed.line.extend(ins.chars());
        ed.pos = ed.line.len();
        ed.line.extend(tail);
        return;
    }
    if show_list {
        // Move below the line, print the candidates in columns, draw the prompt again.
        let mut s = String::from("\r\n");
        let w = cands.iter().map(|c| c.chars().count()).max().unwrap_or(1) + 2;
        let per = (ed.cols / w).max(1);
        for (i, c) in cands.iter().enumerate() {
            s.push_str(c);
            if (i + 1) % per == 0 || i + 1 == cands.len() {
                s.push_str("\r\n");
            } else {
                for _ in c.chars().count()..w {
                    s.push(' ');
                }
            }
        }
        wr(1, &s);
        ed.cur_row = 0;
    }
}

fn start_chars(before: &str, start_byte: usize) -> usize {
    before[..start_byte].chars().count()
}

const BUILTINS: &[&str] = &[
    "cd", "pwd", "echo", "export", "unset", "set", "shift", "exit", "return", "break", "continue", "local", "let",
    "source", "eval", "alias", "unalias", "type", "which", "command", "exec", "history", "jobs", "wait", "kill",
    "read", "test", "help", "clear", "passwd", "useradd", "userdel", "su", "lock", "logout",
];
