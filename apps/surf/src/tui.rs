// SPDX-License-Identifier: AGPL-3.0-only
//! Console version of Surf: a full-screen, keyboard driven text browser.
//!
//! The kernel console has no cursor addressing, so the program takes the framebuffer
//! (`screen::acquire`) and the raw keyboard, and draws a character grid with the monospace font
//! of the GUI toolkit. The page comes from the same engine as the desktop version, laid out in
//! character cells.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use liboos::screen::{self, Framebuffer};
use oos_ui::event::{Key, Modifiers};
use oos_ui::theme::MONO;
use oos_ui::{Canvas, Color, Rect, Surface, TextEngine};
use surf_engine::browser::load;
use surf_engine::css::Rgb;
use surf_engine::layout::{find_text, BoxKind, Cfg, FieldKind, FontSpec, FragKind, Match, Measure, Page};
use surf_engine::url::from_address_input;
use surf_engine::{Doc, Nav};

use crate::net::KernelFetcher;
use crate::SEARCH_URL;

struct Cells;
impl Measure for Cells {
    fn width(&mut self, t: &str, _: FontSpec) -> i32 { t.chars().count() as i32 }
    fn line_height(&mut self, _: FontSpec) -> i32 { 1 }
    fn field_width(&mut self, c: usize) -> i32 { c.min(40) as i32 }
}

// --- keyboard ------------------------------------------------------------------------------

const NORMAL: &[u8; 0x3A] = b"\x00\x001234567890-=\x08\tqwertyuiop[]\n\x00asdfghjkl;'`\x00\\zxcvbnm,./\x00*\x00 ";
const SHIFTED: &[u8; 0x3A] = b"\x00\x00!@#$%^&*()_+\x08\tQWERTYUIOP{}\n\x00ASDFGHJKL:\"~\x00|ZXCVBNM<>?\x00*\x00 ";

#[derive(Default)]
struct Keys {
    shift: bool,
    ctrl: bool,
    alt: bool,
    caps: bool,
}

struct KeyIn {
    key: Key,
    mods: Modifiers,
    ch: Option<char>,
}

impl Keys {
    fn poll(&mut self) -> Option<KeyIn> {
        let ev = screen::key_event()?;
        let up = !ev.pressed;
        let code = ev.code;
        let key = if ev.extended {
            match code {
                0x1C => Key::Enter,
                0x1D => { self.ctrl = !up; return None; }
                0x38 => { self.alt = !up; return None; }
                0x47 => Key::Home, 0x48 => Key::Up, 0x49 => Key::PageUp, 0x4B => Key::Left,
                0x4D => Key::Right, 0x4F => Key::End, 0x50 => Key::Down, 0x51 => Key::PageDown,
                0x53 => Key::Delete,
                0x35 => Key::Char('/'),
                _ => return None,
            }
        } else {
            match code {
                0x01 => Key::Escape, 0x0E => Key::Backspace, 0x0F => Key::Tab, 0x1C => Key::Enter,
                0x1D => { self.ctrl = !up; return None; }
                0x2A | 0x36 => { self.shift = !up; return None; }
                0x38 => { self.alt = !up; return None; }
                0x3A => { if !up { self.caps = !self.caps; } return None; }
                0x3B..=0x44 => Key::F(code - 0x3A),
                0x57 => Key::F(11), 0x58 => Key::F(12),
                0x47 => Key::Home, 0x48 => Key::Up, 0x49 => Key::PageUp, 0x4B => Key::Left,
                0x4D => Key::Right, 0x4F => Key::End, 0x50 => Key::Down, 0x51 => Key::PageDown,
                0x53 => Key::Delete,
                c if (c as usize) < NORMAL.len() && NORMAL[c as usize] >= 0x20 => {
                    let mut ch = if self.shift { SHIFTED[c as usize] } else { NORMAL[c as usize] } as char;
                    if self.caps && ch.is_ascii_alphabetic() {
                        ch = if self.shift { ch.to_ascii_lowercase() } else { ch.to_ascii_uppercase() };
                    }
                    Key::Char(ch)
                }
                _ => return None,
            }
        };
        if up { return None; }
        let mods = Modifiers { shift: self.shift, ctrl: self.ctrl, alt: self.alt, meta: false };
        let ch = match key { Key::Char(c) if !self.ctrl && !self.alt => Some(c), _ => None };
        Some(KeyIn { key, mods, ch })
    }
}

// --- the browser ---------------------------------------------------------------------------

#[derive(PartialEq, Eq, Clone, Copy)]
enum Mode {
    Normal,
    Address,
    Find,
    Field(usize),
}

struct App {
    fb: Framebuffer,
    surf: Surface,
    text: TextEngine,
    cell_w: i32,
    cell_h: i32,
    size: u16,
    cols: i32,
    rows: i32,

    nav: Nav,
    doc: Option<Doc>,
    page: Option<Page>,
    scroll: i32,
    /// (line, frag) of things that can be selected, in reading order.
    focusables: Vec<(usize, usize)>,
    focus: Option<usize>,
    matches: Vec<Match>,
    cur_match: usize,
    mode: Mode,
    input: String,
    status: String,
    loading: bool,
    quit: bool,
}

fn col(c: Rgb) -> Color { Color::rgb(c.0, c.1, c.2) }

const BG: Rgb = Rgb(12, 13, 16);
const BAR: Rgb = Rgb(30, 33, 40);
const ACCENT: Rgb = Rgb(60, 110, 190);

impl App {
    fn new(fb: Framebuffer) -> App {
        let mut text = oos_ui::fonts::default_text_engine();
        let size = if fb.width >= 2000 { 28 } else { 16 };
        let cell_w = text.mono_advance(MONO, size).max(1);
        let cell_h = text.metrics(MONO, size).height + 2;
        let (w, h) = (fb.width as i32, fb.height as i32);
        App {
            surf: Surface::new(w, h), text, cell_w, cell_h, size,
            cols: w / cell_w, rows: h / cell_h, fb,
            nav: Nav::new(), doc: None, page: None, scroll: 0, focusables: Vec::new(), focus: None,
            matches: Vec::new(), cur_match: 0, mode: Mode::Normal, input: String::new(),
            status: String::from("g: address  /: find  q: quit"), loading: false, quit: false,
        }
    }

    fn body_rows(&self) -> i32 { (self.rows - 2).max(1) }

    fn cfg(&self) -> Cfg {
        let mut c = Cfg::cells();
        c.bg = BG;
        c.pad_x = 1;
        c
    }

    fn relayout(&mut self) {
        let Some(doc) = &self.doc else { return };
        let cfg = self.cfg();
        let nav = &self.nav;
        let page = doc.layout(&cfg, &mut Cells, self.cols, &|u| nav.is_visited(u));
        self.focusables.clear();
        for (li, l) in page.lines.iter().enumerate() {
            for (fi, f) in l.frags.iter().enumerate() {
                let ok = f.link.is_some() || matches!(f.kind, FragKind::Input(_) | FragKind::Button(_) | FragKind::Check(_) | FragKind::Select(_));
                if ok { self.focusables.push((li, fi)); }
            }
        }
        self.page = Some(page);
        self.focus = None;
        self.matches.clear();
        self.clamp_scroll();
    }

    fn max_scroll(&self) -> i32 {
        self.page.as_ref().map_or(0, |p| (p.height - self.body_rows()).max(0))
    }

    fn clamp_scroll(&mut self) { self.scroll = self.scroll.clamp(0, self.max_scroll()); }

    fn navigate(&mut self, url: &str, add: bool) {
        let url = if add { from_address_input(url, SEARCH_URL) } else { String::from(url) };
        if url.is_empty() { return; }
        self.status = format!("Loading {}", url);
        self.loading = true;
        self.draw();
        let was = self.nav.current().map(|e| e.scroll);
        let _ = was;
        match load(&url, &mut KernelFetcher) {
            Ok(doc) => {
                let fin = doc.url.to_string();
                if add { self.nav.navigate(&fin); } else { self.nav.replace_url(&fin); }
                self.nav.mark_visited(&fin);
                let note = doc.note.clone();
                let frag = doc.url.fragment.clone();
                self.doc = Some(doc);
                self.relayout();
                self.scroll = if add { 0 } else { self.nav.current().map_or(0, |e| e.scroll) };
                if let (Some(f), true) = (frag, add) {
                    if let Some(y) = self.page.as_ref().and_then(|p| p.anchor_y(&f)) { self.scroll = y; }
                }
                self.clamp_scroll();
                self.status = match note { Some(n) => format!("{} ({})", fin, n), None => fin };
            }
            Err(e) => {
                self.status = format!("Error: {}", e);
            }
        }
        self.loading = false;
    }

    fn go_history(&mut self, forward: bool) {
        self.nav.set_scroll(self.scroll);
        let e = if forward { self.nav.forward().map(|e| e.url.clone()) } else { self.nav.back().map(|e| e.url.clone()) };
        match e {
            Some(u) => {
                self.navigate(&u, false);
            }
            None => self.status = String::from(if forward { "No forward history" } else { "No back history" }),
        }
    }

    fn follow(&mut self, idx: usize) {
        let Some(&(li, fi)) = self.focusables.get(idx) else { return };
        let Some(page) = &mut self.page else { return };
        let fr = page.lines[li].frags[fi].clone();
        match fr.kind {
            FragKind::Text | FragKind::Image | FragKind::Pic(_) => {
                if let Some(l) = fr.link {
                    let href = page.links[l as usize].href.clone();
                    self.nav.set_scroll(self.scroll);
                    // A link to a place in this page only scrolls.
                    if let (Some(doc), Some((base, frag))) = (&self.doc, href.split_once('#')) {
                        if doc.url.without_fragment() == base {
                            if let Some(y) = page.anchor_y(frag) { self.scroll = y; self.clamp_scroll(); self.nav.navigate(&href); return; }
                        }
                    }
                    self.navigate(&href, true);
                }
            }
            FragKind::Input(i) => {
                let i = i as usize;
                if matches!(page.fields[i].kind, FieldKind::Text | FieldKind::Password | FieldKind::Textarea) {
                    self.mode = Mode::Field(i);
                    self.status = String::from("Editing: Enter submits, Esc leaves");
                }
            }
            FragKind::Button(i) => {
                let i = i as usize;
                if let Some(f) = page.fields[i].form { self.submit(f, Some(i)); } else { self.status = String::from("Button is not in a form"); }
            }
            FragKind::Check(i) | FragKind::Select(i) => { page.toggle_field(i as usize); }
        }
    }

    fn submit(&mut self, form: usize, clicked: Option<usize>) {
        let r = self.page.as_ref().map(|p| p.submit_url(form, clicked));
        match r {
            Some(Ok(u)) => { self.nav.set_scroll(self.scroll); self.navigate(&u, true); }
            Some(Err(e)) => self.status = String::from(e),
            None => {}
        }
    }

    fn move_focus(&mut self, delta: isize) {
        if self.focusables.is_empty() { return; }
        let n = self.focusables.len() as isize;
        // Start from the first item on screen when nothing is selected.
        let next = match self.focus {
            Some(i) => (i as isize + delta).rem_euclid(n) as usize,
            None => {
                let top = self.scroll;
                let page = self.page.as_ref().unwrap();
                let first = self.focusables.iter().position(|&(li, _)| page.lines[li].y >= top).unwrap_or(0);
                if delta > 0 { first } else { (first as isize - 1).rem_euclid(n) as usize }
            }
        };
        self.focus = Some(next);
        let y = self.page.as_ref().unwrap().lines[self.focusables[next].0].y;
        if y < self.scroll { self.scroll = y; }
        if y >= self.scroll + self.body_rows() { self.scroll = y - self.body_rows() + 1; }
        self.clamp_scroll();
        let (li, fi) = self.focusables[next];
        let p = self.page.as_ref().unwrap();
        self.status = match p.lines[li].frags[fi].link {
            Some(l) => p.links[l as usize].href.clone(),
            None => String::from("form control: Enter"),
        };
    }

    fn find(&mut self, needle: &str) {
        let m = self.page.as_ref().map(|p| find_text(p, needle)).unwrap_or_default();
        self.matches = m;
        self.cur_match = 0;
        self.show_match();
    }

    fn show_match(&mut self) {
        if self.matches.is_empty() { self.status = String::from("Not found"); return; }
        let m = self.matches[self.cur_match];
        let y = self.page.as_ref().unwrap().lines[m.line].y;
        self.scroll = (y - self.body_rows() / 3).max(0);
        self.clamp_scroll();
        self.status = format!("Match {} of {}", self.cur_match + 1, self.matches.len());
    }

    fn key(&mut self, k: KeyIn) {
        match self.mode {
            Mode::Address | Mode::Find => {
                match k.key {
                    Key::Escape => { self.mode = Mode::Normal; self.input.clear(); self.status = String::new(); }
                    Key::Enter => {
                        let s = core::mem::take(&mut self.input);
                        let m = self.mode;
                        self.mode = Mode::Normal;
                        if m == Mode::Address { self.nav.set_scroll(self.scroll); self.navigate(&s, true); } else { self.find(&s); }
                    }
                    Key::Backspace => { self.input.pop(); }
                    _ => if let Some(c) = k.ch { self.input.push(c); },
                }
            }
            Mode::Field(i) => {
                let mut submit = None;
                if let Some(f) = self.page.as_mut().and_then(|p| p.fields.get_mut(i)) {
                    match k.key {
                        Key::Escape => { self.mode = Mode::Normal; self.status = String::new(); }
                        Key::Backspace => { f.value.pop(); }
                        Key::Enter => { if f.kind == FieldKind::Textarea { f.value.push('\n'); } else { submit = Some(f.form); } }
                        Key::Tab => { self.mode = Mode::Normal; }
                        _ => if let Some(c) = k.ch { f.value.push(c); },
                    }
                }
                if let Some(Some(form)) = submit { self.mode = Mode::Normal; self.submit(form, None); }
                else if let Some(None) = submit { self.status = String::from("Field is not in a form"); self.mode = Mode::Normal; }
            }
            Mode::Normal => self.normal_key(k),
        }
    }

    fn normal_key(&mut self, k: KeyIn) {
        let h = self.body_rows();
        match k.key {
            Key::Char('q') => self.quit = true,
            Key::Char('g') => { self.mode = Mode::Address; self.input = self.nav.current().map(|e| e.url.clone()).unwrap_or_default(); }
            Key::Char('l') if k.mods.ctrl => { self.mode = Mode::Address; self.input = self.nav.current().map(|e| e.url.clone()).unwrap_or_default(); }
            Key::Char('/') => { self.mode = Mode::Find; self.input.clear(); }
            Key::Char('n') => if !self.matches.is_empty() { self.cur_match = (self.cur_match + 1) % self.matches.len(); self.show_match(); },
            Key::Char('N') => if !self.matches.is_empty() { self.cur_match = (self.cur_match + self.matches.len() - 1) % self.matches.len(); self.show_match(); },
            Key::Char('b') | Key::Backspace | Key::Left => self.go_history(false),
            Key::Char('f') => self.go_history(true),
            Key::Char('r') | Key::F(5) => {
                if let Some(u) = self.nav.current().map(|e| e.url.clone()) { self.nav.set_scroll(self.scroll); self.navigate(&u, false); }
            }
            Key::Tab => self.move_focus(if k.mods.shift { -1 } else { 1 }),
            Key::Enter | Key::Right => if let Some(i) = self.focus { self.follow(i); },
            Key::Down | Key::Char('j') => self.scroll += 1,
            Key::Up | Key::Char('k') => self.scroll -= 1,
            Key::PageDown | Key::Char(' ') => self.scroll += h - 1,
            Key::PageUp => self.scroll -= h - 1,
            Key::Home => self.scroll = 0,
            Key::End => self.scroll = i32::MAX / 2,
            Key::Escape => { self.focus = None; self.matches.clear(); self.status = String::new(); }
            _ => {}
        }
        self.clamp_scroll();
    }

    // --- drawing ---------------------------------------------------------------------------

    fn cells(&mut self, c: &mut Canvas, x: i32, y: i32, color: Color, s: &str, bold: bool) {
        let (cw, ch) = (self.cell_w, self.cell_h);
        let (px, py) = (x * cw, y * ch + 1);
        let sz = self.size;
        self.text.draw_mono(c, px, py, MONO, sz, color, s);
        if bold { self.text.draw_mono(c, px + 1, py, MONO, sz, color, s); }
    }

    fn fill(&self, c: &mut Canvas, x: i32, y: i32, w: i32, h: i32, color: Color) {
        c.fill_rect(Rect::new(x * self.cell_w, y * self.cell_h, w * self.cell_w, h * self.cell_h), color);
    }

    fn draw(&mut self) {
        let (cw, ch) = (self.cell_w, self.cell_h);
        let mut surf = core::mem::replace(&mut self.surf, Surface::new(1, 1));
        {
            let mut c = Canvas::new(surf.view_mut());
            let all = Rect::new(0, 0, self.fb.width as i32, self.fb.height as i32);
            let page_bg = self.page.as_ref().map_or(BG, |p| p.bg);
            c.fill_rect(all, col(page_bg));
            let body = self.body_rows();
            if let Some(page) = self.page.take() {
                let top = self.scroll;
                for b in &page.boxes {
                    if b.y + b.h < top || b.y > top + body { continue; }
                    let (x, y) = (b.x * cw, (b.y - top + 1) * ch);
                    match b.kind {
                        BoxKind::Fill => c.fill_rect(Rect::new(x, y, b.w * cw, b.h * ch), col(b.color)),
                        BoxKind::Bar => c.fill_rect(Rect::new(x + cw / 2 - 1, y, 2, b.h * ch), col(b.color)),
                        BoxKind::Rule => c.fill_rect(Rect::new(x, y + ch / 2, b.w * cw, 1), col(b.color)),
                        BoxKind::Border => c.stroke_rect(Rect::new(x, y, b.w * cw, b.h * ch), 1, col(b.color)),
                    }
                }
                let focused = self.focus.and_then(|i| self.focusables.get(i).copied());
                for (li, line) in page.lines.iter().enumerate() {
                    if line.y + line.h <= top || line.y >= top + body { continue; }
                    let row = line.y - top + 1;
                    for (fi, f) in line.frags.iter().enumerate() {
                        let is_focus = focused == Some((li, fi));
                        if is_focus { self.fill(&mut c, f.x, row, f.w.max(1), 1, col(ACCENT)); }
                        let fg = if is_focus { Color::WHITE } else { col(f.fg) };
                        let bold = f.spec.bold && f.spec.scale > 100;
                        match f.kind {
                            FragKind::Text | FragKind::Image | FragKind::Pic(_) => {
                                if let Some(bg) = f.bg { if !is_focus { self.fill(&mut c, f.x, row, f.w, 1, col(bg)); } }
                                self.cells(&mut c, f.x, row, fg, &f.text, bold);
                                if f.underline && !is_focus {
                                    c.fill_rect(Rect::new(f.x * cw, row * ch + ch - 2, f.w * cw, 1), fg);
                                }
                            }
                            FragKind::Input(i) => {
                                let fld = &page.fields[i as usize];
                                self.fill(&mut c, f.x, row, f.w, 1, if is_focus { col(ACCENT) } else { col(BAR) });
                                let mut v: String = if fld.kind == FieldKind::Password { fld.value.chars().map(|_| '*').collect() } else { fld.value.replace('\n', " ") };
                                if self.mode == Mode::Field(i as usize) { v.push('_'); }
                                let keep = (f.w as usize).saturating_sub(1);
                                let n = v.chars().count();
                                let shown: String = if n > keep { v.chars().skip(n - keep).collect() } else { v };
                                self.cells(&mut c, f.x, row, Color::WHITE, &shown, false);
                            }
                            FragKind::Button(_) => {
                                self.fill(&mut c, f.x, row, f.w, 1, if is_focus { col(ACCENT) } else { col(BAR) });
                                self.cells(&mut c, f.x, row, Color::WHITE, &f.text, false);
                            }
                            FragKind::Check(i) => {
                                let fld = &page.fields[i as usize];
                                let s = match (fld.kind, fld.checked) { (FieldKind::Radio, true) => "(o)", (FieldKind::Radio, false) => "( )", (_, true) => "[x]", _ => "[ ]" };
                                self.cells(&mut c, f.x, row, fg, s, false);
                            }
                            FragKind::Select(i) => {
                                let fld = &page.fields[i as usize];
                                let label = fld.options.get(fld.selected).map(|o| o.1.clone()).unwrap_or_default();
                                self.fill(&mut c, f.x, row, f.w, 1, if is_focus { col(ACCENT) } else { col(BAR) });
                                self.cells(&mut c, f.x, row, Color::WHITE, &format!("{} v", label), false);
                            }
                        }
                    }
                }
                // Find marks.
                for (mi, m) in self.matches.iter().enumerate() {
                    let line = &page.lines[m.line];
                    if line.y < top || line.y >= top + body { continue; }
                    let f = &line.frags[m.frag];
                    let x = f.x + f.text[..m.start].chars().count() as i32;
                    let w = f.text[m.start..m.end].chars().count() as i32;
                    let a = if mi == self.cur_match { 150 } else { 70 };
                    c.fill_rect(Rect::new(x * cw, (line.y - top + 1) * ch, w * cw, ch), Color::rgba(255, 190, 60, a));
                }
                self.page = Some(page);
            }
            // Top bar: title or address input.
            self.fill(&mut c, 0, 0, self.cols, 1, col(BAR));
            let title = self.doc.as_ref().map(|d| d.title()).unwrap_or_default();
            let top_text = if self.mode == Mode::Address {
                format!("Go to: {}_", self.input)
            } else if title.is_empty() {
                String::from("Surf")
            } else {
                format!("Surf - {}", title)
            };
            let cols = self.cols as usize;
            let top_text: String = top_text.chars().take(cols).collect();
            self.cells(&mut c, 0, 0, Color::WHITE, &top_text, false);
            // Status line.
            let last = self.rows - 1;
            self.fill(&mut c, 0, last, self.cols, 1, col(BAR));
            let st = match self.mode {
                Mode::Find => format!("Find: {}_", self.input),
                _ => {
                    let pos = match self.max_scroll() { 0 => String::from("all"), m => format!("{}%", self.scroll * 100 / m) };
                    let mut s = format!("{}  [{}]", self.status, pos);
                    if self.loading { s = format!("{}", self.status); }
                    s
                }
            };
            let st: String = st.chars().take(cols).collect();
            self.cells(&mut c, 0, last, Color::rgb(190, 195, 205), &st, false);
        }
        self.surf = surf;
        self.present();
    }

    fn present(&self) {
        let px = unsafe { self.fb.pixels() };
        let stride = self.fb.stride();
        let (w, h) = (self.fb.width as usize, self.fb.height as usize);
        let direct = self.fb.red_shift == 16 && self.fb.green_shift == 8 && self.fb.blue_shift == 0;
        let (rs, gs, bs) = (self.fb.red_shift as u32, self.fb.green_shift as u32, self.fb.blue_shift as u32);
        let sw = self.surf.width as usize;
        for y in 0..h.min(self.surf.height as usize) {
            let src = &self.surf.data[y * sw..y * sw + w.min(sw)];
            let dst = &mut px[y * stride..y * stride + src.len()];
            if direct {
                dst.copy_from_slice(src);
            } else {
                for (d, &p) in dst.iter_mut().zip(src) {
                    *d = ((p >> 16) & 0xFF) << rs | ((p >> 8) & 0xFF) << gs | (p & 0xFF) << bs;
                }
            }
        }
        screen::flush();
    }
}

/// Print the rendered page as text (for scripts and tests).
fn dump(url: &str) -> i32 {
    let mut fetcher = KernelFetcher;
    match load(url, &mut fetcher) {
        Ok(doc) => {
            let nav = Nav::new();
            let page = doc.layout(&Cfg::cells(), &mut Cells, 80, &|u| nav.is_visited(u));
            liboos::println!("title: {}", page.title);
            liboos::println!("url: {}", doc.url.to_string());
            for l in &page.lines {
                let mut s = String::new();
                let mut x = 0;
                for f in &l.frags {
                    while x < f.x { s.push(' '); x += 1; }
                    match f.kind {
                        FragKind::Input(i) => s.push_str(&format!("[{}]", page.fields[i as usize].value)),
                        _ => s.push_str(&f.text),
                    }
                    x += f.w;
                }
                liboos::println!("{}", s);
            }
            liboos::println!("links: {}", page.links.len());
            0
        }
        Err(e) => {
            liboos::println!("surf: {}", e);
            1
        }
    }
}

pub fn run(args: liboos::Args) -> i32 {
    let mut url: Option<String> = None;
    let mut dump_only = false;
    for a in args.iter().skip(1) {
        match a {
            "-d" | "--dump" => dump_only = true,
            "-h" | "--help" => {
                liboos::println!("Usage: surf [-d] [address]");
                liboos::println!("  -d  print the page as text and exit");
                liboos::println!("Keys: g address, arrows/PgUp/PgDn scroll, Tab links, Enter follow, b back, f forward,");
                liboos::println!("      r reload, / find (n/N next/previous), q quit");
                return 0;
            }
            s if url.is_none() && !s.starts_with('-') => url = Some(String::from(s)),
            _ => {}
        }
    }
    if dump_only {
        return match url { Some(u) => dump(&u), None => { liboos::println!("surf: -d needs an address"); 1 } };
    }
    let fb = match screen::acquire() {
        Ok(f) => f,
        Err(e) => { liboos::println!("surf: cannot take the screen (error {})", e); return 1; }
    };
    if screen::kbd_raw(true) < 0 {
        screen::release();
        liboos::println!("surf: cannot switch the keyboard to raw mode");
        return 1;
    }
    let mut app = App::new(fb);
    if let Some(u) = url { app.navigate(&u, true); }
    app.draw();
    let mut keys = Keys::default();
    while !app.quit {
        let mut dirty = false;
        while let Some(k) = keys.poll() {
            app.key(k);
            dirty = true;
            if app.quit { break; }
        }
        if dirty { app.draw(); } else { screen::sleep_ms(15); }
    }
    screen::kbd_raw(false);
    screen::release();
    0
}
