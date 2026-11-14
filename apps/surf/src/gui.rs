// SPDX-License-Identifier: AGPL-3.0-only
//! Desktop version of Surf: an `oos-ui` application.
//!
//! Toolbar (back, forward, reload, address), find bar, the page (a `Widget::Page` display list
//! built from the engine's layout), status line. Loading blocks the desktop for the length of
//! the request; the status line shows "Loading" for one frame before it starts.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use oos_ui::app::prelude::*;
use oos_ui::page::{PageBox, PageContent, PageHit, PageRun};
use oos_ui::text::TextEngine;
use oos_ui::theme::{MONO, UI, UI_SEMIBOLD};
use oos_ui::CursorShape;
use surf_engine::browser::load;
use surf_engine::layout::{find_text, Cfg, FieldKind, FontSpec, FragKind, Match, Measure, Page};
use surf_engine::css::Rgb;
use surf_engine::url::{from_address_input, Url};
use surf_engine::{Doc, Nav};

use crate::net::KernelFetcher;
use crate::SEARCH_URL;

const FIELD_HIT: u32 = 0x1000_0000;

fn col(c: Rgb) -> Color { Color::rgb(c.0, c.1, c.2) }

struct PxMeasure<'a> {
    t: &'a mut TextEngine,
    base: u16,
}

impl PxMeasure<'_> {
    fn font(&self, f: FontSpec) -> (usize, u16) {
        let size = (self.base as u32 * f.scale as u32 / 100).max(8) as u16;
        if f.mono { (MONO, (size as u32 * 92 / 100) as u16) } else if f.bold { (UI_SEMIBOLD, size) } else { (UI, size) }
    }
}

impl Measure for PxMeasure<'_> {
    fn width(&mut self, text: &str, f: FontSpec) -> i32 {
        let (font, size) = self.font(f);
        self.t.measure(font, size, text)
    }
    fn line_height(&mut self, f: FontSpec) -> i32 {
        let (_, size) = self.font(f);
        size as i32 * 14 / 10 + 1
    }
    fn field_width(&mut self, chars: usize) -> i32 {
        let w = self.t.measure(UI, self.base, "n");
        (w * chars as i32).min(420)
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Mode {
    New,
    Back,
    Forward,
    Reload,
}

struct Pending {
    url: String,
    mode: Mode,
    delay: u8,
}

pub struct Surf {
    win: WinId,
    back: NodeId,
    fwd: NodeId,
    reload: NodeId,
    addr: NodeId,
    go: NodeId,
    find_row: NodeId,
    find_field: NodeId,
    find_count: NodeId,
    find_close: NodeId,
    wrap: NodeId,
    page_node: NodeId,
    status: NodeId,

    nav: Nav,
    doc: Option<Doc>,
    page: Option<Page>,
    layout_w: i32,
    base_px: u16,
    matches: Vec<Match>,
    cur: usize,
    pending: Option<Pending>,
    active_field: Option<usize>,
}

impl Default for Surf {
    fn default() -> Self { Surf::new() }
}

impl Surf {
    pub fn new() -> Surf {
        Surf {
            win: 0, back: 0, fwd: 0, reload: 0, addr: 0, go: 0, find_row: 0, find_field: 0, find_count: 0, find_close: 0,
            wrap: 0, page_node: 0, status: 0,
            nav: Nav::new(), doc: None, page: None, layout_w: 0, base_px: 15, matches: Vec::new(), cur: 0,
            pending: None, active_field: None,
        }
    }

    fn set_status(&mut self, cx: &mut Ctx, s: &str) {
        let n = self.status;
        if let Some(ui) = cx.ui(self.win) { ui.set_text(n, s); }
    }

    fn update_buttons(&mut self, cx: &mut Ctx) {
        let (b, f) = (self.nav.can_back(), self.nav.can_forward());
        let (bn, fnn) = (self.back, self.fwd);
        if let Some(ui) = cx.ui(self.win) { ui.set_enabled(bn, b); ui.set_enabled(fnn, f); }
    }

    /// Start loading `target` (as typed or from a link).
    fn go_to(&mut self, cx: &mut Ctx, target: &str, mode: Mode) {
        let url = if mode == Mode::New { from_address_input(target, SEARCH_URL) } else { String::from(target) };
        if url.is_empty() { return; }
        let Some(u) = Url::parse(&url) else { self.set_status(cx, "Not a valid address"); return };
        if mode == Mode::New {
            // Same document with a fragment: just scroll.
            if let (Some(doc), Some(frag)) = (&self.doc, &u.fragment) {
                if doc.url.without_fragment() == u.without_fragment() {
                    self.nav.navigate(&url);
                    self.scroll_to_anchor(cx, frag);
                    self.update_buttons(cx);
                    return;
                }
            }
            if !u.is_http() && u.scheme != "about" {
                self.set_status(cx, &format!("Cannot open {}: only http, https and about are supported", u.scheme));
                return;
            }
        }
        if let Some(ui) = self.ui_scroll_save(cx) { self.nav.set_scroll(ui); }
        self.set_status(cx, &format!("Loading {}", url));
        self.pending = Some(Pending { url, mode, delay: 2 });
    }

    fn ui_scroll_save(&mut self, cx: &mut Ctx) -> Option<i32> {
        let p = self.page_node;
        cx.ui(self.win).map(|ui| ui.page_scroll(p))
    }

    fn scroll_to_anchor(&mut self, cx: &mut Ctx, name: &str) {
        let y = self.page.as_ref().and_then(|p| p.anchor_y(name)).unwrap_or(0);
        let p = self.page_node;
        if let Some(ui) = cx.ui(self.win) { ui.set_page_scroll(p, y); }
    }

    fn run_pending(&mut self, cx: &mut Ctx) {
        let Some(p) = self.pending.take() else { return };
        match load(&p.url, &mut KernelFetcher) {
            Ok(doc) => {
                let final_url = doc.url.to_string();
                let scroll = match p.mode {
                    Mode::New => { self.nav.navigate(&final_url); 0 }
                    Mode::Reload => { self.nav.replace_url(&final_url); self.nav.current().map_or(0, |e| e.scroll) }
                    Mode::Back | Mode::Forward => { self.nav.replace_url(&final_url); self.nav.current().map_or(0, |e| e.scroll) }
                };
                self.nav.mark_visited(&final_url);
                let note = doc.note.clone();
                let title = doc.title();
                let frag = doc.url.fragment.clone();
                self.doc = Some(doc);
                self.active_field = None;
                self.relayout(cx);
                let pn = self.page_node;
                if let Some(ui) = cx.ui(self.win) { ui.set_page_scroll(pn, scroll); }
                if let Some(f) = frag { if p.mode == Mode::New { self.scroll_to_anchor(cx, &f); } }
                let shown = if title.is_empty() { final_url.clone() } else { title };
                cx.set_title(self.win, &format!("{} - Surf", shown));
                let an = self.addr;
                if let Some(ui) = cx.ui(self.win) { ui.set_text(an, &final_url); }
                let msg = match note { Some(n) => format!("{} ({})", final_url, n), None => final_url };
                self.set_status(cx, &msg);
            }
            Err(e) => {
                if p.mode == Mode::Back { self.nav.forward(); }
                if p.mode == Mode::Forward { self.nav.back(); }
                self.set_status(cx, &format!("Error: {}", e));
            }
        }
        self.update_buttons(cx);
    }

    fn relayout(&mut self, cx: &mut Ctx) {
        let Some(doc) = &self.doc else { return };
        let pn = self.page_node;
        let width = cx.ui(self.win).map(|ui| ui.node(pn).bounds.w).filter(|&w| w > 50)
            .or_else(|| cx.window_size(self.win).map(|s| s.0)).unwrap_or(900);
        self.layout_w = width;
        let mut cfg = Cfg::pixels();
        cfg.pad_x = 28;
        let theme = *cx.theme();
        cfg.bg = Rgb((theme.color.bg1.0 >> 16) as u8, (theme.color.bg1.0 >> 8) as u8, theme.color.bg1.0 as u8);
        self.base_px = theme.text.body.size;
        let nav = &self.nav;
        let mut m = PxMeasure { t: cx.text(), base: self.base_px };
        let page = doc.layout(&cfg, &mut m, width, &|u| nav.is_visited(u));
        self.page = Some(page);
        self.matches.clear();
        self.cur = 0;
        self.rebuild(cx);
    }

    /// Display list from the current layout, find matches and form state.
    fn rebuild(&mut self, cx: &mut Ctx) {
        let Some(page) = &self.page else { return };
        let theme = *cx.theme();
        let mut m = PxMeasure { t: cx.text(), base: self.base_px };
        let mut c = PageContent::new();
        c.height = page.height;
        let hair = theme.color.hairline_strong;
        for b in &page.boxes {
            use surf_engine::layout::BoxKind::*;
            let r = Rect::new(b.x, b.y, b.w, b.h);
            match b.kind {
                Fill | Bar | Rule => c.boxes.push(PageBox { rect: r, fill: Some(col(b.color)), stroke: None, radius: 0 }),
                Border => c.boxes.push(PageBox { rect: r, fill: None, stroke: Some(col(b.color)), radius: 0 }),
            }
        }
        // Find marks go under the text.
        for (mi, mt) in self.matches.iter().enumerate() {
            let line = &page.lines[mt.line];
            let fr = &line.frags[mt.frag];
            let x0 = fr.x + m.width(&fr.text[..mt.start], fr.spec);
            let w = m.width(&fr.text[mt.start..mt.end], fr.spec);
            let color = if mi == self.cur { Color::rgba(255, 190, 60, 150) } else { Color::rgba(255, 190, 60, 60) };
            c.boxes.push(PageBox { rect: Rect::new(x0, line.y + line.h - fr.lh, w, fr.lh), fill: Some(color), stroke: None, radius: 2 });
        }
        for line in &page.lines {
            for fr in &line.frags {
                let (font, size) = m.font(fr.spec);
                let top = line.y + line.h - fr.lh;
                let r = Rect::new(fr.x, top, fr.w, fr.lh);
                let fg = col(fr.fg);
                match fr.kind {
                    FragKind::Text => {
                        if let Some(bg) = fr.bg { c.boxes.push(PageBox { rect: r, fill: Some(col(bg)), stroke: None, radius: 2 }); }
                        c.runs.push(PageRun { x: fr.x, y: top, text: fr.text.clone(), font, size, color: fg, underline: fr.underline });
                        if let Some(l) = fr.link { c.hits.push(PageHit { rect: r, id: l, cursor: CursorShape::Hand }); }
                    }
                    FragKind::Image => {
                        c.boxes.push(PageBox { rect: r, fill: None, stroke: Some(hair), radius: 3 });
                        c.runs.push(PageRun { x: fr.x + 6, y: top, text: fr.text.clone(), font, size, color: theme.color.text_secondary, underline: false });
                        if let Some(l) = fr.link { c.hits.push(PageHit { rect: r, id: l, cursor: CursorShape::Hand }); }
                    }
                    FragKind::Input(i) | FragKind::Select(i) | FragKind::Button(i) | FragKind::Check(i) => {
                        let i = i as usize;
                        let f = &page.fields[i];
                        let pad = 4;
                        let br = Rect::new(fr.x, line.y + (line.h - fr.lh - pad * 2) / 2 + if matches!(fr.kind, FragKind::Check(_)) { pad } else { 0 }, fr.w, fr.lh + if matches!(fr.kind, FragKind::Check(_)) { 0 } else { pad * 2 });
                        let ty = br.y + (br.h - fr.lh) / 2;
                        let hit = |c: &mut PageContent, cur: CursorShape| c.hits.push(PageHit { rect: br, id: FIELD_HIT + i as u32, cursor: cur });
                        match fr.kind {
                            FragKind::Input(_) => {
                                let active = self.active_field == Some(i);
                                c.boxes.push(PageBox { rect: br, fill: Some(Color::rgba(255, 255, 255, 14)), stroke: Some(if active { theme.color.accent } else { hair }), radius: 4 });
                                let mut shown: String = if f.kind == FieldKind::Password { f.value.chars().map(|_| '\u{2022}').collect() } else { f.value.replace('\n', " ") };
                                if active { shown.push('|'); }
                                c.runs.push(PageRun { x: br.x + 8, y: ty, text: shown, font: UI, size: self.base_px, color: fg, underline: false });
                                hit(&mut c, CursorShape::Text);
                            }
                            FragKind::Select(_) => {
                                c.boxes.push(PageBox { rect: br, fill: Some(Color::rgba(255, 255, 255, 14)), stroke: Some(hair), radius: 4 });
                                let label = f.options.get(f.selected).map(|o| o.1.clone()).unwrap_or_default();
                                c.runs.push(PageRun { x: br.x + 8, y: ty, text: format!("{} v", label), font: UI, size: self.base_px, color: fg, underline: false });
                                hit(&mut c, CursorShape::Hand);
                            }
                            FragKind::Button(_) => {
                                c.boxes.push(PageBox { rect: br, fill: Some(theme.color.control), stroke: Some(hair), radius: 4 });
                                c.runs.push(PageRun { x: br.x + 8, y: ty, text: fr.text.clone(), font: UI, size: self.base_px, color: theme.color.text, underline: false });
                                hit(&mut c, CursorShape::Hand);
                            }
                            _ => {
                                let s = match (f.kind, f.checked) { (FieldKind::Radio, true) => "(o)", (FieldKind::Radio, false) => "( )", (_, true) => "[x]", _ => "[ ]" };
                                c.runs.push(PageRun { x: fr.x, y: top, text: String::from(s), font: MONO, size: self.base_px, color: fg, underline: false });
                                hit(&mut c, CursorShape::Hand);
                            }
                        }
                    }
                }
            }
        }
        let bg = col(page.bg);
        let (pn, wrap) = (self.page_node, self.wrap);
        if let Some(ui) = cx.ui(self.win) {
            ui.set_page(pn, c);
            ui.set_style(wrap, BoxStyle { bg: Some(bg), border: None, radius: 0 });
        }
    }

    fn do_find(&mut self, cx: &mut Ctx) {
        let fnode = self.find_field;
        let needle = cx.ui(self.win).map(|u| String::from(u.text(fnode))).unwrap_or_default();
        self.matches = self.page.as_ref().map(|p| find_text(p, &needle)).unwrap_or_default();
        self.cur = 0;
        self.rebuild(cx);
        self.show_match(cx);
    }

    fn show_match(&mut self, cx: &mut Ctx) {
        let cn = self.find_count;
        let label = if self.matches.is_empty() { String::from("0 of 0") } else { format!("{} of {}", self.cur + 1, self.matches.len()) };
        let y = self.matches.get(self.cur).and_then(|m| self.page.as_ref().map(|p| p.lines[m.line].y));
        let pn = self.page_node;
        if let Some(ui) = cx.ui(self.win) {
            ui.set_text(cn, &label);
            if let Some(y) = y {
                let h = ui.page_view_h(pn);
                ui.set_page_scroll(pn, y - h / 3);
            }
        }
    }

    fn step_match(&mut self, cx: &mut Ctx, delta: isize) {
        if self.matches.is_empty() { return; }
        let n = self.matches.len() as isize;
        self.cur = ((self.cur as isize + delta).rem_euclid(n)) as usize;
        self.rebuild(cx);
        self.show_match(cx);
    }

    fn toggle_find(&mut self, cx: &mut Ctx, on: bool) {
        let (row, f) = (self.find_row, self.find_field);
        if let Some(ui) = cx.ui(self.win) {
            ui.set_visible(row, on);
            if on { ui.set_focus(Some(f)); ui.select_all(f); } else { ui.set_text(f, ""); }
        }
        if !on { self.matches.clear(); self.rebuild(cx); }
    }

    fn submit(&mut self, cx: &mut Ctx, form: usize, clicked: Option<usize>) {
        let r = self.page.as_ref().map(|p| p.submit_url(form, clicked));
        match r {
            Some(Ok(u)) => self.go_to(cx, &u, Mode::New),
            Some(Err(e)) => self.set_status(cx, e),
            None => {}
        }
    }

    fn activate(&mut self, cx: &mut Ctx, id: usize) {
        if (id as u32) < FIELD_HIT {
            let href = self.page.as_ref().and_then(|p| p.links.get(id)).map(|l| l.href.clone());
            if let Some(h) = href { self.go_to(cx, &h, Mode::New); }
            return;
        }
        let i = id - FIELD_HIT as usize;
        let Some(page) = &mut self.page else { return };
        let (kind, form) = match page.fields.get(i) { Some(f) => (f.kind, f.form), None => return };
        match kind {
            FieldKind::Text | FieldKind::Password | FieldKind::Textarea => { self.active_field = Some(i); self.rebuild(cx); }
            FieldKind::Submit => { if let Some(f) = form { self.submit(cx, f, Some(i)); } }
            _ => { if page.toggle_field(i) { self.rebuild(cx); } }
        }
    }

    /// Keys that no widget took. Returns true if handled.
    fn page_key(&mut self, cx: &mut Ctx, ev: &Event) -> bool {
        let Event::KeyDown { key, mods, text } = ev else { return false };
        // Typing into a form field on the page.
        if let Some(i) = self.active_field {
            if !mods.ctrl && !mods.alt {
                let mut changed = false;
                let mut submit = None;
                if let Some(f) = self.page.as_mut().and_then(|p| p.fields.get_mut(i)) {
                    match key {
                        Key::Backspace => { f.value.pop(); changed = true; }
                        Key::Enter => { if f.kind == FieldKind::Textarea { f.value.push('\n'); changed = true; } else { submit = f.form; } }
                        Key::Escape => { self.active_field = None; changed = true; }
                        _ => if let Some(ch) = text { f.value.push(*ch); changed = true; },
                    }
                }
                if let Some(form) = submit { self.submit(cx, form, None); return true; }
                if changed { self.rebuild(cx); return true; }
            }
        }
        let pn = self.page_node;
        let view = cx.ui(self.win).map_or(400, |u| u.page_view_h(pn));
        let cur = cx.ui(self.win).map_or(0, |u| u.page_scroll(pn));
        let mut to = None;
        match key {
            Key::Down => to = Some(cur + 48),
            Key::Up => to = Some(cur - 48),
            Key::PageDown => to = Some(cur + view - 40),
            Key::PageUp => to = Some(cur - view + 40),
            Key::Home => to = Some(0),
            Key::End => to = Some(i32::MAX / 2),
            Key::Char(' ') => to = Some(if mods.shift { cur - view + 40 } else { cur + view - 40 }),
            Key::Left if mods.alt => { self.history(cx, false); return true; }
            Key::Right if mods.alt => { self.history(cx, true); return true; }
            Key::Backspace => { self.history(cx, false); return true; }
            Key::F(5) => { self.reload_page(cx); return true; }
            Key::Escape => { self.toggle_find(cx, false); return true; }
            Key::Char('l') if mods.ctrl => {
                let a = self.addr;
                if let Some(ui) = cx.ui(self.win) { ui.set_focus(Some(a)); ui.select_all(a); }
                return true;
            }
            Key::Char('r') if mods.ctrl => { self.reload_page(cx); return true; }
            Key::Char('f') if mods.ctrl => { self.toggle_find(cx, true); return true; }
            Key::Char('g') if mods.ctrl => { self.step_match(cx, 1); return true; }
            Key::Tab => {
                // Next text field on the page.
                if let Some(p) = &self.page {
                    let n = p.fields.len();
                    let start = self.active_field.map_or(0, |i| i + 1);
                    let next = (start..n).find(|&j| matches!(p.fields[j].kind, FieldKind::Text | FieldKind::Password | FieldKind::Textarea));
                    self.active_field = next;
                    self.rebuild(cx);
                }
                return true;
            }
            _ => {}
        }
        if let Some(y) = to {
            if let Some(ui) = cx.ui(self.win) { ui.set_page_scroll(pn, y); }
            return true;
        }
        false
    }

    fn history(&mut self, cx: &mut Ctx, forward: bool) {
        if let Some(s) = self.ui_scroll_save(cx) { self.nav.set_scroll(s); }
        let e = if forward { self.nav.forward() } else { self.nav.back() };
        if let Some(e) = e.cloned_url() {
            self.set_status(cx, &format!("Loading {}", e));
            self.pending = Some(Pending { url: e, mode: if forward { Mode::Forward } else { Mode::Back }, delay: 2 });
        }
        self.update_buttons(cx);
    }

    fn reload_page(&mut self, cx: &mut Ctx) {
        if let Some(u) = self.nav.current().map(|e| e.url.clone()) {
            if let Some(s) = self.ui_scroll_save(cx) { self.nav.set_scroll(s); }
            self.set_status(cx, &format!("Loading {}", u));
            self.pending = Some(Pending { url: u, mode: Mode::Reload, delay: 2 });
        }
    }
}

trait ClonedUrl { fn cloned_url(self) -> Option<String>; }
impl ClonedUrl for Option<&surf_engine::browser::Entry> {
    fn cloned_url(self) -> Option<String> { self.map(|e| e.url.clone()) }
}

impl Application for Surf {
    fn info(&self) -> AppInfo { AppInfo::new("org.ospab.surf", "Surf", Icon::Network) }

    fn start(&mut self, cx: &mut Ctx, arg: Option<&str>) {
        let t = *cx.theme();
        let mut ui = Ui::new(Axis::Column, t.color.bg1);
        let root = ui.root();
        ui.gap(root, 0);

        let bar = ui.row(root);
        ui.padding(bar, Insets::new(8, 8, 8, 6));
        ui.gap(bar, 6);
        ui.align(bar, Align::Start, Align::Center);
        self.back = ui.icon_button(bar, Icon::ChevronLeft);
        self.fwd = ui.icon_button(bar, Icon::ChevronRight);
        self.reload = ui.button(bar, "Reload", ButtonKind::Ghost);
        self.addr = ui.text_field(bar, "", "Address or search");
        ui.width(self.addr, Length::Fill(1));
        self.go = ui.button(bar, "Go", ButtonKind::Primary);
        ui.set_enabled(self.back, false);
        ui.set_enabled(self.fwd, false);

        self.find_row = ui.row(root);
        ui.padding(self.find_row, Insets::new(8, 0, 8, 6));
        ui.gap(self.find_row, 6);
        ui.align(self.find_row, Align::Start, Align::Center);
        ui.label(self.find_row, "Find", TextRole::Secondary);
        self.find_field = ui.text_field(self.find_row, "", "Text on this page");
        ui.width(self.find_field, Length::Px(260));
        self.find_count = ui.label(self.find_row, "", TextRole::Secondary);
        self.find_close = ui.icon_button(self.find_row, Icon::Close);
        ui.set_visible(self.find_row, false);

        ui.separator(root);
        self.wrap = ui.container(root, Axis::Column, BoxStyle { bg: Some(t.color.bg1), border: None, radius: 0 });
        ui.size(self.wrap, Length::Fill(1), Length::Fill(1));
        self.page_node = ui.page(self.wrap);
        ui.separator(root);
        self.status = ui.label(root, "Enter an address", TextRole::Caption);
        ui.padding(self.status, Insets::new(10, 4, 10, 4));
        ui.set_focus(Some(self.addr));

        self.win = cx.open_window(WindowSpec::new("Surf", 1000, 680).min_size(420, 300), ui);
        if let Some(a) = arg.filter(|a| !a.is_empty()) { self.go_to(cx, a, Mode::New); }
    }

    fn event(&mut self, cx: &mut Ctx, win: WinId, ev: &AppEvent) {
        if win != self.win && win != 0 { return; }
        match ev {
            AppEvent::CloseRequested => cx.close_window(self.win),
            AppEvent::Resized(..) => self.relayout(cx),
            AppEvent::Action(a) => match *a {
                Action::Clicked(n) if n == self.back => self.history(cx, false),
                Action::Clicked(n) if n == self.fwd => self.history(cx, true),
                Action::Clicked(n) if n == self.reload => self.reload_page(cx),
                Action::Clicked(n) if n == self.go => {
                    let an = self.addr;
                    let t = cx.ui(self.win).map(|u| String::from(u.text(an))).unwrap_or_default();
                    self.go_to(cx, &t, Mode::New);
                }
                Action::Clicked(n) if n == self.find_close => self.toggle_find(cx, false),
                Action::Submitted(n) if n == self.addr => {
                    let t = cx.ui(self.win).map(|u| String::from(u.text(n))).unwrap_or_default();
                    self.go_to(cx, &t, Mode::New);
                }
                Action::Submitted(n) if n == self.find_field => self.step_match(cx, 1),
                Action::TextChanged(n) if n == self.find_field => self.do_find(cx),
                Action::Activated(n, id) if n == self.page_node => self.activate(cx, id),
                _ => {}
            },
            AppEvent::Key(e) => { self.page_key(cx, e); }
            _ => {}
        }
    }

    fn tick(&mut self, cx: &mut Ctx) {
        if let Some(p) = &mut self.pending {
            if p.delay > 0 { p.delay -= 1; return; }
            self.run_pending(cx);
            return;
        }
        // The window was resized: lay the page out again for the new width.
        if self.doc.is_some() {
            let pn = self.page_node;
            let w = cx.ui(self.win).map_or(0, |u| u.node(pn).bounds.w);
            if w > 50 && (w - self.layout_w).abs() > 2 { self.relayout(cx); }
        }
    }
}
