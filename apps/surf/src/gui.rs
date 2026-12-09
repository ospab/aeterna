// SPDX-License-Identifier: AGPL-3.0-only
//! Desktop version of Surf: an `oos-ui` application.
//!
//! The layout follows the Python Surf: tab strip with "new tab" and "close tab", a toolbar (back,
//! forward, reload, home, address, bookmark, menu), find bar, the page and a status line. Data
//! (settings, history, bookmarks, session) lives in `~/.config/surf/`. Internal pages (`surf://...`)
//! are HTML built by the engine's profile. Loading blocks the desktop for the length of the
//! request; the status line shows "Loading" for one frame before it starts. Images load one per
//! tick after the page is shown.

use alloc::format;
use alloc::rc::Rc;
use alloc::string::String;
use alloc::vec::Vec;

use oos_ui::app::prelude::*;
use oos_ui::menu::MenuItem;
use oos_ui::page::{PageBox, PageContent, PageHit, PageImage, PageRun};
use oos_ui::text::TextEngine;
use oos_ui::theme::{MONO, UI, UI_SEMIBOLD};
use oos_ui::CursorShape;
use surf_engine::browser::{doc_from_html, fetch_image, load, pending_images, reader_doc, source_doc};
use surf_engine::css::Rgb;
use surf_engine::layout::{find_text, Cfg, FieldKind, FontSpec, FragKind, Match, Measure, Page};
use surf_engine::profile::{find_blocked_domain, Profile, Settings};
use surf_engine::url::{from_address_input, Url};
use surf_engine::{Doc, Nav};

use crate::net::KernelFetcher;

const FIELD_HIT: u32 = 0x1000_0000;
/// Where the profile was before users had their own: read, not written.
const OLD_DIR: &str = "/home/surf";
const MAX_IMAGES: usize = 12;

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
        (w * chars as i32).min(640)
    }
    fn em(&mut self, f: FontSpec) -> i32 { self.font(f).1 as i32 }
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
    tab: usize,
    delay: u8,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Act {
    NewTab,
    Private,
    CloseTab,
    Bookmarks,
    History,
    Protection,
    Find,
    Reader,
    Source,
    ZoomIn,
    ZoomOut,
    ZoomReset,
    Settings,
    Help,
    About,
    CopyUrl,
}

struct Tab {
    nav: Nav,
    doc: Option<Doc>,
    /// Reader mode or page source, shown instead of `doc`.
    view: Option<Doc>,
    page: Option<Page>,
    title: String,
    private: bool,
    pix: Vec<(String, Rc<Vec<u32>>)>,
    img_queue: Vec<String>,
}

impl Tab {
    fn new(private: bool) -> Tab {
        Tab { nav: Nav::new(), doc: None, view: None, page: None, title: String::new(), private, pix: Vec::new(), img_queue: Vec::new() }
    }
    fn shown(&self) -> Option<&Doc> { self.view.as_ref().or(self.doc.as_ref()) }
}

pub struct Surf {
    win: WinId,
    tab_row: NodeId,
    tabs_w: NodeId,
    new_tab: NodeId,
    close_tab: NodeId,
    back: NodeId,
    fwd: NodeId,
    reload: NodeId,
    home: NodeId,
    addr: NodeId,
    bm: NodeId,
    menu: NodeId,
    find_row: NodeId,
    find_label: NodeId,
    find_field: NodeId,
    find_count: NodeId,
    find_close: NodeId,
    wrap: NodeId,
    page_node: NodeId,
    status: NodeId,

    profile: Profile,
    tabs: Vec<Tab>,
    cur: usize,
    layout_w: i32,
    base_px: u16,
    matches: Vec<Match>,
    cur_match: usize,
    pending: Option<Pending>,
    active_field: Option<usize>,
    menu_acts: Vec<Option<Act>>,
    session_dirty: bool,
}

impl Default for Surf {
    fn default() -> Self { Surf::new() }
}

fn short(s: &str, n: usize) -> String {
    if s.chars().count() <= n { String::from(s) } else { let mut t: String = s.chars().take(n.saturating_sub(1)).collect(); t.push('~'); t }
}

fn premultiply(rgba: &[u8]) -> Vec<u32> {
    rgba.chunks_exact(4).map(|p| {
        let a = p[3] as u32;
        let m = |c: u8| (c as u32 * a + 127) / 255;
        a << 24 | m(p[0]) << 16 | m(p[1]) << 8 | m(p[2])
    }).collect()
}

impl Surf {
    pub fn new() -> Surf {
        Surf {
            win: 0, tab_row: 0, tabs_w: 0, new_tab: 0, close_tab: 0, back: 0, fwd: 0, reload: 0, home: 0, addr: 0, bm: 0, menu: 0,
            find_row: 0, find_label: 0, find_field: 0, find_count: 0, find_close: 0, wrap: 0, page_node: 0, status: 0,
            profile: Profile::new(), tabs: Vec::new(), cur: 0, layout_w: 0, base_px: 15, matches: Vec::new(), cur_match: 0,
            pending: None, active_field: None, menu_acts: Vec::new(), session_dirty: false,
        }
    }

    fn t(&self, key: &str) -> &'static str { self.profile.t(key) }

    fn tab(&mut self) -> &mut Tab { let i = self.cur.min(self.tabs.len() - 1); &mut self.tabs[i] }

    // --- storage ---------------------------------------------------------------------------

    fn read(cx: &mut Ctx, name: &str) -> Option<String> {
        let p = cx.platform();
        let own = format!("{}/.config/surf/{}", p.home(), name);
        p.read_file(&own).or_else(|| p.read_file(&format!("{}/{}", OLD_DIR, name))).map(|b| String::from_utf8_lossy(&b).into_owned())
    }

    fn load_profile(&mut self, cx: &mut Ctx) {
        if let Some(t) = Self::read(cx, "settings.conf") { self.profile.settings = Settings::from_text(&t); }
        if let Some(t) = Self::read(cx, "history.tsv") { self.profile.load_history(&t); }
        if let Some(t) = Self::read(cx, "bookmarks.tsv") { self.profile.load_bookmarks(&t); }
    }

    fn save_profile(&mut self, cx: &mut Ctx) {
        if !self.profile.dirty && !self.session_dirty { return; }
        let p = cx.platform();
        let dir = format!("{}/.config/surf", p.home());
        p.mkdir(&dir);
        if self.profile.dirty {
            p.write_file(&format!("{}/settings.conf", dir), self.profile.settings.to_text().as_bytes());
            p.write_file(&format!("{}/history.tsv", dir), self.profile.history_text().as_bytes());
            p.write_file(&format!("{}/bookmarks.tsv", dir), self.profile.bookmarks_text().as_bytes());
            self.profile.dirty = false;
        }
        if self.session_dirty {
            let mut s = format!("{}\n", self.cur);
            for t in self.tabs.iter().filter(|t| !t.private) {
                if let Some(e) = t.nav.current() { s.push_str(&e.url); s.push('\n'); }
            }
            cx.platform().write_file(&format!("{}/session.tsv", dir), s.as_bytes());
            self.session_dirty = false;
        }
    }

    // --- chrome ----------------------------------------------------------------------------

    fn set_status(&mut self, cx: &mut Ctx, s: &str) {
        let n = self.status;
        if let Some(ui) = cx.ui(self.win) { ui.set_text(n, s); }
    }

    fn update_buttons(&mut self, cx: &mut Ctx) {
        let (b, f) = self.tabs.get(self.cur).map_or((false, false), |t| (t.nav.can_back(), t.nav.can_forward()));
        let url = self.tabs.get(self.cur).and_then(|t| t.nav.current()).map(|e| e.url.clone()).unwrap_or_default();
        let on = self.profile.is_bookmarked(&url);
        let label = if on { self.t("bm_on") } else { self.t("bm") };
        let (bn, fnn, bm) = (self.back, self.fwd, self.bm);
        if let Some(ui) = cx.ui(self.win) { ui.set_enabled(bn, b); ui.set_enabled(fnn, f); ui.set_text(bm, label); }
    }

    fn rebuild_tabs(&mut self, cx: &mut Ctx) {
        let labels: Vec<String> = self.tabs.iter().map(|t| {
            let base = if t.title.is_empty() { self.t("new_tab") } else { &t.title };
            if t.private { format!("[P] {}", short(base, 16)) } else { short(base, 18) }
        }).collect();
        let refs: Vec<&str> = labels.iter().map(|s| s.as_str()).collect();
        let (row, sel) = (self.tab_row, self.cur);
        let mut id = 0;
        if let Some(ui) = cx.ui(self.win) {
            ui.clear_children(row);
            id = ui.tabs(row, &refs, sel);
        }
        self.tabs_w = id;
    }

    fn refresh_chrome(&mut self, cx: &mut Ctx) {
        let (r, f, c, s) = (self.reload, self.find_label, self.menu, self.status);
        let (tr, tf) = (self.t("reload"), self.t("find"));
        let st = self.t("status_ready");
        if let Some(ui) = cx.ui(self.win) { ui.set_text(r, tr); ui.set_text(f, tf); let _ = (c, s); }
        let _ = st;
        self.rebuild_tabs(cx);
        self.update_buttons(cx);
    }

    fn show_tab(&mut self, cx: &mut Ctx) {
        self.matches.clear();
        self.active_field = None;
        let (url, title, scroll) = {
            let t = self.tab();
            (t.nav.current().map(|e| e.url.clone()).unwrap_or_default(), t.title.clone(), t.nav.current().map_or(0, |e| e.scroll))
        };
        let an = self.addr;
        let pn = self.page_node;
        if let Some(ui) = cx.ui(self.win) { ui.set_text(an, &url); }
        let shown = if title.is_empty() { String::from("Surf") } else { format!("{} - Surf", title) };
        cx.set_title(self.win, &shown);
        if self.tab().shown().is_some() {
            self.relayout(cx);
            if let Some(ui) = cx.ui(self.win) { ui.set_page_scroll(pn, scroll); }
        } else if let Some(ui) = cx.ui(self.win) { ui.set_page(pn, PageContent::new()); }
        self.update_buttons(cx);
    }

    fn open_tab(&mut self, cx: &mut Ctx, url: &str, private: bool) {
        if let Some(s) = self.ui_scroll_save(cx) { if !self.tabs.is_empty() { self.tab().nav.set_scroll(s); } }
        self.tabs.push(Tab::new(private));
        self.cur = self.tabs.len() - 1;
        self.rebuild_tabs(cx);
        self.show_tab(cx);
        self.session_dirty = true;
        let u = String::from(url);
        self.go_to(cx, &u, Mode::New);
        if url.is_empty() {
            let a = self.addr;
            if let Some(ui) = cx.ui(self.win) { ui.set_focus(Some(a)); }
        }
    }

    fn close_current(&mut self, cx: &mut Ctx) {
        if self.tabs.len() <= 1 { cx.close_window(self.win); return; }
        self.tabs.remove(self.cur);
        self.cur = self.cur.min(self.tabs.len() - 1);
        self.pending = None;
        self.session_dirty = true;
        self.rebuild_tabs(cx);
        self.show_tab(cx);
    }

    fn switch_tab(&mut self, cx: &mut Ctx, i: usize) {
        if i >= self.tabs.len() || i == self.cur { return; }
        if let Some(s) = self.ui_scroll_save(cx) { self.tab().nav.set_scroll(s); }
        self.cur = i;
        self.session_dirty = true;
        self.show_tab(cx);
    }

    // --- navigation ------------------------------------------------------------------------

    /// Start loading `target` (as typed or from a link).
    fn go_to(&mut self, cx: &mut Ctx, target: &str, mode: Mode) {
        let url = if mode == Mode::New { from_address_input(target, self.profile.settings.search_url()) } else { String::from(target) };
        if url.is_empty() { return; }
        let Some(u) = Url::parse(&url) else { let m = self.t("bad_address"); self.set_status(cx, m); return };
        if u.scheme == "surf" && u.host == "do" {
            // A command from an internal page: run it, then show the page again.
            let lang = self.profile.lang();
            self.profile.apply(&u.path);
            self.save_profile(cx);
            if lang != self.profile.lang() { self.refresh_chrome(cx); }
            if self.tabs[self.cur].nav.current().is_some() { self.reload_page(cx); } else { self.go_to(cx, "surf://settings", Mode::New); }
            return;
        }
        if mode == Mode::New {
            // Same document with a fragment: just scroll.
            let same = self.tab().doc.as_ref().map_or(false, |d| d.url.without_fragment() == u.without_fragment());
            if let (true, Some(frag)) = (same, &u.fragment) {
                self.tab().nav.navigate(&url);
                self.scroll_to_anchor(cx, frag);
                self.update_buttons(cx);
                return;
            }
            if !u.is_http() && u.scheme != "about" && u.scheme != "surf" {
                let m = format!("Cannot open {}: only http, https, about and surf are supported", u.scheme);
                self.set_status(cx, &m);
                return;
            }
            if u.is_http() && self.profile.should_block(&url) {
                let m = format!("{}: {}", self.t("blocked"), find_blocked_domain(&u.host).unwrap_or(""));
                self.set_status(cx, &m);
                return;
            }
        }
        if let Some(s) = self.ui_scroll_save(cx) { self.tab().nav.set_scroll(s); }
        let m = format!("{} {}", self.t("loading"), url);
        self.set_status(cx, &m);
        self.pending = Some(Pending { url, mode, tab: self.cur, delay: 2 });
    }

    fn ui_scroll_save(&mut self, cx: &mut Ctx) -> Option<i32> {
        let p = self.page_node;
        cx.ui(self.win).map(|ui| ui.page_scroll(p))
    }

    fn scroll_to_anchor(&mut self, cx: &mut Ctx, name: &str) {
        let y = self.tab().page.as_ref().and_then(|p| p.anchor_y(name)).unwrap_or(0);
        let p = self.page_node;
        if let Some(ui) = cx.ui(self.win) { ui.set_page_scroll(p, y); }
    }

    fn run_pending(&mut self, cx: &mut Ctx) {
        let Some(p) = self.pending.take() else { return };
        if p.tab >= self.tabs.len() { return; }
        let internal = Url::parse(&p.url).filter(|u| u.scheme == "surf");
        let result = match &internal {
            Some(u) => match self.profile.page(&u.host) {
                Some(h) => { let mut d = doc_from_html(&p.url, &h); d.url = Url::parse(&p.url).unwrap(); Ok(d) }
                None => Err(String::from("no such page")),
            },
            None => load(&p.url, &mut KernelFetcher),
        };
        let was = self.cur;
        match result {
            Ok(doc) => {
                let final_url = if internal.is_some() { p.url.clone() } else { doc.url.to_string() };
                let private = self.tabs[p.tab].private;
                let tab = &mut self.tabs[p.tab];
                let scroll = match p.mode {
                    Mode::New => { tab.nav.navigate(&final_url); 0 }
                    _ => { tab.nav.replace_url(&final_url); tab.nav.current().map_or(0, |e| e.scroll) }
                };
                tab.nav.mark_visited(&final_url);
                let note = doc.note.clone();
                let title = doc.title();
                let frag = doc.url.fragment.clone();
                tab.title = if title.is_empty() { String::new() } else { title.clone() };
                tab.img_queue = if self.profile.settings.load_images { pending_images(&doc, MAX_IMAGES) } else { Vec::new() };
                tab.doc = Some(doc);
                tab.view = None;
                tab.page = None;
                tab.pix.clear();
                if !private { self.profile.record_visit(&final_url, &title); }
                self.session_dirty = true;
                if p.tab == was {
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
                self.rebuild_tabs(cx);
            }
            Err(e) => {
                let tab = &mut self.tabs[p.tab];
                if p.mode == Mode::Back { tab.nav.forward(); }
                if p.mode == Mode::Forward { tab.nav.back(); }
                let m = format!("{}: {}", self.t("error"), e);
                self.set_status(cx, &m);
            }
        }
        self.save_profile(cx);
        self.update_buttons(cx);
    }

    /// Load one queued image of the current tab.
    fn load_one_image(&mut self, cx: &mut Ctx) {
        let Some(url) = self.tab().img_queue.pop() else { return };
        if self.profile.should_block(&url) { return; }
        let Some(img) = fetch_image(&url, &mut KernelFetcher) else { return };
        let pix = Rc::new(premultiply(&img.rgba));
        let t = self.tab();
        t.pix.push((url.clone(), pix));
        if let Some(d) = t.doc.as_mut() { d.add_image(&url, img); }
        if t.view.is_none() {
            let pn = self.page_node;
            let scroll = cx.ui(self.win).map_or(0, |u| u.page_scroll(pn));
            self.relayout(cx);
            if let Some(ui) = cx.ui(self.win) { ui.set_page_scroll(pn, scroll); }
        }
    }

    // --- layout and display list -----------------------------------------------------------

    fn relayout(&mut self, cx: &mut Ctx) {
        if self.tabs.is_empty() || self.tab().shown().is_none() { return; }
        let pn = self.page_node;
        let width = cx.ui(self.win).map(|ui| ui.node(pn).bounds.w).filter(|&w| w > 50)
            .or_else(|| cx.window_size(self.win).map(|s| s.0)).unwrap_or(900);
        self.layout_w = width;
        let mut cfg = Cfg::pixels();
        cfg.pad_x = 28;
        if self.profile.settings.dark {
            cfg.bg = Rgb(26, 26, 32);
        } else {
            cfg.bg = Rgb(249, 249, 251);
            cfg.fg = Rgb(21, 20, 26);
            cfg.link = Rgb(0, 96, 223);
            cfg.visited = Rgb(107, 63, 160);
            cfg.code_bg = Rgb(236, 236, 241);
        }
        cfg.images = self.profile.settings.load_images;
        let theme = *cx.theme();
        let host = self.tab().shown().map(|d| d.url.host.clone()).unwrap_or_default();
        let zoom = self.profile.settings.zoom_for(&host) as u32;
        self.base_px = (theme.text.body.size as u32 * zoom / 100).clamp(8, 60) as u16;
        let base = self.base_px;
        let ci = self.cur.min(self.tabs.len() - 1);
        let tab = &mut self.tabs[ci];
        let mut m = PxMeasure { t: cx.text(), base };
        let page = {
            let nav = &tab.nav;
            tab.shown().unwrap().layout(&cfg, &mut m, width, &|u| nav.is_visited(u))
        };
        tab.page = Some(page);
        self.matches.clear();
        self.cur_match = 0;
        self.rebuild(cx);
    }

    /// Display list from the current layout, find matches and form state.
    fn rebuild(&mut self, cx: &mut Ctx) {
        if self.tabs.is_empty() { return; }
        let i = self.cur.min(self.tabs.len() - 1);
        let Some(page) = &self.tabs[i].page else { return };
        let pix = &self.tabs[i].pix;
        let theme = *cx.theme();
        let mut m = PxMeasure { t: cx.text(), base: self.base_px };
        let mut c = PageContent::new();
        c.height = page.height;
        let hair = if self.profile.settings.dark { theme.color.hairline_strong } else { Color::rgba(0, 0, 0, 70) };
        let field_fill = if self.profile.settings.dark { Color::rgba(255, 255, 255, 14) } else { Color::rgba(0, 0, 0, 10) };
        let muted = if self.profile.settings.dark { Color::rgb(150, 154, 163) } else { Color::rgb(110, 112, 120) };
        let accent = Color::hex(u32::from_str_radix(self.profile.settings.accent.trim_start_matches('#'), 16).unwrap_or(0x0060df));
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
            let color = if mi == self.cur_match { Color::rgba(255, 190, 60, 150) } else { Color::rgba(255, 190, 60, 60) };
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
                        c.runs.push(PageRun { x: fr.x + 6, y: top, text: fr.text.clone(), font, size, color: muted, underline: false });
                        if let Some(l) = fr.link { c.hits.push(PageHit { rect: r, id: l, cursor: CursorShape::Hand }); }
                    }
                    FragKind::Pic(pi) => {
                        let p = &page.pics[pi as usize];
                        if let Some((_, px)) = pix.iter().find(|(u, _)| *u == p.url) {
                            let sz = self.tabs[i].doc.as_ref().and_then(|d| d.images.iter().find(|(u, _)| *u == p.url)).map(|(_, im)| (im.w as i32, im.h as i32)).unwrap_or((p.w, p.h));
                            c.images.push(PageImage { rect: r, w: sz.0, h: sz.1, pixels: px.clone() });
                        }
                        if let Some(l) = fr.link { c.hits.push(PageHit { rect: r, id: l, cursor: CursorShape::Hand }); }
                    }
                    FragKind::Input(fi) | FragKind::Select(fi) | FragKind::Button(fi) | FragKind::Check(fi) => {
                        let fi = fi as usize;
                        let f = &page.fields[fi];
                        let pad = 4;
                        let is_check = matches!(fr.kind, FragKind::Check(_));
                        let br = Rect::new(fr.x, line.y + (line.h - fr.lh - pad * 2) / 2 + if is_check { pad } else { 0 }, fr.w, fr.lh + if is_check { 0 } else { pad * 2 });
                        let one = (fr.lh / f.rows.max(1) as i32).max(1);
                        let ty = br.y + (br.h - one * f.rows.max(1) as i32) / 2;
                        let hit = |c: &mut PageContent, cur: CursorShape| c.hits.push(PageHit { rect: br, id: FIELD_HIT + fi as u32, cursor: cur });
                        match fr.kind {
                            FragKind::Input(_) => {
                                let active = self.active_field == Some(fi);
                                c.boxes.push(PageBox { rect: br, fill: Some(field_fill), stroke: Some(if active { accent } else { hair }), radius: if f.rows > 1 { 6 } else { 4 } });
                                if f.value.is_empty() && !active {
                                    c.runs.push(PageRun { x: br.x + 8, y: ty, text: f.placeholder.clone(), font: UI, size: self.base_px, color: muted, underline: false });
                                } else {
                                    let mut shown: String = if f.kind == FieldKind::Password { f.value.chars().map(|_| '\u{2022}').collect() } else { f.value.clone() };
                                    if active { shown.push('|'); }
                                    for (k, l) in shown.split('\n').take(f.rows.max(1)).enumerate() {
                                        c.runs.push(PageRun { x: br.x + 8, y: ty + k as i32 * one, text: String::from(l), font: UI, size: self.base_px, color: fg, underline: false });
                                    }
                                }
                                hit(&mut c, CursorShape::Text);
                            }
                            FragKind::Select(_) => {
                                c.boxes.push(PageBox { rect: br, fill: Some(field_fill), stroke: Some(hair), radius: 4 });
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

    // --- find ------------------------------------------------------------------------------

    fn do_find(&mut self, cx: &mut Ctx) {
        let fnode = self.find_field;
        let needle = cx.ui(self.win).map(|u| String::from(u.text(fnode))).unwrap_or_default();
        self.matches = self.tab().page.as_ref().map(|p| find_text(p, &needle)).unwrap_or_default();
        self.cur_match = 0;
        self.rebuild(cx);
        self.show_match(cx);
    }

    fn show_match(&mut self, cx: &mut Ctx) {
        let cn = self.find_count;
        let of = self.t("find_of");
        let label = if self.matches.is_empty() { format!("0 {} 0", of) } else { format!("{} {} {}", self.cur_match + 1, of, self.matches.len()) };
        let cm = self.cur_match;
        let y = self.matches.get(cm).and_then(|m| self.tabs[self.cur].page.as_ref().map(|p| p.lines[m.line].y));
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
        self.cur_match = ((self.cur_match as isize + delta).rem_euclid(n)) as usize;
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

    // --- forms and links -------------------------------------------------------------------

    fn submit(&mut self, cx: &mut Ctx, form: usize, clicked: Option<usize>) {
        let r = self.tab().page.as_ref().map(|p| p.submit_url(form, clicked));
        match r {
            Some(Ok(u)) => self.go_to(cx, &u, Mode::New),
            Some(Err(e)) => self.set_status(cx, e),
            None => {}
        }
    }

    fn activate(&mut self, cx: &mut Ctx, id: usize) {
        if (id as u32) < FIELD_HIT {
            let href = self.tab().page.as_ref().and_then(|p| p.links.get(id)).map(|l| l.href.clone());
            if let Some(h) = href { self.go_to(cx, &h, Mode::New); }
            return;
        }
        let i = id - FIELD_HIT as usize;
        let Some(page) = &mut self.tabs[self.cur].page else { return };
        let (kind, form) = match page.fields.get(i) { Some(f) => (f.kind, f.form), None => return };
        match kind {
            FieldKind::Text | FieldKind::Password | FieldKind::Textarea => { self.active_field = Some(i); self.rebuild(cx); }
            FieldKind::Submit => { if let Some(f) = form { self.submit(cx, f, Some(i)); } }
            _ => { if page.toggle_field(i) { self.rebuild(cx); } }
        }
    }

    // --- menu and commands -----------------------------------------------------------------

    fn open_menu(&mut self, cx: &mut Ctx) {
        let rows: [(Option<Act>, &str, &str, bool); 19] = [
            (Some(Act::NewTab), "new_tab", "Ctrl+T", false),
            (Some(Act::Private), "private_tab", "Ctrl+Shift+P", false),
            (Some(Act::CloseTab), "close_tab", "Ctrl+W", false),
            (None, "", "", false),
            (Some(Act::Bookmarks), "bookmarks", "", false),
            (Some(Act::History), "history", "Ctrl+H", false),
            (Some(Act::Protection), "protection", "", false),
            (None, "", "", false),
            (Some(Act::Find), "find", "Ctrl+F", false),
            (Some(Act::Reader), "reader", "Ctrl+Alt+R", false),
            (Some(Act::Source), "source", "Ctrl+U", false),
            (Some(Act::CopyUrl), "copy_url", "", false),
            (Some(Act::ZoomIn), "zoom_in", "Ctrl++", false),
            (Some(Act::ZoomOut), "zoom_out", "Ctrl+-", false),
            (Some(Act::ZoomReset), "zoom_reset", "Ctrl+0", false),
            (None, "", "", false),
            (Some(Act::Settings), "settings", "", false),
            (Some(Act::Help), "help", "", false),
            (Some(Act::About), "about", "", false),
        ];
        let reader_on = self.tabs[self.cur].view.is_some();
        let mut items = Vec::new();
        self.menu_acts.clear();
        for (act, key, sc, _) in rows {
            match act {
                None => items.push(MenuItem::separator()),
                Some(a) => {
                    let mut it = MenuItem::new(self.profile.t(key));
                    if !sc.is_empty() { it = it.shortcut(sc); }
                    if a == Act::Reader { it = it.checked(reader_on); }
                    items.push(it);
                }
            }
            self.menu_acts.push(act);
        }
        let n = self.menu;
        let anchor = cx.ui(self.win).map(|u| u.node(n).bounds);
        if let Some(a) = anchor { cx.open_menu(self.win, n, a, items); }
    }

    fn run(&mut self, cx: &mut Ctx, a: Act) {
        match a {
            Act::NewTab => { let h = String::from("surf://welcome"); self.open_tab(cx, &h, false); }
            Act::Private => { let h = String::from("surf://welcome"); self.open_tab(cx, &h, true); }
            Act::CloseTab => self.close_current(cx),
            Act::Bookmarks => self.go_to(cx, "surf://bookmarks", Mode::New),
            Act::History => self.go_to(cx, "surf://history", Mode::New),
            Act::Protection => self.go_to(cx, "surf://protection", Mode::New),
            Act::Settings => self.go_to(cx, "surf://settings", Mode::New),
            Act::Help => self.go_to(cx, "surf://help", Mode::New),
            Act::About => self.go_to(cx, "surf://about", Mode::New),
            Act::Find => self.toggle_find(cx, true),
            Act::Reader => {
                let t = self.tab();
                if t.view.is_some() { t.view = None; } else if let Some(d) = &t.doc { t.view = Some(reader_doc(d)); }
                self.relayout(cx);
            }
            Act::Source => {
                let t = self.tab();
                if let Some(d) = &t.doc { if !d.text.is_empty() { t.view = Some(source_doc(d)); } }
                self.relayout(cx);
            }
            Act::CopyUrl => {
                if let Some(u) = self.tab().nav.current().map(|e| e.url.clone()) { cx.set_clipboard(&u); }
            }
            Act::ZoomIn | Act::ZoomOut | Act::ZoomReset => {
                let host = self.tab().shown().map(|d| d.url.host.clone()).unwrap_or_default();
                let cur = self.profile.settings.zoom_for(&host);
                let next = match a { Act::ZoomIn => (cur + 10).min(300), Act::ZoomOut => cur.saturating_sub(10).max(30), _ => 100 };
                self.profile.settings.set_zoom(&host, next);
                self.profile.dirty = true;
                self.relayout(cx);
                let m = format!("{}%", next);
                self.set_status(cx, &m);
            }
        }
    }

    fn toggle_bookmark(&mut self, cx: &mut Ctx) {
        let (url, title) = { let t = self.tab(); (t.nav.current().map(|e| e.url.clone()).unwrap_or_default(), t.title.clone()) };
        if url.is_empty() || url.starts_with("surf:") { return; }
        self.profile.toggle_bookmark(&url, &title);
        self.save_profile(cx);
        self.update_buttons(cx);
    }

    // --- keys ------------------------------------------------------------------------------

    /// Keys that no widget took. Returns true if handled.
    fn page_key(&mut self, cx: &mut Ctx, ev: &Event) -> bool {
        let Event::KeyDown { key, mods, text } = ev else { return false };
        // Typing into a form field on the page.
        if let Some(i) = self.active_field {
            if !mods.ctrl && !mods.alt {
                let mut changed = false;
                let mut submit = None;
                if let Some(f) = self.tabs[self.cur].page.as_mut().and_then(|p| p.fields.get_mut(i)) {
                    match key {
                        Key::Backspace => { f.value.pop(); changed = true; }
                        Key::Enter => { if f.kind == FieldKind::Textarea && f.rows > 1 { f.value.push('\n'); changed = true; } else { submit = f.form; } }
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
        if mods.ctrl {
            if let Key::Char(c) = key {
                match (c.to_ascii_lowercase(), mods.shift, mods.alt) {
                    ('t', _, _) => { self.run(cx, Act::NewTab); return true; }
                    ('w', _, _) => { self.run(cx, Act::CloseTab); return true; }
                    ('p', true, _) => { self.run(cx, Act::Private); return true; }
                    ('d', _, _) => { self.toggle_bookmark(cx); return true; }
                    ('h', _, _) => { self.run(cx, Act::History); return true; }
                    ('u', _, _) => { self.run(cx, Act::Source); return true; }
                    ('r', _, true) => { self.run(cx, Act::Reader); return true; }
                    ('=', _, _) | ('+', _, _) => { self.run(cx, Act::ZoomIn); return true; }
                    ('-', _, _) => { self.run(cx, Act::ZoomOut); return true; }
                    ('0', _, _) => { self.run(cx, Act::ZoomReset); return true; }
                    _ => {}
                }
            }
            if *key == Key::Tab {
                let n = self.tabs.len();
                let next = if mods.shift { (self.cur + n - 1) % n } else { (self.cur + 1) % n };
                self.switch_tab(cx, next);
                self.rebuild_tabs(cx);
                return true;
            }
        }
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
                if let Some(p) = &self.tabs[self.cur].page {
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
        if let Some(s) = self.ui_scroll_save(cx) { self.tab().nav.set_scroll(s); }
        let e = if forward { self.tab().nav.forward() } else { self.tab().nav.back() };
        let url = e.map(|e| e.url.clone());
        if let Some(e) = url {
            let m = format!("{} {}", self.t("loading"), e);
            self.set_status(cx, &m);
            self.pending = Some(Pending { url: e, mode: if forward { Mode::Forward } else { Mode::Back }, tab: self.cur, delay: 2 });
        }
        self.update_buttons(cx);
    }

    fn reload_page(&mut self, cx: &mut Ctx) {
        if let Some(u) = self.tab().nav.current().map(|e| e.url.clone()) {
            if let Some(s) = self.ui_scroll_save(cx) { self.tab().nav.set_scroll(s); }
            let m = format!("{} {}", self.t("loading"), u);
            self.set_status(cx, &m);
            self.pending = Some(Pending { url: u, mode: Mode::Reload, tab: self.cur, delay: 2 });
        }
    }
}

impl Application for Surf {
    fn info(&self) -> AppInfo { AppInfo::new("org.ospab.surf", "Surf", Icon::Network) }

    fn start(&mut self, cx: &mut Ctx, arg: Option<&str>) {
        self.load_profile(cx);
        let t = *cx.theme();
        let mut ui = Ui::new(Axis::Column, t.color.bg1);
        let root = ui.root();
        ui.gap(root, 0);

        // Tab strip.
        let strip = ui.row(root);
        ui.padding(strip, Insets::new(8, 6, 8, 2));
        ui.gap(strip, 6);
        ui.align(strip, Align::Start, Align::Center);
        self.tab_row = ui.row(strip);
        ui.width(self.tab_row, Length::Fill(1));
        self.new_tab = ui.icon_button(strip, Icon::Plus);
        self.close_tab = ui.icon_button(strip, Icon::Close);

        // Toolbar.
        let bar = ui.row(root);
        ui.padding(bar, Insets::new(8, 6, 8, 6));
        ui.gap(bar, 6);
        ui.align(bar, Align::Start, Align::Center);
        self.back = ui.icon_button(bar, Icon::ChevronLeft);
        self.fwd = ui.icon_button(bar, Icon::ChevronRight);
        self.reload = ui.button(bar, self.profile.t("reload"), ButtonKind::Ghost);
        self.home = ui.icon_button(bar, Icon::Logo);
        self.addr = ui.text_field(bar, "", self.profile.t("address"));
        ui.width(self.addr, Length::Fill(1));
        self.bm = ui.button(bar, self.profile.t("bm"), ButtonKind::Ghost);
        self.menu = ui.icon_button(bar, Icon::Grid);
        ui.set_enabled(self.back, false);
        ui.set_enabled(self.fwd, false);

        self.find_row = ui.row(root);
        ui.padding(self.find_row, Insets::new(8, 0, 8, 6));
        ui.gap(self.find_row, 6);
        ui.align(self.find_row, Align::Start, Align::Center);
        self.find_label = ui.label(self.find_row, self.profile.t("find"), TextRole::Secondary);
        self.find_field = ui.text_field(self.find_row, "", self.profile.t("find_hint"));
        ui.width(self.find_field, Length::Px(260));
        self.find_count = ui.label(self.find_row, "", TextRole::Secondary);
        self.find_close = ui.icon_button(self.find_row, Icon::Close);
        ui.set_visible(self.find_row, false);

        ui.separator(root);
        self.wrap = ui.container(root, Axis::Column, BoxStyle { bg: Some(t.color.bg1), border: None, radius: 0 });
        ui.size(self.wrap, Length::Fill(1), Length::Fill(1));
        self.page_node = ui.page(self.wrap);
        ui.separator(root);
        self.status = ui.label(root, self.profile.t("status_ready"), TextRole::Caption);
        ui.padding(self.status, Insets::new(10, 4, 10, 4));
        ui.set_focus(Some(self.addr));

        self.win = cx.open_window(WindowSpec::new("Surf", 1000, 680).min_size(480, 300), ui);

        // First tab: the address from the launcher, the last session, or the home page.
        let mut urls: Vec<String> = Vec::new();
        let mut active = 0;
        if arg.map_or(true, |a| a.is_empty()) && self.profile.settings.restore_session {
            if let Some(s) = Self::read(cx, "session.tsv") {
                let mut lines = s.lines();
                active = lines.next().and_then(|l| l.parse().ok()).unwrap_or(0);
                urls = lines.filter(|l| !l.is_empty()).map(String::from).take(12).collect();
            }
        }
        if let Some(a) = arg.filter(|a| !a.is_empty()) { urls.push(String::from(a)); active = urls.len() - 1; }
        if urls.is_empty() { urls.push(self.profile.settings.homepage.clone()); }
        for (i, u) in urls.iter().enumerate() {
            self.tabs.push(Tab::new(false));
            if i == active.min(urls.len() - 1) { self.cur = i; }
            // Only the active tab is loaded now; the others load when selected.
            if i == self.cur { self.rebuild_tabs(cx); self.go_to(cx, u, Mode::New); }
            else { self.tabs[i].nav.navigate(u); }
        }
        self.rebuild_tabs(cx);
    }

    fn event(&mut self, cx: &mut Ctx, win: WinId, ev: &AppEvent) {
        if win != self.win && win != 0 { return; }
        match ev {
            AppEvent::CloseRequested => { self.save_profile(cx); cx.close_window(self.win) }
            AppEvent::Resized(..) => self.relayout(cx),
            AppEvent::Action(a) => match *a {
                Action::Clicked(n) if n == self.back => self.history(cx, false),
                Action::Clicked(n) if n == self.fwd => self.history(cx, true),
                Action::Clicked(n) if n == self.reload => self.reload_page(cx),
                Action::Clicked(n) if n == self.home => { let h = self.profile.settings.homepage.clone(); self.go_to(cx, &h, Mode::New); }
                Action::Clicked(n) if n == self.bm => self.toggle_bookmark(cx),
                Action::Clicked(n) if n == self.menu => self.open_menu(cx),
                Action::Clicked(n) if n == self.new_tab => self.run(cx, Act::NewTab),
                Action::Clicked(n) if n == self.close_tab => self.run(cx, Act::CloseTab),
                Action::Clicked(n) if n == self.find_close => self.toggle_find(cx, false),
                Action::MenuChosen(n, i) if n == self.menu => {
                    if let Some(Some(act)) = self.menu_acts.get(i).copied() { self.run(cx, act); }
                }
                Action::Selected(n, i) if n == self.tabs_w => {
                    self.switch_tab(cx, i);
                    // A tab restored from the session loads on first use.
                    if self.tabs[self.cur].doc.is_none() && self.pending.is_none() {
                        if let Some(u) = self.tabs[self.cur].nav.current().map(|e| e.url.clone()) {
                            self.pending = Some(Pending { url: u, mode: Mode::Reload, tab: self.cur, delay: 1 });
                        }
                    }
                }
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
        if self.tabs.is_empty() { return; }
        // The window was resized: lay the page out again for the new width.
        if self.tab().shown().is_some() {
            let pn = self.page_node;
            let w = cx.ui(self.win).map_or(0, |u| u.node(pn).bounds.w);
            if w > 50 && (w - self.layout_w).abs() > 2 { self.relayout(cx); return; }
        }
        if !self.tab().img_queue.is_empty() { self.load_one_image(cx); }
    }
}
