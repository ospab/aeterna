// SPDX-License-Identifier: AGPL-3.0-only
//! Desktop version of Surf: an `oos-ui` application.
//!
//! The layout follows the Python Surf: tabs in the title strip, a toolbar (back, forward, reload or
//! stop, home, address with shield and star, menu), find bar, the page and a status line with the
//! zoom. Data (settings, history, bookmarks, session) lives in `~/.config/surf/`. Internal pages
//! (`surf://...`) are HTML built by the engine's profile.
//!
//! This program never waits for the network: a page or an image is fetched by a process of its
//! own, `surf --fetch URL`, whose output `tick` collects. So the desk needs no right to the
//! network either. "Stop" forgets the process and lets it end by itself: it must not be killed
//! inside the kernel's HTTP call.

use alloc::collections::VecDeque;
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
use surf_engine::browser::{about_page, data_uri, decode_image, doc_from_html, from_response, pending_images, reader_doc, source_doc};
use surf_engine::css::{Rgb, Stylesheet};
use surf_engine::external_styles::{self, Source as StyleSource};
use surf_engine::layout::{find_text, Cfg, FieldKind, FontSpec, FragKind, Match, Measure, Page};
use surf_engine::profile::{find_blocked_domain, Profile, Settings};
use surf_engine::script_document::{Budget, ClickCallback, MutationError, Navigation, ScriptDocument, ScriptLayout, ScriptNode};
use surf_engine::url::{from_address_input, Url};
use surf_engine::{Doc, Nav, Response};

/// Height of the title strip with the tabs.
const STRIP_H: i32 = 34;
const START_PAGE: &str = "surf://welcome";
/// Images fetched at the same time.
const IMAGE_JOBS: usize = 3;
const FIELD_HIT: u32 = 0x1000_0000;
/// Where the profile was before users had their own: read, not written.
const OLD_DIR: &str = "/home/surf";
const MAX_IMAGES: usize = 12;

const FIXTURE_URL: &str = "surf://js-fixture";
const VITE_URL: &str = "surf://vite-fixture";
const VITE_HTML: &str = include_str!("../../surf-engine/tests/fixtures/vite-entry/index.html");
const VITE_ENTRY: &str = include_str!("../../surf-engine/tests/fixtures/vite-entry/entry.js");
const VITE_CSS: &str = include_str!("../../surf-engine/tests/fixtures/vite-entry/app.css");
const FIXTURE_CALLBACK: ClickCallback = ClickCallback(1);
// Two literal replacements per click, plus the initial mount, fit the DOM budget.
const FIXTURE_MAX_COUNT: u8 = 120;
const FIXTURE_HTML: &str = concat!(
    "<title>Local JavaScript fixture</title><h1>Local JavaScript fixture</h1>",
    "<p>Only built-in scripts run here. Website JavaScript is off.</p>",
    "<p id=result>Waiting for the local module...</p>",
    "<div id=controls></div>",
);
const FIXTURE_MODULE: &str = r#"
    import { renderCount } from "./counter.js";
    const result = { textContent: "" };
    const controls = { child: null, appendChild(node) { this.child = node; } };
    const document = {
        getElementById(id) { return id === "result" ? result : controls; },
        createElement(tag) {
            return { tag, text: "", callback: null,
                appendChild(node) { this.text += node.textContent; },
                addEventListener(type, fn) { if (type === "click") this.callback = fn; } };
        },
        createTextNode(text) { return { textContent: text }; }
    };
    export function render(event) {
        document.getElementById("result").textContent = renderCount(event);
    }
    const button = document.createElement("button");
    button.appendChild(document.createTextNode("Script count: " + priorCount));
    let updatedCount = priorCount;
    button.addEventListener("click", () => {
        updatedCount++;
        render("click");
    });
    document.getElementById("controls").appendChild(button);
    if (click) {
        controls.child.callback();
        globalThis.__surfResult = ["click-v2", String(updatedCount), result.textContent].join("\n");
    } else {
        render("load");
        globalThis.__surfResult = ["mount-v1", controls.child.tag, controls.child.text, result.textContent].join("\n");
    }
"#;

// Supplies only the interfaces used by the bundled fixture. Nodes and
// callbacks are isolated JS values until the typed reply is validated in Surf.
const VITE_BOOTSTRAP: &str = r#"
    const root = { children: [], replaceChildren(...nodes) { this.children = nodes; } };
    globalThis.window = globalThis;
    globalThis.document = {
        getElementById(id) { return id === "root" ? root : null; },
        createElement(tag) {
            return { tag, textContent: "", onclick: null,
                addEventListener(type, fn) { if (type === "click") this.onclick = fn; } };
        }
    };
"#;

const VITE_RESULT: &str = r#"
    const [heading, button] = root.children;
    if (root.children.length !== 2 || heading.tag !== "h1" ||
        button.tag !== "button" || typeof button.onclick !== "function") {
        throw new Error("unexpected Vite fixture DOM");
    }
    if (click) {
        // The checked-in view closes over its own count. Reconstruct only
        // this deterministic, bounded local fixture; no worker heap survives.
        for (let i = 0; i <= priorCount; i++) button.onclick();
        globalThis.__surfResult = ["vite-click-v1", button.textContent].join("\n");
    } else {
        globalThis.__surfResult = ["vite-mount-v1", heading.textContent, button.textContent].join("\n");
    }
"#;

struct Fixture {
    document: ScriptDocument,
    job: Option<(u32, Navigation, FixtureRequest)>,
    rendered: Option<ScriptLayout>,
    button: Option<ScriptNode>,
    count: u8,
    vite: bool,
}

/// Only browser-owned state crosses the process boundary; a worker heap is
/// never reused. Each verified response is committed to this document once.
#[derive(Clone, Copy)]
enum FixtureRequest {
    Mount,
    Click { previous: u8 },
}

enum FixtureResult<'a> {
    Mount { label: &'a str, status: &'a str },
    ViteMount { label: &'a str, title: &'a str },
    Click { count: u8, status: &'a str },
    ViteClick { count: u8 },
}

fn fixture_result(out: &[u8], request: FixtureRequest, vite: bool) -> Option<FixtureResult<'_>> {
    if out.len() > 320 { return None; }
    let text = core::str::from_utf8(out).ok()?;
    let mut fields = text.split('\n');
    let literal = |s: &str| !s.is_empty() && s.len() <= 128 && !s.chars().any(char::is_control);
    let result = match (fields.next()?, request, vite) {
        ("mount-v1", FixtureRequest::Mount, false) if fields.next()? == "button" => {
            let label = fields.next()?;
            let status = fields.next()?;
            if !literal(label) || !literal(status) { return None; }
            FixtureResult::Mount { label, status }
        }
        ("click-v2", FixtureRequest::Click { previous }, false) => {
            let count = fields.next()?.parse::<u8>().ok()?;
            let status = fields.next()?;
            if count > FIXTURE_MAX_COUNT || Some(count) != previous.checked_add(1) || !literal(status) { return None; }
            FixtureResult::Click { count, status }
        }
        ("vite-mount-v1", FixtureRequest::Mount, true) => {
            let title = fields.next()?;
            let label = fields.next()?;
            if !literal(title) || label != "Count: 0" { return None; }
            FixtureResult::ViteMount { title, label }
        }
        ("vite-click-v1", FixtureRequest::Click { previous }, true) => {
            let count = fields.next()?.strip_prefix("Count: ")?.parse::<u8>().ok()?;
            if count > FIXTURE_MAX_COUNT || Some(count) != previous.checked_add(1) { return None; }
            FixtureResult::ViteClick { count }
        }
        _ => return None,
    };
    fields.next().is_none().then_some(result)
}

impl Fixture {
    fn apply(&mut self, nav: Navigation, request: FixtureRequest, reply: FixtureResult<'_>) -> Result<(), MutationError> {
        if self.document.navigation() != nav { return Err(MutationError::StaleNavigation); }
        match (request, reply) {
            (FixtureRequest::Mount, FixtureResult::Mount { label, status }) if self.button.is_none() => {
                let root = self.document.element(nav, "controls")?;
                let button = self.document.append_element(root, "button")?;
                self.document.append_text(button, label)?;
                self.document.register_click_listener(button, FIXTURE_CALLBACK)?;
                self.document.set_text(nav, "result", status)?;
                self.button = Some(button);
            }
            (FixtureRequest::Click { previous }, FixtureResult::Click { count, status }) if self.count == previous => {
                let button = self.button.ok_or(MutationError::NoSuchElement)?;
                self.document.replace_text(button, &format!("Script count: {count}"))?;
                self.document.set_text(nav, "result", status)?;
                self.count = count;
            }
            (FixtureRequest::Mount, FixtureResult::ViteMount { label, title }) if self.button.is_none() => {
                let root = self.document.element(nav, "root")?;
                let stage = self.document.append_element(root, "div")?;
                let heading = self.document.append_element(stage, "h1")?;
                self.document.replace_text(heading, title)?;
                let button = self.document.append_element(stage, "button")?;
                self.document.replace_text(button, label)?;
                self.document.replace_children(root, &[heading, button])?;
                self.document.register_click_listener(button, FIXTURE_CALLBACK)?;
                self.button = Some(button);
            }
            (FixtureRequest::Click { previous }, FixtureResult::ViteClick { count }) if self.count == previous => {
                let button = self.button.ok_or(MutationError::NoSuchElement)?;
                self.document.replace_text(button, &format!("Count: {count}"))?;
                self.count = count;
            }
            _ => return Err(MutationError::InvalidInput),
        }
        self.rendered = None;
        Ok(())
    }
}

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
    /// A new entry of the history.
    New,
    /// The entry the history stands at: reload, back, forward.
    Same,
}

/// A page on its way.
struct Loading {
    job: u32,
    url: String,
    mode: Mode,
    /// How far back (negative) or forward the history went for it; undone by "Stop".
    steps: i32,
}

/// Owned by one document in one tab. A new navigation discards the entire
/// plan and forgets its outstanding job before it can apply any response.
struct StyleLoad {
    sources: VecDeque<StyleSource>,
    sheet: Stylesheet,
    remaining: usize,
    accepted: bool,
    pending: Option<(u32, Url)>,
}

struct ImageJob {
    job: u32,
    tab: u32,
    url: String,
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
    id: u32,
    loading: Option<Loading>,
    nav: Nav,
    doc: Option<Doc>,
    /// Reader mode, page source or a notice, shown instead of `doc`.
    view: Option<Doc>,
    page: Option<Page>,
    title: String,
    private: bool,
    pix: Vec<(String, Rc<Vec<u32>>)>,
    img_queue: Vec<String>,
    styles: Option<StyleLoad>,
    fixture: Option<Fixture>,
}

impl Tab {
    fn new(id: u32, private: bool) -> Tab {
        Tab { id, loading: None, nav: Nav::new(), doc: None, view: None, page: None, title: String::new(), private, pix: Vec::new(), img_queue: Vec::new(), styles: None, fixture: None }
    }
    fn shown(&self) -> Option<&Doc> { self.view.as_ref().or(self.doc.as_ref()) }
}

pub struct Surf {
    win: WinId,
    strip: NodeId,
    back: NodeId,
    fwd: NodeId,
    reload: NodeId,
    home: NodeId,
    shield: NodeId,
    addr: NodeId,
    bm: NodeId,
    menu: NodeId,
    zoom: NodeId,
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
    /// An image came after the last layout. The next one waits ten times as long as the last one
    /// took: a big page with many images must not keep the desktop busy.
    layout_stale: bool,
    layout_after: u64,
    base_px: u16,
    matches: Vec<Match>,
    cur_match: usize,
    next_tab: u32,
    images: Vec<ImageJob>,
    active_field: Option<usize>,
    menu_acts: Vec<Option<Act>>,
    session_dirty: bool,
}

impl Default for Surf {
    fn default() -> Self { Surf::new() }
}

/// Is the desk dark?
fn is_dark(t: &Theme) -> bool { t.color.bg1.r() < 128 }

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
            win: 0, strip: 0, back: 0, fwd: 0, reload: 0, home: 0, shield: 0, addr: 0, bm: 0, menu: 0, zoom: 0,
            find_row: 0, find_label: 0, find_field: 0, find_count: 0, find_close: 0, wrap: 0, page_node: 0, status: 0,
            profile: Profile::new(), tabs: Vec::new(), cur: 0, layout_w: 0, layout_stale: false, layout_after: 0, base_px: 15, matches: Vec::new(), cur_match: 0,
            next_tab: 0, images: Vec::new(), active_field: None, menu_acts: Vec::new(), session_dirty: false,
        }
    }

    fn t(&self, key: &str) -> &'static str { self.profile.t(key) }

    fn tab(&mut self) -> &mut Tab { let i = self.cur.min(self.tabs.len() - 1); &mut self.tabs[i] }

    fn add_tab(&mut self, private: bool) {
        self.next_tab += 1;
        self.tabs.push(Tab::new(self.next_tab, private));
    }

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

    /// Tabs and toolbar show the state of the browser.
    fn refresh(&mut self, cx: &mut Ctx) {
        let Some(t) = self.tabs.get(self.cur) else { return };
        let (back, fwd, busy) = (t.nav.can_back(), t.nav.can_forward(), t.loading.is_some());
        let marked = t.nav.current().is_some_and(|e| self.profile.is_bookmarked(&e.url));
        let zoom = t.shown().map_or(100, |d| self.profile.settings.zoom_for(&d.url.host));
        let strip: Vec<StripTab> = self.tabs.iter().map(|t| StripTab {
            label: if t.title.is_empty() { String::from(self.t("new_tab")) } else { t.title.clone() },
            private: t.private,
            busy: t.loading.is_some(),
        }).collect();
        let find = self.t("find");
        if let Some(ui) = cx.ui(self.win) {
            ui.set_strip(self.strip, strip, self.cur);
            ui.set_enabled(self.back, back);
            ui.set_enabled(self.fwd, fwd);
            ui.set_icon(self.reload, if busy { Icon::Close } else { Icon::Reload });
            ui.set_icon(self.bm, if marked { Icon::StarFilled } else { Icon::Star });
            ui.set_text(self.zoom, &format!("{}%", zoom));
            ui.set_text(self.find_label, find);
        }
    }

    /// The address of the tab in the address bar, unless the user is typing there.
    fn show_address(&mut self, cx: &mut Ctx, force: bool) {
        let t = self.tab();
        let url = t.loading.as_ref().map(|l| &l.url).or(t.nav.current().map(|e| &e.url));
        let url = url.filter(|u| *u != START_PAGE && *u != "surf://newtab").cloned().unwrap_or_default();
        let a = self.addr;
        if let Some(ui) = cx.ui(self.win) {
            if force || ui.focused() != Some(a) { ui.set_text(a, &url); }
        }
    }

    fn show_title(&mut self, cx: &mut Ctx) {
        let title = &self.tab().title;
        let shown = if title.is_empty() { String::from("Surf") } else { format!("{} - Surf", title) };
        cx.set_title(self.win, &shown);
    }

    /// The status line when nothing else is to say.
    fn show_state(&mut self, cx: &mut Ctx) {
        let t = self.tab();
        let note = t.doc.as_ref().and_then(|d| d.note.clone());
        let s = match (&t.loading, t.nav.current()) {
            (Some(l), _) => { let u = l.url.clone(); format!("{} {}", self.t("loading"), u) }
            (None, Some(e)) if !e.url.starts_with("surf:") => match note { Some(n) => format!("{} ({})", e.url, n), None => e.url.clone() },
            _ => String::new(),
        };
        self.set_status(cx, &s);
    }

    fn show_tab(&mut self, cx: &mut Ctx) {
        self.matches.clear();
        self.active_field = None;
        self.session_dirty = true;
        let pn = self.page_node;
        self.show_address(cx, true);
        self.show_title(cx);
        let t = self.tab();
        let entry = t.nav.current().cloned();
        if t.shown().is_some() {
            self.relayout(cx);
            if let (Some(ui), Some(e)) = (cx.ui(self.win), &entry) { ui.set_page_scroll(pn, e.scroll); }
        } else if let Some(ui) = cx.ui(self.win) { ui.set_page(pn, PageContent::new()); }
        self.show_state(cx);
        self.refresh(cx);
        // A tab from the last session loads when it is first shown. Internal pages are made
        // again: the settings may have changed.
        let t = self.tab();
        if let Some(e) = entry.filter(|e| t.loading.is_none() && (t.doc.is_none() || e.url.starts_with("surf:"))) {
            let i = self.cur;
            self.load(cx, i, e.url, Mode::Same, 0);
        }
    }

    fn open_tab(&mut self, cx: &mut Ctx, url: &str, private: bool) {
        self.save_scroll(cx);
        self.add_tab(private);
        self.cur = self.tabs.len() - 1;
        self.show_tab(cx);
        self.go_to(cx, url);
        let a = self.addr;
        if let Some(ui) = cx.ui(self.win) { ui.set_focus(Some(a)); }
    }

    fn close_tab(&mut self, cx: &mut Ctx, i: usize) {
        if i >= self.tabs.len() { return; }
        if self.tabs.len() == 1 {
            self.save_profile(cx);
            self.leave(cx, 0);
            cx.close_window(self.win);
            return;
        }
        self.leave(cx, i);
        self.tabs.remove(i);
        let shown = i == self.cur;
        if i < self.cur || self.cur == self.tabs.len() { self.cur -= 1; }
        self.session_dirty = true;
        if shown { self.show_tab(cx); } else { self.refresh(cx); }
    }

    fn switch_tab(&mut self, cx: &mut Ctx, i: usize) {
        if i >= self.tabs.len() || i == self.cur { return; }
        self.save_scroll(cx);
        self.cur = i;
        self.show_tab(cx);
    }

    // --- navigation ------------------------------------------------------------------------

    /// Open `target` (as typed or from a link) in the current tab.
    fn go_to(&mut self, cx: &mut Ctx, target: &str) {
        let url = from_address_input(target, self.profile.settings.search_url());
        if url.is_empty() { return; }
        let Some(u) = Url::parse(&url) else { let m = self.t("bad_address"); self.set_status(cx, m); return };
        if u.scheme == "surf" && u.host == "do" {
            // A command from an internal page: run it, then show the page again.
            match u.path.as_str() {
                "/show" => { self.set_view(cx, None); return; }
                "/retry" => {}
                path => { self.profile.apply(path); self.save_profile(cx); }
            }
            self.reload_page(cx);
            return;
        }
        // Same document with a fragment: just scroll.
        let same = self.tab().doc.as_ref().is_some_and(|d| d.url.without_fragment() == u.without_fragment());
        if let (true, Some(frag)) = (same, &u.fragment) {
            self.save_scroll(cx);
            self.tab().nav.navigate(&url);
            self.scroll_to_anchor(cx, frag);
            self.show_address(cx, false);
            self.refresh(cx);
            return;
        }
        if !u.is_http() && u.scheme != "about" && u.scheme != "surf" {
            let m = self.t("cannot_open");
            self.set_status(cx, m);
            return;
        }
        if u.is_http() && self.profile.should_block(&url) {
            let m = format!("{}: {}", self.t("blocked"), find_blocked_domain(&u.host).unwrap_or(""));
            self.set_status(cx, &m);
            return;
        }
        self.save_scroll(cx);
        let i = self.cur;
        self.leave(cx, i);
        self.load(cx, i, url, Mode::New, 0);
    }

    /// Nobody waits any more for what tab `i` was loading; the history is where it was before.
    fn leave(&mut self, cx: &mut Ctx, i: usize) {
        self.cancel_styles(cx, i);
        let t = &mut self.tabs[i];
        if let Some((job, _, _)) = t.fixture.take().and_then(|f| f.job) { cx.platform().forget(job); }
        if let Some(l) = t.loading.take() {
            cx.platform().forget(l.job);
            for _ in 0..l.steps { t.nav.back(); }
            for _ in l.steps..0 { t.nav.forward(); }
        }
        self.drop_images(cx, i);
    }

    /// Only a literal address submitted by the user opens this fixture. A
    /// fetched document, hyperlink, redirect or restored tab cannot start it.
    fn open_fixture(&mut self, cx: &mut Ctx, vite: bool) {
        self.save_scroll(cx);
        let i = self.cur;
        self.leave(cx, i);
        let url = if vite { VITE_URL } else { FIXTURE_URL };
        let mut doc = doc_from_html(url, if vite { VITE_HTML } else { FIXTURE_HTML });
        if vite { doc.sheet.parse(VITE_CSS); }
        let fixture = Fixture { document: ScriptDocument::new(doc.dom.clone(), Budget::DEFAULT),
            job: None, rendered: None, button: None, count: 0, vite };
        self.finish(cx, i, String::from(url), Mode::New, Ok(doc));
        self.tabs[i].fixture = Some(fixture);
        self.run_fixture(cx, false);
    }

    fn run_fixture(&mut self, cx: &mut Ctx, click: bool) {
        let Some(fixture) = self.tabs[self.cur].fixture.as_mut() else { return };
        if fixture.job.is_some() { return; }
        let request = if click {
            if fixture.button.is_none() || fixture.count >= FIXTURE_MAX_COUNT { return; }
            FixtureRequest::Click { previous: fixture.count }
        } else {
            FixtureRequest::Mount
        };
        let script = if fixture.vite {
            // These are compile-time built-in test assets. No parsing or
            // loading of inline code from a navigated document is allowed.
            let Some((config, _)) = VITE_HTML.split_once("<script>").and_then(|(_, s)| s.split_once("</script>")) else {
                return self.set_status(cx, "Missing local Vite fixture configuration.");
            };
            format!("const click = {click};\nconst priorCount = {};\n{VITE_BOOTSTRAP}\n{config}\n{VITE_ENTRY}\n{VITE_RESULT}", fixture.count)
        } else {
            format!("const click = {click};\nconst priorCount = {};\n{}", fixture.count, FIXTURE_MODULE)
        };
        if let Some(job) = cx.platform().run_surf_fixture_module(script.as_bytes(), fixture.vite) {
            fixture.job = Some((job, fixture.document.navigation(), request));
        } else {
            self.set_status(cx, "Local JavaScript worker is unavailable.");
        }
    }

    fn collect_fixture(&mut self, cx: &mut Ctx) {
        for i in 0..self.tabs.len() {
            let Some((job, nav, request)) = self.tabs[i].fixture.as_ref().and_then(|f| f.job) else { continue };
            let Some((status, bytes)) = cx.platform().poll_bytes(job) else { continue };
            let tab = &mut self.tabs[i];
            let Some(fixture) = tab.fixture.as_mut() else { continue };
            fixture.job = None;
            let result = if status == 0 { fixture_result(&bytes, request, fixture.vite) } else { None };
            let applied = result.is_some_and(|reply| fixture.apply(nav, request, reply).is_ok());
            if applied {
                if let Some(doc) = tab.doc.as_mut() { doc.dom = fixture.document.document().clone(); }
                tab.page = None;
                if i == self.cur { self.relayout(cx); }
            } else {
                // No partial controller mutations are copied into the displayed
                // DOM. Drop its event capabilities if the update cannot commit.
                tab.fixture = None;
                if i == self.cur { self.set_status(cx, "Local JavaScript fixture did not produce a valid result."); }
            }
        }
    }

    fn drop_images(&mut self, cx: &mut Ctx, i: usize) {
        self.tabs[i].img_queue.clear();
        let id = self.tabs[i].id;
        self.images.retain(|j| {
            if j.tab == id { cx.platform().forget(j.job); }
            j.tab != id
        });
    }

    fn stop(&mut self, cx: &mut Ctx) {
        let i = self.cur;
        self.leave(cx, i);
        self.show_address(cx, false);
        let m = self.t("stopped");
        self.set_status(cx, m);
        self.refresh(cx);
    }

    /// Start loading `url` in tab `i`.
    fn load(&mut self, cx: &mut Ctx, i: usize, url: String, mode: Mode, steps: i32) {
        let Some(u) = Url::parse(&url) else { return };
        self.cancel_styles(cx, i); // History can enter here without leave().
        if u.is_http() {
            // Do not mistake output from a PATH-selected app for verified transport.
            match cx.platform().run(&["/usr/bin/surf", "--fetch", &u.without_fragment()]) {
                Some(job) => {
                    self.tabs[i].loading = Some(Loading { job, url, mode, steps });
                    if i == self.cur {
                        self.show_address(cx, false);
                        self.show_state(cx);
                    }
                    self.refresh(cx);
                }
                None => { let e = String::from(self.t("no_fetch")); self.finish(cx, i, url, mode, Err(e)); }
            }
            return;
        }
        let made = if u.scheme == "about" {
            let mut d = doc_from_html(&url, "");
            d.dom = about_page(&u.path);
            Ok(d)
        } else {
            match self.profile.page(&u.host) { Some(h) => Ok(doc_from_html(&url, &h)), None => Err(String::from(self.t("no_page"))) }
        };
        self.finish(cx, i, url, mode, made);
    }

    /// A page is there, or it is certain that it will not come.
    fn finish(&mut self, cx: &mut Ctx, i: usize, url: String, mode: Mode, result: Result<Doc, String>) {
        self.cancel_styles(cx, i);
        self.drop_images(cx, i);
        let (doc, good) = match result {
            Ok(d) => { let good = d.status < 400; (d, good) }
            Err(why) => (doc_from_html(&url, &self.profile.error_page(&url, &why)), false),
        };
        let web = doc.url.is_http();
        let final_url = if web { doc.url.to_string() } else { url };
        let title = doc.title();
        let title = if title.is_empty() { String::from(doc.url.host.trim_start_matches("www.")) } else { title };
        let frag = doc.url.fragment.clone();
        let notice = if web && good && doc.script_only() { Some(doc_from_html(&final_url, &self.profile.script_page(&title, &final_url))) } else { None };
        let queue = if self.profile.settings.load_images { pending_images(&doc, MAX_IMAGES) } else { Vec::new() };
        let tab = &mut self.tabs[i];
        let scroll = match mode {
            Mode::New => { tab.nav.navigate(&final_url); 0 }
            Mode::Same => { tab.nav.replace_url(&final_url); tab.nav.current().map_or(0, |e| e.scroll) }
        };
        tab.nav.mark_visited(&final_url);
        if good && web && !tab.private { self.profile.record_visit(&final_url, &title); }
        tab.title = title;
        tab.img_queue = queue;
        tab.doc = Some(doc);
        tab.view = notice;
        tab.page = None;
        tab.pix.clear();
        self.session_dirty = true;
        if i == self.cur {
            self.active_field = None;
            self.matches.clear();
            self.relayout(cx);
            let pn = self.page_node;
            if let Some(ui) = cx.ui(self.win) { ui.set_page_scroll(pn, scroll); }
            if let Some(f) = frag.filter(|_| mode == Mode::New) { self.scroll_to_anchor(cx, &f); }
            self.show_title(cx);
            self.show_address(cx, false);
            self.show_state(cx);
        }
        self.save_profile(cx);
        self.refresh(cx);
    }

    /// Show `view` instead of the page itself.
    fn set_view(&mut self, cx: &mut Ctx, view: Option<Doc>) {
        self.active_field = None;
        let t = self.tab();
        t.view = view;
        t.page = None;
        self.relayout(cx);
        let pn = self.page_node;
        if let Some(ui) = cx.ui(self.win) { ui.set_page_scroll(pn, 0); }
    }

    fn save_scroll(&mut self, cx: &mut Ctx) {
        // While the history is already at another page, the shown one has no entry to write to.
        if self.tabs.is_empty() || self.tab().loading.as_ref().is_some_and(|l| l.steps != 0) { return; }
        let p = self.page_node;
        if let Some(y) = cx.ui(self.win).map(|ui| ui.page_scroll(p)) { self.tab().nav.set_scroll(y); }
    }

    fn scroll_to_anchor(&mut self, cx: &mut Ctx, name: &str) {
        let y = self.tab().page.as_ref().and_then(|p| p.anchor_y(name)).unwrap_or(0);
        let p = self.page_node;
        if let Some(ui) = cx.ui(self.win) { ui.set_page_scroll(p, y); }
    }

    /// Take over one page whose process has ended.
    fn collect_page(&mut self, cx: &mut Ctx) -> bool {
        for i in 0..self.tabs.len() {
            let Some(l) = &self.tabs[i].loading else { continue };
            let Some((status, out)) = cx.platform().poll_bytes(l.job) else { continue };
            let Some(l) = self.tabs[i].loading.take() else { continue };
            let mut style_plan = None;
            let result = if status == 0 {
                match (Url::parse(&l.url), Response::from_pipe(out)) {
                    (Some(u), Some(r)) => {
                        // Only the verified native fetch job reaches this path.
                        // Preserve the actual final URL before decoding the body.
                        let origin = external_styles::eligible_html(&r).then(|| r.final_url.clone());
                        let doc = from_response(&u, r);
                        if let (Ok(d), Some(origin)) = (&doc, origin) {
                            style_plan = external_styles::plan(&d.text, &origin).filter(|plan| {
                                // Only reconstruct a cascade whose inline sources exactly
                                // match the old parser's semantics. No silently lost rules.
                                plan.iter().filter_map(|source| match source {
                                    StyleSource::Inline(css) => Some(css),
                                    _ => None,
                                }).eq(d.dom.styles.iter())
                            });
                        }
                        doc
                    }
                    _ => Err(String::from(self.t("no_fetch"))),
                }
            } else {
                let why = String::from_utf8_lossy(&out);
                Err(String::from(if why.trim().is_empty() { self.t("no_fetch") } else { why.trim() }))
            };
            self.finish(cx, i, l.url, l.mode, result);
            if let Some(sources) = style_plan {
                self.tabs[i].styles = Some(StyleLoad { sources: sources.into(), sheet: Stylesheet::new(),
                    remaining: external_styles::MAX_TOTAL, accepted: false, pending: None });
            }
            return true;
        }
        false
    }

    fn cancel_styles(&mut self, cx: &mut Ctx, i: usize) {
        if let Some((job, _)) = self.tabs[i].styles.take().and_then(|style| style.pending) {
            cx.platform().forget(job);
        }
    }

    /// Await at most one stylesheet transfer per browser, including after a
    /// tab switch. As with other web jobs, a forgotten transfer may finish on
    /// its own but cannot update the UI. Start requests on the active tab and
    /// publish the combined cascade atomically.
    fn collect_styles(&mut self, cx: &mut Ctx) {
        for t in &mut self.tabs {
            let Some(style) = t.styles.as_mut() else { continue };
            let Some((job, _)) = style.pending.as_ref() else { continue };
            let Some((status, bytes)) = cx.platform().poll_bytes(*job) else { return };
            let (_, requested) = style.pending.take().unwrap();
            if status == 0 {
                if let Some(r) = Response::from_pipe(bytes).filter(|r|
                    external_styles::accepted(r, &requested, style.remaining))
                {
                    if let Ok(css) = core::str::from_utf8(&r.body) {
                        style.sheet.parse(css);
                        style.remaining -= r.body.len();
                        style.accepted = true;
                    }
                }
            }
        }

        let Some(mut style) = self.tabs[self.cur].styles.take() else { return };
        while let Some(source) = style.sources.pop_front() {
            match source {
                StyleSource::Inline(css) => style.sheet.parse(&css),
                StyleSource::External(url) if style.remaining != 0 => {
                    let address = url.without_fragment();
                    if self.profile.should_block(&address) { continue; }
                    if let Some(job) = cx.platform().run(&["/usr/bin/surf", "--fetch-style", &address]) {
                        style.pending = Some((job, url));
                        self.tabs[self.cur].styles = Some(style);
                        return;
                    }
                }
                StyleSource::External(_) | StyleSource::Skip => {}
            }
        }
        let tab = &mut self.tabs[self.cur];
        if style.accepted {
            if let Some(doc) = tab.doc.as_mut() { doc.sheet = style.sheet; }
            if tab.view.is_none() { self.layout_stale = true; }
        }
    }

    /// Take over one image and ask for the next ones of the current tab.
    fn collect_images(&mut self, cx: &mut Ctx) {
        for k in 0..self.images.len() {
            let Some((status, out)) = cx.platform().poll_bytes(self.images[k].job) else { continue };
            let j = self.images.remove(k);
            let r = if status == 0 { Response::from_pipe(out).filter(|r| r.status < 400) } else { None };
            if let Some(r) = r { self.add_image(cx, j.tab, &j.url, r.body); }
            return;
        }
        if self.images.len() >= IMAGE_JOBS || self.tab().img_queue.is_empty() { return; }
        let (url, tab) = { let t = self.tab(); (t.img_queue.remove(0), t.id) };
        if url.starts_with("data:") {
            if let Some((_, body)) = data_uri(&url) { self.add_image(cx, tab, &url, body); }
        } else if Url::parse(&url).is_some_and(|u| u.is_http()) && !self.profile.should_block(&url) {
            if let Some(job) = cx.platform().run(&["surf", "--fetch", &url]) { self.images.push(ImageJob { job, tab, url }); }
        }
    }

    fn add_image(&mut self, cx: &mut Ctx, tab: u32, url: &str, body: Vec<u8>) {
        let Some(i) = self.tabs.iter().position(|t| t.id == tab) else { return };
        let Some(img) = decode_image(body) else { return };
        let t = &mut self.tabs[i];
        t.pix.push((String::from(url), Rc::new(premultiply(&img.rgba))));
        if let Some(d) = t.doc.as_mut() { d.add_image(url, img); }
        if t.view.is_none() && i == self.cur { self.layout_stale = true; }
    }

    // --- layout and display list -----------------------------------------------------------

    fn relayout(&mut self, cx: &mut Ctx) {
        if self.tabs.is_empty() || self.tab().shown().is_none() { return; }
        let start = cx.platform().uptime_ms();
        self.layout_stale = false;
        let pn = self.page_node;
        let width = cx.ui(self.win).map(|ui| ui.node(pn).bounds.w).filter(|&w| w > 50)
            .or_else(|| cx.window_size(self.win).map(|s| s.0)).unwrap_or(900);
        self.layout_w = width;
        let mut cfg = Cfg::pixels();
        cfg.pad_x = 28;
        if self.profile.dark() {
            cfg.bg = Rgb(28, 27, 34);
            cfg.code_bg = Rgb(32, 32, 40);
        } else {
            cfg.bg = Rgb(255, 255, 255);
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
        let visited = |u: &str| tab.nav.is_visited(u);
        let mut page = if let (None, Some(doc), Some(fixture)) = (&tab.view, &tab.doc, &mut tab.fixture) {
            let snapshot = fixture.document.layout_for_script(&doc.sheet, &cfg, &mut m, &doc.url, width, &visited, &[]);
            let page = snapshot.page().clone();
            fixture.rendered = Some(snapshot);
            page
        } else {
            tab.view.as_ref().or(tab.doc.as_ref()).unwrap().layout(&cfg, &mut m, width, &visited)
        };
        if tab.fixture.is_none() || tab.view.is_some() {
            if let Some(old) = &tab.page { page.keep_fields(old); }
        }
        tab.page = Some(page);
        self.matches.clear();
        self.cur_match = 0;
        self.rebuild(cx);
        let end = cx.platform().uptime_ms();
        self.layout_after = end + (end - start.min(end)) * 10;
    }

    /// Display list from the current layout, find matches and form state.
    fn rebuild(&mut self, cx: &mut Ctx) {
        if self.tabs.is_empty() { return; }
        let i = self.cur.min(self.tabs.len() - 1);
        let Some(page) = &self.tabs[i].page else { return };
        let pix = &self.tabs[i].pix;
        let mut m = PxMeasure { t: cx.text(), base: self.base_px };
        let mut c = PageContent::new();
        c.height = page.height;
        // Fields and buttons belong to the page, not to the desk.
        let dark = self.profile.dark();
        let hair = if dark { Color::rgba(255, 255, 255, 60) } else { Color::rgba(0, 0, 0, 70) };
        let field_fill = if dark { Color::rgba(255, 255, 255, 14) } else { Color::rgba(0, 0, 0, 10) };
        let button_fill = if dark { Color::rgba(255, 255, 255, 30) } else { Color::rgba(0, 0, 0, 22) };
        let muted = if dark { Color::rgb(150, 154, 163) } else { Color::rgb(110, 112, 120) };
        let accent = Color::hex(u32::from_str_radix(self.profile.settings.accent.trim_start_matches('#'), 16).unwrap_or(0x0060df));
        for b in &page.boxes {
            use surf_engine::layout::BoxKind::*;
            let r = Rect::new(b.x, b.y, b.w, b.h);
            match b.kind {
                Fill | Bar | Rule => c.boxes.push(PageBox { rect: r, fill: Some(col(b.color)), stroke: None, radius: b.radius }),
                Border => c.boxes.push(PageBox { rect: r, fill: None, stroke: Some(col(b.color)), radius: b.radius }),
            }
            if let Some(l) = b.link { c.hits.push(PageHit { rect: r, id: l, cursor: CursorShape::Hand }); }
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
                                c.boxes.push(PageBox { rect: br, fill: Some(button_fill), stroke: Some(hair), radius: 4 });
                                c.runs.push(PageRun { x: br.x + 8, y: ty, text: fr.text.clone(), font: UI, size: self.base_px, color: fg, underline: false });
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
            Some(Ok(u)) => self.go_to(cx, &u),
            Some(Err(e)) => self.set_status(cx, e),
            None => {}
        }
    }

    fn activate(&mut self, cx: &mut Ctx, id: usize) {
        if (id as u32) < FIELD_HIT {
            let href = self.tab().page.as_ref().and_then(|p| p.links.get(id)).map(|l| l.href.clone());
            if let Some(h) = href { self.go_to(cx, &h); }
            return;
        }
        let i = id - FIELD_HIT as usize;
        let tab = &self.tabs[self.cur];
        let callback = tab.fixture.as_ref()
            .filter(|_| tab.view.is_none())
            .and_then(|fixture| fixture.rendered.as_ref().and_then(|page|
                fixture.document.click_listeners(page, FragKind::Button(i as u32)).ok()))
            .is_some_and(|listeners| listeners.as_slice() == [FIXTURE_CALLBACK]);
        if callback { self.run_fixture(cx, true); return; }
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
            Act::NewTab => self.open_tab(cx, START_PAGE, false),
            Act::Private => self.open_tab(cx, START_PAGE, true),
            Act::CloseTab => { let i = self.cur; self.close_tab(cx, i) }
            Act::Bookmarks => self.go_to(cx, "surf://bookmarks"),
            Act::History => self.go_to(cx, "surf://history"),
            Act::Protection => self.go_to(cx, "surf://protection"),
            Act::Settings => self.go_to(cx, "surf://settings"),
            Act::Help => self.go_to(cx, "surf://help"),
            Act::About => self.go_to(cx, "surf://about"),
            Act::Find => self.toggle_find(cx, true),
            Act::Reader => {
                let t = self.tab();
                let view = if t.view.is_some() { None } else { t.doc.as_ref().map(reader_doc) };
                self.set_view(cx, view);
            }
            Act::Source => {
                if let Some(v) = self.tab().doc.as_ref().filter(|d| !d.text.is_empty()).map(source_doc) { self.set_view(cx, Some(v)); }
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
                self.save_profile(cx);
                self.refresh(cx);
            }
        }
    }

    fn toggle_bookmark(&mut self, cx: &mut Ctx) {
        let (url, title) = { let t = self.tab(); (t.nav.current().map(|e| e.url.clone()).unwrap_or_default(), t.title.clone()) };
        if url.is_empty() || url.starts_with("surf:") { return; }
        self.profile.toggle_bookmark(&url, &title);
        self.save_profile(cx);
        self.refresh(cx);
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
            } else if mods.ctrl && matches!(key, Key::Char('v' | 'V')) {
                let clip = cx.clipboard();
                if let Some(f) = self.tabs[self.cur].page.as_mut().and_then(|p| p.fields.get_mut(i)) {
                    if f.rows > 1 { f.value.push_str(&clip); } else { f.value.extend(clip.chars().filter(|c| !c.is_control())); }
                }
                self.rebuild(cx);
                return true;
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
            Key::Escape if self.tab().loading.is_some() => { self.stop(cx); return true; }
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
                    // After the last one, the address bar.
                    let a = if next.is_some() { pn } else { self.addr };
                    if let Some(ui) = cx.ui(self.win) { ui.set_focus(Some(a)); ui.select_all(a); }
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
        self.save_scroll(cx);
        let t = self.tab();
        if !(if forward { t.nav.can_forward() } else { t.nav.can_back() }) { return; }
        // Pressed again before the page was there: one step more from where the history is now.
        let mut steps = if forward { 1 } else { -1 };
        if let Some(l) = t.loading.take() { steps += l.steps; cx.platform().forget(l.job); }
        let t = self.tab();
        let e = if forward { t.nav.forward() } else { t.nav.back() };
        let Some(url) = e.map(|e| e.url.clone()) else { return };
        let i = self.cur;
        self.load(cx, i, url, Mode::Same, steps);
    }

    fn reload_page(&mut self, cx: &mut Ctx) {
        self.save_scroll(cx);
        let i = self.cur;
        self.leave(cx, i);
        if let Some(u) = self.tab().nav.current().map(|e| e.url.clone()) { self.load(cx, i, u, Mode::Same, 0); }
    }
}

impl Application for Surf {
    fn info(&self) -> AppInfo { AppInfo::new("org.ospab.surf", "Surf", Icon::Network) }

    fn start(&mut self, cx: &mut Ctx, arg: Option<&str>) {
        self.load_profile(cx);
        let t = *cx.theme();
        self.profile.system_dark = is_dark(&t);
        let mut ui = Ui::new(Axis::Column, t.color.bg1);
        let root = ui.root();
        ui.gap(root, 0);

        self.strip = ui.tab_strip(root);
        ui.size(self.strip, Length::Fill(1), Length::Px(STRIP_H));

        // Toolbar.
        let bar = ui.row(root);
        ui.padding(bar, Insets::new(6, 6, 6, 6));
        ui.gap(bar, 4);
        ui.align(bar, Align::Start, Align::Center);
        self.back = ui.icon_button(bar, Icon::ChevronLeft);
        self.fwd = ui.icon_button(bar, Icon::ChevronRight);
        self.reload = ui.icon_button(bar, Icon::Reload);
        self.home = ui.icon_button(bar, Icon::Home);
        let address = ui.container(bar, Axis::Row, BoxStyle { bg: Some(t.color.field), border: Some(t.color.hairline_strong), radius: t.radius.md });
        ui.width(address, Length::Fill(1));
        ui.align(address, Align::Start, Align::Center);
        self.shield = ui.icon_button(address, Icon::Shield);
        self.addr = ui.bare_field(address, "", self.profile.t("address"));
        ui.width(self.addr, Length::Fill(1));
        self.bm = ui.icon_button(address, Icon::Star);
        self.menu = ui.icon_button(bar, Icon::Menu);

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
        let foot = ui.row(root);
        ui.padding(foot, Insets::new(10, 0, 4, 0));
        ui.align(foot, Align::Start, Align::Center);
        self.status = ui.label(foot, self.profile.t("status_ready"), TextRole::Caption);
        ui.width(self.status, Length::Fill(1));
        self.zoom = ui.button(foot, "100%", ButtonKind::Ghost);
        ui.set_focus(Some(self.addr));

        self.win = cx.open_window(WindowSpec::new("Surf", 1000, 680).min_size(480, 300).strip(STRIP_H), ui);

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
        self.cur = active.min(urls.len() - 1);
        let engine = self.profile.settings.search_url();
        for u in &urls {
            // Only the active tab is loaded now; the others load when selected.
            self.add_tab(false);
            let u = from_address_input(u, engine);
            let t = self.tabs.last_mut().unwrap();
            t.title = Url::parse(&u).filter(|u| u.is_http()).map(|u| u.host).unwrap_or_default();
            t.nav.navigate(&u);
        }
        self.show_tab(cx);
    }

    fn event(&mut self, cx: &mut Ctx, win: WinId, ev: &AppEvent) {
        if win != self.win && win != 0 { return; }
        match ev {
            AppEvent::CloseRequested => {
                for i in 0..self.tabs.len() { self.leave(cx, i); }
                self.save_profile(cx);
                cx.close_window(self.win)
            }
            AppEvent::Resized(..) => self.relayout(cx),
            AppEvent::Action(a) => match *a {
                Action::Clicked(n) if n == self.back => self.history(cx, false),
                Action::Clicked(n) if n == self.fwd => self.history(cx, true),
                Action::Clicked(n) if n == self.reload => if self.tab().loading.is_some() { self.stop(cx) } else { self.reload_page(cx) },
                Action::Clicked(n) if n == self.home => { let h = self.profile.settings.homepage.clone(); self.go_to(cx, &h); }
                Action::Clicked(n) if n == self.shield => self.run(cx, Act::Protection),
                Action::Clicked(n) if n == self.bm => self.toggle_bookmark(cx),
                Action::Clicked(n) if n == self.menu => self.open_menu(cx),
                Action::Clicked(n) if n == self.zoom => self.run(cx, Act::ZoomReset),
                Action::Clicked(n) if n == self.strip => self.run(cx, Act::NewTab),
                Action::Closed(n, i) if n == self.strip => self.close_tab(cx, i),
                Action::Selected(n, i) if n == self.strip => self.switch_tab(cx, i),
                Action::Clicked(n) if n == self.find_close => self.toggle_find(cx, false),
                Action::MenuChosen(n, i) if n == self.menu => {
                    if let Some(Some(act)) = self.menu_acts.get(i).copied() { self.run(cx, act); }
                }
                Action::Submitted(n) if n == self.addr => {
                    let p = self.page_node;
                    let t = cx.ui(self.win).map(|u| { u.set_focus(Some(p)); String::from(u.text(n)) }).unwrap_or_default();
                    match t.trim() {
                        FIXTURE_URL => self.open_fixture(cx, false),
                        VITE_URL => self.open_fixture(cx, true),
                        _ => self.go_to(cx, &t),
                    }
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
        if self.tabs.is_empty() || self.collect_page(cx) { return; }
        self.collect_fixture(cx);
        let dark = is_dark(cx.theme());
        if dark != self.profile.system_dark {
            self.profile.system_dark = dark;
            self.save_scroll(cx);
            self.show_tab(cx);
            return;
        }
        // The window was resized: lay the page out again for the new width.
        if self.tab().shown().is_some() {
            let pn = self.page_node;
            let w = cx.ui(self.win).map_or(0, |u| u.node(pn).bounds.w);
            if w > 50 && (w - self.layout_w).abs() > 2 { self.relayout(cx); return; }
        }
        self.collect_styles(cx);
        self.collect_images(cx);
        if self.layout_stale && cx.platform().uptime_ms() >= self.layout_after { self.relayout(cx); }
        self.save_profile(cx);
    }
}
