// SPDX-License-Identifier: AGPL-3.0-only
//! User data of the browser (settings, bookmarks, history, session), tracker blocking and the
//! internal `surf://` pages. Storage is plain text; the front end reads and writes the files.
//!
//! Internal pages are HTML built here and shown by the normal layout. Their links of the form
//! `surf://do/<command>/<args>` change the profile: see [`Profile::apply`].

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::i18n::{tr, Lang};

pub const SEARCH_ENGINES: &[(&str, &str, &str)] = &[
    ("google", "Google", "https://www.google.com/search?q=%s"),
    ("yandex", "Yandex", "https://yandex.ru/search/?text=%s"),
    ("duckduckgo", "DuckDuckGo", "https://duckduckgo.com/html/?q=%s"),
    ("bing", "Bing", "https://www.bing.com/search?q=%s"),
];

pub const ACCENTS: &[(&str, &str)] = &[("#0060df", "blue"), ("#12bc00", "green"), ("#e22850", "red"), ("#ff9400", "orange"), ("#9059ff", "violet")];

/// Ad and analytics domains; subdomains are blocked too (same list as the Python Surf).
pub const BLOCKED_DOMAINS: &[&str] = &[
    "google-analytics.com", "googletagmanager.com", "doubleclick.net", "googlesyndication.com", "adservice.google.com",
    "an.yandex.ru", "mc.yandex.ru", "adfox.ru", "criteo.com", "criteo.net", "connect.facebook.net", "scorecardresearch.com",
    "hotjar.com", "clarity.ms", "ads.twitter.com", "moatads.com", "outbrain.com", "taboola.com", "rubiconproject.com",
    "adsystem.com", "advertising.com", "admob.com", "trafficjunky.com", "openx.net", "pubmatic.com", "adnxs.com",
];

/// The listed domain that `host` belongs to.
pub fn find_blocked_domain(host: &str) -> Option<&'static str> {
    let h = host.to_ascii_lowercase();
    let mut rest: &str = &h;
    loop {
        if let Some(d) = BLOCKED_DOMAINS.iter().find(|d| **d == rest) { return Some(d); }
        match rest.find('.') { Some(i) => rest = &rest[i + 1..], None => return None }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Theme {
    /// Like the desktop.
    System,
    Light,
    Dark,
}

impl Theme {
    pub fn code(self) -> &'static str { match self { Theme::System => "system", Theme::Light => "light", Theme::Dark => "dark" } }
}

#[derive(Clone, Debug)]
pub struct Settings {
    pub lang: Lang,
    pub theme: Theme,
    pub accent: String,
    pub engine: String,
    pub homepage: String,
    pub block_trackers: bool,
    pub save_history: bool,
    pub restore_session: bool,
    pub load_images: bool,
    /// Per host zoom in percent.
    pub zoom: Vec<(String, u16)>,
}

impl Default for Settings {
    fn default() -> Settings {
        Settings {
            lang: Lang::En, theme: Theme::System, accent: String::from("#0060df"), engine: String::from("duckduckgo"), // has a version without scripts
            homepage: String::from("surf://welcome"), block_trackers: true, save_history: true, restore_session: true,
            load_images: true, zoom: Vec::new(),
        }
    }
}

impl Settings {
    pub fn search_url(&self) -> &'static str {
        SEARCH_ENGINES.iter().find(|e| e.0 == self.engine).map_or(SEARCH_ENGINES[0].2, |e| e.2)
    }

    pub fn zoom_for(&self, host: &str) -> u16 { self.zoom.iter().find(|z| z.0 == host).map_or(100, |z| z.1) }

    pub fn set_zoom(&mut self, host: &str, pct: u16) {
        self.zoom.retain(|z| z.0 != host);
        if pct != 100 { self.zoom.push((String::from(host), pct)); }
    }

    pub fn set(&mut self, key: &str, v: &str) {
        let b = v == "1" || v == "on";
        match key {
            "lang" => self.lang = Lang::from_code(v),
            "theme" => self.theme = match v { "light" => Theme::Light, "dark" => Theme::Dark, _ => Theme::System },
            "accent" => if v.len() == 7 && v.starts_with('#') { self.accent = String::from(v) },
            "engine" => if SEARCH_ENGINES.iter().any(|e| e.0 == v) { self.engine = String::from(v) },
            "homepage" => self.homepage = String::from(v),
            "block" => self.block_trackers = b,
            "history" => self.save_history = b,
            "restore" => self.restore_session = b,
            "images" => self.load_images = b,
            _ => if let Some(h) = key.strip_prefix("zoom.") {
                if let Ok(p) = v.parse::<u16>() { self.set_zoom(h, p.clamp(30, 300)); }
            },
        }
    }

    pub fn to_text(&self) -> String {
        let f = |b: bool| if b { "1" } else { "0" };
        let mut s = format!(
            "lang={}\ntheme={}\naccent={}\nengine={}\nhomepage={}\nblock={}\nhistory={}\nrestore={}\nimages={}\n",
            self.lang.code(), self.theme.code(), self.accent, self.engine, self.homepage,
            f(self.block_trackers), f(self.save_history), f(self.restore_session), f(self.load_images)
        );
        for (h, p) in &self.zoom { s.push_str(&format!("zoom.{}={}\n", h, p)); }
        s
    }

    pub fn from_text(t: &str) -> Settings {
        let mut s = Settings::default();
        for l in t.lines() { if let Some((k, v)) = l.split_once('=') { s.set(k.trim(), v.trim()); } }
        s
    }
}

#[derive(Clone, Debug)]
pub struct HistEntry {
    pub url: String,
    pub title: String,
    pub count: u32,
}

#[derive(Clone, Debug)]
pub struct Bookmark {
    pub title: String,
    pub url: String,
}

fn clean(s: &str) -> String { s.chars().map(|c| if c == '\t' || c == '\n' || c == '\r' { ' ' } else { c }).collect() }

#[derive(Default)]
pub struct Profile {
    pub settings: Settings,
    /// Oldest first.
    pub history: Vec<HistEntry>,
    pub bookmarks: Vec<Bookmark>,
    pub blocked: Vec<(String, u32)>,
    pub dirty: bool,
    /// The desktop is dark now (`Theme::System` follows it).
    pub system_dark: bool,
}

const HISTORY_MAX: usize = 500;

/// On the start page while there is no history: sites that work without scripts.
const SUGGESTED: &[(&str, &str)] = &[
    ("Wikipedia", "https://en.wikipedia.org/wiki/Main_Page"),
    ("Hacker News", "https://news.ycombinator.com/"),
    ("OSDev Wiki", "https://wiki.osdev.org/Main_Page"),
    ("Lobsters", "https://lobste.rs/"),
];

/// Shortcuts of the desktop version, and what they do (text keys).
const SHORTCUTS: &[(&str, &str)] = &[
    ("Ctrl+L", "go_address"), ("Ctrl+T", "new_tab"), ("Ctrl+Shift+P", "private_tab"), ("Ctrl+W", "close_tab"), ("Ctrl+Tab", "next_tab"),
    ("Alt+\u{2190}", "back"), ("Alt+\u{2192}", "forward"), ("F5", "reload"), ("Esc", "stop"),
    ("Ctrl+D", "add_bookmark"), ("Ctrl+H", "history"), ("Ctrl+F", "find"), ("Ctrl+Alt+R", "reader"), ("Ctrl+U", "source"),
    ("Ctrl++", "zoom_in"), ("Ctrl+-", "zoom_out"), ("Ctrl+0", "zoom_reset"),
];

struct Colors {
    bg: &'static str,
    card: &'static str,
    text: &'static str,
    muted: &'static str,
    border: &'static str,
}

impl Profile {
    pub fn new() -> Profile { Profile::default() }

    pub fn lang(&self) -> Lang { self.settings.lang }
    pub fn t(&self, key: &str) -> &'static str { tr(self.settings.lang, key) }

    pub fn is_bookmarked(&self, url: &str) -> bool { self.bookmarks.iter().any(|b| b.url == url) }

    pub fn toggle_bookmark(&mut self, url: &str, title: &str) -> bool {
        self.dirty = true;
        if let Some(i) = self.bookmarks.iter().position(|b| b.url == url) { self.bookmarks.remove(i); false }
        else { self.bookmarks.push(Bookmark { title: clean(if title.is_empty() { url } else { title }), url: clean(url) }); true }
    }

    pub fn record_visit(&mut self, url: &str, title: &str) {
        if !self.settings.save_history || url.starts_with("surf:") || url.starts_with("about:") { return; }
        self.dirty = true;
        let key = url.split('#').next().unwrap_or(url);
        if let Some(i) = self.history.iter().position(|h| h.url == key) {
            let mut e = self.history.remove(i);
            e.count += 1;
            if !title.is_empty() { e.title = clean(title); }
            self.history.push(e);
        } else {
            self.history.push(HistEntry { url: clean(key), title: clean(title), count: 1 });
            if self.history.len() > HISTORY_MAX { self.history.remove(0); }
        }
    }

    pub fn note_blocked(&mut self, domain: &str) {
        match self.blocked.iter_mut().find(|b| b.0 == domain) {
            Some(b) => b.1 += 1,
            None => self.blocked.push((String::from(domain), 1)),
        }
    }

    pub fn blocked_total(&self) -> u32 { self.blocked.iter().map(|b| b.1).sum() }

    /// True (and counted) if `url` goes to a blocked domain and blocking is on.
    pub fn should_block(&mut self, url: &str) -> bool {
        if !self.settings.block_trackers { return false; }
        let Some(u) = crate::url::Url::parse(url) else { return false };
        match find_blocked_domain(&u.host) { Some(d) => { self.note_blocked(d); true } None => false }
    }

    /// Most visited, at most `n`.
    pub fn top_sites(&self, n: usize) -> Vec<&HistEntry> {
        let mut v: Vec<&HistEntry> = self.history.iter().collect();
        v.sort_by(|a, b| b.count.cmp(&a.count));
        v.truncate(n);
        v
    }

    // --- storage ---------------------------------------------------------------------------

    pub fn history_text(&self) -> String {
        self.history.iter().map(|h| format!("{}\t{}\t{}\n", h.url, h.title, h.count)).collect()
    }
    pub fn load_history(&mut self, t: &str) {
        self.history = t.lines().filter_map(|l| {
            let mut p = l.split('\t');
            let url = p.next()?;
            if url.is_empty() { return None; }
            Some(HistEntry { url: String::from(url), title: String::from(p.next().unwrap_or("")), count: p.next().and_then(|c| c.parse().ok()).unwrap_or(1) })
        }).collect();
    }
    pub fn bookmarks_text(&self) -> String {
        self.bookmarks.iter().map(|b| format!("{}\t{}\n", b.title, b.url)).collect()
    }
    pub fn load_bookmarks(&mut self, t: &str) {
        self.bookmarks = t.lines().filter_map(|l| {
            let (title, url) = l.split_once('\t')?;
            Some(Bookmark { title: String::from(title), url: String::from(url) })
        }).collect();
    }

    // --- commands from internal pages ------------------------------------------------------

    /// Run `surf://do/<path>`. Returns true if the profile changed.
    pub fn apply(&mut self, path: &str) -> bool {
        let path = path.replace("%23", "#");
        let p: Vec<&str> = path.trim_matches('/').split('/').collect();
        self.dirty = true;
        match p.as_slice() {
            ["set", k, v] => { self.settings.set(k, v); true }
            ["bookmark-del", i] => { if let Ok(i) = i.parse::<usize>() { if i < self.bookmarks.len() { self.bookmarks.remove(i); } } true }
            ["history-clear"] => { self.history.clear(); true }
            ["history-del", i] => { if let Ok(i) = i.parse::<usize>() { if i < self.history.len() { self.history.remove(i); } } true }
            ["blocked-clear"] => { self.blocked.clear(); true }
            _ => { self.dirty = false; false }
        }
    }

    // --- pages -----------------------------------------------------------------------------

    pub fn dark(&self) -> bool {
        match self.settings.theme { Theme::System => self.system_dark, t => t == Theme::Dark }
    }

    /// The colours of the PyQt surf.
    fn colors(&self) -> Colors {
        if self.dark() { Colors { bg: "#1c1b22", card: "#2b2a33", text: "#fbfbfe", muted: "#a4a4b2", border: "#3d3c4a" } }
        else { Colors { bg: "#f9f9fb", card: "#ffffff", text: "#15141a", muted: "#5b5b66", border: "#e0e0e6" } }
    }

    /// The accent as a text colour: paler on a dark page.
    fn accent_text(&self) -> String {
        let v = u32::from_str_radix(self.settings.accent.trim_start_matches('#'), 16).unwrap_or(0x0060DF);
        if !self.dark() { return format!("#{:06x}", v); }
        let f = |sh: u32| { let c = v >> sh & 255; c + (255 - c) * 45 / 100 };
        format!("#{:02x}{:02x}{:02x}", f(16), f(8), f(0))
    }

    /// Start of an internal page: title, style and an open column.
    fn head(&self, title: &str) -> String {
        let c = self.colors();
        format!("<title>{}</title><style>
            body{{background:{bg};color:{text}}}
            .wrap{{max-width:860px;margin:0 auto}}
            .card{{background:{card};border:1px solid {border};border-radius:10px;padding:14px 18px;margin:0 0 12px 0}}
            .grid{{display:grid;grid-template-columns:repeat(auto-fill,minmax(180px,1fr));gap:12px}}
            .pair{{display:grid;grid-template-columns:260px 1fr;gap:10px;padding:4px 0}}
            .entry{{display:grid;grid-template-columns:1fr 90px;gap:10px;padding:4px 0}}
            .tile{{display:block;background:{card};border:1px solid {border};border-radius:10px;padding:14px;color:{text};text-decoration:none}}
            .letter{{font-size:22px;font-weight:bold;color:{acc}}}
            .name{{font-weight:bold}}
            .muted{{color:{muted};font-size:14px}}
            .link{{color:{acc};text-decoration:none}}
            .opt{{color:{acc};text-decoration:none;padding:0 14px 0 0}}
            .cur{{color:{text};font-weight:bold;padding:0 14px 0 0}}
            .off{{color:{muted};text-decoration:none}}
            </style><body><div class=wrap>", esc(title), bg = c.bg, text = c.text, card = c.card, border = c.border, muted = c.muted, acc = self.accent_text())
    }

    /// Head, links to the other internal pages and the title.
    fn sheet(&self, host: &str) -> String {
        let mut s = self.head(self.t(host));
        s.push_str("<p>");
        for (u, k) in [("welcome", "home"), ("history", "history"), ("bookmarks", "bookmarks"), ("protection", "protection"), ("settings", "settings"), ("help", "help"), ("about", "about")] {
            if u == host { s.push_str(&format!("<span class=cur>{}</span> ", self.t(k))); }
            else { s.push_str(&format!("<a class=opt href=\"surf://{}\">{}</a> ", u, self.t(k))); }
        }
        s.push_str(&format!("</p><h2>{}</h2>", self.t(host)));
        s
    }

    fn entry(&self, url: &str, title: &str, note: &str, remove: &str) -> String {
        let label = if title.is_empty() { url } else { title };
        format!("<div class=entry><div><a class=link href=\"{}\">{}</a><br><span class=muted>{}{}</span></div><div><a class=off href=\"surf://do/{}\">{}</a></div></div>",
            esc(url), esc(&short(label, 80)), esc(&host_of(url)), note, remove, self.t("remove"))
    }

    fn tiles(&self, h: &mut String, title: &str, sites: &[(String, String)]) {
        if sites.is_empty() { return; }
        h.push_str(&format!("<p class=muted>{}</p><div class=grid>", self.t(title)));
        for (name, url) in sites {
            let host = host_of(url);
            let name = if name.is_empty() { &host } else { name };
            let letter: String = name.chars().next().map(|c| c.to_uppercase().collect()).unwrap_or_default();
            h.push_str(&format!("<a class=tile href=\"{}\"><div class=letter>{}</div><div class=name>{}</div><div class=muted>{}</div></a>",
                esc(url), esc(&letter), esc(&short(name, 20)), esc(&short(host.trim_start_matches("www."), 24))));
        }
        h.push_str("</div>");
    }

    /// In place of a page that did not load. `surf://do/retry` is for the front end.
    pub fn error_page(&self, url: &str, why: &str) -> String {
        let mut h = self.head(self.t("err_title"));
        h.push_str(&format!("<h2>{}</h2><div class=card><p class=name>{}</p><p>{} {}</p></div><p><a class=link href=\"surf://do/retry\">{}</a></p>",
            self.t("err_title"), esc(&short(url, 100)), self.t("err_note"), esc(why), self.t("try_again")));
        h
    }

    /// In place of a page that is empty without its scripts. `surf://do/show` is for the front end.
    pub fn script_page(&self, title: &str, url: &str) -> String {
        let mut h = self.head(title);
        h.push_str(&format!("<h2>{}</h2><div class=card><p class=name>{}</p><p>{}</p></div><p><a class=link href=\"surf://do/show\">{}</a></p>",
            self.t("js_title"), esc(&short(url, 100)), self.t("js_note"), self.t("show_anyway")));
        h
    }

    /// HTML of `surf://<host>`; `None` for an unknown page.
    pub fn page(&self, host: &str) -> Option<String> {
        let t = |k| self.t(k);
        let mut h;
        match host {
            "welcome" | "newtab" => {
                h = self.head(t("new_tab"));
                h.push_str(&format!("<div style=\"text-align:center\"><div style=\"font-size:54px;font-weight:bold;padding:24px 0 0 0\">surf</div><p class=muted>{}</p>", t("welcome_sub")));
                let engine = self.settings.search_url();
                let (base, q) = engine.split_once('?').unwrap_or((engine, "q=%s"));
                let name = q.split('=').next().unwrap_or("q");
                h.push_str(&format!("<form action=\"{}\"><input type=\"search\" name=\"{}\" size=\"44\" placeholder=\"{}\"> <input type=\"submit\" value=\"{}\"></form></div>", esc(base), esc(name), t("search"), t("search")));
                let top: Vec<_> = self.top_sites(8).into_iter().map(|e| (e.title.clone(), e.url.clone())).collect();
                let marks: Vec<_> = self.bookmarks.iter().filter(|b| !top.iter().any(|t| t.1 == b.url)).take(8).map(|b| (b.title.clone(), b.url.clone())).collect();
                if top.is_empty() && marks.is_empty() {
                    self.tiles(&mut h, "suggested", &SUGGESTED.iter().map(|s| (String::from(s.0), String::from(s.1))).collect::<Vec<_>>());
                }
                self.tiles(&mut h, "top_sites", &top);
                self.tiles(&mut h, "bookmarks", &marks);
            }
            "history" => {
                h = self.sheet("history");
                if self.history.is_empty() { h.push_str(&format!("<p class=muted>{}</p>", t("no_history"))); return Some(h); }
                h.push_str(&format!("<p><a class=link href=\"surf://do/history-clear\">{}</a></p><div class=card>", t("clear_history")));
                for (i, e) in self.history.iter().enumerate().rev().take(200) {
                    h.push_str(&self.entry(&e.url, &e.title, &format!(" \u{00B7} {} {}", e.count, t("visits")), &format!("history-del/{}", i)));
                }
                h.push_str("</div>");
            }
            "bookmarks" => {
                h = self.sheet("bookmarks");
                if self.bookmarks.is_empty() { h.push_str(&format!("<p class=muted>{}</p>", t("no_bookmarks"))); return Some(h); }
                h.push_str("<div class=card>");
                for (i, b) in self.bookmarks.iter().enumerate() { h.push_str(&self.entry(&b.url, &b.title, "", &format!("bookmark-del/{}", i))); }
                h.push_str("</div>");
            }
            "settings" => {
                h = self.sheet("settings");
                let s = &self.settings;
                let opt = |name: &str, key: &str, val: &str, cur: bool| -> String {
                    if cur { format!("<span class=cur>{}</span> ", name) } else { format!("<a class=opt href=\"surf://do/set/{}/{}\">{}</a> ", key, val, name) }
                };
                let mut row = |label: &str, options: String| h.push_str(&format!("<div class=pair><div>{}</div><div>{}</div></div>", self.t(label), options));
                row("language", opt("Русский", "lang", "ru", s.lang == Lang::Ru) + &opt("English", "lang", "en", s.lang == Lang::En));
                row("theme", [("as_system", Theme::System), ("light", Theme::Light), ("dark", Theme::Dark)].iter().map(|&(k, v)| opt(t(k), "theme", v.code(), s.theme == v)).collect());
                row("accent", ACCENTS.iter().map(|(hex, name)| opt(name, "accent", &hex.replace('#', "%23"), s.accent == *hex)).collect());
                row("search_engine", SEARCH_ENGINES.iter().map(|(id, name, _)| opt(name, "engine", id, s.engine == *id)).collect());
                for (label, key, cur) in [("save_history", "history", s.save_history), ("restore_session", "restore", s.restore_session), ("block_trackers", "block", s.block_trackers), ("load_images", "images", s.load_images)] {
                    row(label, opt(t("on"), key, "1", cur) + &opt(t("off"), key, "0", !cur));
                }
                row("homepage", esc(&s.homepage));
            }
            "protection" => {
                h = self.sheet("protection");
                h.push_str(&format!("<div class=card><p>{}</p><p>{}: <b>{}</b></p><p>{}: <b>{}</b></p>", t("prot_note"), t("block_trackers"),
                    if self.settings.block_trackers { t("on") } else { t("off") }, t("blocked_total"), self.blocked_total()));
                if self.blocked.is_empty() { h.push_str(&format!("<p class=muted>{}</p>", t("blocked_none"))); }
                for (d, n) in &self.blocked { h.push_str(&format!("<p>{}: {}</p>", esc(d), n)); }
                h.push_str(&format!("</div><h3>{} ({})</h3><p class=muted>{}</p>", t("blocked_list"), BLOCKED_DOMAINS.len(), BLOCKED_DOMAINS.join(", ")));
            }
            "help" => {
                h = self.sheet("help");
                h.push_str(&format!("<p>{}</p><div class=card>", t("help_text")));
                for (keys, what) in SHORTCUTS { h.push_str(&format!("<div class=pair><div class=name>{}</div><div>{}</div></div>", keys, t(what))); }
                h.push_str("</div>");
            }
            "about" => {
                h = self.sheet("about");
                h.push_str(&format!("<div class=card><p class=name>surf {}</p><p>{}</p><p class=muted>ospab foundation</p></div>", env!("CARGO_PKG_VERSION"), t("about_text")));
            }
            _ => return None,
        }
        Some(h)
    }
}

fn host_of(url: &str) -> String { crate::url::Url::parse(url).map(|u| u.host).unwrap_or_default() }

fn short(s: &str, n: usize) -> String {
    if s.chars().count() <= n { String::from(s) } else { let mut t: String = s.chars().take(n - 1).collect(); t.push('\u{2026}'); t }
}

pub fn esc(s: &str) -> String {
    let mut o = String::with_capacity(s.len());
    for c in s.chars() {
        match c { '&' => o.push_str("&amp;"), '<' => o.push_str("&lt;"), '>' => o.push_str("&gt;"), '"' => o.push_str("&quot;"), _ => o.push(c) }
    }
    o
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn blocklist_matches_subdomains() {
        assert_eq!(find_blocked_domain("a.b.mc.yandex.ru"), Some("mc.yandex.ru"));
        assert_eq!(find_blocked_domain("DoubleClick.net"), Some("doubleclick.net"));
        assert_eq!(find_blocked_domain("yandex.ru"), None);
        assert_eq!(find_blocked_domain("notdoubleclick.net"), None);
    }

    #[test]
    fn settings_round_trip_and_actions() {
        let mut p = Profile::new();
        assert!(p.apply("set/lang/en"));
        p.apply("set/zoom.example.org/150");
        p.apply("set/engine/bing");
        let t = p.settings.to_text();
        let s = Settings::from_text(&t);
        assert_eq!(s.lang, Lang::En);
        assert_eq!(s.zoom_for("example.org"), 150);
        assert_eq!(s.engine, "bing");
        assert!(!p.apply("nonsense"));
    }

    #[test]
    fn theme_follows_the_system_until_chosen() {
        let mut p = Profile::new();
        p.system_dark = true;
        assert!(p.dark() && p.page("settings").unwrap().contains("background:#1c1b22"));
        assert!(p.apply("/set/theme/light"));
        assert!(!p.dark() && p.page("settings").unwrap().contains("background:#f9f9fb"));
        assert_eq!(Settings::from_text(&p.settings.to_text()).theme, Theme::Light);
        assert!(p.error_page("http://a/<b>", "x").contains("a/&lt;b&gt;"));
        for (_, k) in SHORTCUTS { assert_ne!(p.t(k), "?", "{}", k); }
    }

    #[test]
    fn history_bookmarks_and_pages() {
        let mut p = Profile::new();
        p.record_visit("http://a.org/#x", "A");
        p.record_visit("http://a.org/", "A2");
        p.record_visit("surf://welcome", "");
        assert_eq!(p.history.len(), 1);
        assert_eq!(p.history[0].count, 2);
        let t = p.history_text();
        let mut q = Profile::new();
        q.load_history(&t);
        assert_eq!(q.history[0].title, "A2");
        assert!(p.toggle_bookmark("http://a.org/", "A"));
        assert!(!p.toggle_bookmark("http://a.org/", "A"));
        for h in ["welcome", "history", "bookmarks", "settings", "protection", "help", "about"] { assert!(p.page(h).is_some(), "{}", h); }
        assert!(p.page("nope").is_none());
        assert!(p.should_block("https://x.doubleclick.net/a"));
        assert_eq!(p.blocked_total(), 1);
    }
}
