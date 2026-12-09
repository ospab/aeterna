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

#[derive(Clone, Debug)]
pub struct Settings {
    pub lang: Lang,
    pub dark: bool,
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
            lang: Lang::En, dark: true, accent: String::from("#0060df"), engine: String::from("google"),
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
            "theme" => self.dark = v != "light",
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
            self.lang.code(), if self.dark { "dark" } else { "light" }, self.accent, self.engine, self.homepage,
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
}

const HISTORY_MAX: usize = 500;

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

    fn colors(&self) -> (&'static str, &'static str, &'static str, &'static str) {
        // page bg, text, muted, card bg
        if self.settings.dark { ("#1a1a20", "#fbfbfe", "#a4a4b2", "#24242d") } else { ("#f9f9fb", "#15141a", "#5b5b66", "#ffffff") }
    }

    fn head(&self, title: &str) -> String {
        let (bg, fg, _, _) = self.colors();
        format!("<title>{}</title><body style=\"background:{};color:{}\">", esc(title), bg, fg)
    }

    fn nav_links(&self) -> String {
        let a = &self.settings.accent;
        let mut s = String::from("<p>");
        for (u, k) in [("welcome", "home"), ("history", "history"), ("bookmarks", "bookmarks"), ("protection", "protection"), ("settings", "settings"), ("help", "help"), ("about", "about")] {
            s.push_str(&format!("<a href=\"surf://{}\" style=\"color:{};padding:0 10px 0 0\">{}</a> ", u, a, self.t(k)));
        }
        s.push_str("</p><hr>");
        s
    }

    /// HTML of `surf://<host>`; `None` for an unknown page.
    pub fn page(&self, host: &str) -> Option<String> {
        let (_, _, muted, card) = self.colors();
        let acc = &self.settings.accent;
        let t = |k| self.t(k);
        let mut h;
        match host {
            "welcome" | "newtab" => {
                h = self.head("surf");
                h.push_str(&format!("<h1 style=\"text-align:center;color:{}\">surf</h1><p style=\"text-align:center;color:{}\">{}</p>", acc, muted, t("welcome_sub")));
                let engine = self.settings.search_url();
                let (base, q) = engine.split_once('?').unwrap_or((engine, "q=%s"));
                let name = q.split('=').next().unwrap_or("q");
                h.push_str(&format!("<form action=\"{}\" style=\"text-align:center\"><input type=\"search\" name=\"{}\" size=\"44\" placeholder=\"{}\"> <input type=\"submit\" value=\"{}\"></form>", esc(base), esc(name), t("address"), t("search")));
                h.push_str(&format!("<h3 style=\"text-align:center;color:{}\">{}</h3><div style=\"text-align:center\">", muted, t("top_sites")));
                let top = self.top_sites(8);
                if top.is_empty() { h.push_str(&format!("<p style=\"color:{}\">{}</p>", muted, t("no_sites"))); }
                for e in top {
                    let label = if e.title.is_empty() { host_of(&e.url) } else { e.title.clone() };
                    h.push_str(&format!("<a href=\"{}\" style=\"display:inline-block;background:{};padding:14px 18px;margin:6px;color:{}\">{}</a> ", esc(&e.url), card, acc, esc(&short(&label, 24))));
                }
                h.push_str("</div>");
                h.push_str(&self.nav_links());
            }
            "history" => {
                h = self.head(t("history"));
                h.push_str(&self.nav_links());
                h.push_str(&format!("<h2>{}</h2><p><a href=\"surf://do/history-clear\" style=\"color:{}\">{}</a></p>", t("history"), acc, t("clear_history")));
                if self.history.is_empty() { h.push_str(&format!("<p style=\"color:{}\">{}</p>", muted, t("no_history"))); }
                for (i, e) in self.history.iter().enumerate().rev().take(200) {
                    let label = if e.title.is_empty() { e.url.clone() } else { e.title.clone() };
                    h.push_str(&format!("<p><a href=\"{}\" style=\"color:{}\">{}</a> <span style=\"color:{}\">{} - {} {}</span> <a href=\"surf://do/history-del/{}\" style=\"color:{}\">[{}]</a></p>",
                        esc(&e.url), acc, esc(&short(&label, 70)), muted, esc(&host_of(&e.url)), e.count, t("visits"), i, muted, t("remove")));
                }
            }
            "bookmarks" => {
                h = self.head(t("bookmarks"));
                h.push_str(&self.nav_links());
                h.push_str(&format!("<h2>{}</h2>", t("bookmarks")));
                if self.bookmarks.is_empty() { h.push_str(&format!("<p style=\"color:{}\">{}</p>", muted, t("no_bookmarks"))); }
                for (i, b) in self.bookmarks.iter().enumerate() {
                    h.push_str(&format!("<p><a href=\"{}\" style=\"color:{}\">{}</a> <span style=\"color:{}\">{}</span> <a href=\"surf://do/bookmark-del/{}\" style=\"color:{}\">[{}]</a></p>",
                        esc(&b.url), acc, esc(&short(&b.title, 70)), muted, esc(&host_of(&b.url)), i, muted, t("remove")));
                }
            }
            "settings" => {
                h = self.head(t("settings"));
                h.push_str(&self.nav_links());
                h.push_str(&format!("<h2>{}</h2>", t("settings")));
                let s = &self.settings;
                let opt = |name: &str, key: &str, val: &str, cur: bool| -> String {
                    if cur { format!("<b style=\"color:{}\">[{}]</b> ", acc, name) } else { format!("<a href=\"surf://do/set/{}/{}\" style=\"color:{}\">{}</a> ", key, val, acc, name) }
                };
                h.push_str(&format!("<p>{}: ", t("language")));
                h.push_str(&opt("Русский", "lang", "ru", s.lang == Lang::Ru));
                h.push_str(&opt("English", "lang", "en", s.lang == Lang::En));
                h.push_str(&format!("</p><p>{}: ", t("theme")));
                h.push_str(&opt(t("dark"), "theme", "dark", s.dark));
                h.push_str(&opt(t("light"), "theme", "light", !s.dark));
                h.push_str(&format!("</p><p>{}: ", t("accent")));
                for (hex, name) in ACCENTS { h.push_str(&opt(name, "accent", &hex.replace('#', "%23"), s.accent == *hex)); }
                h.push_str(&format!("</p><p>{}: ", t("search_engine")));
                for (id, name, _) in SEARCH_ENGINES { h.push_str(&opt(name, "engine", id, s.engine == *id)); }
                for (label, key, cur) in [("save_history", "history", s.save_history), ("restore_session", "restore", s.restore_session), ("block_trackers", "block", s.block_trackers), ("load_images", "images", s.load_images)] {
                    h.push_str(&format!("</p><p>{}: ", t(label)));
                    h.push_str(&opt(t("on"), key, "1", cur));
                    h.push_str(&opt(t("off"), key, "0", !cur));
                }
                h.push_str(&format!("</p><p>{}: {}</p>", t("homepage"), esc(&s.homepage)));
            }
            "protection" => {
                h = self.head(t("protection"));
                h.push_str(&self.nav_links());
                h.push_str(&format!("<h2>{}</h2><p>{}</p><p>{}: <b>{}</b> ({})</p>", t("protection"), t("prot_note"), t("block_trackers"),
                    if self.settings.block_trackers { t("on") } else { t("off") }, BLOCKED_DOMAINS.len()));
                h.push_str(&format!("<p>{}: <b>{}</b></p>", t("blocked_total"), self.blocked_total()));
                if self.blocked.is_empty() { h.push_str(&format!("<p style=\"color:{}\">{}</p>", muted, t("blocked_none"))); }
                for (d, n) in &self.blocked { h.push_str(&format!("<p>{} - {}</p>", esc(d), n)); }
                h.push_str(&format!("<h3>{}</h3><p style=\"color:{}\">{}</p>", t("blocked_list"), muted, BLOCKED_DOMAINS.join(", ")));
            }
            "help" => {
                h = self.head(t("help"));
                h.push_str(&self.nav_links());
                h.push_str(&format!("<h2>{}</h2><p>{}</p>", t("help"), t("help_text")));
            }
            "about" => {
                h = self.head("surf");
                h.push_str(&self.nav_links());
                h.push_str(&format!("<h2>surf {}</h2><p>{}</p>", env!("CARGO_PKG_VERSION"), t("about_text")));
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
