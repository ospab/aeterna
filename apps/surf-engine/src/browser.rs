// SPDX-License-Identifier: AGPL-3.0-only
//! Loading a document and keeping history.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::charset;
use crate::css::Stylesheet;
use crate::html::{self, Dom};
use crate::layout::{self, Cfg, Measure, Page};
use crate::url::Url;

/// What the network gave back for a URL (redirects already followed).
#[derive(Clone, Debug, Default)]
pub struct Response {
    pub status: u16,
    pub content_type: String,
    pub final_url: String,
    pub body: Vec<u8>,
    pub truncated: bool,
}

pub trait Fetcher {
    fn fetch(&mut self, url: &str) -> Result<Response, String>;
}

pub struct Doc {
    /// URL after redirects.
    pub url: Url,
    pub status: u16,
    pub dom: Dom,
    pub sheet: Stylesheet,
    /// Something the user should know (cut at the size limit, HTTP error code).
    pub note: Option<String>,
}

fn media_type(ct: &str) -> String {
    ct.split(';').next().unwrap_or("").trim().to_ascii_lowercase()
}

fn looks_like_html(body: &[u8]) -> bool {
    let head = &body[..body.len().min(512)];
    let l: Vec<u8> = head.iter().map(|b| b.to_ascii_lowercase()).collect();
    l.windows(5).any(|w| w == b"<html" || w == b"<body" || w == b"<head") || l.windows(9).any(|w| w == b"<!doctype")
}

pub fn about_page(name: &str) -> Dom {
    match name {
        "blank" => html::parse(""),
        _ => html::parse(&format!("<title>about:{0}</title><p>No such page: about:{0}</p>", name)),
    }
}

/// Fetch and parse `url`.
pub fn load(url: &str, f: &mut dyn Fetcher) -> Result<Doc, String> {
    let u = Url::parse(url).ok_or_else(|| format!("not a URL: {}", url))?;
    if u.scheme == "about" {
        return Ok(Doc { url: u.clone(), status: 200, dom: about_page(&u.path), sheet: Stylesheet::new(), note: None });
    }
    if !u.is_http() { return Err(format!("unsupported scheme: {}", u.scheme)); }
    let r = f.fetch(&u.without_fragment())?;
    let final_url = Url::parse(&r.final_url).map(|mut x| { x.fragment = u.fragment.clone(); x }).unwrap_or(u);
    let mt = media_type(&r.content_type);
    let is_html = mt == "text/html" || mt == "application/xhtml+xml" || (mt.is_empty() && looks_like_html(&r.body));
    let is_text = mt.starts_with("text/") || mt == "application/json" || mt == "application/xml" || mt == "application/javascript" || (mt.is_empty() && !is_html);
    let text = if is_html || is_text { charset::decode(&r.body, &r.content_type) } else { String::new() };
    let dom = if is_html {
        html::parse(&text)
    } else if is_text {
        let mut d = Dom::new();
        let pre = d.add_element(Dom::ROOT, "pre", Vec::new());
        d.add_text(pre, &text);
        d
    } else {
        return Err(format!("cannot display {} ({} bytes)", if mt.is_empty() { "this content" } else { &mt }, r.body.len()));
    };
    let mut sheet = Stylesheet::new();
    for s in &dom.styles { sheet.parse(s); }
    let mut note = None;
    if r.truncated { note = Some(String::from("page cut at the size limit")); }
    if r.status >= 400 { note = Some(format!("HTTP {}", r.status)); }
    Ok(Doc { url: final_url, status: r.status, dom, sheet, note })
}

impl Doc {
    pub fn title(&self) -> String {
        self.dom.find_tag("title").map(|t| self.dom.text_of(t).split_whitespace().collect::<Vec<_>>().join(" ")).unwrap_or_default()
    }

    pub fn layout(&self, cfg: &Cfg, m: &mut dyn Measure, width: i32, visited: &dyn Fn(&str) -> bool) -> Page {
        layout::layout(&self.dom, &self.sheet, cfg, m, &self.url, width, visited)
    }
}

#[derive(Clone, Debug)]
pub struct Entry {
    pub url: String,
    pub scroll: i32,
}

/// Session history and the set of visited URLs.
#[derive(Default)]
pub struct Nav {
    entries: Vec<Entry>,
    pos: usize,
    visited: Vec<String>,
}

fn key(url: &str) -> &str { url.split('#').next().unwrap_or(url) }

impl Nav {
    pub fn new() -> Nav { Nav::default() }

    pub fn current(&self) -> Option<&Entry> { self.entries.get(self.pos) }
    pub fn can_back(&self) -> bool { self.pos > 0 }
    pub fn can_forward(&self) -> bool { self.pos + 1 < self.entries.len() }

    /// Go to a new URL: drops the forward entries.
    pub fn navigate(&mut self, url: &str) {
        if !self.entries.is_empty() { self.entries.truncate(self.pos + 1); }
        self.entries.push(Entry { url: String::from(url), scroll: 0 });
        self.pos = self.entries.len() - 1;
    }

    /// The current entry ended up at another URL (redirect).
    pub fn replace_url(&mut self, url: &str) {
        if let Some(e) = self.entries.get_mut(self.pos) { e.url = String::from(url); }
    }

    pub fn set_scroll(&mut self, scroll: i32) {
        if let Some(e) = self.entries.get_mut(self.pos) { e.scroll = scroll; }
    }

    pub fn back(&mut self) -> Option<&Entry> {
        if self.can_back() { self.pos -= 1; self.current() } else { None }
    }

    pub fn forward(&mut self) -> Option<&Entry> {
        if self.can_forward() { self.pos += 1; self.current() } else { None }
    }

    pub fn mark_visited(&mut self, url: &str) {
        let k = key(url);
        if !self.visited.iter().any(|v| v == k) { self.visited.push(String::from(k)); }
    }

    pub fn is_visited(&self, url: &str) -> bool {
        let k = key(url);
        self.visited.iter().any(|v| v == k)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    struct Fake(Response);
    impl Fetcher for Fake {
        fn fetch(&mut self, _: &str) -> Result<Response, String> { Ok(self.0.clone()) }
    }

    fn resp(ct: &str, body: &[u8]) -> Response {
        Response { status: 200, content_type: String::from(ct), final_url: String::from("http://a.org/x"), body: body.to_vec(), truncated: false }
    }

    #[test]
    fn loads_html_with_charset() {
        let mut f = Fake(resp("text/html; charset=windows-1251", b"<title>\xCF\xF0</title><p>x"));
        let d = load("http://a.org/", &mut f).unwrap();
        assert_eq!(d.title(), "Пр");
        assert_eq!(d.url.to_string(), "http://a.org/x");
    }

    #[test]
    fn plain_text_becomes_pre() {
        let mut f = Fake(resp("text/plain", b"a\n b"));
        let d = load("http://a.org/", &mut f).unwrap();
        assert!(d.dom.find_tag("pre").is_some());
    }

    #[test]
    fn binary_is_refused() {
        let mut f = Fake(resp("image/png", b"\x89PNG"));
        assert!(load("http://a.org/", &mut f).is_err());
        assert!(load("ftp://a.org/", &mut f).is_err());
    }

    #[test]
    fn http_error_gets_a_note() {
        let mut r = resp("text/html", b"<p>nope");
        r.status = 404;
        let d = load("http://a.org/", &mut Fake(r)).unwrap();
        assert_eq!(d.note.as_deref(), Some("HTTP 404"));
    }

    #[test]
    fn history() {
        let mut n = Nav::new();
        n.navigate("http://a/");
        n.navigate("http://b/");
        n.set_scroll(40);
        n.navigate("http://c/");
        assert_eq!(n.back().unwrap().url, "http://b/");
        assert_eq!(n.current().unwrap().scroll, 40);
        assert!(n.can_forward());
        n.navigate("http://d/");
        assert!(!n.can_forward());
        assert_eq!(n.back().unwrap().url, "http://b/");
        n.mark_visited("http://b/#x");
        assert!(n.is_visited("http://b/"));
    }
}
