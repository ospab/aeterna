// SPDX-License-Identifier: AGPL-3.0-only
//! Loading a document and keeping history.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::charset;
use crate::css::Stylesheet;
use crate::html::{self, Dom};
use crate::inflate;
use crate::layout::{self, Cfg, ImgInfo, Measure, Page};
use crate::png::{self, Image};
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

impl Response {
    /// The line before the body when a response goes through a pipe (`surf --fetch`).
    pub fn head_line(&self) -> String {
        let one = |s: &str| s.replace(['\t', '\n', '\r'], " ");
        format!("surf1\t{}\t{}\t{}\t{}\t{}\n", self.status, self.truncated as u8, self.body.len(), one(&self.content_type), one(&self.final_url))
    }

    /// The reverse: that line and the body after it.
    pub fn from_pipe(mut data: Vec<u8>) -> Option<Response> {
        let end = data.iter().position(|&b| b == b'\n')?;
        let body = data.split_off(end + 1);
        let line = core::str::from_utf8(&data[..end]).ok()?;
        let mut p = line.split('\t');
        if p.next()? != "surf1" { return None; }
        let status = p.next()?.parse().ok()?;
        let cut = p.next()? == "1";
        let len: usize = p.next()?.parse().ok()?;
        Some(Response { status, content_type: String::from(p.next()?), final_url: String::from(p.next()?), truncated: cut || body.len() < len, body })
    }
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
    /// Decoded images by absolute URL.
    pub images: Vec<(String, Image)>,
    /// Document text (for "page source").
    pub text: String,
}

/// Decode `data:` URIs (base64 or percent encoded) into bytes and media type.
pub fn data_uri(u: &str) -> Option<(String, Vec<u8>)> {
    let rest = u.strip_prefix("data:")?;
    let (meta, data) = rest.split_once(',')?;
    let b64 = meta.ends_with(";base64");
    let mt = meta.split(';').next().unwrap_or("").to_ascii_lowercase();
    if !b64 {
        let b = data.as_bytes();
        let mut out = Vec::new();
        let mut i = 0;
        while i < b.len() {
            if b[i] == b'%' && i + 2 < b.len() + 0 {
                if let (Some(h), Some(l)) = ((b[i + 1] as char).to_digit(16), (b[i + 2] as char).to_digit(16)) { out.push((h * 16 + l) as u8); i += 3; continue; }
            }
            out.push(b[i]);
            i += 1;
        }
        return Some((mt, out));
    }
    let mut out = Vec::new();
    let (mut acc, mut n) = (0u32, 0);
    for c in data.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' | b'-' => 62,
            b'/' | b'_' => 63,
            _ => continue,
        } as u32;
        acc = acc << 6 | v;
        n += 1;
        if n == 4 { out.extend_from_slice(&[(acc >> 16) as u8, (acc >> 8) as u8, acc as u8]); acc = 0; n = 0; }
    }
    if n == 3 { out.extend_from_slice(&[(acc >> 10) as u8, (acc >> 2) as u8]); }
    if n == 2 { out.push((acc >> 4) as u8); }
    Some((mt, out))
}

const DECOMPRESSED_LIMIT: usize = 16 * 1024 * 1024;

/// Some servers send gzip even when it is not requested. An invalid or
/// over-budget compressed body is never used as if it were the decoded page.
fn unpack(body: Vec<u8>, limit: usize) -> Result<Vec<u8>, &'static str> {
    if body.starts_with(&[0x1f, 0x8b]) {
        inflate::gunzip(&body, limit)
            .ok_or("compressed response is invalid or exceeds the decompression limit")
    } else {
        Ok(body)
    }
}

/// Absolute URLs of the images of `doc` that are not loaded yet (at most `max`, in page order).
pub fn pending_images(doc: &Doc, max: usize) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for n in &doc.dom.nodes {
        if let html::NodeKind::Element(e) = &n.kind {
            if e.tag != "img" { continue; }
            let Some(src) = e.attr("src") else { continue };
            let Some(abs) = doc.url.resolve(src).map(|u| u.to_string()) else { continue };
            if !out.contains(&abs) && !doc.images.iter().any(|i| i.0 == abs) { out.push(abs); }
            if out.len() >= max { break; }
        }
    }
    out
}

/// Fetch and decode one image (PNG only). `None` if it cannot be shown.
pub fn fetch_image(url: &str, f: &mut dyn Fetcher) -> Option<Image> {
    let body = if url.starts_with("data:") { data_uri(url)?.1 } else {
        let u = Url::parse(url)?;
        if !u.is_http() { return None; }
        f.fetch(url).ok().filter(|r| r.status < 400)?.body
    };
    decode_image(body)
}

/// PNG only.
pub fn decode_image(body: Vec<u8>) -> Option<Image> { png::decode(&unpack(body, DECOMPRESSED_LIMIT).ok()?) }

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
        return Ok(Doc { url: u.clone(), status: 200, dom: about_page(&u.path), sheet: Stylesheet::new(), note: None, images: Vec::new(), text: String::new() });
    }
    if !u.is_http() { return Err(format!("unsupported scheme: {}", u.scheme)); }
    let r = f.fetch(&u.without_fragment())?;
    from_response(&u, r)
}

/// The document in a response to a request for `u`.
pub fn from_response(u: &Url, mut r: Response) -> Result<Doc, String> {
    let u = u.clone();
    r.body = unpack(core::mem::take(&mut r.body), DECOMPRESSED_LIMIT).map_err(String::from)?;
    let final_url = Url::parse(&r.final_url).map(|mut x| {
        // HTTP redirect targets inherit the old fragment only if they omit it (RFC 9110 §10.2.2).
        if x.fragment.is_none() { x.fragment = u.fragment.clone(); }
        x
    }).unwrap_or(u);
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
    Ok(Doc { url: final_url, status: r.status, dom, sheet, note, images: Vec::new(), text })
}

/// A document built from HTML text (internal pages, reader mode, page source).
pub fn doc_from_html(url: &str, html_text: &str) -> Doc {
    let dom = html::parse(html_text);
    let mut sheet = Stylesheet::new();
    for s in &dom.styles { sheet.parse(s); }
    let url = Url::parse(url).unwrap_or_else(|| Url::parse("about:blank").unwrap());
    Doc { url, status: 200, dom, sheet, note: None, images: Vec::new(), text: String::new() }
}

/// "view-source": the text of `doc` in a `<pre>`.
pub fn source_doc(doc: &Doc) -> Doc {
    let mut d = Dom::new();
    let pre = d.add_element(Dom::ROOT, "pre", Vec::new());
    d.add_text(pre, &doc.text);
    Doc { url: doc.url.clone(), status: 200, dom: d, sheet: Stylesheet::new(), note: None, images: Vec::new(), text: String::new() }
}

/// Simplified article view: the main content without navigation, forms and the rest.
pub fn reader_doc(doc: &Doc) -> Doc {
    fn walk(dom: &Dom, id: html::NodeId, out: &mut String) {
        for &c in &dom.nodes[id].children {
            match &dom.nodes[c].kind {
                html::NodeKind::Text(t) => out.push_str(&crate::profile::esc(t)),
                html::NodeKind::Element(e) => {
                    let t = e.tag.as_str();
                    if matches!(t, "script" | "style" | "nav" | "header" | "footer" | "aside" | "form" | "iframe" | "svg" | "noscript" | "button" | "input" | "select" | "head" | "template") { continue; }
                    let keep = matches!(t, "h1" | "h2" | "h3" | "h4" | "p" | "ul" | "ol" | "li" | "blockquote" | "pre" | "b" | "strong" | "i" | "em" | "code" | "br" | "a");
                    if keep { out.push('<'); out.push_str(t); if t == "a" { if let Some(h) = e.attr("href") { out.push_str(" href=\""); out.push_str(&crate::profile::esc(h)); out.push('"'); } } out.push('>'); }
                    if t != "br" { walk(dom, c, out); }
                    if keep && t != "br" { out.push_str("</"); out.push_str(t); out.push('>'); }
                }
                _ => {}
            }
        }
    }
    let root = ["article", "main"].iter().find_map(|t| doc.dom.find_tag(t)).or_else(|| doc.dom.find_tag("body")).unwrap_or(Dom::ROOT);
    let mut body = String::new();
    walk(&doc.dom, root, &mut body);
    let title = crate::profile::esc(&doc.title());
    let mut d = doc_from_html(&doc.url.to_string(), &format!("<title>{}</title><body style=\"max-width:42em;margin:0 auto\"><h1>{}</h1>{}", title, title, body));
    d.status = doc.status;
    d
}

impl Doc {
    /// True if the page is made by its scripts: it has some, and nothing to show without them.
    pub fn script_only(&self) -> bool {
        fn walk(dom: &Dom, sheet: &Stylesheet, id: html::NodeId, script: &mut bool, shown: &mut usize) {
            match &dom.nodes[id].kind {
                html::NodeKind::Text(t) => *shown += t.chars().filter(|c| !c.is_whitespace()).count(),
                html::NodeKind::Element(e) => match e.tag.as_str() {
                    "script" => { *script = true; return; }
                    "style" | "noscript" | "template" | "title" | "svg" => return,
                    "input" if e.attr("type") == Some("hidden") => {}
                    _ if e.attr("hidden").is_some() || sheet.props_for(dom, id).hidden => return,
                    "img" | "input" | "textarea" | "pre" => *shown += 1000,
                    _ => {}
                },
                html::NodeKind::Document => {}
            }
            for &c in &dom.nodes[id].children { walk(dom, sheet, c, script, shown); }
        }
        let (mut script, mut shown) = (false, 0);
        walk(&self.dom, &self.sheet, Dom::ROOT, &mut script, &mut shown);
        script && shown < 60
    }

    pub fn add_image(&mut self, url: &str, img: Image) { self.images.push((String::from(url), img)); }

    pub fn infos(&self) -> Vec<ImgInfo> {
        self.images.iter().map(|(u, i)| ImgInfo { url: u.clone(), w: i.w, h: i.h }).collect()
    }

    pub fn title(&self) -> String {
        self.dom.find_tag("title").map(|t| self.dom.text_of(t).split_whitespace().collect::<Vec<_>>().join(" ")).unwrap_or_default()
    }

    pub fn layout(&self, cfg: &Cfg, m: &mut dyn Measure, width: i32, visited: &dyn Fn(&str) -> bool) -> Page {
        layout::layout_ex(&self.dom, &self.sheet, cfg, m, &self.url, width, visited, &self.infos())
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
    fn redirect_keeps_the_final_fragment_when_supplied() {
        let body = b"<h1 id=server>Section</h1>";
        let start = "https://a.org/start#client";
        for (final_url, expected) in [
            ("https://a.org/landing#server", "https://a.org/landing#server"),
            ("https://a.org/landing", "https://a.org/landing#client"),
            ("https://a.org/landing#", "https://a.org/landing#"),
        ] {
            let mut r = resp("text/html", body);
            r.final_url = final_url.into();
            let doc = load(start, &mut Fake(r)).unwrap();
            assert_eq!(doc.url.to_string(), expected);
        }
    }

    #[test]
    fn gzip_body_and_data_uri() {
        let mut g = alloc::vec![0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 3];
        g.extend_from_slice(&[1, 9, 0, 0xF6, 0xFF]);
        g.extend_from_slice(b"<p>zip</p");
        g.extend_from_slice(&[0; 8]);
        let d = load("http://a.org/", &mut Fake(resp("text/html", &g))).unwrap();
        assert!(d.text.starts_with("<p>zip"));
        assert_eq!(data_uri("data:image/png;base64,aGk=").unwrap().1, b"hi");
        assert_eq!(data_uri("data:text/plain,a%20b").unwrap().1, b"a b");
        let r = reader_doc(&doc_from_html("http://a.org/", "<title>T</title><nav>menu</nav><article><p>body</p></article>"));
        assert!(r.dom.text_of(Dom::ROOT).contains("body") && !r.dom.text_of(Dom::ROOT).contains("menu"));
    }

    #[test]
    fn gzip_recognized_body_must_decode_within_budget() {
        let body = b"<p>gzip</p>";
        let mut gzip = alloc::vec![0x1f, 0x8b, 8, 0, 0, 0, 0, 0, 0, 3];
        let n = body.len() as u16;
        gzip.push(1); // final stored DEFLATE block
        gzip.extend_from_slice(&n.to_le_bytes());
        gzip.extend_from_slice(&(!n).to_le_bytes());
        gzip.extend_from_slice(body);
        gzip.extend_from_slice(&[0; 8]); // this decoder does not check the trailer
        assert_eq!(unpack(gzip.clone(), body.len()).unwrap(), body);
        assert!(unpack(gzip, body.len() - 1).is_err());
        assert_eq!(unpack(body.to_vec(), 0).unwrap(), body); // wire cap belongs to the fetcher
        assert!(unpack(alloc::vec![0x1f, 0x8b, 8], body.len()).is_err());
        let mut malformed = Fake(resp("text/html", &[0x1f, 0x8b, 8]));
        assert_eq!(load("https://a.org/", &mut malformed).err().as_deref(),
                   Some("compressed response is invalid or exceeds the decompression limit"));
        assert!(decode_image(alloc::vec![0x1f, 0x8b, 8]).is_none());
    }

    #[test]
    fn response_goes_through_a_pipe() {
        let r = resp("text/html; charset=utf-8", b"a\nb\0\xFF");
        let pipe = |r: &Response| [r.head_line().as_bytes(), &r.body].concat();
        let q = Response::from_pipe(pipe(&r)).unwrap();
        assert_eq!((q.status, q.truncated, q.content_type, q.final_url, q.body), (200, false, r.content_type.clone(), r.final_url.clone(), r.body.clone()));
        let mut cut = pipe(&r);
        cut.pop();
        assert!(Response::from_pipe(cut).unwrap().truncated);
        assert!(Response::from_pipe(b"surf: no network\n".to_vec()).is_none());
    }

    #[test]
    fn pages_made_by_scripts() {
        let only = |h: &str| doc_from_html("http://a.org/", h).script_only();
        assert!(only("<title>App</title><div id=root></div><noscript>You need to enable JavaScript to run this app, so please do that now.</noscript><script src=a.js></script>"));
        assert!(only("<script>x</script><div style='display:none'>Having trouble? This text is long enough, but nobody can see it on the page.</div>"));
        assert!(!only("<div id=root></div>"));
        assert!(!only("<script>x</script><input name=q>"));
        assert!(!only("<script>x</script><p>A page with words enough to be worth reading, even if the scripts of it do not run.</p>"));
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
