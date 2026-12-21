// SPDX-License-Identifier: AGPL-3.0-only
//! Tolerant HTML tokenizer and tree builder.
//!
//! Broken markup is the normal case: unclosed tags, stray end tags, missing quotes, text
//! outside any element. The builder never fails. Scripts are dropped, `<style>` text is
//! collected in [`Dom::styles`], comments and doctypes are ignored.

use alloc::string::String;
use alloc::vec::Vec;

pub type NodeId = usize;

#[derive(Clone, Debug)]
pub struct Element {
    pub tag: String,
    pub attrs: Vec<(String, String)>,
}

impl Element {
    pub fn attr(&self, name: &str) -> Option<&str> {
        self.attrs.iter().find(|(k, _)| k == name).map(|(_, v)| v.as_str())
    }
    pub fn has_class(&self, class: &str) -> bool {
        self.attr("class").map_or(false, |c| c.split_ascii_whitespace().any(|x| x == class))
    }
}

#[derive(Clone, Debug)]
pub enum NodeKind {
    Document,
    Element(Element),
    Text(String),
}

#[derive(Clone, Debug)]
pub struct Node {
    pub kind: NodeKind,
    pub parent: Option<NodeId>,
    pub children: Vec<NodeId>,
}

#[derive(Clone, Debug)]
pub struct Dom {
    pub nodes: Vec<Node>,
    /// Text of every `<style>` element (media `print` excluded), in document order.
    pub styles: Vec<String>,
}

impl Dom {
    pub const ROOT: NodeId = 0;

    pub fn new() -> Dom {
        Dom { nodes: alloc::vec![Node { kind: NodeKind::Document, parent: None, children: Vec::new() }], styles: Vec::new() }
    }

    pub fn element(&self, id: NodeId) -> Option<&Element> {
        match &self.nodes[id].kind { NodeKind::Element(e) => Some(e), _ => None }
    }

    pub fn add_element(&mut self, parent: NodeId, tag: &str, attrs: Vec<(String, String)>) -> NodeId {
        self.push(parent, NodeKind::Element(Element { tag: String::from(tag), attrs }))
    }

    pub fn add_text(&mut self, parent: NodeId, text: &str) {
        if text.is_empty() { return; }
        if let Some(&last) = self.nodes[parent].children.last() {
            if let NodeKind::Text(t) = &mut self.nodes[last].kind {
                t.push_str(text);
                return;
            }
        }
        self.push(parent, NodeKind::Text(String::from(text)));
    }

    /// Insert a distinct text node, even when empty or adjacent to other text.
    /// The parser instead uses add_text to coalesce its own text tokens.
    pub(crate) fn append_text_node(&mut self, parent: NodeId, text: &str) -> NodeId {
        self.push(parent, NodeKind::Text(String::from(text)))
    }

    fn push(&mut self, parent: NodeId, kind: NodeKind) -> NodeId {
        let id = self.nodes.len();
        self.nodes.push(Node { kind, parent: Some(parent), children: Vec::new() });
        self.nodes[parent].children.push(id);
        id
    }

    /// First element with this tag in document order.
    pub fn find_tag(&self, tag: &str) -> Option<NodeId> {
        (0..self.nodes.len()).find(|&i| self.element(i).map_or(false, |e| e.tag == tag))
    }

    /// Concatenated text below a node (no whitespace collapsing).
    pub fn text_of(&self, id: NodeId) -> String {
        let mut s = String::new();
        self.collect_text(id, &mut s);
        s
    }

    fn collect_text(&self, id: NodeId, out: &mut String) {
        match &self.nodes[id].kind {
            NodeKind::Text(t) => out.push_str(t),
            _ => for &c in &self.nodes[id].children { self.collect_text(c, out); },
        }
    }
}

// ---------------------------------------------------------------------------------------------
// Entities

const NAMED: &[(&str, char)] = &[
    ("amp", '&'), ("lt", '<'), ("gt", '>'), ("quot", '"'), ("apos", '\''), ("nbsp", '\u{A0}'),
    ("copy", '©'), ("reg", '®'), ("trade", '™'), ("hellip", '…'), ("mdash", '—'), ("ndash", '–'),
    ("lsquo", '\u{2018}'), ("rsquo", '\u{2019}'), ("ldquo", '\u{201C}'), ("rdquo", '\u{201D}'),
    ("sbquo", '\u{201A}'), ("bdquo", '\u{201E}'), ("laquo", '«'), ("raquo", '»'), ("bull", '•'),
    ("middot", '·'), ("euro", '€'), ("pound", '£'), ("yen", '¥'), ("cent", '¢'), ("sect", '§'),
    ("para", '¶'), ("deg", '°'), ("plusmn", '±'), ("times", '×'), ("divide", '÷'), ("micro", 'µ'),
    ("frac12", '½'), ("frac14", '¼'), ("frac34", '¾'), ("sup1", '¹'), ("sup2", '²'), ("sup3", '³'),
    ("larr", '←'), ("rarr", '→'), ("uarr", '↑'), ("darr", '↓'), ("harr", '↔'), ("hearts", '♥'),
    ("infin", '∞'), ("ne", '≠'), ("le", '≤'), ("ge", '≥'), ("asymp", '≈'), ("minus", '−'),
    ("check", '✓'), ("star", '☆'), ("dagger", '†'), ("Dagger", '‡'), ("permil", '‰'),
    ("iexcl", '¡'), ("iquest", '¿'), ("shy", '\u{AD}'), ("ensp", '\u{2002}'), ("emsp", '\u{2003}'),
    ("thinsp", '\u{2009}'), ("zwnj", '\u{200C}'), ("zwj", '\u{200D}'), ("lrm", '\u{200E}'),
    ("aacute", 'á'), ("eacute", 'é'), ("iacute", 'í'), ("oacute", 'ó'), ("uacute", 'ú'),
    ("Aacute", 'Á'), ("Eacute", 'É'), ("Iacute", 'Í'), ("Oacute", 'Ó'), ("Uacute", 'Ú'),
    ("agrave", 'à'), ("egrave", 'è'), ("ograve", 'ò'), ("ugrave", 'ù'), ("acirc", 'â'), ("ecirc", 'ê'),
    ("icirc", 'î'), ("ocirc", 'ô'), ("ucirc", 'û'), ("auml", 'ä'), ("euml", 'ë'), ("iuml", 'ï'),
    ("ouml", 'ö'), ("uuml", 'ü'), ("Auml", 'Ä'), ("Ouml", 'Ö'), ("Uuml", 'Ü'), ("szlig", 'ß'),
    ("ntilde", 'ñ'), ("Ntilde", 'Ñ'), ("ccedil", 'ç'), ("Ccedil", 'Ç'), ("aring", 'å'), ("Aring", 'Å'),
    ("aelig", 'æ'), ("AElig", 'Æ'), ("oslash", 'ø'), ("Oslash", 'Ø'), ("atilde", 'ã'), ("otilde", 'õ'),
    ("alpha", 'α'), ("beta", 'β'), ("gamma", 'γ'), ("delta", 'δ'), ("lambda", 'λ'), ("mu", 'μ'),
    ("pi", 'π'), ("sigma", 'σ'), ("omega", 'ω'), ("Omega", 'Ω'), ("Delta", 'Δ'), ("Sigma", 'Σ'),
];

fn win1252_ctrl(cp: u32) -> u32 {
    const T: [u16; 32] = [
        0x20AC, 0x81, 0x201A, 0x0192, 0x201E, 0x2026, 0x2020, 0x2021, 0x02C6, 0x2030, 0x0160, 0x2039, 0x0152, 0x8D, 0x017D, 0x8F,
        0x90, 0x2018, 0x2019, 0x201C, 0x201D, 0x2022, 0x2013, 0x2014, 0x02DC, 0x2122, 0x0161, 0x203A, 0x0153, 0x9D, 0x017E, 0x0178,
    ];
    if (0x80..0xA0).contains(&cp) { T[(cp - 0x80) as usize] as u32 } else { cp }
}

/// Replace character references (`&amp;`, `&#65;`, `&#x41;`) in `s`. Unknown names stay as typed.
pub fn decode_entities(s: &str) -> String {
    if !s.contains('&') { return String::from(s); }
    let mut out = String::with_capacity(s.len());
    let b = s.as_bytes();
    let mut i = 0;
    while i < b.len() {
        if b[i] != b'&' {
            let start = i;
            while i < b.len() && b[i] != b'&' { i += 1; }
            out.push_str(&s[start..i]);
            continue;
        }
        // b[i] == '&'
        let rest = &s[i + 1..];
        if let Some(num) = rest.strip_prefix('#') {
            let (digits, radix, skip) = match num.strip_prefix(|c| c == 'x' || c == 'X') {
                Some(h) => (h, 16, 2),
                None => (num, 10, 1),
            };
            let n = digits.chars().take_while(|c| c.is_digit(radix)).count();
            if n > 0 {
                let cp = u32::from_str_radix(&digits[..n], radix).unwrap_or(0xFFFD);
                let cp = win1252_ctrl(cp);
                let ch = if cp == 0 { '\u{FFFD}' } else { char::from_u32(cp).unwrap_or('\u{FFFD}') };
                out.push(ch);
                i += 1 + skip + n;
                if s[i..].starts_with(';') { i += 1; }
                continue;
            }
        } else {
            let n = rest.chars().take_while(|c| c.is_ascii_alphanumeric()).count();
            if n > 0 {
                let name = &rest[..n];
                let semi = rest[n..].starts_with(';');
                // Without a semicolon only the classic few are recognised.
                let ok_bare = matches!(name, "amp" | "lt" | "gt" | "quot" | "nbsp" | "copy" | "reg");
                if semi || ok_bare {
                    if let Some(&(_, ch)) = NAMED.iter().find(|(k, _)| *k == name) {
                        out.push(ch);
                        i += 1 + n + if semi { 1 } else { 0 };
                        continue;
                    }
                }
            }
        }
        out.push('&');
        i += 1;
    }
    out
}

// ---------------------------------------------------------------------------------------------
// Tokenizer

#[derive(Debug, Clone, PartialEq)]
pub enum Token {
    Start { tag: String, attrs: Vec<(String, String)>, self_closing: bool },
    End(String),
    Text(String),
}

/// Raw text elements: their content is not markup.
fn is_rawtext(tag: &str) -> bool { matches!(tag, "script" | "style") }
/// Escapable raw text: content is text with entities.
fn is_rcdata(tag: &str) -> bool { matches!(tag, "textarea" | "title") }

fn raw_text_end(src: &str, tag: &str, from: usize) -> Option<usize> {
    let bytes = src.as_bytes();
    let needle = tag.as_bytes();
    let last = bytes.len().checked_sub(2 + needle.len())?;
    let start = (from..=last).find(|&i| {
        let end = i + 2 + needle.len();
        bytes[i..].starts_with(b"</") && bytes[i + 2..end].eq_ignore_ascii_case(needle)
            && bytes.get(end).is_some_and(|&after| matches!(after, b'>' | b'/' | b' ' | b'\t' | b'\n' | b'\r' | 0x0c))
    })?;
    bytes[start + 2 + needle.len()..].contains(&b'>').then_some(start)
}

pub fn tokenize(src: &str) -> Vec<Token> {
    let b = src.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0;
    let mut text_start = 0;
    macro_rules! flush_text {
        ($end:expr) => {
            if $end > text_start {
                toks.push(Token::Text(decode_entities(&src[text_start..$end])));
            }
        };
    }
    while i < b.len() {
        if b[i] != b'<' { i += 1; continue; }
        let next = b.get(i + 1).copied().unwrap_or(0);
        if next == b'!' || next == b'?' {
            // Comment, doctype, CDATA, processing instruction.
            flush_text!(i);
            let end = if src[i..].starts_with("<!--") {
                match src[i + 4..].find("-->") { Some(e) => i + 4 + e + 3, None => b.len() }
            } else {
                match src[i..].find('>') { Some(e) => i + e + 1, None => b.len() }
            };
            i = end;
            text_start = i;
            continue;
        }
        if next == b'/' {
            let c = b.get(i + 2).copied().unwrap_or(0);
            if c.is_ascii_alphabetic() {
                flush_text!(i);
                let mut j = i + 2;
                while j < b.len() && b[j] != b'>' && !b[j].is_ascii_whitespace() && b[j] != b'/' { j += 1; }
                let name = src[i + 2..j].to_ascii_lowercase();
                while j < b.len() && b[j] != b'>' { j += 1; }
                toks.push(Token::End(name));
                i = (j + 1).min(b.len());
                text_start = i;
                continue;
            } else if c == b'>' {
                flush_text!(i);
                i += 3;
                text_start = i;
                continue;
            } else {
                // Bogus comment.
                flush_text!(i);
                let end = src[i..].find('>').map_or(b.len(), |e| i + e + 1);
                i = end;
                text_start = i;
                continue;
            }
        }
        if !next.is_ascii_alphabetic() { i += 1; continue; } // a lone '<' is text

        // Start tag.
        flush_text!(i);
        let mut j = i + 1;
        while j < b.len() && !b[j].is_ascii_whitespace() && b[j] != b'>' && b[j] != b'/' { j += 1; }
        let tag = src[i + 1..j].to_ascii_lowercase();
        let mut attrs: Vec<(String, String)> = Vec::new();
        let mut self_closing = false;
        let mut closed = false;
        loop {
            while j < b.len() && (b[j].is_ascii_whitespace()) { j += 1; }
            if j >= b.len() { break; }
            if b[j] == b'>' { j += 1; closed = true; break; }
            if b[j] == b'/' {
                if b.get(j + 1) == Some(&b'>') { self_closing = true; j += 2; closed = true; break; }
                j += 1;
                continue;
            }
            // Attribute name.
            let ns = j;
            while j < b.len() && !b[j].is_ascii_whitespace() && b[j] != b'=' && b[j] != b'>' && !(b[j] == b'/' && b.get(j + 1) == Some(&b'>')) { j += 1; }
            let name = src[ns..j].to_ascii_lowercase();
            while j < b.len() && b[j].is_ascii_whitespace() { j += 1; }
            let mut value = String::new();
            if j < b.len() && b[j] == b'=' {
                j += 1;
                while j < b.len() && b[j].is_ascii_whitespace() { j += 1; }
                if j < b.len() && (b[j] == b'"' || b[j] == b'\'') {
                    let q = b[j];
                    let vs = j + 1;
                    let mut k = vs;
                    while k < b.len() && b[k] != q { k += 1; }
                    value = decode_entities(&src[vs..k]);
                    j = (k + 1).min(b.len());
                } else {
                    let vs = j;
                    while j < b.len() && !b[j].is_ascii_whitespace() && b[j] != b'>' { j += 1; }
                    value = decode_entities(&src[vs..j]);
                }
            }
            if !name.is_empty() && !attrs.iter().any(|(k, _)| *k == name) { attrs.push((name, value)); }
        }
        if !closed { i = b.len(); text_start = i; break; } // unterminated tag at EOF: dropped
        // These non-void HTML tags do not close themselves with a trailing slash.
        let raw = is_rawtext(&tag) || is_rcdata(&tag);
        toks.push(Token::Start { tag: tag.clone(), attrs, self_closing });
        i = j;
        text_start = i;
        if raw {
            let end = raw_text_end(src, &tag, i).unwrap_or(b.len());
            let body = &src[i..end];
            if !body.is_empty() {
                let t = if is_rcdata(&tag) { decode_entities(body) } else { String::from(body) };
                toks.push(Token::Text(t));
            }
            i = end;
            text_start = i;
        }
    }
    flush_text!(b.len());
    toks
}

// ---------------------------------------------------------------------------------------------
// Tree builder

fn is_void(tag: &str) -> bool {
    matches!(tag, "area" | "base" | "br" | "col" | "embed" | "hr" | "img" | "input" | "link" | "meta" | "param" | "source" | "track" | "wbr" | "keygen")
}

/// Start tags that close an open `<p>`.
fn closes_p(tag: &str) -> bool {
    matches!(tag, "address" | "article" | "aside" | "blockquote" | "center" | "details" | "dir" | "div" | "dl" | "fieldset"
        | "figcaption" | "figure" | "footer" | "form" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "header" | "hgroup" | "hr"
        | "li" | "main" | "menu" | "nav" | "ol" | "p" | "pre" | "section" | "table" | "ul" | "dd" | "dt")
}

/// Elements that stop the search for an element to close implicitly.
fn is_scope_boundary(tag: &str) -> bool {
    matches!(tag, "table" | "td" | "th" | "caption" | "html" | "button" | "object" | "template" | "body")
}

/// Deepest nesting of elements. What lies deeper becomes a child of the last level, so that a page
/// cannot use up the stack: layout calls itself for every level.
pub const MAX_DEPTH: usize = 96;

fn place(stack: &[NodeId]) -> NodeId { stack[(stack.len() - 1).min(MAX_DEPTH)] }

pub fn parse(src: &str) -> Dom {
    let mut dom = Dom::new();
    let mut stack: Vec<NodeId> = alloc::vec![Dom::ROOT];
    let toks = tokenize(src);
    let tag_of = |dom: &Dom, id: NodeId| -> String {
        dom.element(id).map(|e| e.tag.clone()).unwrap_or_default()
    };
    let mut in_style_media_print = false;
    let mut pending_style: Option<bool> = None; // Some(print?) after <style>
    let mut skip_text = false;
    for tok in toks {
        match tok {
            Token::Text(t) => {
                if let Some(print) = pending_style.take() {
                    in_style_media_print = print;
                    if !in_style_media_print { dom.styles.push(t); }
                    continue;
                }
                if skip_text { skip_text = false; continue; }
                let cur = place(&stack);
                dom.add_text(cur, &t);
            }
            Token::Start { tag, attrs, self_closing } => {
                // Implied end tags.
                if closes_p(&tag) { close_in_scope(&dom, &mut stack, "p", &tag_of); }
                match tag.as_str() {
                    "li" => close_until(&dom, &mut stack, "li", &["ul", "ol", "menu"], &tag_of),
                    "dt" | "dd" => {
                        close_until(&dom, &mut stack, "dt", &["dl"], &tag_of);
                        close_until(&dom, &mut stack, "dd", &["dl"], &tag_of);
                    }
                    "tr" => {
                        close_until(&dom, &mut stack, "td", &["tr", "table"], &tag_of);
                        close_until(&dom, &mut stack, "th", &["tr", "table"], &tag_of);
                        close_until(&dom, &mut stack, "tr", &["table"], &tag_of);
                    }
                    "td" | "th" => {
                        close_until(&dom, &mut stack, "td", &["tr", "table"], &tag_of);
                        close_until(&dom, &mut stack, "th", &["tr", "table"], &tag_of);
                    }
                    "thead" | "tbody" | "tfoot" => {
                        for t in ["td", "th", "tr", "thead", "tbody", "tfoot"] {
                            close_until(&dom, &mut stack, t, &["table"], &tag_of);
                        }
                    }
                    "option" => close_until(&dom, &mut stack, "option", &["select", "datalist"], &tag_of),
                    "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => {
                        // A heading does not nest in a heading.
                        if let Some(&top) = stack.last() {
                            if matches!(tag_of(&dom, top).as_str(), "h1" | "h2" | "h3" | "h4" | "h5" | "h6") { stack.pop(); }
                        }
                    }
                    _ => {}
                }
                if tag == "style" {
                    let print = attrs.iter().any(|(k, v)| k == "media" && v.trim().eq_ignore_ascii_case("print"));
                    pending_style = Some(print);
                }
                if tag == "script" { skip_text = true; }
                let cur = place(&stack);
                let void = is_void(&tag);
                let id = dom.add_element(cur, &tag, attrs);
                if !void && !self_closing_ok(&tag, self_closing) {
                    stack.push(id);
                }
                if tag == "style" || tag == "script" {
                    // The raw text token follows (or not, if the element is empty).
                }
            }
            Token::End(tag) => {
                pending_style = None;
                skip_text = false;
                if tag == "body" || tag == "html" { continue; }
                if tag == "br" {
                    let cur = place(&stack);
                    dom.add_element(cur, "br", Vec::new());
                    continue;
                }
                if tag == "p" && !stack.iter().any(|&n| tag_of(&dom, n) == "p") {
                    let cur = place(&stack);
                    dom.add_element(cur, "p", Vec::new());
                    continue;
                }
                // Find the element; do not cross a scope boundary unless closing the boundary itself.
                let mut found = None;
                for (idx, &n) in stack.iter().enumerate().rev() {
                    if n == Dom::ROOT { break; }
                    let t = tag_of(&dom, n);
                    if t == tag { found = Some(idx); break; }
                    if is_scope_boundary(&t) && !is_scope_boundary(&tag) { break; }
                }
                if let Some(idx) = found { stack.truncate(idx); }
            }
        }
    }
    let _ = in_style_media_print;
    dom
}

/// `<div/>` is not self closing in HTML; only void elements are.
fn self_closing_ok(_tag: &str, _flag: bool) -> bool { false }

fn close_in_scope(dom: &Dom, stack: &mut Vec<NodeId>, tag: &str, tag_of: &dyn Fn(&Dom, NodeId) -> String) {
    for (idx, &n) in stack.iter().enumerate().rev() {
        if n == Dom::ROOT { return; }
        let t = tag_of(dom, n);
        if t == tag { stack.truncate(idx); return; }
        if is_scope_boundary(&t) { return; }
    }
}

fn close_until(dom: &Dom, stack: &mut Vec<NodeId>, tag: &str, stop: &[&str], tag_of: &dyn Fn(&Dom, NodeId) -> String) {
    for (idx, &n) in stack.iter().enumerate().rev() {
        if n == Dom::ROOT { return; }
        let t = tag_of(dom, n);
        if t == tag { stack.truncate(idx); return; }
        if stop.contains(&t.as_str()) || is_scope_boundary(&t) { return; }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use alloc::format;

    fn dump(dom: &Dom, id: NodeId, out: &mut String) {
        match &dom.nodes[id].kind {
            NodeKind::Document => for &c in &dom.nodes[id].children { dump(dom, c, out); },
            NodeKind::Text(t) => out.push_str(t),
            NodeKind::Element(e) => {
                out.push_str(&format!("<{}>", e.tag));
                for &c in &dom.nodes[id].children { dump(dom, c, out); }
                out.push_str(&format!("</{}>", e.tag));
            }
        }
    }

    fn shape(src: &str) -> String {
        let dom = parse(src);
        let mut s = String::new();
        dump(&dom, Dom::ROOT, &mut s);
        s
    }

    #[test]
    fn entities() {
        assert_eq!(decode_entities("a &amp; b &lt;c&gt; &quot;d&quot; &copy; &nbsp;|"), "a & b <c> \"d\" © \u{A0}|");
        assert_eq!(decode_entities("&#65;&#x42;&#x43 &#8364; &#150;"), "ABC € –");
        assert_eq!(decode_entities("&unknown; &amp"), "&unknown; &");
        assert_eq!(decode_entities("AT&T and a&b"), "AT&T and a&b");
    }

    #[test]
    fn unclosed_paragraphs_and_lists() {
        assert_eq!(shape("<p>one<p>two<ul><li>a<li>b</ul>tail"), "<p>one</p><p>two</p><ul><li>a</li><li>b</li></ul>tail");
    }

    #[test]
    fn stray_end_tags_are_ignored() {
        assert_eq!(shape("<div>x</span></b>y</div>z</div>"), "<div>xy</div>z");
    }

    #[test]
    fn nested_formatting_and_unclosed() {
        assert_eq!(shape("<b>bold <i>both</b> rest"), "<b>bold <i>both</i></b> rest");
        assert_eq!(shape("<div><span>text"), "<div><span>text</span></div>");
    }

    #[test]
    fn attributes_in_all_quote_styles() {
        let dom = parse("<a href=\"x?a=1&amp;b=2\" title='t' data=raw checked class = \"k  l\">z</a>");
        let a = dom.element(dom.find_tag("a").unwrap()).unwrap();
        assert_eq!(a.attr("href"), Some("x?a=1&b=2"));
        assert_eq!(a.attr("title"), Some("t"));
        assert_eq!(a.attr("data"), Some("raw"));
        assert_eq!(a.attr("checked"), Some(""));
        assert!(a.has_class("l"));
    }

    #[test]
    fn comments_script_style() {
        let dom = parse("<!doctype html><!-- <b>no</b> --><style>p{color:red}</style><script>if (a<b) x('</p>');</script><p>ok</p>");
        assert_eq!(dom.styles.len(), 1);
        assert_eq!(dom.styles[0], "p{color:red}");
        let mut s = String::new();
        dump(&dom, Dom::ROOT, &mut s);
        assert!(s.contains("<script></script>"));
        assert!(s.ends_with("<p>ok</p>"));
    }

    #[test]
    fn lone_angle_brackets_are_text() {
        assert_eq!(shape("1 < 2 and 3 > 2 <3"), "1 < 2 and 3 > 2 <3");
    }

    #[test]
    fn unterminated_tag_at_eof() {
        assert_eq!(shape("<p>hi</p><a href=\"x"), "<p>hi</p>");
    }

    #[test]
    fn tables_cells_close_implicitly() {
        assert_eq!(shape("<table><tr><td>a<td>b<tr><td>c</table>"), "<table><tr><td>a</td><td>b</td></tr><tr><td>c</td></tr></table>");
    }

    #[test]
    fn br_end_tag_and_void() {
        assert_eq!(shape("a<br>b</br>c<img src=x>d"), "a<br></br>b<br></br>c<img></img>d");
    }

    #[test]
    fn title_is_rcdata() {
        let dom = parse("<title>A &amp; <b>B</title><p>x");
        let t = dom.find_tag("title").unwrap();
        assert_eq!(dom.text_of(t), "A & <b>B");
    }

    #[test]
    fn media_print_style_skipped() {
        let dom = parse("<style media=print>p{}</style><style>q{}</style>");
        assert_eq!(dom.styles.len(), 1);
    }
}
