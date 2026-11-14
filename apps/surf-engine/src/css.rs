// SPDX-License-Identifier: AGPL-3.0-only
//! A small CSS model.
//!
//! Selectors: `tag`, `.class`, `#id`, `*` and their compounds (`a.nav#top`), comma separated.
//! Rules with combinators (`div p`, `ul > li`), attribute selectors or pseudo classes are
//! ignored. Properties: `color`, `background`, `background-color`, `font-weight`, `font-style`,
//! `text-decoration`, `text-align`, `display: none`. At-rules are skipped.

use alloc::string::String;
use alloc::vec::Vec;

use crate::html::{Dom, Element, NodeId};

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Rgb(pub u8, pub u8, pub u8);

impl Rgb {
    /// Perceived brightness 0..=255.
    pub fn luma(self) -> i32 { (self.0 as i32 * 299 + self.1 as i32 * 587 + self.2 as i32 * 114) / 1000 }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Align {
    Left,
    Center,
    Right,
}

/// Declarations that apply to one element (`None` = not set).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Props {
    pub color: Option<Rgb>,
    pub background: Option<Rgb>,
    pub bold: Option<bool>,
    pub italic: Option<bool>,
    pub underline: Option<bool>,
    pub align: Option<Align>,
    pub hidden: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Selector {
    pub tag: Option<String>,
    pub id: Option<String>,
    pub classes: Vec<String>,
}

impl Selector {
    pub fn specificity(&self) -> u32 {
        (self.id.is_some() as u32) * 100 + self.classes.len() as u32 * 10 + self.tag.is_some() as u32
    }
    pub fn matches(&self, e: &Element) -> bool {
        if let Some(t) = &self.tag { if *t != e.tag { return false; } }
        if let Some(i) = &self.id { if e.attr("id") != Some(i.as_str()) { return false; } }
        self.classes.iter().all(|c| e.has_class(c))
    }
}

#[derive(Clone, Debug)]
pub struct Rule {
    pub selector: Selector,
    pub props: Props,
    /// Declarations marked `!important` (applied after everything else, same selector order).
    pub important: Props,
}

#[derive(Clone, Debug, Default)]
pub struct Stylesheet {
    pub rules: Vec<Rule>,
}

// ---------------------------------------------------------------------------------------------
// Colours

const NAMED: &[(&str, (u8, u8, u8))] = &[
    ("black", (0, 0, 0)), ("white", (255, 255, 255)), ("red", (255, 0, 0)), ("green", (0, 128, 0)),
    ("blue", (0, 0, 255)), ("yellow", (255, 255, 0)), ("orange", (255, 165, 0)), ("purple", (128, 0, 128)),
    ("gray", (128, 128, 128)), ("grey", (128, 128, 128)), ("silver", (192, 192, 192)), ("maroon", (128, 0, 0)),
    ("navy", (0, 0, 128)), ("teal", (0, 128, 128)), ("olive", (128, 128, 0)), ("lime", (0, 255, 0)),
    ("aqua", (0, 255, 255)), ("cyan", (0, 255, 255)), ("fuchsia", (255, 0, 255)), ("magenta", (255, 0, 255)),
    ("pink", (255, 192, 203)), ("brown", (165, 42, 42)), ("gold", (255, 215, 0)), ("crimson", (220, 20, 60)),
    ("darkgray", (169, 169, 169)), ("darkgrey", (169, 169, 169)), ("lightgray", (211, 211, 211)),
    ("lightgrey", (211, 211, 211)), ("darkblue", (0, 0, 139)), ("darkgreen", (0, 100, 0)), ("darkred", (139, 0, 0)),
    ("lightblue", (173, 216, 230)), ("lightgreen", (144, 238, 144)), ("lightyellow", (255, 255, 224)),
    ("whitesmoke", (245, 245, 245)), ("ivory", (255, 255, 240)), ("beige", (245, 245, 220)), ("coral", (255, 127, 80)),
    ("tomato", (255, 99, 71)), ("salmon", (250, 128, 114)), ("khaki", (240, 230, 140)), ("violet", (238, 130, 238)),
    ("indigo", (75, 0, 130)), ("skyblue", (135, 206, 235)), ("steelblue", (70, 130, 180)), ("royalblue", (65, 105, 225)),
    ("dodgerblue", (30, 144, 255)), ("slategray", (112, 128, 144)), ("slategrey", (112, 128, 144)), ("dimgray", (105, 105, 105)),
    ("dimgrey", (105, 105, 105)), ("firebrick", (178, 34, 34)), ("orangered", (255, 69, 0)), ("seagreen", (46, 139, 87)),
    ("forestgreen", (34, 139, 34)), ("midnightblue", (25, 25, 112)), ("transparent", (0, 0, 0)),
];

fn hexv(c: u8) -> Option<u8> { (c as char).to_digit(16).map(|d| d as u8) }

/// Parse a CSS colour. `transparent`, `inherit`, `currentcolor` and unknown values give `None`.
pub fn parse_color(s: &str) -> Option<Rgb> {
    let s = s.trim().trim_end_matches("!important").trim();
    let l = s.to_ascii_lowercase();
    if let Some(h) = l.strip_prefix('#') {
        let b = h.as_bytes();
        return match b.len() {
            3 | 4 => Some(Rgb(hexv(b[0])? * 17, hexv(b[1])? * 17, hexv(b[2])? * 17)),
            6 | 8 => Some(Rgb(hexv(b[0])? * 16 + hexv(b[1])?, hexv(b[2])? * 16 + hexv(b[3])?, hexv(b[4])? * 16 + hexv(b[5])?)),
            _ => None,
        };
    }
    if l.starts_with("rgb") {
        let open = l.find('(')?;
        let close = l.rfind(')')?;
        let parts: Vec<&str> = l[open + 1..close].split(|c| c == ',' || c == ' ' || c == '/').filter(|p| !p.is_empty()).collect();
        if parts.len() < 3 { return None; }
        let ch = |p: &str| -> Option<u8> {
            if let Some(pc) = p.strip_suffix('%') {
                let v: f32 = pc.parse().ok()?;
                Some((v * 2.55).clamp(0.0, 255.0) as u8)
            } else {
                let v: f32 = p.parse().ok()?;
                Some(v.clamp(0.0, 255.0) as u8)
            }
        };
        if parts.len() >= 4 {
            let a: f32 = parts[3].trim_end_matches('%').parse().unwrap_or(1.0);
            if a == 0.0 { return None; }
        }
        return Some(Rgb(ch(parts[0])?, ch(parts[1])?, ch(parts[2])?));
    }
    if l == "transparent" { return None; }
    NAMED.iter().find(|(n, _)| *n == l).map(|&(_, (r, g, b))| Rgb(r, g, b))
}

// ---------------------------------------------------------------------------------------------
// Parsing

fn strip_comments(src: &str) -> String {
    let mut out = String::with_capacity(src.len());
    let mut rest = src;
    while let Some(i) = rest.find("/*") {
        out.push_str(&rest[..i]);
        match rest[i + 2..].find("*/") {
            Some(e) => rest = &rest[i + 2 + e + 2..],
            None => { rest = ""; break; }
        }
    }
    out.push_str(rest);
    out
}

/// Apply `name: value` to `p`.
pub fn apply_declaration(p: &mut Props, name: &str, value: &str) {
    let name = name.trim().to_ascii_lowercase();
    let v = value.trim();
    let lv = v.to_ascii_lowercase();
    match name.as_str() {
        "color" => if let Some(c) = parse_color(v) { p.color = Some(c); },
        "background-color" => if let Some(c) = parse_color(v) { p.background = Some(c); },
        "background" => {
            // Take the first token that is a colour (url(), gradients and the like are ignored).
            for tok in lv.split_whitespace() {
                if tok.starts_with("url(") || tok.contains("gradient") { continue; }
                if let Some(c) = parse_color(tok) { p.background = Some(c); break; }
            }
        }
        "font-weight" => {
            let w: Option<u32> = lv.trim_end_matches("!important").trim().parse().ok();
            p.bold = match lv.as_str() {
                "bold" | "bolder" => Some(true),
                "normal" | "lighter" => Some(false),
                _ => w.map(|n| n >= 600),
            };
        }
        "font-style" => p.italic = match lv.as_str() { "italic" | "oblique" => Some(true), "normal" => Some(false), _ => p.italic },
        "text-decoration" | "text-decoration-line" => {
            if lv.contains("none") { p.underline = Some(false); }
            else if lv.contains("underline") { p.underline = Some(true); }
        }
        "text-align" => p.align = match lv.trim_end_matches("!important").trim() {
            "center" => Some(Align::Center),
            "right" | "end" => Some(Align::Right),
            "left" | "start" | "justify" => Some(Align::Left),
            _ => p.align,
        },
        "display" => if lv.trim_end_matches("!important").trim() == "none" { p.hidden = true; },
        _ => {}
    }
}

/// Parse a `style="..."` attribute or the inside of a rule.
pub fn parse_declarations(src: &str) -> (Props, Props) {
    let mut normal = Props::default();
    let mut important = Props::default();
    for decl in src.split(';') {
        let Some(c) = decl.find(':') else { continue };
        let (name, value) = (&decl[..c], &decl[c + 1..]);
        if value.to_ascii_lowercase().contains("!important") {
            apply_declaration(&mut important, name, value);
        } else {
            apply_declaration(&mut normal, name, value);
        }
    }
    (normal, important)
}

fn parse_selector(s: &str) -> Option<Selector> {
    let s = s.trim();
    if s.is_empty() || s.contains(|c: char| c.is_whitespace() || matches!(c, '>' | '+' | '~' | '[' | ':' | '(')) { return None; }
    let mut sel = Selector::default();
    let mut cur = String::new();
    let mut kind = 't';
    let mut flush = |sel: &mut Selector, kind: char, cur: &mut String| {
        if cur.is_empty() { return; }
        match kind {
            't' => if cur.as_str() != "*" { sel.tag = Some(cur.to_ascii_lowercase()) },
            '.' => sel.classes.push(core::mem::take(cur)),
            _ => sel.id = Some(core::mem::take(cur)),
        }
        cur.clear();
    };
    for ch in s.chars() {
        if ch == '.' || ch == '#' {
            flush(&mut sel, kind, &mut cur);
            kind = ch;
        } else {
            cur.push(ch);
        }
    }
    flush(&mut sel, kind, &mut cur);
    Some(sel)
}

impl Stylesheet {
    pub fn new() -> Stylesheet { Stylesheet::default() }

    pub fn parse(&mut self, src: &str) {
        let src = strip_comments(src);
        let b = src.as_bytes();
        let mut i = 0;
        while i < b.len() {
            while i < b.len() && b[i].is_ascii_whitespace() { i += 1; }
            if i >= b.len() { break; }
            if b[i] == b'@' {
                // Skip the at-rule: up to ';' or a balanced block.
                let mut depth = 0;
                while i < b.len() {
                    match b[i] {
                        b';' if depth == 0 => { i += 1; break; }
                        b'{' => depth += 1,
                        b'}' => { depth -= 1; if depth <= 0 { i += 1; break; } }
                        _ => {}
                    }
                    i += 1;
                }
                continue;
            }
            let Some(open) = src[i..].find('{') else { break };
            let selectors = &src[i..i + open];
            let body_start = i + open + 1;
            let Some(close) = src[body_start..].find('}') else { break };
            let body = &src[body_start..body_start + close];
            i = body_start + close + 1;
            let (props, important) = parse_declarations(body);
            for part in selectors.split(',') {
                if let Some(selector) = parse_selector(part) {
                    self.rules.push(Rule { selector, props, important });
                }
            }
        }
    }

    /// Declarations that apply to element `id`: matching rules in specificity and source order,
    /// then the `style` attribute, then `!important` ones.
    pub fn props_for(&self, dom: &Dom, id: NodeId) -> Props {
        let Some(e) = dom.element(id) else { return Props::default() };
        let mut matched: Vec<(u32, usize)> = self.rules.iter().enumerate()
            .filter(|(_, r)| r.selector.matches(e)).map(|(i, r)| (r.selector.specificity(), i)).collect();
        matched.sort();
        let mut p = Props::default();
        for &(_, i) in &matched { merge(&mut p, &self.rules[i].props); }
        let mut imp = Props::default();
        if let Some(st) = e.attr("style") {
            let (n, i) = parse_declarations(st);
            merge(&mut p, &n);
            merge(&mut imp, &i);
        }
        for &(_, i) in &matched { merge(&mut imp, &self.rules[i].important); }
        merge(&mut p, &imp);
        p
    }
}

fn merge(dst: &mut Props, src: &Props) {
    if src.color.is_some() { dst.color = src.color; }
    if src.background.is_some() { dst.background = src.background; }
    if src.bold.is_some() { dst.bold = src.bold; }
    if src.italic.is_some() { dst.italic = src.italic; }
    if src.underline.is_some() { dst.underline = src.underline; }
    if src.align.is_some() { dst.align = src.align; }
    if src.hidden { dst.hidden = true; }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::html::parse;

    #[test]
    fn colors() {
        assert_eq!(parse_color("#fff"), Some(Rgb(255, 255, 255)));
        assert_eq!(parse_color("#1A2b3C"), Some(Rgb(0x1A, 0x2B, 0x3C)));
        assert_eq!(parse_color("rgb(10, 20, 30)"), Some(Rgb(10, 20, 30)));
        assert_eq!(parse_color("rgba(10,20,30,0)"), None);
        assert_eq!(parse_color("RED"), Some(Rgb(255, 0, 0)));
        assert_eq!(parse_color("transparent"), None);
        assert_eq!(parse_color("nonsense"), None);
    }

    #[test]
    fn selectors_and_cascade() {
        let dom = parse("<p id=a class='x y'>t</p><p class=x>u</p><span>s</span>");
        let mut sh = Stylesheet::new();
        sh.parse("/* c */ p { color: red } .x { color: blue; font-weight: bold } #a { color: #00ff00 } span, em { display: none }");
        let p1 = dom.nodes[Dom::ROOT].children[0];
        let p2 = dom.nodes[Dom::ROOT].children[1];
        let sp = dom.nodes[Dom::ROOT].children[2];
        assert_eq!(sh.props_for(&dom, p1).color, Some(Rgb(0, 255, 0)));
        assert_eq!(sh.props_for(&dom, p2).color, Some(Rgb(0, 0, 255)));
        assert_eq!(sh.props_for(&dom, p2).bold, Some(true));
        assert!(sh.props_for(&dom, sp).hidden);
        assert!(!sh.props_for(&dom, p1).hidden);
    }

    #[test]
    fn inline_style_beats_rules_and_important_beats_inline() {
        let dom = parse("<p id=a style='color: red; text-align: center'>t</p><p id=b style='color:red'>u</p>");
        let mut sh = Stylesheet::new();
        sh.parse("#a { color: blue } #b { color: green !important }");
        let p1 = dom.nodes[Dom::ROOT].children[0];
        let p2 = dom.nodes[Dom::ROOT].children[1];
        assert_eq!(sh.props_for(&dom, p1).color, Some(Rgb(255, 0, 0)));
        assert_eq!(sh.props_for(&dom, p1).align, Some(Align::Center));
        assert_eq!(sh.props_for(&dom, p2).color, Some(Rgb(0, 128, 0)));
    }

    #[test]
    fn unsupported_selectors_and_at_rules_are_skipped() {
        let mut sh = Stylesheet::new();
        sh.parse("@media (max-width: 600px) { p { color: red } } @import url(x.css); div p { color: blue } a:hover { color: red } ul > li { color: red } b { font-weight: 700 }");
        assert_eq!(sh.rules.len(), 1);
        assert_eq!(sh.rules[0].props.bold, Some(true));
    }

    #[test]
    fn background_shorthand_and_decoration() {
        let mut p = Props::default();
        apply_declaration(&mut p, "background", "url(x.png) no-repeat #123456");
        assert_eq!(p.background, Some(Rgb(0x12, 0x34, 0x56)));
        apply_declaration(&mut p, "text-decoration", "none");
        assert_eq!(p.underline, Some(false));
    }
}
