// SPDX-License-Identifier: AGPL-3.0-only
//! A small CSS model.
//!
//! Selectors: `tag`, `.class`, `#id`, `*` and their compounds (`a.nav#top`), comma separated.
//! Rules with combinators (`div p`, `ul > li`), attribute selectors or pseudo classes are
//! ignored. Properties: colours, `font-weight`, `font-style`, `font-size`, `text-decoration`,
//! `text-align`, `display`, margins, paddings, `width`, `line-height`, one `border` for all sides,
//! `border-radius`, `grid-template-columns`, `gap`. At-rules are skipped.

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

/// A CSS length.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Len {
    Px(i32),
    /// Hundredths of the font size.
    Em(i32),
    /// Percent of the container.
    Pct(i32),
    Auto,
}

impl Len {
    /// Pixels for a font of `em` px inside a container `base` wide. `Auto` gives 0.
    pub fn px(self, em: i32, base: i32) -> i32 {
        match self {
            Len::Px(p) => p,
            Len::Em(h) => h * em / 100,
            Len::Pct(p) => p * base / 100,
            Len::Auto => 0,
        }
    }
}

/// Parse `12px`, `1.5em`, `50%`, `0`, `auto`. Unknown units give `None`.
pub fn parse_len(s: &str) -> Option<Len> {
    let s = s.trim().to_ascii_lowercase();
    let s = s.trim_end_matches("!important").trim();
    if s == "auto" { return Some(Len::Auto); }
    let end = s.find(|c: char| !(c.is_ascii_digit() || c == '.' || c == '-' || c == '+')).unwrap_or(s.len());
    let n: f32 = s[..end].parse().ok()?;
    match &s[end..] {
        "px" | "" if end > 0 && (s.len() > end || n == 0.0) => Some(Len::Px(n as i32)),
        "pt" => Some(Len::Px((n * 4.0 / 3.0) as i32)),
        "em" | "rem" => Some(Len::Em((n * 100.0) as i32)),
        "%" => Some(Len::Pct(n as i32)),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Disp {
    Block,
    Inline,
    InlineBlock,
    Flex,
    InlineFlex,
}

/// `grid-template-columns`.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Grid {
    /// `repeat(auto-fill, minmax(Npx, 1fr))`: as many equal columns as fit.
    Fit(i32),
    /// Number of columns and, for the first eight, their size: pixels, or minus tenths of `fr`.
    Cols(u8, [i32; 8]),
}

impl Grid {
    fn parse(v: &str) -> Option<Grid> {
        // Tokens outside brackets.
        let mut toks: Vec<&str> = Vec::new();
        let (mut depth, mut from) = (0, 0);
        for (i, c) in v.char_indices() {
            match c {
                '(' => depth += 1,
                ')' => depth -= 1,
                c if c.is_whitespace() && depth == 0 => { toks.push(&v[from..i]); from = i + 1; }
                _ => {}
            }
        }
        toks.push(&v[from..]);
        let mut n = 0usize;
        let mut sizes = [-10; 8];
        let mut add = |s: i32| { if n < 8 { sizes[n] = s; } n += 1; };
        let size = |t: &str| -> i32 {
            if let Some(f) = t.strip_suffix("fr").and_then(|f| f.parse::<f32>().ok()) { return -((f * 10.0) as i32).max(1); }
            match parse_len(t) { Some(Len::Px(p)) if p > 0 => p, Some(Len::Em(h)) if h > 0 => h * 16 / 100, _ => -10 }
        };
        for t in toks.into_iter().filter(|t| !t.is_empty()) {
            let Some(r) = t.strip_prefix("repeat(").map(|r| r.trim_end_matches(')')) else { add(size(t)); continue };
            let (count, what) = r.split_once(',')?;
            match count.trim().parse::<usize>() {
                Ok(c) => for _ in 0..c.min(24) { for w in what.split_whitespace() { add(size(w)); } },
                Err(_) => {
                    let min = what.trim().trim_start_matches("minmax(").split(',').next()?;
                    return Some(Grid::Fit(size(min).max(40)));
                }
            }
        }
        if n == 0 || n > 24 { None } else { Some(Grid::Cols(n as u8, sizes)) }
    }
}

/// Declarations that apply to one element (`None` = not set).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct Props {
    pub disp: Option<Disp>,
    /// top, right, bottom, left
    pub margin: [Option<Len>; 4],
    pub padding: [Option<Len>; 4],
    pub width: Option<Len>,
    pub max_width: Option<Len>,
    /// A unitless `line-height` is `Em(n * 100)`.
    pub line_height: Option<Len>,
    pub flex_col: bool,
    pub justify_center: bool,
    pub wrap_flex: bool,
    pub color: Option<Rgb>,
    pub background: Option<Rgb>,
    pub bold: Option<bool>,
    pub italic: Option<bool>,
    pub underline: Option<bool>,
    pub align: Option<Align>,
    pub hidden: bool,
    pub radius: Option<Len>,
    /// All four sides in one colour; `Some(None)`: none.
    pub border: Option<Option<Rgb>>,
    pub grid: Option<Grid>,
    /// Space between the cells of a grid.
    pub gap: Option<Len>,
    /// `Px` or, relative to the parent, `Em`.
    pub size: Option<Len>,
}

#[derive(Clone, Debug, Default)]
pub struct Selector {
    pub tag: Option<String>,
    pub id: Option<String>,
    pub classes: Vec<String>,
    /// Ancestors, the nearest first; `true`: it must be the parent.
    pub up: Vec<(Selector, bool)>,
}

impl Selector {
    pub fn specificity(&self) -> u32 {
        let own = (self.id.is_some() as u32) * 100 + self.classes.len() as u32 * 10 + self.tag.is_some() as u32;
        own + self.up.iter().map(|(s, _)| s.specificity()).sum::<u32>()
    }
    /// The element itself matches, whatever its ancestors.
    pub fn matches(&self, e: &Element) -> bool {
        if let Some(t) = &self.tag { if *t != e.tag { return false; } }
        if let Some(i) = &self.id { if e.attr("id") != Some(i.as_str()) { return false; } }
        self.classes.iter().all(|c| e.has_class(c))
    }
    /// The element and its ancestors match (`a b`, `a > b`).
    pub fn matches_at(&self, dom: &Dom, id: NodeId) -> bool {
        let Some(e) = dom.element(id) else { return false };
        self.matches(e) && Self::up_from(&self.up, dom, dom.nodes[id].parent)
    }
    fn up_from(up: &[(Selector, bool)], dom: &Dom, mut at: Option<NodeId>) -> bool {
        let Some(((sel, child), rest)) = up.split_first() else { return true };
        while let Some(n) = at {
            let parent = dom.nodes[n].parent;
            if dom.element(n).is_some_and(|e| sel.matches(e)) && Self::up_from(rest, dom, parent) { return true; }
            if *child { return false; }
            at = parent;
        }
        false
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
        "display" => {
            let d = lv.trim_end_matches("!important").trim();
            p.disp = match d {
                "none" => { p.hidden = true; p.disp }
                "block" | "list-item" | "table" | "grid" | "flow-root" => Some(Disp::Block),
                "inline" => Some(Disp::Inline),
                "inline-block" | "inline-table" | "table-cell" | "inline-grid" => Some(Disp::InlineBlock),
                "flex" => Some(Disp::Flex),
                "inline-flex" => Some(Disp::InlineFlex),
                _ => p.disp,
            };
            if d != "none" && p.disp.is_some() { p.hidden = false; }
        }
        "border-radius" => if let Some(l) = lv.split_whitespace().next().and_then(parse_len) { p.radius = Some(l); },
        "border" => {
            let mut none = false;
            let mut color = None;
            for t in lv.split_whitespace() {
                if t == "none" || t == "0" || t == "0px" || t == "transparent" { none = true; }
                if let Some(c) = parse_color(t) { color = Some(c); }
            }
            if none { p.border = Some(None); } else if color.is_some() { p.border = Some(color); }
        }
        "grid-template-columns" => p.grid = Grid::parse(lv.trim_end_matches("!important").trim()).or(p.grid),
        "gap" | "grid-gap" => if let Some(l) = lv.split_whitespace().next().and_then(parse_len) { p.gap = Some(l); },
        "font-size" => {
            let t = lv.trim_end_matches("!important").trim();
            // rem is a size of its own here: 16 px, whatever the parent has.
            p.size = match t.strip_suffix("rem").and_then(|n| n.parse::<f32>().ok()) {
                Some(n) => Some(Len::Px((n * 16.0) as i32)),
                None => match parse_len(t) { Some(Len::Pct(n)) => Some(Len::Em(n)), Some(Len::Auto) | None => p.size, l => l },
            };
        }
        "flex-direction" =>p.flex_col = lv.starts_with("column"),
        "flex-wrap" => p.wrap_flex = lv.starts_with("wrap"),
        "justify-content" => p.justify_center = lv.starts_with("center") || lv.starts_with("space-around") || lv.starts_with("space-evenly"),
        "width" => if let Some(l) = parse_len(v) { p.width = Some(l); },
        "max-width" => if let Some(l) = parse_len(v) { p.max_width = Some(l); },
        "line-height" => {
            let t = lv.trim_end_matches("!important").trim();
            p.line_height = match t.parse::<f32>() { Ok(n) => Some(Len::Em((n * 100.0) as i32)), Err(_) => parse_len(t) };
        }
        "margin" | "padding" => {
            let vals: Vec<Option<Len>> = lv.split_whitespace().take(4).map(parse_len).collect();
            let arr = match vals.len() {
                1 => [vals[0], vals[0], vals[0], vals[0]],
                2 => [vals[0], vals[1], vals[0], vals[1]],
                3 => [vals[0], vals[1], vals[2], vals[1]],
                4 => [vals[0], vals[1], vals[2], vals[3]],
                _ => return,
            };
            let dst = if name == "margin" { &mut p.margin } else { &mut p.padding };
            for i in 0..4 { if arr[i].is_some() { dst[i] = arr[i]; } }
        }
        "margin-top" | "margin-right" | "margin-bottom" | "margin-left" | "padding-top" | "padding-right" | "padding-bottom" | "padding-left" => {
            let idx = match name.rsplit('-').next() { Some("top") => 0, Some("right") => 1, Some("bottom") => 2, _ => 3 };
            if let Some(l) = parse_len(v) {
                if name.starts_with("margin") { p.margin[idx] = Some(l); } else { p.padding[idx] = Some(l); }
            }
        }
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

/// `a b > c`: the subject `c`, then its ancestors from the nearest, each with "must be the parent".
fn parse_selector(s: &str) -> Option<Selector> {
    let s = s.trim();
    if s.is_empty() || s.contains(|c: char| matches!(c, '+' | '~' | '[' | ':' | '(')) { return None; }
    let spaced = s.replace('>', " > ");
    let mut parts: Vec<&str> = spaced.split_whitespace().collect();
    let mut sel = parse_compound(parts.pop()?)?;
    let mut child = false;
    while let Some(p) = parts.pop() {
        if p == ">" { child = true; continue; }
        sel.up.push((parse_compound(p)?, child));
        child = false;
    }
    if child || sel.up.len() > 8 { return None; }
    Some(sel)
}

fn parse_compound(s: &str) -> Option<Selector> {
    if s.is_empty() || s == ">" { return None; }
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
            .filter(|(_, r)| r.selector.matches(e) && r.selector.matches_at(dom, id)).map(|(i, r)| (r.selector.specificity(), i)).collect();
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
    // Any other `display` shows again what an earlier rule has hidden.
    if src.hidden || src.disp.is_some() { dst.hidden = src.hidden; }
    if src.disp.is_some() { dst.disp = src.disp; }
    for i in 0..4 {
        if src.margin[i].is_some() { dst.margin[i] = src.margin[i]; }
        if src.padding[i].is_some() { dst.padding[i] = src.padding[i]; }
    }
    if src.width.is_some() { dst.width = src.width; }
    if src.max_width.is_some() { dst.max_width = src.max_width; }
    if src.line_height.is_some() { dst.line_height = src.line_height; }
    if src.flex_col { dst.flex_col = true; }
    if src.justify_center { dst.justify_center = true; }
    if src.wrap_flex { dst.wrap_flex = true; }
    if src.radius.is_some() { dst.radius = src.radius; }
    if src.border.is_some() { dst.border = src.border; }
    if src.grid.is_some() { dst.grid = src.grid; }
    if src.gap.is_some() { dst.gap = src.gap; }
    if src.size.is_some() { dst.size = src.size; }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::html::parse;

    #[test]
    fn descendant_and_child_selectors() {
        let dom = parse("<div id=f><p><a>x</a></p><a>y</a></div><a>z</a>");
        let mut sh = Stylesheet::new();
        sh.parse("#f a { color: #f00 } #f > a { font-weight: bold } p>a{text-decoration:underline} a:hover{color:#0f0}");
        let links: Vec<NodeId> = (0..dom.nodes.len()).filter(|&n| dom.element(n).is_some_and(|e| e.tag == "a")).collect();
        let p: Vec<Props> = links.iter().map(|&n| sh.props_for(&dom, n)).collect();
        assert_eq!(p.iter().map(|p| p.color.is_some()).collect::<Vec<_>>(), [true, true, false]);
        assert_eq!(p.iter().map(|p| p.bold == Some(true)).collect::<Vec<_>>(), [false, true, false]);
        assert_eq!(p.iter().map(|p| p.underline == Some(true)).collect::<Vec<_>>(), [true, false, false]);
        assert_eq!(sh.rules.len(), 3);
    }

    #[test]
    fn display_shows_again() {
        let dom = parse("<p>a</p><p style='display:block'>b</p><i style='display:none;display:inline'>c</i>");
        let mut sh = Stylesheet::new();
        sh.parse("p, i { display: none }");
        let hidden: Vec<bool> = (0..dom.nodes.len()).filter(|&n| dom.element(n).is_some_and(|e| e.tag == "p" || e.tag == "i"))
            .map(|n| sh.props_for(&dom, n).hidden).collect();
        assert_eq!(hidden, [true, false, false]);
    }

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
        // `div p` and `ul > li` are known; the media query, the import and `:hover` are not.
        assert_eq!(sh.rules.len(), 3);
        assert_eq!(sh.rules[2].props.bold, Some(true));
    }

    #[test]
    fn lengths_and_spacing() {
        assert_eq!(parse_len("12px"), Some(Len::Px(12)));
        assert_eq!(parse_len("1.5em"), Some(Len::Em(150)));
        assert_eq!(parse_len("50%"), Some(Len::Pct(50)));
        assert_eq!(parse_len("0"), Some(Len::Px(0)));
        assert_eq!(parse_len("auto"), Some(Len::Auto));
        assert_eq!(parse_len("calc(1px)"), None);
        assert_eq!(Len::Em(150).px(10, 0), 15);
        let mut p = Props::default();
        apply_declaration(&mut p, "margin", "4px 10px 6px");
        assert_eq!(p.margin, [Some(Len::Px(4)), Some(Len::Px(10)), Some(Len::Px(6)), Some(Len::Px(10))]);
        apply_declaration(&mut p, "padding", "0 15px");
        apply_declaration(&mut p, "margin-left", "auto");
        assert_eq!(p.padding[1], Some(Len::Px(15)));
        assert_eq!(p.margin[3], Some(Len::Auto));
        apply_declaration(&mut p, "line-height", "1.4");
        assert_eq!(p.line_height, Some(Len::Em(140)));
        apply_declaration(&mut p, "display", "inline-block");
        assert_eq!(p.disp, Some(Disp::InlineBlock));
    }

    #[test]
    fn boxes_grid_and_size() {
        let (p, _) = parse_declarations("border: 1px solid #102030; border-radius: 10px; grid-template-columns: repeat(auto-fill, minmax(200px, 1fr)); gap: 12px; font-size: 1.5rem");
        assert_eq!(p.border, Some(Some(Rgb(0x10, 0x20, 0x30))));
        assert_eq!((p.radius, p.gap, p.size), (Some(Len::Px(10)), Some(Len::Px(12)), Some(Len::Px(24))));
        assert_eq!(p.grid, Some(Grid::Fit(200)));
        assert_eq!(Grid::parse("200px 1fr 2fr"), Some(Grid::Cols(3, [200, -10, -20, -10, -10, -10, -10, -10])));
        assert!(matches!(Grid::parse("repeat(3, 1fr)"), Some(Grid::Cols(3, _))));
        assert_eq!(parse_declarations("border: none").0.border, Some(None));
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
