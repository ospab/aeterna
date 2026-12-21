// SPDX-License-Identifier: AGPL-3.0-only
//! Layout: DOM + stylesheet to positioned lines.
//!
//! The output ([`Page`]) is a list of lines with text fragments, background boxes, links and
//! form fields. Units are whatever the [`Measure`] gives: pixels for the GUI, character cells
//! for the text front end. Nothing here draws.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::css::{Align, Disp, Grid, Len, Props, Rgb, Stylesheet};
use crate::html::{Dom, Element, NodeId, NodeKind};
use crate::url::{form_encode, Url};

/// Font features that change text width.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct FontSpec {
    pub bold: bool,
    pub italic: bool,
    pub mono: bool,
    /// Percent of the base size (100 = body text).
    pub scale: u16,
}

pub trait Measure {
    fn width(&mut self, text: &str, f: FontSpec) -> i32;
    fn line_height(&mut self, f: FontSpec) -> i32;
    /// Width of a text input of `chars` characters.
    fn field_width(&mut self, chars: usize) -> i32;
    /// Font size in the same units (for `em` lengths). The default assumes a 1.4 line height.
    fn em(&mut self, f: FontSpec) -> i32 { self.line_height(f) * 100 / 140 }
}

/// An image the front end has decoded: URL and natural size.
#[derive(Clone, Debug)]
pub struct ImgInfo {
    pub url: String,
    pub w: u32,
    pub h: u32,
}

/// An image in the page: `url` is absolute; `w`/`h` the size it is shown at.
#[derive(Clone, Debug)]
pub struct Pic {
    pub url: String,
    pub w: i32,
    pub h: i32,
}

/// Layout parameters (all in the units of the [`Measure`]).
#[derive(Clone, Debug)]
pub struct Cfg {
    pub pad_x: i32,
    pub pad_y: i32,
    /// Space between paragraphs.
    pub gap: i32,
    pub li_gap: i32,
    pub indent: i32,
    pub bullets: [&'static str; 2],
    pub marker_gap: i32,
    pub heading_scale: [u16; 6],
    pub cell_pad: i32,
    pub col_gap: i32,
    pub field_vpad: i32,
    pub field_hpad: i32,
    pub image_pad: i32,
    pub fg: Rgb,
    pub bg: Rgb,
    pub link: Rgb,
    pub visited: Rgb,
    pub code_bg: Rgb,
    /// Honour CSS margin, padding, width and line-height (pixel layouts).
    pub css_spacing: bool,
    /// Show decoded images (pixel layouts).
    pub images: bool,
}

impl Cfg {
    /// Character cells: no padding, one line between paragraphs.
    pub fn cells() -> Cfg {
        Cfg {
            pad_x: 1, pad_y: 0, gap: 1, li_gap: 0, indent: 4, bullets: ["*", "-"], marker_gap: 1,
            heading_scale: [100; 6], cell_pad: 1, col_gap: 1, field_vpad: 0, field_hpad: 0, image_pad: 0,
            fg: Rgb(220, 223, 228), bg: Rgb(0, 0, 0), link: Rgb(108, 176, 255), visited: Rgb(183, 156, 255),
            code_bg: Rgb(30, 32, 36), css_spacing: false, images: false,
        }
    }
    /// Pixels at a 15 px body size.
    pub fn pixels() -> Cfg {
        Cfg {
            pad_x: 24, pad_y: 16, gap: 12, li_gap: 3, indent: 28, bullets: ["\u{2022}", "\u{2013}"], marker_gap: 8,
            heading_scale: [190, 150, 125, 108, 100, 92], cell_pad: 6, col_gap: 4, field_vpad: 4, field_hpad: 8, image_pad: 6,
            fg: Rgb(220, 223, 228), bg: Rgb(20, 22, 26), link: Rgb(108, 176, 255), visited: Rgb(183, 156, 255),
            code_bg: Rgb(34, 37, 43), css_spacing: true, images: true,
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FragKind {
    Text,
    Image,
    /// Text, password, textarea: value is in `Page::fields[i]`.
    Input(u32),
    Button(u32),
    Check(u32),
    Select(u32),
    /// A decoded image: `Page::pics[i]`.
    Pic(u32),
}

#[derive(Clone, Debug)]
pub struct Frag {
    pub x: i32,
    pub w: i32,
    /// Line height of this fragment (lines can mix sizes).
    pub lh: i32,
    pub text: String,
    pub spec: FontSpec,
    pub fg: Rgb,
    pub bg: Option<Rgb>,
    pub underline: bool,
    pub link: Option<u32>,
    pub kind: FragKind,
}

#[derive(Clone, Debug)]
pub struct Line {
    pub y: i32,
    pub h: i32,
    pub frags: Vec<Frag>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BoxKind {
    Fill,
    /// Vertical quote bar.
    Bar,
    /// Horizontal rule.
    Rule,
    Border,
}

#[derive(Clone, Copy, Debug)]
pub struct BgBox {
    pub x: i32,
    pub y: i32,
    pub w: i32,
    pub h: i32,
    pub color: Rgb,
    pub kind: BoxKind,
    pub radius: i32,
    /// The whole box is a link (`<a style="display:block">`).
    pub link: Option<u32>,
}

impl BgBox {
    fn new(x: i32, y: i32, w: i32, h: i32, color: Rgb, kind: BoxKind) -> BgBox { BgBox { x, y, w, h, color, kind, radius: 0, link: None } }
}

#[derive(Clone, Debug)]
pub struct Link {
    /// Absolute URL (or the raw href if it could not be resolved).
    pub href: String,
    pub text: String,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FieldKind {
    Text,
    Password,
    Textarea,
    Checkbox,
    Radio,
    Submit,
    Hidden,
    Select,
}

#[derive(Clone, Debug)]
pub struct Field {
    /// DOM provenance used only by the generation-bound ScriptLayout click route.
    pub(crate) source_node: NodeId,
    pub kind: FieldKind,
    pub name: String,
    pub value: String,
    pub checked: bool,
    /// Select: (value, label).
    pub options: Vec<(String, String)>,
    pub selected: usize,
    pub form: Option<usize>,
    pub chars: usize,
    pub placeholder: String,
    /// Textarea height in lines (1 for other fields).
    pub rows: usize,
}

#[derive(Clone, Debug)]
pub struct Form {
    pub action: String,
    pub post: bool,
}

#[derive(Clone, Debug)]
pub struct Page {
    pub title: String,
    pub lines: Vec<Line>,
    pub boxes: Vec<BgBox>,
    pub links: Vec<Link>,
    pub fields: Vec<Field>,
    pub forms: Vec<Form>,
    pub pics: Vec<Pic>,
    /// (id, y) of elements that can be a `#fragment` target.
    pub anchors: Vec<(String, i32)>,
    pub width: i32,
    pub height: i32,
    pub bg: Rgb,
    pub fg: Rgb,
}

impl Page {
    pub fn anchor_y(&self, name: &str) -> Option<i32> {
        self.anchors.iter().find(|(n, _)| n == name).map(|&(_, y)| y)
    }

    /// Toggle a checkbox / radio, or cycle a select. Returns true if the page changed.
    pub fn toggle_field(&mut self, i: usize) -> bool {
        let (kind, form, name) = match self.fields.get(i) { Some(f) => (f.kind, f.form, f.name.clone()), None => return false };
        match kind {
            FieldKind::Checkbox => { self.fields[i].checked = !self.fields[i].checked; true }
            FieldKind::Radio => {
                for (j, f) in self.fields.iter_mut().enumerate() {
                    if f.kind == FieldKind::Radio && f.form == form && f.name == name { f.checked = j == i; }
                }
                true
            }
            FieldKind::Select => {
                let f = &mut self.fields[i];
                if f.options.is_empty() { return false; }
                f.selected = (f.selected + 1) % f.options.len();
                f.value = f.options[f.selected].0.clone();
                true
            }
            _ => false,
        }
    }

    /// Take over what was typed and chosen in `old`, the same document laid out before.
    pub fn keep_fields(&mut self, old: &Page) {
        if old.fields.len() != self.fields.len() { return; }
        for (n, o) in self.fields.iter_mut().zip(&old.fields) {
            if n.kind != o.kind || n.name != o.name { continue; }
            n.value.clone_from(&o.value);
            n.checked = o.checked;
            n.selected = o.selected;
        }
    }

    /// URL for submitting `form`; `clicked` is the submit button that was used.
    pub fn submit_url(&self, form: usize, clicked: Option<usize>) -> Result<String, &'static str> {
        let f = self.forms.get(form).ok_or("no such form")?;
        if f.post { return Err("POST forms are not supported"); }
        let mut q = String::new();
        for (i, fld) in self.fields.iter().enumerate() {
            if fld.form != Some(form) || fld.name.is_empty() { continue; }
            let v = match fld.kind {
                FieldKind::Submit => if Some(i) == clicked { fld.value.clone() } else { continue },
                FieldKind::Checkbox | FieldKind::Radio => if fld.checked { if fld.value.is_empty() { String::from("on") } else { fld.value.clone() } } else { continue },
                FieldKind::Select => fld.options.get(fld.selected).map(|o| o.0.clone()).unwrap_or_default(),
                _ => fld.value.clone(),
            };
            if !q.is_empty() { q.push('&'); }
            q.push_str(&form_encode(&fld.name));
            q.push('=');
            q.push_str(&form_encode(&v));
        }
        let base = match f.action.find(|c| c == '?' || c == '#') { Some(i) => &f.action[..i], None => &f.action[..] };
        Ok(if q.is_empty() { String::from(base) } else { format!("{}?{}", base, q) })
    }
}

/// A search hit: fragment `frag` of line `line`, byte range in the fragment text.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Match {
    pub line: usize,
    pub frag: usize,
    pub start: usize,
    pub end: usize,
}

/// Case-insensitive search for `needle` inside single fragments, in reading order.
pub fn find_text(page: &Page, needle: &str) -> Vec<Match> {
    let n: Vec<char> = needle.chars().flat_map(|c| c.to_lowercase()).collect();
    let mut out = Vec::new();
    if n.is_empty() { return out; }
    for (li, line) in page.lines.iter().enumerate() {
        for (fi, fr) in line.frags.iter().enumerate() {
            if fr.kind != FragKind::Text && fr.kind != FragKind::Image { continue; }
            let cs: Vec<(usize, char)> = fr.text.char_indices().map(|(i, c)| (i, c.to_lowercase().next().unwrap_or(c))).collect();
            let mut i = 0;
            while i + n.len() <= cs.len() {
                if cs[i..i + n.len()].iter().zip(n.iter()).all(|(a, b)| a.1 == *b) {
                    let end = if i + n.len() < cs.len() { cs[i + n.len()].0 } else { fr.text.len() };
                    out.push(Match { line: li, frag: fi, start: cs[i].0, end });
                    i += n.len();
                } else {
                    i += 1;
                }
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------------------------

#[derive(Clone)]
struct Inh {
    fg: Option<Rgb>,
    bg_eff: Rgb,
    bold: bool,
    italic: bool,
    underline: bool,
    mono: bool,
    scale: u16,
    align: Align,
    link: Option<u32>,
    pre: bool,
    list_depth: usize,
    lh: Option<Len>,
}

struct Flow {
    x0: i32,
    width: i32,
    align: Align,
    items: Vec<Frag>,
    cur_w: i32,
    pending_space: bool,
    marker: Option<(String, FontSpec, Rgb)>,
}

struct Ctx<'a> {
    dom: &'a Dom,
    sheet: &'a Stylesheet,
    cfg: &'a Cfg,
    m: &'a mut dyn Measure,
    base: Url,
    visited: &'a dyn Fn(&str) -> bool,
    page_bg: Rgb,
    y: i32,
    margin: i32,
    flow: Flow,
    lines: Vec<Line>,
    boxes: Vec<BgBox>,
    links: Vec<Link>,
    fields: Vec<Field>,
    forms: Vec<Form>,
    pics: Vec<Pic>,
    imgs: &'a [ImgInfo],
    anchors: Vec<(String, i32)>,
    cur_form: Option<usize>,
    /// Walking a flex item or `inline-block` that is laid out as part of a line.
    inline_force: bool,
}

fn has_block_desc(dom: &Dom, id: NodeId) -> bool {
    dom.nodes[id].children.iter().any(|&c| match dom.element(c) {
        Some(e) => is_block(&e.tag) && e.tag != "li" || has_block_desc(dom, c),
        None => false,
    })
}

fn hidden_tag(t: &str) -> bool {
    matches!(t, "head" | "script" | "style" | "title" | "meta" | "link" | "template" | "iframe" | "object" | "embed"
        | "svg" | "canvas" | "audio" | "video" | "map" | "datalist" | "option" | "noframes" | "base" | "param" | "source" | "track")
}

fn is_block(t: &str) -> bool {
    matches!(t, "html" | "body" | "div" | "p" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "ul" | "ol" | "li" | "dl" | "dt" | "dd"
        | "pre" | "blockquote" | "hr" | "table" | "form" | "fieldset" | "address" | "article" | "aside" | "footer" | "header"
        | "main" | "nav" | "section" | "figure" | "figcaption" | "details" | "summary" | "center" | "menu" | "dir" | "hgroup"
        | "noscript" | "legend" | "caption" | "tr" | "tbody" | "thead" | "tfoot")
}

/// How a table sits in its line: the width it asks for, and whether it is centred.
#[derive(Clone, Copy, Default)]
struct Fit {
    want: Option<i32>,
    center: bool,
}

/// `width="40%"` or `width="300"` of a table or a cell, in units of `of`.
fn size_attr(v: &str, of: i32) -> Option<i32> {
    let v = v.trim();
    match v.strip_suffix('%') {
        Some(p) => p.trim().parse::<i32>().ok().map(|p| of * p.clamp(0, 100) / 100),
        None => v.trim_end_matches("px").parse::<i32>().ok(),
    }
}

fn spec_of(inh: &Inh) -> FontSpec {
    FontSpec { bold: inh.bold, italic: inh.italic, mono: inh.mono, scale: inh.scale }
}

fn light_bg(c: Rgb) -> bool { c.luma() > 140 }

impl<'a> Ctx<'a> {
    // --- colours ---------------------------------------------------------------------------

    fn text_color(&self, inh: &Inh) -> Rgb {
        let bg = inh.bg_eff;
        if let Some(c) = inh.fg {
            if (c.luma() - bg.luma()).abs() >= 70 { return c; }
        }
        if let Some(id) = inh.link {
            let visited = (self.visited)(&self.links[id as usize].href);
            return match (light_bg(bg), visited) {
                (true, false) => Rgb(11, 87, 208),
                (true, true) => Rgb(107, 63, 160),
                (false, false) => self.cfg.link,
                (false, true) => self.cfg.visited,
            };
        }
        if light_bg(bg) { Rgb(28, 30, 34) } else if self.cfg.fg.luma() - bg.luma() >= 70 { self.cfg.fg } else { Rgb(220, 223, 228) }
    }

    // --- lines -----------------------------------------------------------------------------

    fn set_flow(&mut self, x0: i32, width: i32, align: Align) {
        self.flush();
        self.flow.x0 = x0;
        self.flow.width = width.max(1);
        self.flow.align = align;
        self.flow.pending_space = false;
    }

    fn want_margin(&mut self, n: i32) { if n > self.margin { self.margin = n; } }

    /// Finish the current line (if it has content or a marker).
    fn flush(&mut self) {
        let fl = &mut self.flow;
        if fl.items.is_empty() && fl.marker.is_none() { fl.pending_space = false; fl.cur_w = 0; return; }
        let mut items = core::mem::take(&mut fl.items);
        let used = fl.cur_w;
        fl.cur_w = 0;
        fl.pending_space = false;
        let shift = match fl.align {
            Align::Left => 0,
            Align::Center => ((fl.width - used) / 2).max(0),
            Align::Right => (fl.width - used).max(0),
        };
        let x0 = fl.x0;
        let marker = fl.marker.take();
        let mut h = 0;
        for f in &items { h = h.max(f.lh + if matches!(f.kind, FragKind::Input(_) | FragKind::Button(_) | FragKind::Select(_)) { self.cfg.field_vpad * 2 } else { 0 }); }
        for f in items.iter_mut() { f.x += x0 + shift; }
        if let Some((text, spec, fg)) = marker {
            let w = self.m.width(&text, spec);
            let lh = self.m.line_height(spec);
            h = h.max(lh);
            items.insert(0, Frag { x: x0 - w - self.cfg.marker_gap, w, lh, text, spec, fg, bg: None, underline: false, link: None, kind: FragKind::Text });
        }
        if h == 0 { return; }
        if self.lines.is_empty() { self.margin = 0; }
        self.y += self.margin;
        self.margin = 0;
        self.lines.push(Line { y: self.y, h, frags: items });
        self.y += h;
    }

    fn blank_line(&mut self, spec: FontSpec) {
        self.flush();
        let h = self.m.line_height(spec);
        self.y += self.margin;
        self.margin = 0;
        self.lines.push(Line { y: self.y, h, frags: Vec::new() });
        self.y += h;
    }

    /// Line height of text in style `inh`, honouring CSS `line-height`.
    fn line_h(&mut self, inh: &Inh) -> i32 {
        let spec = spec_of(inh);
        let natural = self.m.line_height(spec);
        match (self.cfg.css_spacing, inh.lh) {
            (true, Some(l)) => { let em = self.m.em(spec); l.px(em, 0).max(em).max(1) }
            _ => natural,
        }
    }

    fn place(&mut self, text: &str, inh: &Inh, bg: Option<Rgb>, kind: FragKind, wrap: bool) {
        let spec = spec_of(inh);
        let fg = self.text_color(inh);
        let lh = self.line_h(inh);
        let underline = inh.underline;
        let link = inh.link;
        let mut text = String::from(text);
        loop {
            let w = self.m.width(&text, spec);
            let sp = if self.flow.pending_space && !self.flow.items.is_empty() { self.m.width(" ", spec) } else { 0 };
            if wrap && !self.flow.items.is_empty() && self.flow.cur_w + sp + w > self.flow.width {
                self.flush();
                continue;
            }
            if wrap && self.flow.items.is_empty() && w > self.flow.width && kind == FragKind::Text {
                // A word longer than the line: cut it.
                let mut cut = 0;
                let mut acc = 0;
                for (i, c) in text.char_indices() {
                    let cw = self.m.width(c.encode_utf8(&mut [0u8; 4]), spec);
                    if acc + cw > self.flow.width && cut > 0 { break; }
                    acc += cw;
                    cut = i + c.len_utf8();
                }
                let rest = text.split_off(cut);
                self.push_frag(&text, spec, fg, bg, underline, link, kind, lh, 0);
                self.flush();
                text = rest;
                if text.is_empty() { return; }
                continue;
            }
            self.push_frag(&text, spec, fg, bg, underline, link, kind, lh, sp);
            return;
        }
    }

    #[allow(clippy::too_many_arguments)]
    fn push_frag(&mut self, text: &str, spec: FontSpec, fg: Rgb, bg: Option<Rgb>, underline: bool, link: Option<u32>, kind: FragKind, lh: i32, sp: i32) {
        let w = self.m.width(text, spec);
        let fl = &mut self.flow;
        if sp > 0 || fl.pending_space {
            // merge into the previous fragment when the style is identical
        }
        if kind == FragKind::Text {
            if let Some(last) = fl.items.last_mut() {
                if last.kind == FragKind::Text && last.spec == spec && last.fg == fg && last.bg == bg && last.underline == underline && last.link == link && fl.pending_space {
                    last.text.push(' ');
                    last.text.push_str(text);
                    last.w += sp + w;
                    fl.cur_w += sp + w;
                    fl.pending_space = false;
                    return;
                }
            }
        }
        let x = fl.cur_w + sp;
        fl.items.push(Frag { x, w, lh, text: String::from(text), spec, fg, bg, underline, link, kind });
        fl.cur_w = x + w;
        fl.pending_space = false;
    }

    fn text(&mut self, raw: &str, inh: &Inh, bg: Option<Rgb>) {
        if inh.pre {
            let spec = spec_of(inh);
            let mut first = true;
            for line in raw.split('\n') {
                if !first { self.flush_pre_break(spec); }
                first = false;
                let line = line.trim_end_matches('\r').replace('\t', "    ");
                if !line.is_empty() { self.place(&line, inh, bg, FragKind::Text, false); }
            }
            return;
        }
        let mut word = String::new();
        let mut leading = true;
        for ch in raw.chars() {
            if ch.is_whitespace() && ch != '\u{A0}' {
                if !word.is_empty() {
                    let w = core::mem::take(&mut word);
                    self.place_word(&w, inh, bg);
                }
                if !(leading && self.flow.items.is_empty()) { self.flow.pending_space = true; }
            } else {
                leading = false;
                word.push(if ch == '\u{A0}' { ' ' } else { ch });
            }
        }
        if !word.is_empty() { self.place_word(&word, inh, bg); }
    }

    fn place_word(&mut self, w: &str, inh: &Inh, bg: Option<Rgb>) {
        self.place(w, inh, bg, FragKind::Text, true);
    }

    fn flush_pre_break(&mut self, spec: FontSpec) {
        if self.flow.items.is_empty() { self.blank_line(spec); } else { self.flush(); }
    }

    fn line_break(&mut self, inh: &Inh) {
        let spec = spec_of(inh);
        if self.flow.items.is_empty() { self.blank_line(spec); } else { self.flush(); }
    }

    // --- tree walk -------------------------------------------------------------------------

    fn walk_children(&mut self, id: NodeId, inh: &Inh, bg: Option<Rgb>, x0: i32, width: i32) {
        let kids = self.dom.nodes[id].children.clone();
        for c in kids { self.walk(c, inh, bg, x0, width); }
    }

    fn walk(&mut self, id: NodeId, inh: &Inh, bg: Option<Rgb>, x0: i32, width: i32) {
        let node_kind = &self.dom.nodes[id].kind;
        let el: &Element = match node_kind {
            NodeKind::Text(t) => {
                let t = t.clone();
                self.text(&t, inh, bg);
                return;
            }
            NodeKind::Element(e) => e,
            NodeKind::Document => { self.walk_children(id, inh, bg, x0, width); return; }
        };
        let tag = el.tag.clone();
        if hidden_tag(&tag) || el.attr("hidden").is_some() { return; }
        let props = self.sheet.props_for(self.dom, id);
        if props.hidden { return; }
        let el = el.clone();

        if let Some(name) = el.attr("id").or_else(|| if tag == "a" { el.attr("name") } else { None }) {
            if !name.is_empty() { let y = self.y + self.margin + if self.flow.items.is_empty() { 0 } else { 0 }; self.anchors.push((String::from(name), y)); }
        }

        // Style for this element and its content.
        let mut s = inh.clone();
        let mut own_bg = props.background;
        match tag.as_str() {
            "b" | "strong" | "th" | "h1" | "h2" | "h3" | "h4" | "h5" | "h6" | "dt" | "summary" | "legend" => s.bold = true,
            "i" | "em" | "cite" | "var" | "dfn" | "address" => s.italic = true,
            "u" | "ins" => s.underline = true,
            "code" | "kbd" | "samp" | "tt" | "pre" => { s.mono = true; if tag != "pre" { own_bg = own_bg.or(Some(self.cfg.code_bg)); } }
            "small" | "sub" | "sup" => s.scale = s.scale * 85 / 100,
            "big" => s.scale = s.scale * 115 / 100,
            "mark" => own_bg = own_bg.or(Some(Rgb(120, 100, 20))),
            _ => {}
        }
        if let Some(n) = tag.strip_prefix('h').and_then(|d| d.parse::<usize>().ok()) {
            if (1..=6).contains(&n) { s.scale = self.cfg.heading_scale[n - 1]; }
        }
        if tag == "font" {
            if let Some(c) = el.attr("color").and_then(crate::css::parse_color) { s.fg = Some(c); }
        }
        if self.cfg.css_spacing {
            match props.size {
                // Pages reckon with 16 px as the normal size.
                Some(Len::Px(p)) => s.scale = (p * 100 / 16).clamp(50, 500) as u16,
                Some(Len::Em(h)) => s.scale = (inh.scale as i32 * h / 100).clamp(50, 500) as u16,
                _ => {}
            }
        }
        if let Some(c) = props.color { s.fg = Some(c); }
        if let Some(b) = props.bold { s.bold = b; }
        if let Some(i) = props.italic { s.italic = i; }
        if let Some(u) = props.underline { s.underline = u; }
        if let Some(l) = props.line_height { s.lh = Some(l); }
        let attr_align = el.attr("align").map(|a| a.to_ascii_lowercase());
        if tag == "center" { s.align = Align::Center; }
        match attr_align.as_deref() { Some("center") => s.align = Align::Center, Some("right") => s.align = Align::Right, Some("left") => s.align = Align::Left, _ => {} }
        if let Some(a) = props.align { s.align = a; }
        let attr_bg = el.attr("bgcolor").and_then(crate::css::parse_color);
        let own_bg = own_bg.or(attr_bg);

        if tag == "a" {
            if let Some(href) = el.attr("href") {
                let abs = self.base.resolve(href).map(|u| u.to_string()).unwrap_or_else(|| String::from(href));
                let text = self.dom.text_of(id);
                self.links.push(Link { href: abs, text: text.split_whitespace().collect::<Vec<_>>().join(" ") });
                s.link = Some(self.links.len() as u32 - 1);
                s.fg = props.color;
                s.underline = props.underline.unwrap_or(true);
            }
        }

        let flexible = matches!(tag.as_str(), "div" | "p" | "section" | "article" | "nav" | "header" | "footer" | "main" | "aside" | "center" | "figure" | "address" | "li");
        let inline_disp = matches!(props.disp, Some(Disp::Inline | Disp::InlineBlock | Disp::InlineFlex));
        let block_disp = matches!(props.disp, Some(Disp::Block | Disp::Flex));
        let mut is_blk = is_block(&tag) || (block_disp && !matches!(tag.as_str(), "br" | "img" | "input" | "button" | "select" | "textarea"));
        if self.cfg.css_spacing && is_blk && flexible && (inline_disp || self.inline_force) && !has_block_desc(self.dom, id) { is_blk = false; }
        if is_blk {
            // What follows the block goes on in the lines of its parent.
            let (fx, fw, fa) = (self.flow.x0, self.flow.width, self.flow.align);
            self.block(id, &tag, &el, &props, s, own_bg, x0, width);
            self.set_flow(fx, fw, fa);
            return;
        }

        // Inline.
        let frag_bg = own_bg.or(bg);
        if let Some(b) = own_bg { s.bg_eff = b; }
        let (sp_l, sp_r) = self.h_spacing(&props, &s);
        if sp_l > 0 { self.flow.cur_w += sp_l; }
        let was_force = self.inline_force;
        self.inline_force = false;
        self.inline_tag(id, &tag, &el, &props, &s, frag_bg, x0, width);
        self.inline_force = was_force;
        if sp_r > 0 && !self.flow.items.is_empty() { self.flow.cur_w += sp_r; }
    }

    /// Horizontal margin + padding (left, right) of an inline element.
    fn h_spacing(&mut self, p: &Props, s: &Inh) -> (i32, i32) {
        if !self.cfg.css_spacing { return (0, 0); }
        let em = self.m.em(spec_of(s));
        let w = self.flow.width;
        let g = |a: Option<Len>, b: Option<Len>| a.map_or(0, |l| l.px(em, w)).max(0) + b.map_or(0, |l| l.px(em, w)).max(0);
        (g(p.margin[3], p.padding[3]), g(p.margin[1], p.padding[1]))
    }

    #[allow(clippy::too_many_arguments)]
    fn inline_tag(&mut self, id: NodeId, tag: &str, el: &Element, props: &Props, s: &Inh, frag_bg: Option<Rgb>, x0: i32, width: i32) {
        let s = s.clone();
        let s = &s;
        let _ = props;
        match tag {
            "br" => self.line_break(s),
            "img" if self.pic_for(el, props, s) => {}
            "img" => {
                let alt = el.attr("alt").map(str::trim).filter(|a| !a.is_empty());
                let label = match alt {
                    Some(a) => String::from(a),
                    None => {
                        let src = el.attr("src").unwrap_or("");
                        let name = src.split(|c| c == '?' || c == '#').next().unwrap_or("").rsplit('/').next().unwrap_or("");
                        if name.is_empty() { String::from("image") } else { String::from(name) }
                    }
                };
                self.place(&format!("[{}]", label), &s, frag_bg, FragKind::Image, true);
                // The frame padding is added by the front end through `image_pad`.
                if let Some(l) = self.flow.items.last_mut() {
                    l.w += self.cfg.image_pad * 2;
                    self.flow.cur_w += self.cfg.image_pad * 2;
                    // Only a file name, and the page wants something smaller: an empty frame.
                    let want = el.attr("width").and_then(|w| w.trim().parse::<i32>().ok()).filter(|&w| w > 0 && w < l.w);
                    if let (Some(w), None, true) = (want, alt, self.cfg.css_spacing) {
                        l.text.clear();
                        self.flow.cur_w -= l.w - w;
                        l.w = w;
                    }
                }
            }
            "input" | "button" | "textarea" | "select" => self.control(id, &tag, &el, &s, frag_bg),
            _ => self.walk_children(id, &s, frag_bg, x0, width),
        }
    }

    /// Place a decoded image for `<img>` if the front end has one. Returns false otherwise.
    fn pic_for(&mut self, el: &Element, props: &Props, s: &Inh) -> bool {
        if !self.cfg.images { return false; }
        let Some(abs) = self.base.resolve(el.attr("src").unwrap_or("")).map(|u| u.to_string()) else { return false };
        let Some(info) = self.imgs.iter().find(|i| i.url == abs) else { return false };
        let (nw, nh) = (info.w as i32, info.h as i32);
        let spec = spec_of(s);
        let em = self.m.em(spec);
        let avail = self.flow.width.max(1);
        let num = |a: Option<&str>| a.and_then(|v| v.trim().trim_end_matches("px").parse::<i32>().ok()).filter(|&n| n > 0);
        let cw = props.width.map(|l| l.px(em, avail)).filter(|&n| n > 0).or(num(el.attr("width")));
        let ch = num(el.attr("height"));
        let (mut w, mut h) = match (cw, ch) {
            (Some(w), Some(h)) => (w, h),
            (Some(w), None) => (w, (w as i64 * nh as i64 / nw.max(1) as i64) as i32),
            (None, Some(h)) => ((h as i64 * nw as i64 / nh.max(1) as i64) as i32, h),
            _ => (nw, nh),
        };
        if w > avail { h = (h as i64 * avail as i64 / w as i64) as i32; w = avail; }
        let (w, h) = (w.max(1), h.max(1));
        self.pics.push(Pic { url: abs, w, h });
        let idx = self.pics.len() as u32 - 1;
        if !self.flow.items.is_empty() && self.flow.cur_w + w > self.flow.width { self.flush(); }
        let sp = if self.flow.pending_space && !self.flow.items.is_empty() { self.m.width(" ", spec) } else { 0 };
        let x = self.flow.cur_w + sp;
        let fg = self.text_color(s);
        self.flow.items.push(Frag { x, w, lh: h, text: String::new(), spec, fg, bg: None, underline: false, link: s.link, kind: FragKind::Pic(idx) });
        self.flow.cur_w = x + w;
        self.flow.pending_space = false;
        true
    }

    fn control(&mut self, id: NodeId, tag: &str, el: &Element, s: &Inh, bg: Option<Rgb>) {
        let ty = el.attr("type").unwrap_or("text").to_ascii_lowercase();
        let name = String::from(el.attr("name").unwrap_or(""));
        let value = String::from(el.attr("value").unwrap_or(""));
        let attr_n = |n: &str| el.attr(n).and_then(|v| v.trim().parse::<usize>().ok()).filter(|&n| n > 0);
        let chars = if tag == "textarea" { attr_n("cols").or(attr_n("size")).unwrap_or(30) } else { attr_n("size").unwrap_or(24) }.min(80);
        let rows = if tag == "textarea" { attr_n("rows").unwrap_or(2).min(12) } else { 1 };
        let placeholder = String::from(el.attr("placeholder").unwrap_or(""));
        let form = self.cur_form;
        let mk = |kind: FieldKind, value: String, checked: bool| Field { source_node: id, kind, name: name.clone(), value, checked, options: Vec::new(), selected: 0, form, chars, placeholder: placeholder.clone(), rows };
        let spec = spec_of(s);
        let idx = self.fields.len() as u32;
        // CSS width of the field (pixel layouts only).
        let css_w = if self.cfg.css_spacing {
            let em = self.m.em(spec);
            let avail = self.flow.width;
            self.sheet.props_for(self.dom, id).width.filter(|l| *l != Len::Auto).map(|l| l.px(em, avail)).filter(|&w| w >= 40).map(|w| w.min(avail))
        } else { None };
        let fw = css_w.unwrap_or_else(|| self.m.field_width(chars) + self.cfg.field_hpad * 2);
        match tag {
            "textarea" => {
                let v = self.dom.text_of(id);
                self.fields.push(mk(FieldKind::Textarea, String::from(v.trim_start_matches('\n')), false));
                self.place_box(fw, s, bg, FragKind::Input(idx), "");
                if let Some(l) = self.flow.items.last_mut() { l.lh *= rows as i32; }
            }
            "select" => {
                let mut f = mk(FieldKind::Select, String::new(), false);
                let mut widest = 0;
                for &c in &self.dom.nodes[id].children {
                    if let Some(o) = self.dom.element(c) {
                        if o.tag == "option" {
                            let label: String = self.dom.text_of(c).split_whitespace().collect::<Vec<_>>().join(" ");
                            let val = o.attr("value").map(String::from).unwrap_or_else(|| label.clone());
                            if o.attr("selected").is_some() { f.selected = f.options.len(); }
                            widest = widest.max(self.m.width(&label, spec));
                            f.options.push((val, label));
                        }
                    }
                }
                f.value = f.options.get(f.selected).map(|o| o.0.clone()).unwrap_or_default();
                self.fields.push(f);
                let w = widest + self.m.width(" v", spec) + self.cfg.field_hpad * 2;
                self.place_box(w, s, bg, FragKind::Select(idx), "");
            }
            "button" => {
                let label: String = self.dom.text_of(id).split_whitespace().collect::<Vec<_>>().join(" ");
                let submit = ty == "submit" || el.attr("type").is_none();
                self.fields.push(mk(if submit { FieldKind::Submit } else { FieldKind::Hidden }, value, false));
                let w = self.m.width(&label, spec) + self.cfg.field_hpad * 2;
                self.place_box(w, s, bg, FragKind::Button(idx), &label);
            }
            _ => match ty.as_str() {
                "hidden" => self.fields.push(mk(FieldKind::Hidden, value, false)),
                "submit" | "button" | "image" | "reset" => {
                    let label = if value.is_empty() { String::from(if ty == "reset" { "Reset" } else { "Submit" }) } else { value.clone() };
                    self.fields.push(mk(if ty == "submit" || ty == "image" { FieldKind::Submit } else { FieldKind::Hidden }, value, false));
                    let w = self.m.width(&label, spec) + self.cfg.field_hpad * 2;
                    self.place_box(w, s, bg, FragKind::Button(idx), &label);
                }
                "checkbox" | "radio" => {
                    let kind = if ty == "radio" { FieldKind::Radio } else { FieldKind::Checkbox };
                    self.fields.push(mk(kind, value, el.attr("checked").is_some()));
                    let w = self.m.width("[x]", spec);
                    self.place_box(w, s, bg, FragKind::Check(idx), "");
                }
                _ => {
                    let kind = if ty == "password" { FieldKind::Password } else { FieldKind::Text };
                    self.fields.push(mk(kind, value, false));
                    self.place_box(fw, s, bg, FragKind::Input(idx), "");
                }
            },
        }
    }

    fn place_box(&mut self, w: i32, s: &Inh, bg: Option<Rgb>, kind: FragKind, label: &str) {
        let spec = spec_of(s);
        let fg = self.text_color(s);
        let lh = self.m.line_height(spec);
        if !self.flow.items.is_empty() && self.flow.cur_w + w > self.flow.width { self.flush(); }
        let sp = if self.flow.pending_space && !self.flow.items.is_empty() { self.m.width(" ", spec) } else { 0 };
        let x = self.flow.cur_w + sp;
        self.flow.items.push(Frag { x, w, lh, text: String::from(label), spec, fg, bg, underline: false, link: s.link, kind });
        self.flow.cur_w = x + w;
        self.flow.pending_space = false;
    }

    #[allow(clippy::too_many_arguments)]
    fn block(&mut self, id: NodeId, tag: &str, el: &Element, props: &Props, mut s: Inh, own_bg: Option<Rgb>, x0: i32, width: i32) {
        let cfg = self.cfg;
        let gap = cfg.gap;
        self.flush();
        let (mut top, mut bottom) = (0, 0);
        // CSS box: margins, width, max-width, padding (pixel layouts only).
        let (mut bx, mut bw) = (x0, width);
        let mut pad = [0i32; 4];
        let (mut css_top, mut css_bot) = (None, None);
        if cfg.css_spacing {
            let em = self.m.em(spec_of(&s));
            let fixed = |o: Option<Len>, base: i32| o.filter(|l| *l != Len::Auto).map(|l| l.px(em, base));
            css_top = fixed(props.margin[0], width).map(|v| v.max(0));
            css_bot = fixed(props.margin[2], width).map(|v| v.max(0));
            let (auto_l, auto_r) = (props.margin[3] == Some(Len::Auto), props.margin[1] == Some(Len::Auto));
            let ml = fixed(props.margin[3], width).unwrap_or(0).max(0);
            let mr = fixed(props.margin[1], width).unwrap_or(0).max(0);
            bx = x0 + ml;
            bw = (width - ml - mr).max(1);
            if let Some(w) = fixed(props.width, width) { bw = w.clamp(1, bw); }
            if let Some(w) = fixed(props.max_width, width) { bw = bw.min(w.max(1)); }
            let room = width - ml - mr - bw;
            if auto_l && auto_r && room > 0 { bx += room / 2; } else if auto_l && !auto_r && room > 0 { bx += room; }
            for i in 0..4 { pad[i] = fixed(props.padding[i], width).unwrap_or(0).max(0); }
        }
        let (mut cx, mut cw) = (bx, bw);
        match tag {
            "p" | "pre" | "table" | "form" | "fieldset" | "figure" | "address" | "details" => { top = gap; bottom = gap; }
            "ul" | "ol" | "dl" | "menu" | "dir" => { if s.list_depth == 0 { top = gap; bottom = gap; } }
            "h1" | "h2" | "h3" | "h4" | "h5" | "h6" => { top = gap + gap / 2; bottom = gap / 2; }
            "blockquote" => { top = gap; bottom = gap; cx += cfg.indent; cw -= cfg.indent; }
            "dd" => { cx += cfg.indent; cw -= cfg.indent; }
            "hr" => {
                self.want_margin(gap / 2);
                self.y += self.margin;
                self.margin = 0;
                let color = Rgb(90, 94, 102);
                self.boxes.push(BgBox::new(x0, self.y, width, 1, color, BoxKind::Rule));
                self.y += 1;
                self.want_margin(gap / 2);
                return;
            }
            _ => {}
        }
        if tag == "ul" || tag == "ol" || tag == "menu" || tag == "dir" {
            cx += cfg.indent;
            cw -= cfg.indent;
        }
        if let Some(t) = css_top { top = t; }
        if let Some(b) = css_bot { bottom = b; }
        // Pre-wrap: lists nest.
        let was_pre = s.pre;
        if tag == "pre" { s.pre = true; }
        self.want_margin(top);
        // Background box slot.
        let box_link = if tag == "a" { s.link } else { None };
        let radius = if cfg.css_spacing { let em = self.m.em(spec_of(&s)); props.radius.map_or(0, |r| r.px(em, bw)).max(0) } else { 0 };
        let mut slot = |color: Rgb, kind: BoxKind| {
            self.boxes.push(BgBox { radius, link: box_link, ..BgBox::new(bx, 0, bw, 0, color, kind) });
            self.boxes.len() - 1
        };
        let bg_slot = own_bg.map(|c| slot(c, BoxKind::Fill));
        let pre_bg = if tag == "pre" && own_bg.is_none() { Some(cfg.code_bg) } else { None };
        let pre_slot = pre_bg.map(|c| slot(c, BoxKind::Fill));
        let border_slot = props.border.flatten().filter(|_| cfg.css_spacing).map(|c| slot(c, BoxKind::Border));
        if let Some(c) = own_bg.or(pre_bg) { s.bg_eff = c; }
        let start_y = self.y + self.margin;
        let bar_slot = if tag == "blockquote" {
            self.boxes.push(BgBox::new(bx + cfg.indent / 3, 0, 2, 0, Rgb(90, 94, 102), BoxKind::Bar));
            Some(self.boxes.len() - 1)
        } else { None };
        // Padding inside the box.
        if pad[0] > 0 { self.y += self.margin + pad[0]; self.margin = 0; }
        cx += pad[3];
        cw = (cw - pad[1] - pad[3]).max(1);
        let horizontal = matches!(props.disp, Some(Disp::Flex | Disp::InlineFlex)) && !props.flex_col && cfg.css_spacing;
        let hlist = matches!(tag, "ul" | "ol" | "menu" | "dir") && cfg.css_spacing && (horizontal || self.dom.nodes[id].children.iter().any(|&c| {
            self.dom.element(c).map_or(false, |e| e.tag == "li" && matches!(self.sheet.props_for(self.dom, c).disp, Some(Disp::Inline | Disp::InlineBlock)))
        }));
        let saved_form = self.cur_form;
        if tag == "form" {
            let action = el.attr("action").unwrap_or("");
            let abs = self.base.resolve(action).map(|u| u.to_string()).unwrap_or_else(|| self.base.to_string());
            let post = el.attr("method").map_or(false, |m| m.eq_ignore_ascii_case("post"));
            self.forms.push(Form { action: abs, post });
            self.cur_form = Some(self.forms.len() - 1);
        }
        let align = s.align;
        let _ = props;
        match tag {
            "table" => self.table(id, &s, cx, cw, el),
            _ if cfg.css_spacing && props.grid.is_some() => self.grid(id, &s, cx, cw, props, own_bg),
            _ if hlist || (horizontal && !matches!(tag, "ul" | "ol" | "menu" | "dir")) => {
                let ind = if matches!(tag, "ul" | "ol" | "menu" | "dir") { cfg.indent } else { 0 };
                self.flex_row(id, &s, cx - ind, cw + ind, props, own_bg);
            }
            "ul" | "ol" | "menu" | "dir" => {
                let mut s2 = s.clone();
                s2.list_depth += 1;
                let mut n: i64 = el.attr("start").and_then(|v| v.parse().ok()).unwrap_or(1);
                let ordered = tag == "ol";
                let kids = self.dom.nodes[id].children.clone();
                for c in kids {
                    let is_li = self.dom.element(c).map_or(false, |e| e.tag == "li");
                    if is_li {
                        if let Some(v) = self.dom.element(c).and_then(|e| e.attr("value")).and_then(|v| v.parse::<i64>().ok()) { n = v; }
                        let marker = if ordered { format!("{}.", n) } else { String::from(cfg.bullets[(s.list_depth).min(1)]) };
                        n += 1;
                        self.list_item(c, &s2, own_bg, cx, cw, marker);
                    } else {
                        self.set_flow(cx, cw, align);
                        self.walk(c, &s2, own_bg, cx, cw);
                    }
                }
            }
            _ => {
                self.set_flow(cx, cw, align);
                self.walk_children(id, &s, own_bg, cx, cw);
            }
        }
        self.flush();
        self.cur_form = saved_form;
        if pad[2] > 0 { self.y += pad[2]; }
        let end_y = self.y;
        if let Some(i) = bg_slot { let b = &mut self.boxes[i]; b.y = start_y; b.h = (end_y - start_y).max(0); }
        if let Some(i) = pre_slot { let b = &mut self.boxes[i]; b.y = start_y; b.h = (end_y - start_y).max(0); }
        if let Some(i) = border_slot { let b = &mut self.boxes[i]; b.y = start_y; b.h = (end_y - start_y).max(0); }
        if let Some(i) = bar_slot { let b = &mut self.boxes[i]; b.y = start_y; b.h = (end_y - start_y).max(0); }
        let _ = was_pre;
        self.want_margin(bottom);
    }

    /// `display: grid`: the children fill the columns row by row; the boxes of a row are as high
    /// as the highest. Spans and named areas are not known.
    fn grid(&mut self, id: NodeId, s: &Inh, x0: i32, width: i32, props: &Props, bg: Option<Rgb>) {
        let em = self.m.em(spec_of(s));
        let gap = props.gap.map_or(0, |g| g.px(em, width)).max(0);
        let widths: Vec<i32> = match props.grid {
            Some(Grid::Cols(n, sizes)) => {
                let n = n as usize;
                let size = |i: usize| sizes.get(i).copied().unwrap_or(-10);
                let room = width - gap * (n as i32 - 1);
                let fixed: i32 = (0..n).map(|i| size(i).max(0)).sum();
                let parts: i32 = (0..n).map(|i| (-size(i)).max(0)).sum();
                if fixed > room || room < n as i32 * 40 { alloc::vec![width] } // too narrow: one below the other
                else { (0..n).map(|i| if size(i) > 0 { size(i) } else { (room - fixed) * -size(i) / parts.max(1) }).collect() }
            }
            Some(Grid::Fit(min)) => {
                let n = ((width + gap) / (min + gap).max(1)).max(1);
                alloc::vec![(width - gap * (n - 1)) / n; n as usize]
            }
            None => return,
        };
        let items: Vec<NodeId> = self.dom.nodes[id].children.iter().copied()
            .filter(|&c| self.dom.element(c).is_some_and(|e| !hidden_tag(&e.tag)) && !self.sheet.props_for(self.dom, c).hidden).collect();
        self.y += self.margin;
        self.margin = 0;
        for (ri, row) in items.chunks(widths.len()).enumerate() {
            if ri > 0 { self.y += gap; }
            let top = self.y;
            let mut bottom = top;
            let mut own: Vec<usize> = Vec::new();
            let mut x = x0;
            for (&c, &w) in row.iter().zip(&widths) {
                let first = self.boxes.len();
                self.y = top;
                self.set_flow(x, w, s.align);
                self.walk(c, s, bg, x, w);
                self.flush();
                self.margin = 0;
                bottom = bottom.max(self.y);
                // The boxes of the cell itself come first: its background and its border.
                own.extend((first..self.boxes.len()).take(2).filter(|&i| {
                    let b = &self.boxes[i];
                    (b.x, b.y, b.w) == (x, top, w) && matches!(b.kind, BoxKind::Fill | BoxKind::Border)
                }));
                x += w + gap;
            }
            for i in own { self.boxes[i].h = bottom - top; }
            self.y = bottom;
        }
        self.set_flow(x0, width, s.align);
    }

    /// A horizontal row: flex container (row direction) or a list with inline items.
    /// Items without block content flow along the line (and wrap); otherwise they become
    /// the cells of one table row.
    fn flex_row(&mut self, id: NodeId, s: &Inh, cx: i32, cw: i32, props: &Props, bg: Option<Rgb>) {
        let kids: Vec<NodeId> = self.dom.nodes[id].children.clone();
        let items: Vec<NodeId> = kids.iter().copied().filter(|&c| match self.dom.element(c) {
            Some(e) => !hidden_tag(&e.tag) && !self.sheet.props_for(self.dom, c).hidden,
            None => false,
        }).collect();
        let plain = items.iter().all(|&c| !has_block_desc(self.dom, c) && self.dom.element(c).map_or(true, |e| !matches!(e.tag.as_str(), "table" | "ul" | "ol" | "form" | "hr" | "pre")));
        if plain || items.len() < 2 {
            let align = if props.justify_center { Align::Center } else { s.align };
            self.set_flow(cx, cw, align);
            for c in kids {
                self.flow.pending_space = !self.flow.items.is_empty();
                self.inline_force = true;
                self.walk(c, s, bg, cx, cw);
                self.inline_force = false;
            }
            self.flush();
        } else {
            let grid: Vec<Vec<(NodeId, usize)>> = alloc::vec![items.iter().map(|&c| (c, 1)).collect()];
            self.table_grid(&grid, &[None], s, cx, cw, false, Fit::default());
        }
    }

    fn list_item(&mut self, li: NodeId, s: &Inh, bg: Option<Rgb>, cx: i32, cw: i32, marker: String) {
        let props = self.sheet.props_for(self.dom, li);
        if props.hidden { return; }
        let mut s2 = s.clone();
        if let Some(c) = props.color { s2.fg = Some(c); }
        if let Some(b) = props.bold { s2.bold = b; }
        self.flush();
        self.want_margin(self.cfg.li_gap);
        let fg = self.text_color(&s2);
        self.set_flow(cx, cw, s2.align);
        self.flow.marker = Some((marker, spec_of(&s2), fg));
        self.walk_children(li, &s2, props.background.or(bg), cx, cw);
        self.flush();
        // An empty item still shows its marker (flush above handled it when marker remained).
    }

    // --- tables ----------------------------------------------------------------------------

    fn collect_rows(&self, id: NodeId, rows: &mut Vec<NodeId>, caption: &mut Option<NodeId>) {
        for &c in &self.dom.nodes[id].children {
            if let Some(e) = self.dom.element(c) {
                match e.tag.as_str() {
                    "tr" => rows.push(c),
                    "thead" | "tbody" | "tfoot" => self.collect_rows(c, rows, caption),
                    "caption" => *caption = Some(c),
                    _ => {}
                }
            }
        }
    }

    fn flat_text(&self, id: NodeId) -> String {
        let t = self.dom.text_of(id);
        t.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    /// Width of the images and form fields in a cell: all together, and the widest.
    fn object_widths(&mut self, id: NodeId) -> (i32, i32) {
        let (mut sum, mut max) = (0, 0);
        if !self.cfg.css_spacing { return (0, 0); }
        let kids = self.dom.nodes[id].children.clone();
        for c in kids {
            let Some(e) = self.dom.element(c) else { continue };
            let (s, m) = match e.tag.as_str() {
                "img" => {
                    let attr = e.attr("width").and_then(|w| w.trim().parse::<i32>().ok()).filter(|&w| w > 0);
                    let own = || {
                        let url = self.base.resolve(e.attr("src")?)?.to_string();
                        self.imgs.iter().find(|i| i.url == url).map(|i| i.w as i32)
                    };
                    let w = attr.or_else(own).unwrap_or(0);
                    (w, w)
                }
                "input" | "textarea" | "button" => {
                    let ty = e.attr("type").unwrap_or("text").to_ascii_lowercase();
                    let label = match (e.tag.as_str(), ty.as_str()) {
                        ("button", _) => Some(self.dom.text_of(c)),
                        (_, "submit" | "button" | "reset") => Some(String::from(e.attr("value").unwrap_or("Submit"))),
                        _ => None,
                    };
                    let n = |a: &str| e.attr(a).and_then(|v| v.trim().parse::<usize>().ok()).filter(|&n| n > 0);
                    let chars = if e.tag == "textarea" { n("cols").unwrap_or(30) } else { n("size").unwrap_or(24) }.min(80);
                    let hidden = matches!(ty.as_str(), "hidden" | "checkbox" | "radio");
                    let css = self.sheet.props_for(self.dom, c).width.and_then(|l| match l { Len::Px(p) => Some(p), _ => None });
                    let w = if hidden { 0 } else if let Some(l) = label {
                        self.m.width(l.trim(), FontSpec { bold: false, italic: false, mono: false, scale: 100 }) + self.cfg.field_hpad * 2
                    } else {
                        css.unwrap_or_else(|| self.m.field_width(chars) + self.cfg.field_hpad * 2)
                    };
                    (w, w)
                }
                _ => self.object_widths(c),
            };
            sum += s;
            max = max.max(m);
        }
        (sum, max)
    }

    fn table(&mut self, id: NodeId, s: &Inh, x0: i32, width: i32, el: &Element) {
        let mut rows = Vec::new();
        let mut caption = None;
        self.collect_rows(id, &mut rows, &mut caption);
        if let Some(c) = caption {
            let mut sc = s.clone();
            sc.align = Align::Center;
            self.set_flow(x0, width, Align::Center);
            self.walk_children(c, &sc, None, x0, width);
            self.flush();
        }
        // Cells per row: (node, colspan).
        let mut grid: Vec<Vec<(NodeId, usize)>> = Vec::new();
        for &r in &rows {
            let mut cells = Vec::new();
            for &c in &self.dom.nodes[r].children {
                if let Some(e) = self.dom.element(c) {
                    if e.tag == "td" || e.tag == "th" {
                        let span = e.attr("colspan").and_then(|v| v.parse::<usize>().ok()).unwrap_or(1).clamp(1, 20);
                        cells.push((c, span));
                    }
                }
            }
            grid.push(cells);
        }
        let bordered = el.attr("border").map_or(false, |b| b != "0");
        let row_nodes: Vec<Option<NodeId>> = rows.iter().map(|&r| Some(r)).collect();
        // `<center>` and `align=center` place the table, not the text in it.
        let mut s = s.clone();
        let (mut up, mut placed) = (Some(id), false);
        while let Some(n) = up {
            placed |= self.dom.element(n).is_some_and(|e| e.tag == "center" || e.attr("align").is_some());
            up = self.dom.nodes[n].parent;
        }
        let center = placed && s.align == Align::Center;
        if placed { s.align = self.sheet.props_for(self.dom, id).align.unwrap_or(Align::Left); }
        let em = self.m.em(spec_of(&s));
        let css = if self.cfg.css_spacing { self.sheet.props_for(self.dom, id).width.filter(|l| *l != Len::Auto).map(|l| l.px(em, width)) } else { None };
        let want = css.or_else(|| el.attr("width").and_then(|w| size_attr(w, width))).filter(|&w| w > 0).map(|w| w.min(width));
        self.table_grid(&grid, &row_nodes, &s, x0, width, bordered, Fit { want, center });
    }

    /// Lay out rows of cells `(node, colspan)` as a table. `rows[i]` is the `<tr>` (if any).
    #[allow(clippy::too_many_arguments)]
    fn table_grid(&mut self, grid: &[Vec<(NodeId, usize)>], rows: &[Option<NodeId>], s: &Inh, x0: i32, width: i32, bordered: bool, fit: Fit) {
        let ncols = grid.iter().map(|r| r.iter().map(|c| c.1).sum::<usize>()).max().unwrap_or(0);
        if ncols == 0 { return; }
        let pad = self.cfg.cell_pad;
        let colgap = self.cfg.col_gap;
        let mut maxw = alloc::vec![0i32; ncols];
        let mut minw = alloc::vec![0i32; ncols];
        for row in grid {
            let mut col = 0;
            for &(c, span) in row {
                if span == 1 {
                    let th = self.dom.element(c).map_or(false, |e| e.tag == "th");
                    let spec = FontSpec { bold: s.bold || th, italic: s.italic, mono: s.mono, scale: s.scale };
                    let txt = self.flat_text(c);
                    let (pics, widest) = self.object_widths(c);
                    let nat = self.m.width(&txt, spec) + pics + 2 * pad;
                    let longest = txt.split(' ').map(|w| self.m.width(w, spec)).max().unwrap_or(0).max(widest) + 2 * pad;
                    maxw[col] = maxw[col].max(nat);
                    minw[col] = minw[col].max(longest.min(nat));
                    // `width` of the cell: what the page asks for, if the content fits.
                    let tw = fit.want.unwrap_or(width);
                    let asked = self.dom.element(c).and_then(|e| e.attr("width")).and_then(|w| size_attr(w, tw)).filter(|_| self.cfg.css_spacing);
                    if let Some(a) = asked.filter(|&a| a > 0 && a <= tw) {
                        maxw[col] = maxw[col].max(a);
                        minw[col] = minw[col].max(a.min(minw[col].max(a / 2)));
                    }
                }
                col += span;
            }
        }
        let avail = (fit.want.unwrap_or(width) - colgap * (ncols as i32 - 1)).max(ncols as i32);
        let sum_max: i32 = maxw.iter().sum();
        let sum_min: i32 = minw.iter().sum();
        let widths: Vec<i32> = if sum_max <= avail {
            maxw.clone()
        } else if sum_min >= avail {
            minw.iter().map(|&m| (m * avail / sum_min.max(1)).max(1)).collect()
        } else {
            let extra = avail - sum_min;
            let want: i32 = maxw.iter().zip(&minw).map(|(a, b)| a - b).sum::<i32>().max(1);
            minw.iter().zip(&maxw).map(|(&mn, &mx)| mn + (mx - mn) * extra / want).collect()
        };
        // A table with a width of its own spreads the rest over its columns.
        let mut widths = widths;
        let used: i32 = widths.iter().sum();
        if fit.want.is_some() && used < avail {
            let total = used.max(1);
            let mut left = avail - used;
            for w in widths.iter_mut() {
                let add = ((avail - used) as i64 * *w as i64 / total as i64) as i32;
                *w += add.min(left);
                left -= add.min(left);
            }
            if let Some(w) = widths.last_mut() { *w += left; }
        }
        let full = widths.iter().sum::<i32>() + colgap * (ncols as i32 - 1);
        let x0 = if fit.center && full < width { x0 + (width - full) / 2 } else { x0 };
        let mut xs = Vec::new();
        let mut cur = x0;
        for w in &widths { xs.push(cur); cur += w + colgap; }

        self.want_margin(0);
        for (ri, row) in grid.iter().enumerate() {
            self.flush();
            self.y += self.margin;
            self.margin = 0;
            let row_y = self.y;
            let row_bg = rows[ri].and_then(|r| {
                self.sheet.props_for(self.dom, r).background.or(self.dom.element(r).and_then(|e| e.attr("bgcolor")).and_then(crate::css::parse_color))
            });
            let mut end_y = row_y;
            let mut cell_boxes: Vec<(usize, i32, i32)> = Vec::new();
            let mut col = 0;
            for &(c, span) in row {
                let cx = xs[col];
                let cw: i32 = widths[col..(col + span).min(ncols)].iter().sum::<i32>() + colgap * (span as i32 - 1);
                let e = self.dom.element(c).cloned().unwrap();
                let p = self.sheet.props_for(self.dom, c);
                if p.hidden { col += span; continue; }
                let cbg = p.background.or(e.attr("bgcolor").and_then(crate::css::parse_color)).or(row_bg);
                let slot = cbg.map(|b| { self.boxes.push(BgBox::new(cx, row_y, cw, 0, b, BoxKind::Fill)); self.boxes.len() - 1 });
                let border_slot = if bordered { self.boxes.push(BgBox::new(cx, row_y, cw, 0, Rgb(110, 114, 122), BoxKind::Border)); Some(self.boxes.len() - 1) } else { None };
                let mut sc = s.clone();
                if e.tag == "th" { sc.bold = true; if e.attr("align").is_none() && p.align.is_none() { sc.align = Align::Center; } }
                if let Some(b) = cbg { sc.bg_eff = b; }
                if let Some(col_) = p.color { sc.fg = Some(col_); }
                if let Some(b) = p.bold { sc.bold = b; }
                match e.attr("align").map(|a| a.to_ascii_lowercase()).as_deref() { Some("center") => sc.align = Align::Center, Some("right") => sc.align = Align::Right, _ => {} }
                if let Some(a) = p.align { sc.align = a; }
                self.y = row_y;
                self.margin = 0;
                self.set_flow(cx + pad, cw - 2 * pad, sc.align);
                self.walk_children(c, &sc, cbg, cx + pad, cw - 2 * pad);
                self.flush();
                self.margin = 0;
                end_y = end_y.max(self.y + if bordered || cbg.is_some() { 0 } else { 0 });
                if let Some(i) = slot { cell_boxes.push((i, cx, cw)); }
                if let Some(i) = border_slot { cell_boxes.push((i, cx, cw)); }
                col += span;
            }
            for (i, _, _) in cell_boxes { self.boxes[i].h = end_y - row_y; }
            self.y = end_y;
        }
        self.margin = 0;
    }
}

/// Lay out `dom` for `width` units. `base` resolves links; `visited` says whether a URL was seen.
pub fn layout(dom: &Dom, sheet: &Stylesheet, cfg: &Cfg, m: &mut dyn Measure, base: &Url, width: i32, visited: &dyn Fn(&str) -> bool) -> Page {
    layout_ex(dom, sheet, cfg, m, base, width, visited, &[])
}

/// Like [`layout`], with the images the front end has decoded.
#[allow(clippy::too_many_arguments)]
pub fn layout_ex(dom: &Dom, sheet: &Stylesheet, cfg: &Cfg, m: &mut dyn Measure, base: &Url, width: i32, visited: &dyn Fn(&str) -> bool, imgs: &[ImgInfo]) -> Page {
    // <base href>
    let mut base = base.clone();
    if let Some(b) = dom.find_tag("base").and_then(|b| dom.element(b)).and_then(|e| e.attr("href")) {
        if let Some(u) = base.resolve(b) { base = u; }
    }
    // Page colours from <html>/<body>.
    let mut page_bg = cfg.bg;
    let mut body_fg = None;
    for t in ["html", "body"] {
        if let Some(n) = dom.find_tag(t) {
            let p = sheet.props_for(dom, n);
            let e = dom.element(n).unwrap();
            if let Some(b) = p.background.or(e.attr("bgcolor").and_then(crate::css::parse_color)) { page_bg = b; }
            if let Some(c) = p.color.or(e.attr("text").and_then(crate::css::parse_color)) { body_fg = Some(c); }
        }
    }
    let inner_w = (width - 2 * cfg.pad_x).max(1);
    let mut ctx = Ctx {
        dom, sheet, cfg, m, base, visited, page_bg,
        y: cfg.pad_y, margin: 0,
        flow: Flow { x0: cfg.pad_x, width: inner_w, align: Align::Left, items: Vec::new(), cur_w: 0, pending_space: false, marker: None },
        lines: Vec::new(), boxes: Vec::new(), links: Vec::new(), fields: Vec::new(), forms: Vec::new(), anchors: Vec::new(), cur_form: None, pics: Vec::new(), imgs, inline_force: false,
    };
    let inh = Inh { fg: body_fg, bg_eff: page_bg, bold: false, italic: false, underline: false, mono: false, scale: 100, align: Align::Left, link: None, pre: false, list_depth: 0, lh: None };
    ctx.walk_children(Dom::ROOT, &inh, None, cfg.pad_x, inner_w);
    ctx.flush();
    let height = ctx.y + cfg.pad_y;
    let mut title = dom.find_tag("title").map(|t| dom.text_of(t)).unwrap_or_default();
    title = title.split_whitespace().collect::<Vec<_>>().join(" ");
    let fg = ctx.text_color(&inh);
    let mut lines = ctx.lines;
    lines.sort_by_key(|l| l.y);
    Page {
        title, lines, boxes: ctx.boxes, links: ctx.links, fields: ctx.fields, forms: ctx.forms, pics: ctx.pics, anchors: ctx.anchors,
        width, height, bg: page_bg, fg,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::html::parse;
    use alloc::string::ToString;

    /// One cell per character.
    struct Cells;
    impl Measure for Cells {
        fn width(&mut self, t: &str, _: FontSpec) -> i32 { t.chars().count() as i32 }
        fn line_height(&mut self, _: FontSpec) -> i32 { 1 }
        fn field_width(&mut self, c: usize) -> i32 { c as i32 }
    }

    fn page(html: &str, w: i32) -> Page {
        let dom = parse(html);
        let mut sh = Stylesheet::new();
        for s in &dom.styles { sh.parse(s); }
        let mut cfg = Cfg::cells();
        cfg.pad_x = 0;
        layout(&dom, &sh, &cfg, &mut Cells, &Url::parse("http://t.org/dir/p.html").unwrap(), w, &|_| false)
    }

    fn text_lines(p: &Page) -> Vec<String> {
        p.lines.iter().map(|l| {
            let mut s = String::new();
            let mut x = 0;
            for f in &l.frags {
                while x < f.x { s.push(' '); x += 1; }
                s.push_str(&f.text);
                x += f.w;
            }
            s
        }).collect()
    }

    #[test]
    fn wraps_words_at_width() {
        let p = page("<p>one two three four five six seven</p>", 10);
        assert_eq!(text_lines(&p), ["one two", "three four", "five six", "seven"]);
    }

    #[test]
    fn long_word_is_cut() {
        let p = page("<p>abcdefghijkl</p>", 5);
        assert_eq!(text_lines(&p), ["abcde", "fghij", "kl"]);
    }

    #[test]
    fn paragraph_gap_and_br() {
        let p = page("<p>a</p><p>b<br>c</p>", 20);
        assert_eq!(text_lines(&p), ["a", "b", "c"]);
        assert_eq!(p.lines[1].y, 2);
        assert_eq!(p.lines[2].y, 3);
    }

    #[test]
    fn lists_have_markers_and_numbers() {
        let p = page("<ul><li>apple<li>pear</ul><ol start=3><li>x<li>y</ol>", 30);
        let t = text_lines(&p);
        assert!(t[0].trim_start().starts_with("* apple"), "{:?}", t);
        assert!(t[1].trim_start().starts_with("* pear"));
        assert!(t[2].trim_start().starts_with("3. x"));
        assert!(t[3].trim_start().starts_with("4. y"));
    }

    #[test]
    fn pre_keeps_lines_and_spaces() {
        let p = page("<pre>a  b\n  c</pre>", 20);
        assert_eq!(text_lines(&p), ["a  b", "  c"]);
    }

    #[test]
    fn links_are_resolved() {
        let p = page("<a href='../x.html#f'>go <b>now</b></a> <a>none</a>", 40);
        assert_eq!(p.links.len(), 1);
        assert_eq!(p.links[0].href, "http://t.org/x.html#f");
        assert_eq!(p.links[0].text, "go now");
        assert!(p.lines[0].frags.iter().any(|f| f.link == Some(0) && f.underline));
    }

    #[test]
    fn table_columns_align() {
        let p = page("<table><tr><td>a<td>bbb<tr><td>cc<td>d</table>", 40);
        let t = text_lines(&p);
        // Each cell is its own line; cells of a row share y, columns share x.
        assert_eq!(p.lines.len(), 4, "{:?}", t);
        assert_eq!(p.lines[0].y, p.lines[1].y);
        assert_eq!(p.lines[2].y, p.lines[3].y);
        assert_eq!(p.lines[1].frags[0].x, p.lines[3].frags[0].x);
        assert!(p.lines[1].frags[0].x > p.lines[0].frags[0].x);
    }

    #[test]
    fn style_and_hidden() {
        let p = page("<style>.h{display:none} .r{color:#f00} </style><p class=h>no</p><p class=r style='background:#fff'>yes</p><span style='display:none'>x</span>", 20);
        assert_eq!(text_lines(&p), ["yes"]);
        assert_eq!(p.lines[0].frags[0].fg, Rgb(255, 0, 0).min_contrast_dummy());
    }

    #[test]
    fn unreadable_colour_is_corrected() {
        // Dark text on the default dark page background is replaced.
        let p = page("<p style='color:#111'>x</p>", 20);
        assert!(p.lines[0].frags[0].fg.luma() > 150);
        // Light background without a text colour gets dark text.
        let p = page("<body style='background:#fff'><p>x</p>", 20);
        assert!(p.lines[0].frags[0].fg.luma() < 100);
    }

    #[test]
    fn center_alignment() {
        let p = page("<center>ab</center>", 10);
        assert_eq!(p.lines[0].frags[0].x, 4);
    }

    #[test]
    fn form_get_url() {
        let p = page("<form action='/s'><input name=q value='a b'><input type=hidden name=h value=1><input type=submit name=go value=Go></form>", 40);
        assert_eq!(p.forms.len(), 1);
        assert_eq!(p.submit_url(0, Some(2)).unwrap(), "http://t.org/s?q=a+b&h=1&go=Go");
        assert_eq!(p.submit_url(0, None).unwrap(), "http://t.org/s?q=a+b&h=1");
    }

    #[test]
    fn post_form_is_refused() {
        let p = page("<form method=post action=/s><input name=q></form>", 40);
        assert!(p.submit_url(0, None).is_err());
    }

    #[test]
    fn image_shows_alt() {
        let p = page("<img src=a/b.png alt='A logo'> <img src=x/pic.jpg>", 40);
        let t = text_lines(&p);
        assert!(t[0].contains("[A logo]") && t[0].contains("[pic.jpg]"), "{:?}", t);
    }

    #[test]
    fn find_in_page() {
        let p = page("<p>Hello World, hello rust</p>", 40);
        let m = find_text(&p, "HELLO");
        assert_eq!(m.len(), 2);
        assert_eq!(m[0].start, 0);
        assert_eq!(m[1].start, 13);
    }

    #[test]
    fn anchors_and_title() {
        let p = page("<title> My  page </title><p>a</p><h2 id=sec>b</h2>", 20);
        assert_eq!(p.title, "My page");
        assert!(p.anchor_y("sec").is_some());
    }

    #[test]
    fn blockquote_indents() {
        let p = page("<blockquote>q</blockquote>", 20);
        assert_eq!(p.lines[0].frags[0].x, 4);
        let _ = "x".to_string();
    }

    /// 10 units per character, 14 per line.
    struct Px;
    impl Measure for Px {
        fn width(&mut self, t: &str, _: FontSpec) -> i32 { t.chars().count() as i32 * 10 }
        fn line_height(&mut self, _: FontSpec) -> i32 { 14 }
        fn field_width(&mut self, c: usize) -> i32 { c as i32 * 10 }
    }

    fn ppage(html: &str, w: i32) -> Page {
        let dom = parse(html);
        let mut sh = Stylesheet::new();
        for s in &dom.styles { sh.parse(s); }
        let mut cfg = Cfg::pixels();
        cfg.pad_x = 0;
        cfg.pad_y = 0;
        cfg.gap = 10;
        layout(&dom, &sh, &cfg, &mut Px, &Url::parse("http://t.org/").unwrap(), w, &|_| false)
    }

    #[test]
    fn inline_padding_separates_links() {
        let p = ppage("<a href=/a style='padding:0 15px'>aa</a><a href=/b style='padding:0 15px'>bb</a>", 600);
        let f = &p.lines[0].frags;
        assert_eq!(f.len(), 2);
        assert!(f[1].x - (f[0].x + f[0].w) >= 30, "{:?}", (f[0].x, f[0].w, f[1].x));
    }

    #[test]
    fn auto_margins_center_a_block() {
        let p = ppage("<div style='width:100px;margin:0 auto'>x</div>", 300);
        assert_eq!(p.lines[0].frags[0].x, 100);
    }

    #[test]
    fn explicit_margin_and_padding() {
        let p = ppage("<p>a</p><p style='margin:50px 0 0'>b</p>", 300);
        assert_eq!(p.lines[1].y - p.lines[0].y, 14 + 50);
        let p = ppage("<div style='padding:8px 20px'>x</div>", 300);
        assert_eq!((p.lines[0].frags[0].x, p.lines[0].y), (20, 8));
        assert_eq!(p.height, 8 + 14 + 8);
    }

    #[test]
    fn flex_row_flows_horizontally() {
        let p = ppage("<div style='display:flex'><a href=/x>one</a><a href=/y>two</a><a href=/z>three</a></div>", 600);
        assert_eq!(p.lines.len(), 1);
        assert_eq!(p.lines[0].frags.len(), 3);
        let p = ppage("<div style='display:flex'><div>a<p>b</p></div><div>cc</div></div>", 600);
        assert_eq!(p.lines.iter().filter(|l| l.y == p.lines[0].y).count(), 2, "table-like row");
    }

    #[test]
    fn grid_of_link_tiles() {
        let p = ppage("<style>.g{display:grid;grid-template-columns:repeat(auto-fill,minmax(90px,1fr));gap:10px}
            .t{display:block;background:#202020;border:1px solid #303030;border-radius:8px;padding:5px}</style>
            <div class=g><a class=t href=/a>a</a><a class=t href=/b>b<br>b</a><a class=t href=/c>c</a><a class=t href=/d>d</a></div>", 310);
        let fills: Vec<&BgBox> = p.boxes.iter().filter(|b| b.kind == BoxKind::Fill).collect();
        assert_eq!(fills.iter().map(|b| b.x).collect::<Vec<_>>(), [0, 106, 212, 0]);
        assert_eq!(fills.iter().map(|b| (b.y, b.h)).collect::<Vec<_>>(), [(0, 38), (0, 38), (0, 38), (48, 24)]);
        assert!(fills.iter().enumerate().all(|(i, b)| b.link == Some(i as u32) && b.radius == 8));
        assert_eq!(p.boxes.iter().filter(|b| b.kind == BoxKind::Border && b.h == 38).count(), 3);
        // Columns of their own size, and too little room for them.
        let html = "<div style='display:grid;grid-template-columns:100px 1fr'><div>a</div><div>b</div></div>";
        assert_eq!(ppage(html, 300).lines.iter().map(|l| l.frags[0].x).collect::<Vec<_>>(), [0, 100]);
        assert_eq!(ppage(html, 70).lines.iter().map(|l| l.frags[0].x).collect::<Vec<_>>(), [0, 0]);
    }

    /// The stack of a program is 1 MiB; half of it must do for the worst page.
    #[test]
    fn deep_pages_fit_the_stack() {
        extern crate std;
        for (open, close) in [("<div>", "</div>"), ("<ul><li>", "</ul>"), ("<table><tr><td>", "</table>"),
            ("<div style='display:flex'>", "</div>"), ("<div style='display:grid;grid-template-columns:1fr 1fr'>", "</div>"), ("<b>", "</b>")] {
            let html = alloc::format!("{}a{}<p>end", open.repeat(3000), close.repeat(3000));
            let run = move || ppage(&html, 600).lines.len();
            assert!(std::thread::Builder::new().stack_size(512 * 1024).spawn(run).unwrap().join().unwrap() >= 1);
        }
    }

    /// The search form of the Google start page without scripts.
    #[test]
    fn form_tables_keep_their_fields() {
        let html = "<center><form><table cellpadding=0 cellspacing=0><tr><td width=25%>&nbsp;</td><td align=center>\
            <div style='display:inline-block'><input name=q size=57></div><br><input type=submit value='Google Search'></td>\
            <td width=25% align=left><a href=/a>Advanced search</a></td></tr></table></form></center>";
        let p = ppage(html, 1000);
        let field = p.lines.iter().flat_map(|l| &l.frags).find(|f| matches!(f.kind, FragKind::Input(_))).expect("a field");
        assert!(field.w >= 570, "field {}", field.w);
        let link = p.lines.iter().flat_map(|l| &l.frags).find(|f| f.text.contains("Advanced")).unwrap();
        assert!(link.x > field.x + field.w);
        // The table is in the middle of the line.
        let p = ppage("<center><table><tr><td>abc</td></tr></table></center>", 600);
        assert!(p.lines[0].frags[0].x > 250);
        let p = ppage("<table width=50%><tr><td>a</td><td>b</td></tr></table>", 600);
        let b = p.lines.iter().flat_map(|l| &l.frags).find(|f| f.text == "b").unwrap();
        assert!(b.x >= 150 && b.x < 300, "b at {}", b.x);
    }

    #[test]
    fn center_places_tables_not_their_text() {
        let p = ppage("<center><table width=100%><tr><td><img src=y18.svg width=18>a</td></tr></table>b</center>", 600);
        let f = &p.lines[0].frags;
        assert_eq!((f[0].w, f[0].text.as_str()), (18, ""));
        assert!(f[0].x < 20 && f[1].x < 60);
        assert!(p.lines[1].frags[0].x > 200);
    }

    #[test]
    fn font_size_scales() {
        let p = ppage("<p style='font-size:32px'>a <span style='font-size:.5em'>b</span></p>", 300);
        assert_eq!(p.lines[0].frags.iter().map(|f| f.spec.scale).collect::<Vec<_>>(), [200, 100]);
    }

    #[test]
    fn inline_block_and_line_height() {
        let p = ppage("<span style='display:inline-block'>ab</span><span style='display:inline-block'>cd</span>", 600);
        assert_eq!(p.lines.len(), 1);
        let p = ppage("<div style='line-height:2'>a<br>b</div>", 300);
        assert_eq!(p.lines[1].y - p.lines[0].y, 20);
    }

    #[test]
    fn textarea_and_search_fields() {
        let p = ppage("<form><textarea name=q rows=3 style='width:200px' placeholder='Search'></textarea><input type=search name=s></form>", 600);
        assert_eq!(p.fields.len(), 2);
        assert_eq!(p.fields[0].kind, FieldKind::Textarea);
        assert_eq!(p.fields[0].rows, 3);
        assert_eq!(p.fields[0].placeholder, "Search");
        assert_eq!(p.fields[1].kind, FieldKind::Text);
        assert_eq!(p.lines[0].frags[0].w, 200);
        assert_eq!(p.lines[0].frags[0].lh, 42);
    }

    #[test]
    fn images_use_decoded_size() {
        let dom = parse("<img src=a.png><img src=b.png width=50>");
        let sh = Stylesheet::new();
        let mut cfg = Cfg::pixels();
        cfg.pad_x = 0;
        let imgs = [ImgInfo { url: String::from("http://t.org/a.png"), w: 40, h: 20 }, ImgInfo { url: String::from("http://t.org/b.png"), w: 100, h: 100 }];
        let p = layout_ex(&dom, &sh, &cfg, &mut Px, &Url::parse("http://t.org/").unwrap(), 600, &|_| false, &imgs);
        assert_eq!(p.pics.len(), 2);
        assert_eq!((p.pics[0].w, p.pics[0].h), (40, 20));
        assert_eq!((p.pics[1].w, p.pics[1].h), (50, 50));
    }

    trait Dummy { fn min_contrast_dummy(self) -> Rgb; }
    impl Dummy for Rgb { fn min_contrast_dummy(self) -> Rgb { self } }
}
