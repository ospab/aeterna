// SPDX-License-Identifier: AGPL-3.0-only
//! Surf CSS styling and user-agent defaults (`no_std + alloc`).

use oos_ui::color::Color;
use oos_ui::geom::Insets;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Display {
    Block,
    Inline,
    None,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TextAlign {
    Left,
    Center,
    Right,
}

#[derive(Clone, Debug)]
pub struct ComputedStyle {
    pub display: Display,
    pub text_align: TextAlign,
    pub color: Option<Color>,
    pub bg_color: Option<Color>,
    pub font_size: i32,
    pub bold: bool,
    pub italic: bool,
    pub monospace: bool,
    pub underline: bool,
    pub margin: Insets,
    pub padding: Insets,
    pub border_width: i32,
    pub border_color: Option<Color>,
    pub border_radius: i32,
}

impl Default for ComputedStyle {
    fn default() -> Self {
        ComputedStyle {
            display: Display::Block,
            text_align: TextAlign::Left,
            color: None,
            bg_color: None,
            font_size: 14,
            bold: false,
            italic: false,
            monospace: false,
            underline: false,
            margin: Insets::all(0),
            padding: Insets::all(0),
            border_width: 0,
            border_color: None,
            border_radius: 0,
        }
    }
}

impl ComputedStyle {
    /// Return the User-Agent default stylesheet for a given HTML tag.
    pub fn for_tag(tag: &str) -> Self {
        let mut s = ComputedStyle::default();
        match tag {
            "h1" => {
                s.font_size = 24;
                s.bold = true;
                s.margin = Insets::new(14, 0, 10, 0);
            }
            "h2" => {
                s.font_size = 20;
                s.bold = true;
                s.margin = Insets::new(12, 0, 8, 0);
            }
            "h3" => {
                s.font_size = 17;
                s.bold = true;
                s.margin = Insets::new(10, 0, 6, 0);
            }
            "h4" | "h5" | "h6" => {
                s.font_size = 15;
                s.bold = true;
                s.margin = Insets::new(8, 0, 4, 0);
            }
            "p" => {
                s.font_size = 14;
                s.margin = Insets::new(6, 0, 8, 0);
            }
            "a" => {
                s.display = Display::Inline;
                s.color = Some(Color::hex(0x58A6FF));
                s.underline = true;
            }
            "b" | "strong" => {
                s.display = Display::Inline;
                s.bold = true;
            }
            "i" | "em" => {
                s.display = Display::Inline;
                s.italic = true;
            }
            "u" => {
                s.display = Display::Inline;
                s.underline = true;
            }
            "code" => {
                s.display = Display::Inline;
                s.monospace = true;
                s.bg_color = Some(Color::white_a(24));
                s.padding = Insets::xy(4, 2);
                s.border_radius = 4;
            }
            "pre" => {
                s.display = Display::Block;
                s.monospace = true;
                s.bg_color = Some(Color::hex(0x161B22));
                s.border_color = Some(Color::white_a(30));
                s.border_width = 1;
                s.border_radius = 6;
                s.padding = Insets::new(10, 12, 10, 12);
                s.margin = Insets::new(8, 0, 10, 0);
            }
            "blockquote" => {
                s.display = Display::Block;
                s.border_color = Some(Color::hex(0x58A6FF));
                s.border_width = 3;
                s.border_radius = 2;
                s.italic = true;
                s.padding = Insets::new(6, 12, 6, 12);
                s.margin = Insets::new(8, 0, 10, 0);
                s.bg_color = Some(Color::white_a(12));
            }
            "hr" => {
                s.display = Display::Block;
                s.margin = Insets::new(12, 0, 12, 0);
                s.border_color = Some(Color::white_a(30));
                s.border_width = 1;
            }
            "ul" | "ol" => {
                s.display = Display::Block;
                s.margin = Insets::new(6, 0, 8, 0);
                s.padding = Insets::new(0, 0, 0, 16);
            }
            "li" => {
                s.display = Display::Block;
                s.margin = Insets::new(3, 0, 3, 0);
            }
            "table" => {
                s.display = Display::Block;
                s.border_color = Some(Color::white_a(30));
                s.border_width = 1;
                s.border_radius = 6;
                s.margin = Insets::new(8, 0, 10, 0);
            }
            "th" => {
                s.bold = true;
                s.padding = Insets::xy(8, 6);
                s.bg_color = Some(Color::white_a(18));
            }
            "td" => {
                s.padding = Insets::xy(8, 6);
            }
            _ => {}
        }
        s
    }

    /// Apply inline `style="..."` string declarations onto this style.
    pub fn apply_inline_style(&mut self, style_attr: &str) {
        for decl in style_attr.split(';') {
            let decl = decl.trim();
            if decl.is_empty() {
                continue;
            }
            if let Some(colon) = decl.find(':') {
                let prop = decl[..colon].trim().to_ascii_lowercase();
                let val = decl[colon + 1..].trim();
                self.set_property(&prop, val);
            }
        }
    }

    fn set_property(&mut self, prop: &str, val: &str) {
        match prop {
            "color" => {
                if let Some(c) = parse_color(val) {
                    self.color = Some(c);
                }
            }
            "background" | "background-color" => {
                if let Some(c) = parse_color(val) {
                    self.bg_color = Some(c);
                }
            }
            "font-size" => {
                if let Some(px) = parse_px(val) {
                    self.font_size = px;
                }
            }
            "font-weight" => {
                if val == "bold" || val == "700" || val == "800" || val == "900" {
                    self.bold = true;
                } else if val == "normal" || val == "400" {
                    self.bold = false;
                }
            }
            "font-style" => {
                if val == "italic" || val == "oblique" {
                    self.italic = true;
                }
            }
            "text-decoration" => {
                if val.contains("underline") {
                    self.underline = true;
                } else if val.contains("none") {
                    self.underline = false;
                }
            }
            "text-align" => match val {
                "center" => self.text_align = TextAlign::Center,
                "right" => self.text_align = TextAlign::Right,
                _ => self.text_align = TextAlign::Left,
            },
            "display" => match val {
                "none" => self.display = Display::None,
                "inline" | "inline-block" => self.display = Display::Inline,
                _ => self.display = Display::Block,
            },
            "margin" => {
                if let Some(px) = parse_px(val) {
                    self.margin = Insets::all(px);
                }
            }
            "padding" => {
                if let Some(px) = parse_px(val) {
                    self.padding = Insets::all(px);
                }
            }
            "border-radius" => {
                if let Some(px) = parse_px(val) {
                    self.border_radius = px;
                }
            }
            "border-width" => {
                if let Some(px) = parse_px(val) {
                    self.border_width = px;
                }
            }
            "border-color" => {
                if let Some(c) = parse_color(val) {
                    self.border_color = Some(c);
                }
            }
            _ => {}
        }
    }
}

/// Parse CSS length in px (e.g. "16px", "20", "1.5rem").
fn parse_px(val: &str) -> Option<i32> {
    let clean = val.trim().trim_end_matches("px").trim_end_matches("pt").trim();
    if let Ok(n) = clean.parse::<i32>() {
        Some(n)
    } else if let Some(rem_idx) = val.find("rem") {
        if let Ok(f) = val[..rem_idx].trim().parse::<i32>() {
            Some(f * 14)
        } else {
            None
        }
    } else {
        None
    }
}

/// Parse CSS color (hex or standard named color).
pub fn parse_color(s: &str) -> Option<Color> {
    let s = s.trim();
    if let Some(hex) = s.strip_prefix('#') {
        match hex.len() {
            3 => {
                let r = u8::from_str_radix(&hex[0..1], 16).ok()? * 17;
                let g = u8::from_str_radix(&hex[1..2], 16).ok()? * 17;
                let b = u8::from_str_radix(&hex[2..3], 16).ok()? * 17;
                Some(Color::rgb(r, g, b))
            }
            6 => {
                let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
                let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
                let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
                Some(Color::rgb(r, g, b))
            }
            8 => {
                let r = u8::from_str_radix(&hex[0..2], 16).ok()?;
                let g = u8::from_str_radix(&hex[2..4], 16).ok()?;
                let b = u8::from_str_radix(&hex[4..6], 16).ok()?;
                let a = u8::from_str_radix(&hex[6..8], 16).ok()?;
                Some(Color::rgba(r, g, b, a))
            }
            _ => None,
        }
    } else {
        match s.to_ascii_lowercase().as_str() {
            "white" => Some(Color::WHITE),
            "black" => Some(Color::BLACK),
            "red" => Some(Color::hex(0xFF5555)),
            "green" => Some(Color::hex(0x50FA7B)),
            "blue" => Some(Color::hex(0x58A6FF)),
            "yellow" => Some(Color::hex(0xF1FA8C)),
            "cyan" => Some(Color::hex(0x8BE9FD)),
            "magenta" | "purple" => Some(Color::hex(0xBD93F9)),
            "orange" => Some(Color::hex(0xFFB86C)),
            "gray" | "grey" => Some(Color::hex(0x888888)),
            "darkgray" => Some(Color::hex(0x444444)),
            "lightgray" => Some(Color::hex(0xCCCCCC)),
            _ => None,
        }
    }
}
