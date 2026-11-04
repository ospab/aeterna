// SPDX-License-Identifier: AGPL-3.0-only
//! Lightweight, fault-tolerant HTML parser and DOM representation (`no_std + alloc`).

use alloc::string::String;
use alloc::vec::Vec;

#[derive(Clone, Debug, PartialEq)]
pub enum DomKind {
    Document,
    Element {
        tag: String,
        attrs: Vec<(String, String)>,
    },
    Text(String),
    Comment(String),
}

#[derive(Clone, Debug)]
pub struct DomNode {
    pub kind: DomKind,
    pub children: Vec<DomNode>,
}

impl DomNode {
    pub fn new_element(tag: &str, attrs: Vec<(String, String)>) -> Self {
        DomNode {
            kind: DomKind::Element {
                tag: String::from(tag).to_ascii_lowercase(),
                attrs,
            },
            children: Vec::new(),
        }
    }

    pub fn new_text(text: &str) -> Self {
        DomNode {
            kind: DomKind::Text(String::from(text)),
            children: Vec::new(),
        }
    }

    pub fn tag(&self) -> Option<&str> {
        match &self.kind {
            DomKind::Element { tag, .. } => Some(tag.as_str()),
            _ => None,
        }
    }

    pub fn attr(&self, key: &str) -> Option<&str> {
        match &self.kind {
            DomKind::Element { attrs, .. } => {
                for (k, v) in attrs {
                    if k.eq_ignore_ascii_case(key) {
                        return Some(v.as_str());
                    }
                }
                None
            }
            _ => None,
        }
    }

    /// Recursively collects all text content inside this subtree.
    pub fn text_content(&self) -> String {
        let mut out = String::new();
        self.collect_text_into(&mut out);
        out
    }

    fn collect_text_into(&self, out: &mut String) {
        match &self.kind {
            DomKind::Text(s) => {
                out.push_str(s);
            }
            DomKind::Element { tag, .. } => {
                // Ignore script and style text
                if tag == "script" || tag == "style" {
                    return;
                }
                for child in &self.children {
                    child.collect_text_into(out);
                }
            }
            DomKind::Document => {
                for child in &self.children {
                    child.collect_text_into(out);
                }
            }
            _ => {}
        }
    }
}

/// Decodes common HTML entities.
pub fn decode_entities(input: &str) -> String {
    if !input.contains('&') {
        return String::from(input);
    }

    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        if ch == '&' {
            let mut ent = String::new();
            while let Some(&next_ch) = chars.peek() {
                if next_ch == ';' {
                    chars.next();
                    break;
                } else if next_ch == '&' || next_ch.is_whitespace() || ent.len() > 10 {
                    break;
                } else {
                    ent.push(chars.next().unwrap());
                }
            }

            match ent.as_str() {
                "amp" => out.push('&'),
                "lt" => out.push('<'),
                "gt" => out.push('>'),
                "quot" => out.push('"'),
                "apos" => out.push('\''),
                "nbsp" => out.push(' '),
                "copy" => out.push('©'),
                "mdash" => out.push('—'),
                "ndash" => out.push('–'),
                "bull" => out.push('•'),
                "laquo" => out.push('«'),
                "raquo" => out.push('»'),
                s if s.starts_with("#x") || s.starts_with("#X") => {
                    if let Ok(num) = u32::from_str_radix(&s[2..], 16) {
                        if let Some(c) = core::char::from_u32(num) {
                            out.push(c);
                            continue;
                        }
                    }
                    out.push('&');
                    out.push_str(s);
                    out.push(';');
                }
                s if s.starts_with('#') => {
                    if let Ok(num) = s[1..].parse::<u32>() {
                        if let Some(c) = core::char::from_u32(num) {
                            out.push(c);
                            continue;
                        }
                    }
                    out.push('&');
                    out.push_str(s);
                    out.push(';');
                }
                other => {
                    out.push('&');
                    out.push_str(other);
                    out.push(';');
                }
            }
        } else {
            out.push(ch);
        }
    }

    out
}

/// Is this an HTML void element (self-closing without explicit `</tag>`)?
fn is_void_tag(tag: &str) -> bool {
    matches!(
        tag,
        "area" | "base" | "br" | "col" | "embed" | "hr" | "img" | "input" | "link" | "meta"
            | "param" | "source" | "track" | "wbr"
    )
}

/// High-level parsed HTML document.
#[derive(Clone, Debug)]
pub struct HtmlDocument {
    pub title: String,
    pub root: DomNode,
}

impl HtmlDocument {
    /// Parse HTML string into an `HtmlDocument` DOM tree.
    pub fn parse(html: &str) -> Self {
        let mut root = DomNode {
            kind: DomKind::Document,
            children: Vec::new(),
        };

        let mut stack: Vec<DomNode> = Vec::new();
        let mut title = String::new();
        let mut in_title = false;
        let mut in_script = false;
        let mut in_style = false;

        let chars: Vec<char> = html.chars().collect();
        let len = chars.len();
        let mut i = 0;

        while i < len {
            if chars[i] == '<' {
                // Check for comment <!-- ... -->
                if i + 3 < len && chars[i + 1] == '!' && chars[i + 2] == '-' && chars[i + 3] == '-' {
                    i += 4;
                    while i + 2 < len && !(chars[i] == '-' && chars[i + 1] == '-' && chars[i + 2] == '>') {
                        i += 1;
                    }
                    i = (i + 3).min(len);
                    continue;
                }

                // Check for DOCTYPE <!DOCTYPE ...>
                if i + 8 < len && chars[i + 1] == '!' {
                    while i < len && chars[i] != '>' {
                        i += 1;
                    }
                    if i < len {
                        i += 1;
                    }
                    continue;
                }

                // Tag begins
                i += 1;
                let is_closing = if i < len && chars[i] == '/' {
                    i += 1;
                    true
                } else {
                    false
                };

                // Read tag name
                let mut tag_name = String::new();
                while i < len && !chars[i].is_whitespace() && chars[i] != '>' && chars[i] != '/' {
                    tag_name.push(chars[i]);
                    i += 1;
                }
                let tag_lower = tag_name.to_ascii_lowercase();

                // Read attributes
                let mut attrs: Vec<(String, String)> = Vec::new();
                let mut self_closing = false;

                while i < len && chars[i] != '>' {
                    if chars[i] == '/' {
                        self_closing = true;
                        i += 1;
                        continue;
                    }
                    if chars[i].is_whitespace() {
                        i += 1;
                        continue;
                    }

                    // Attribute key
                    let mut key = String::new();
                    while i < len && !chars[i].is_whitespace() && chars[i] != '=' && chars[i] != '>' && chars[i] != '/' {
                        key.push(chars[i]);
                        i += 1;
                    }

                    while i < len && chars[i].is_whitespace() {
                        i += 1;
                    }

                    let mut val = String::new();
                    if i < len && chars[i] == '=' {
                        i += 1;
                        while i < len && chars[i].is_whitespace() {
                            i += 1;
                        }
                        if i < len && (chars[i] == '"' || chars[i] == '\'') {
                            let quote = chars[i];
                            i += 1;
                            while i < len && chars[i] != quote {
                                val.push(chars[i]);
                                i += 1;
                            }
                            if i < len && chars[i] == quote {
                                i += 1;
                            }
                        } else {
                            while i < len && !chars[i].is_whitespace() && chars[i] != '>' && chars[i] != '/' {
                                val.push(chars[i]);
                                i += 1;
                            }
                        }
                    }

                    if !key.is_empty() {
                        attrs.push((key.to_ascii_lowercase(), decode_entities(&val)));
                    }
                }

                if i < len && chars[i] == '>' {
                    i += 1;
                }

                if tag_lower == "title" {
                    in_title = !is_closing;
                } else if tag_lower == "script" {
                    in_script = !is_closing;
                } else if tag_lower == "style" {
                    in_style = !is_closing;
                }

                if is_closing {
                    // Pop stack up to matching tag
                    let mut matched_pos = None;
                    for idx in (0..stack.len()).rev() {
                        if stack[idx].tag() == Some(tag_lower.as_str()) {
                            matched_pos = Some(idx);
                            break;
                        }
                    }

                    if let Some(pos) = matched_pos {
                        while stack.len() > pos {
                            let popped = stack.pop().unwrap();
                            if let Some(parent) = stack.last_mut() {
                                parent.children.push(popped);
                            } else {
                                root.children.push(popped);
                            }
                        }
                    }
                } else {
                    let node = DomNode::new_element(&tag_lower, attrs);
                    let is_void = is_void_tag(&tag_lower) || self_closing;

                    if is_void {
                        if let Some(parent) = stack.last_mut() {
                            parent.children.push(node);
                        } else {
                            root.children.push(node);
                        }
                    } else {
                        stack.push(node);
                    }
                }
            } else {
                // Text node
                let mut text = String::new();
                while i < len && chars[i] != '<' {
                    text.push(chars[i]);
                    i += 1;
                }

                if in_title {
                    title.push_str(&text);
                } else if !in_script && !in_style {
                    let decoded = decode_entities(&text);
                    let has_content = decoded.chars().any(|c| !c.is_whitespace());
                    if has_content {
                        let text_node = DomNode::new_text(&decoded);
                        if let Some(parent) = stack.last_mut() {
                            parent.children.push(text_node);
                        } else {
                            root.children.push(text_node);
                        }
                    }
                }
            }
        }

        // Empty remaining stack
        while let Some(node) = stack.pop() {
            if let Some(parent) = stack.last_mut() {
                parent.children.push(node);
            } else {
                root.children.push(node);
            }
        }

        let clean_title = title.trim();
        HtmlDocument {
            title: if clean_title.is_empty() {
                String::from("Untitled")
            } else {
                String::from(clean_title)
            },
            root,
        }
    }
}
