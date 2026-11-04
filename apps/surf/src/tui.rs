// SPDX-License-Identifier: AGPL-3.0-only
//! Surf TUI renderer — converts a parsed DOM into printable text lines.
//!
//! Design principles:
//!  - **No Unicode box-drawing characters** — they depend on font coverage that is
//!    not guaranteed inside the OOS framebuffer console.  ASCII only (`-`, `|`, `=`).
//!  - Word-wrap at configurable terminal width.
//!  - Links are numbered `[1]`, `[2]` … shown inline; a reference list is appended.
//!  - Media (img/video/audio/iframe) shows a bracketed placeholder.

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use crate::html::{DomKind, DomNode};

// ---------------------------------------------------------------------------
// Public types
// ---------------------------------------------------------------------------

/// A single rendered line ready to be printed to a terminal.
#[derive(Clone, Debug)]
pub enum TuiLine {
    /// Plain text line (may be empty for blank lines).
    Text(String),
    /// A numbered link line `[N] text` — link_idx is 1-based.
    Link { idx: usize, text: String, url: String },
    /// Horizontal separator (plain ASCII dashes).
    Sep,
    /// Blank line.
    Blank,
}

impl TuiLine {
    /// Render the line to a plain string for output.
    pub fn to_string(&self, width: usize) -> String {
        match self {
            TuiLine::Text(s) => s.clone(),
            TuiLine::Link { idx, text, .. } => format!("  [{}] {}", idx, text),
            TuiLine::Sep => {
                let n = if width > 4 { width - 2 } else { 4 };
                let mut s = String::with_capacity(n);
                for _ in 0..n {
                    s.push('-');
                }
                s
            }
            TuiLine::Blank => String::new(),
        }
    }
}

/// A fully rendered TUI document.
pub struct TuiDocument {
    /// Title extracted from `<title>` or `<h1>`.
    pub title: String,
    /// Rendered body lines.
    pub lines: Vec<TuiLine>,
    /// Ordered list of (text, url) for links found in the document.
    pub links: Vec<(String, String)>,
}

// ---------------------------------------------------------------------------
// Renderer
// ---------------------------------------------------------------------------

pub struct TuiRenderer {
    width: usize,
    lines: Vec<TuiLine>,
    links: Vec<(String, String)>,
    title: String,
    list_depth: usize,
    ordered_counters: Vec<usize>,
    in_pre: bool,
}

impl TuiRenderer {
    pub fn new(width: usize) -> Self {
        TuiRenderer {
            width: if width < 20 { 80 } else { width },
            lines: Vec::new(),
            links: Vec::new(),
            title: String::from("Untitled"),
            list_depth: 0,
            ordered_counters: Vec::new(),
            in_pre: false,
        }
    }

    /// Render a full DOM tree and return the structured document.
    pub fn render(mut self, root: &DomNode) -> TuiDocument {
        self.render_node(root, &[]);
        self.append_link_refs();

        TuiDocument {
            title: self.title,
            lines: self.lines,
            links: self.links,
        }
    }

    // -----------------------------------------------------------------------
    // Internal helpers
    // -----------------------------------------------------------------------

    fn push(&mut self, line: TuiLine) {
        self.lines.push(line);
    }

    fn push_text(&mut self, s: String) {
        self.lines.push(TuiLine::Text(s));
    }

    fn push_blank(&mut self) {
        // Don't double-blank
        let already_blank = matches!(self.lines.last(), Some(TuiLine::Blank) | None);
        if !already_blank {
            self.lines.push(TuiLine::Blank);
        }
    }

    fn push_sep(&mut self) {
        self.lines.push(TuiLine::Sep);
    }

    fn text_width(&self) -> usize {
        if self.width > 4 { self.width - 2 } else { 40 }
    }

    /// Word-wrap `text` at `max_width`, prefixing each line with `indent`.
    fn wrap_text(&self, text: &str, indent: &str, max_width: usize) -> Vec<String> {
        let available = if max_width > indent.len() { max_width - indent.len() } else { 10 };
        let mut result = Vec::new();
        let mut current_line = String::from(indent);
        let mut line_len = 0usize;

        for word in text.split_whitespace() {
            if line_len == 0 {
                current_line.push_str(word);
                line_len = word.len();
            } else if line_len + 1 + word.len() <= available {
                current_line.push(' ');
                current_line.push_str(word);
                line_len += 1 + word.len();
            } else {
                result.push(current_line.clone());
                current_line = String::from(indent);
                current_line.push_str(word);
                line_len = word.len();
            }
        }
        if line_len > 0 {
            result.push(current_line);
        }
        result
    }

    /// Wrap and push text lines.
    fn push_wrapped(&mut self, text: &str, indent: &str) {
        let w = self.text_width();
        let lines = self.wrap_text(text, indent, w);
        for l in lines {
            self.push_text(l);
        }
    }

    fn register_link(&mut self, text: &str, url: &str) -> usize {
        self.links.push((String::from(text), String::from(url)));
        self.links.len() // 1-based index
    }

    fn append_link_refs(&mut self) {
        if self.links.is_empty() {
            return;
        }
        self.push_blank();
        self.push_sep();
        self.push_text(String::from("Links"));
        self.push_sep();
        // Clone to avoid borrow conflict
        let refs: Vec<(usize, String, String)> = self
            .links
            .iter()
            .enumerate()
            .map(|(i, (t, u))| (i + 1, t.clone(), u.clone()))
            .collect();
        for (idx, text, url) in refs {
            self.push(TuiLine::Link { idx, text, url });
        }
    }

    // -----------------------------------------------------------------------
    // DOM traversal
    // -----------------------------------------------------------------------

    fn render_node(&mut self, node: &DomNode, _ancestors: &[&str]) {
        match &node.kind {
            DomKind::Document => {
                for child in &node.children {
                    self.render_node(child, &[]);
                }
            }
            DomKind::Text(s) => {
                // Handled by parent element context; top-level text is ignored.
                let _ = s;
            }
            DomKind::Comment(_) => {}
            DomKind::Element { tag, .. } => {
                self.render_element(node, tag.as_str());
            }
        }
    }

    fn render_element(&mut self, node: &DomNode, tag: &str) {
        match tag {
            // --- metadata (skip content rendering) ---
            "head" | "script" | "style" | "meta" | "link" | "noscript" => {
                // Extract title from head
                if tag == "head" {
                    self.extract_title(node);
                }
            }

            // --- block containers ---
            "html" | "body" | "main" | "article" | "section" | "div"
            | "nav" | "header" | "footer" | "aside" | "form" => {
                for child in &node.children {
                    self.render_node(child, &[]);
                }
            }

            // --- headings ---
            "h1" => {
                let text = collect_text(node);
                if self.title == "Untitled" && !text.is_empty() {
                    self.title = text.clone();
                }
                self.push_blank();
                let upper = text.to_ascii_uppercase();
                let underline = "=".repeat(upper.len().min(self.text_width()));
                self.push_text(upper);
                self.push_text(underline);
                self.push_blank();
            }
            "h2" => {
                let text = collect_text(node);
                self.push_blank();
                let underline = "-".repeat(text.len().min(self.text_width()));
                self.push_text(text);
                self.push_text(underline);
                self.push_blank();
            }
            "h3" => {
                let text = collect_text(node);
                self.push_blank();
                self.push_text(format!("## {}", text));
                self.push_blank();
            }
            "h4" | "h5" | "h6" => {
                let text = collect_text(node);
                self.push_blank();
                self.push_text(format!("### {}", text));
                self.push_blank();
            }

            // --- paragraph ---
            "p" => {
                let text = collect_text(node);
                if !text.trim().is_empty() {
                    self.push_blank();
                    self.push_wrapped(text.trim(), "");
                    self.push_blank();
                }
            }

            // --- inline elements that become visible as part of text ---
            "span" | "em" | "i" | "strong" | "b" | "small" | "sub" | "sup"
            | "abbr" | "cite" | "dfn" | "kbd" | "mark" | "s" | "u"
            | "time" | "var" | "wbr" => {
                // Render children — caller assembles text via collect_text at paragraph level
                for child in &node.children {
                    self.render_node(child, &[]);
                }
            }

            // --- anchor ---
            "a" => {
                let text = collect_text(node);
                let href = node.attr("href").unwrap_or("#");
                let idx = self.register_link(&text, href);
                let line_text = format!("  [{}] {}", idx, text);
                self.push(TuiLine::Link {
                    idx,
                    text,
                    url: String::from(href),
                });
                let _ = line_text;
            }

            // --- preformatted ---
            "pre" => {
                self.push_blank();
                self.in_pre = true;
                self.render_pre(node);
                self.in_pre = false;
                self.push_blank();
            }
            "code" | "tt" | "samp" => {
                // Inline code — just show as-is (no font change in TUI)
                let text = collect_text(node);
                if !text.trim().is_empty() {
                    // Rendered inline; parent paragraph will pick it up via collect_text.
                }
                let _ = text;
            }

            // --- blockquote ---
            "blockquote" => {
                self.push_blank();
                let text = collect_text(node);
                for line in text.lines() {
                    let trimmed = line.trim();
                    if !trimmed.is_empty() {
                        self.push_wrapped(trimmed, "  > ");
                    }
                }
                self.push_blank();
            }

            // --- horizontal rule ---
            "hr" => {
                self.push_blank();
                self.push_sep();
                self.push_blank();
            }

            // --- lists ---
            "ul" => {
                self.push_blank();
                self.list_depth += 1;
                for child in &node.children {
                    self.render_node(child, &[]);
                }
                self.list_depth -= 1;
                self.push_blank();
            }
            "ol" => {
                self.push_blank();
                self.list_depth += 1;
                self.ordered_counters.push(0);
                for child in &node.children {
                    self.render_node(child, &[]);
                }
                self.ordered_counters.pop();
                self.list_depth -= 1;
                self.push_blank();
            }
            "li" => {
                let indent = "  ".repeat(self.list_depth.saturating_sub(1));
                let bullet = if self.ordered_counters.is_empty() {
                    // unordered
                    String::from("*")
                } else {
                    let n = self.ordered_counters.last_mut().unwrap();
                    *n += 1;
                    format!("{}.", n)
                };
                let text = collect_text(node);
                let prefix = format!("{}{} ", indent, bullet);
                self.push_wrapped(text.trim(), &prefix);
            }
            "dt" => {
                let text = collect_text(node);
                self.push_blank();
                self.push_text(format!("  {}:", text));
            }
            "dd" => {
                let text = collect_text(node);
                self.push_wrapped(text.trim(), "    ");
            }
            "dl" => {
                self.push_blank();
                for child in &node.children {
                    self.render_node(child, &[]);
                }
                self.push_blank();
            }

            // --- table ---
            "table" => {
                self.push_blank();
                self.render_table(node);
                self.push_blank();
            }

            // --- media: images ---
            "img" => {
                let alt = node.attr("alt").unwrap_or("");
                let src = node.attr("src").unwrap_or("");
                if alt.is_empty() && src.is_empty() {
                    return;
                }
                let desc = if !alt.is_empty() { alt } else { src };
                self.push_text(format!("  [IMAGE: {}]", desc));
            }

            // --- media: video — TUI placeholder ---
            "video" => {
                let src = node.attr("src").unwrap_or("");
                // Look for inner <source> tag
                let inner_src = node.children.iter().find_map(|c| {
                    if c.tag() == Some("source") { c.attr("src") } else { None }
                }).unwrap_or("");
                let final_src = if !src.is_empty() { src } else { inner_src };

                let label = if !final_src.is_empty() {
                    final_src.rsplit('/').next().unwrap_or(final_src)
                } else {
                    "video"
                };
                self.push_blank();
                self.push_text(format!("  [VIDEO] {} -- TUI cannot play video inline", label));
                if !final_src.is_empty() {
                    let idx = self.register_link(&format!("Media: {}", label), final_src);
                    self.push(TuiLine::Link {
                        idx,
                        text: format!("Open media source ({})", final_src),
                        url: String::from(final_src),
                    });
                }
                self.push_blank();
            }

            // --- media: audio ---
            "audio" => {
                let src = node.attr("src").unwrap_or("");
                let label = if !src.is_empty() {
                    src.rsplit('/').next().unwrap_or(src)
                } else {
                    "audio"
                };
                self.push_blank();
                self.push_text(format!("  [AUDIO] {} -- TUI cannot play audio inline", label));
                if !src.is_empty() {
                    let idx = self.register_link(&format!("Audio: {}", label), src);
                    self.push(TuiLine::Link {
                        idx,
                        text: format!("Open audio source ({})", src),
                        url: String::from(src),
                    });
                }
                self.push_blank();
            }

            // --- embedded frame / app ---
            "iframe" | "embed" | "object" => {
                let src = node.attr("src").unwrap_or("");
                let title = node.attr("title").unwrap_or("");
                let label = if !title.is_empty() {
                    title
                } else if !src.is_empty() {
                    src
                } else {
                    "embedded frame"
                };
                self.push_blank();
                self.push_text(format!("  [EMBED] {} -- TUI cannot render embedded frame inline", label));
                if !src.is_empty() {
                    let idx = self.register_link(&format!("Frame: {}", label), src);
                    self.push(TuiLine::Link {
                        idx,
                        text: format!("Open embedded frame link ({})", src),
                        url: String::from(src),
                    });
                }
                self.push_blank();
            }

            // --- figure ---
            "figure" => {
                for child in &node.children {
                    self.render_node(child, &[]);
                }
            }
            "figcaption" => {
                let text = collect_text(node);
                self.push_text(format!("  Caption: {}", text));
            }

            // --- br ---
            "br" => {
                self.push_blank();
            }

            // --- details/summary ---
            "details" | "summary" => {
                for child in &node.children {
                    self.render_node(child, &[]);
                }
            }

            // --- anything else: try to render children ---
            _ => {
                for child in &node.children {
                    self.render_node(child, &[]);
                }
            }
        }
    }

    // -----------------------------------------------------------------------
    // Pre-formatted block
    // -----------------------------------------------------------------------

    fn render_pre(&mut self, node: &DomNode) {
        let raw = collect_text(node);
        for line in raw.lines() {
            self.push_text(format!("    {}", line));
        }
    }

    // -----------------------------------------------------------------------
    // Table renderer
    // -----------------------------------------------------------------------

    fn render_table(&mut self, table_node: &DomNode) {
        // Collect rows: Vec<Vec<String>>
        let mut rows: Vec<Vec<String>> = Vec::new();
        let mut has_header = false;

        self.collect_table_rows(table_node, &mut rows, &mut has_header);

        if rows.is_empty() {
            return;
        }

        // Compute column widths
        let cols = rows.iter().map(|r| r.len()).max().unwrap_or(0);
        let mut col_widths: Vec<usize> = vec![0usize; cols];
        for row in &rows {
            for (i, cell) in row.iter().enumerate() {
                if cell.len() > col_widths[i] {
                    col_widths[i] = cell.len();
                }
            }
        }

        let sep_line: String = {
            let mut s = String::from("+");
            for w in &col_widths {
                for _ in 0..(w + 2) { s.push('-'); }
                s.push('+');
            }
            s
        };

        for (row_idx, row) in rows.iter().enumerate() {
            if row_idx == 0 {
                self.push_text(sep_line.clone());
            }
            let mut line = String::from("|");
            for (i, cell) in row.iter().enumerate() {
                let w = col_widths[i];
                line.push(' ');
                line.push_str(cell);
                for _ in cell.len()..w { line.push(' '); }
                line.push(' ');
                line.push('|');
            }
            // Pad missing columns
            for i in row.len()..cols {
                let w = col_widths[i];
                line.push(' ');
                for _ in 0..w { line.push(' '); }
                line.push(' ');
                line.push('|');
            }
            self.push_text(line);
            if row_idx == 0 && has_header {
                // After header row use `=` separator
                let hdr_sep: String = {
                    let mut s = String::from("+");
                    for w in &col_widths {
                        for _ in 0..(w + 2) { s.push('='); }
                        s.push('+');
                    }
                    s
                };
                self.push_text(hdr_sep);
            } else {
                self.push_text(sep_line.clone());
            }
        }
    }

    fn collect_table_rows(&self, node: &DomNode, rows: &mut Vec<Vec<String>>, has_header: &mut bool) {
        match node.tag() {
            Some("thead") => {
                *has_header = true;
                for child in &node.children {
                    self.collect_table_rows(child, rows, has_header);
                }
            }
            Some("tbody") | Some("tfoot") | Some("table") | Some("colgroup") => {
                for child in &node.children {
                    self.collect_table_rows(child, rows, has_header);
                }
            }
            Some("tr") => {
                let mut row: Vec<String> = Vec::new();
                for cell in &node.children {
                    match cell.tag() {
                        Some("td") | Some("th") => {
                            row.push(collect_text(cell));
                        }
                        _ => {}
                    }
                }
                if !row.is_empty() {
                    rows.push(row);
                }
            }
            _ => {}
        }
    }

    // -----------------------------------------------------------------------
    // Title extraction
    // -----------------------------------------------------------------------

    fn extract_title(&mut self, head_node: &DomNode) {
        for child in &head_node.children {
            if child.tag() == Some("title") {
                let t = collect_text(child);
                let t = t.trim();
                if !t.is_empty() {
                    self.title = String::from(t);
                    return;
                }
            }
        }
    }
}

// ---------------------------------------------------------------------------
// Helper: collect all text in a subtree (skipping script/style).
// ---------------------------------------------------------------------------
fn collect_text(node: &DomNode) -> String {
    node.text_content()
}

// ---------------------------------------------------------------------------
// Public convenience: render HTML string → TuiDocument
// ---------------------------------------------------------------------------

pub fn render_html(html: &str, width: usize) -> TuiDocument {
    use crate::html::HtmlDocument;
    let doc = HtmlDocument::parse(html);
    let mut renderer = TuiRenderer::new(width);
    if !doc.title.is_empty() {
        renderer.title = doc.title;
    }
    renderer.render(&doc.root)
}
