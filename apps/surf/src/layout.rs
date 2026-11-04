// SPDX-License-Identifier: AGPL-3.0-only
//! Surf layout engine: transforms HTML DOM + CSS into an `oos-ui` widget tree (`no_std + alloc`).

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use oos_ui::color::Color;
use oos_ui::geom::Insets;
use oos_ui::icons::Icon;
use oos_ui::theme::Theme;
use oos_ui::ui::{Axis, BoxStyle, ButtonKind, Length, NodeId, TextRole, Ui};

use crate::css::{ComputedStyle, Display};
use crate::html::{DomKind, DomNode, HtmlDocument};

/// Result of rendering an HTML document into the UI.
pub struct LayoutResult {
    /// Clickable links mapped to their target URLs.
    pub links: Vec<(NodeId, String)>,
    /// Number of DOM elements processed.
    pub node_count: usize,
}

pub struct LayoutEngine<'a> {
    ui: &'a mut Ui,
    theme: &'a Theme,
    links: Vec<(NodeId, String)>,
    node_count: usize,
}

impl<'a> LayoutEngine<'a> {
    pub fn new(ui: &'a mut Ui, theme: &'a Theme) -> Self {
        LayoutEngine {
            ui,
            theme,
            links: Vec::new(),
            node_count: 0,
        }
    }

    /// Render full HTML document into the target container `root`.
    pub fn render_document(mut self, doc: &HtmlDocument, root: NodeId) -> LayoutResult {
        for child in &doc.root.children {
            self.render_node(child, root);
        }

        LayoutResult {
            links: self.links,
            node_count: self.node_count,
        }
    }

    fn render_node(&mut self, node: &DomNode, parent: NodeId) {
        self.node_count += 1;

        match &node.kind {
            DomKind::Text(text) => {
                let trimmed = text.trim();
                if !trimmed.is_empty() {
                    self.ui.paragraph(parent, trimmed, TextRole::Body);
                }
            }
            DomKind::Element { tag, .. } => {
                let mut style = ComputedStyle::for_tag(tag);
                if let Some(s) = node.attr("style") {
                    style.apply_inline_style(s);
                }

                if style.display == Display::None {
                    return;
                }

                match tag.as_str() {
                    // Headings
                    "h1" => {
                        let text = node.text_content();
                        self.ui.label(parent, text.trim(), TextRole::Headline);
                    }
                    "h2" => {
                        let text = node.text_content();
                        self.ui.label(parent, text.trim(), TextRole::Title);
                    }
                    "h3" | "h4" | "h5" | "h6" => {
                        let text = node.text_content();
                        self.ui.label(parent, text.trim(), TextRole::Strong);
                    }

                    // Paragraph
                    "p" => {
                        let has_links = node.children.iter().any(|c| c.tag() == Some("a"));
                        if !has_links {
                            let text = node.text_content();
                            let trimmed = text.trim();
                            if !trimmed.is_empty() {
                                self.ui.paragraph(parent, trimmed, TextRole::Body);
                            }
                        } else {
                            for child in &node.children {
                                match &child.kind {
                                    DomKind::Text(t) => {
                                        let trimmed = t.trim();
                                        if !trimmed.is_empty() {
                                            self.ui.paragraph(parent, trimmed, TextRole::Body);
                                        }
                                    }
                                    DomKind::Element { tag, .. } if tag == "a" => {
                                        self.render_link(child, parent);
                                    }
                                    _ => {
                                        self.render_node(child, parent);
                                    }
                                }
                            }
                        }
                    }

                    // Hyperlinks
                    "a" => {
                        self.render_link(node, parent);
                    }

                    // Blockquote
                    "blockquote" => {
                        let card = self.ui.container(
                            parent,
                            Axis::Column,
                            BoxStyle {
                                bg: Some(self.theme.color.surface),
                                border: Some(self.theme.color.accent),
                                radius: 4,
                            },
                        );
                        self.ui.padding(card, Insets::new(8, 14, 8, 14));
                        self.ui.gap(card, 4);
                        let text = node.text_content();
                        self.ui.paragraph(card, text.trim(), TextRole::Secondary);
                    }

                    // Monospace Code Blocks
                    "pre" => {
                        let code_card = self.ui.container(
                            parent,
                            Axis::Column,
                            BoxStyle {
                                bg: Some(Color::hex(0x13161C)),
                                border: Some(self.theme.color.hairline),
                                radius: 6,
                            },
                        );
                        self.ui.padding(code_card, Insets::new(10, 12, 10, 12));
                        self.ui.gap(code_card, 2);

                        let raw = node.text_content();
                        for line in raw.lines() {
                            self.ui.label(code_card, line, TextRole::Mono);
                        }
                    }

                    // Inline Code outside pre
                    "code" => {
                        let text = node.text_content();
                        self.ui.label(parent, text.trim(), TextRole::Mono);
                    }

                    // Horizontal divider
                    "hr" => {
                        self.ui.separator(parent);
                    }

                    // Lists
                    "ul" | "ol" => {
                        let is_ol = tag == "ol";
                        let list_col = self.ui.column(parent);
                        self.ui.gap(list_col, 6);
                        self.ui.padding(list_col, Insets::new(2, 12, 4, 4));

                        let mut item_idx = 1;
                        for child in &node.children {
                            if child.tag() == Some("li") {
                                let row = self.ui.row(list_col);
                                self.ui.gap(row, 8);
                                let bullet = if is_ol {
                                    format!("{}.", item_idx)
                                } else {
                                    String::from("•")
                                };
                                self.ui.label(row, &bullet, TextRole::Secondary);
                                let text = child.text_content();
                                self.ui.paragraph(row, text.trim(), TextRole::Body);
                                item_idx += 1;
                            }
                        }
                    }

                    // Images
                    "img" => {
                        let alt = node.attr("alt").unwrap_or("Image");
                        let img_card = self.ui.container(
                            parent,
                            Axis::Row,
                            BoxStyle {
                                bg: Some(self.theme.color.surface),
                                border: Some(self.theme.color.hairline),
                                radius: 4,
                            },
                        );
                        self.ui.padding(img_card, Insets::xy(8, 6));
                        self.ui.gap(img_card, 6);
                        self.ui.icon(img_card, Icon::FileImage, 16, Some(self.theme.color.text_secondary));
                        self.ui.label(img_card, alt, TextRole::Caption);
                    }

                    // Tables
                    "table" => {
                        let tbl = self.ui.container(
                            parent,
                            Axis::Column,
                            BoxStyle {
                                bg: Some(self.theme.color.surface),
                                border: Some(self.theme.color.hairline),
                                radius: 6,
                            },
                        );
                        self.ui.padding(tbl, Insets::all(6));
                        self.ui.gap(tbl, 4);

                        for tr in &node.children {
                            if tr.tag() == Some("tr") {
                                let row = self.ui.row(tbl);
                                self.ui.gap(row, 8);
                                for cell in &tr.children {
                                    let is_th = cell.tag() == Some("th");
                                    let cell_text = cell.text_content();
                                    let role = if is_th {
                                        TextRole::Strong
                                    } else {
                                        TextRole::Body
                                    };
                                    let label = self.ui.label(row, cell_text.trim(), role);
                                    self.ui.width(label, Length::Fill(1));
                                }
                            }
                        }
                    }

                    // Form controls
                    "button" => {
                        let label = node.text_content();
                        self.ui.button(parent, label.trim(), ButtonKind::Secondary);
                    }
                    "input" => {
                        let val = node.attr("value").unwrap_or("");
                        let ph = node.attr("placeholder").unwrap_or("");
                        self.ui.text_field(parent, val, ph);
                    }

                    // Generic container tags (div, section, article, main, header, footer)
                    _ => {
                        let has_style = style.border_width > 0 || style.bg_color.is_some() || style.padding.t > 0 || style.padding.l > 0;
                        let target = if has_style {
                            let box_style = BoxStyle {
                                bg: style.bg_color,
                                border: style.border_color,
                                radius: style.border_radius,
                            };
                            let container = self.ui.container(parent, Axis::Column, box_style);
                            if style.padding.t > 0 || style.padding.l > 0 {
                                self.ui.padding(container, style.padding);
                            }
                            self.ui.gap(container, 8);
                            container
                        } else {
                            parent
                        };

                        for child in &node.children {
                            self.render_node(child, target);
                        }
                    }
                }
            }
            _ => {}
        }
    }

    fn render_link(&mut self, node: &DomNode, parent: NodeId) {
        let href = node.attr("href").unwrap_or("#");
        let label = node.text_content();
        let display_label = if label.trim().is_empty() {
            href
        } else {
            label.trim()
        };

        let link_text = format!("🔗 {}", display_label);
        let btn = self.ui.button(parent, &link_text, ButtonKind::Ghost);
        self.links.push((btn, String::from(href)));
    }
}
