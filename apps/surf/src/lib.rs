// SPDX-License-Identifier: AGPL-3.0-only
//! Surf: sovereign web and document browser for ospab.os.
//!
//! Written against the `oos-ui` application API (`no_std + alloc`).
//! Features a custom HTML tokenizer, DOM tree, CSS styling engine,
//! and native UI layout.

#![no_std]

extern crate alloc;

pub mod css;
pub mod html;
pub mod layout;
pub mod net;
pub mod tui;
#[cfg(feature = "ring3")]
pub mod tui_app;
pub mod url;

use alloc::string::String;
use alloc::vec::Vec;

use oos_ui::app::prelude::*;
use oos_ui::icons::Icon;

use crate::html::HtmlDocument;
use crate::layout::LayoutEngine;
use crate::net::DocumentFetcher;
use crate::url::Url;

pub struct Surf {
    win: WinId,
    // Navigation bar controls
    btn_back: NodeId,
    btn_fwd: NodeId,
    btn_reload: NodeId,
    btn_home: NodeId,
    url_input: NodeId,
    btn_go: NodeId,

    // Quick bookmark buttons
    bm_home: NodeId,
    bm_arch: NodeId,
    bm_kernel: NodeId,
    bm_shortcuts: NodeId,
    bm_net: NodeId,
    bm_about: NodeId,

    // Document viewport
    viewport_container: NodeId,

    // Navigation and history state
    current_url: Url,
    history: Vec<Url>,
    history_idx: usize,
    page_title: String,

    // Current page link mappings (Button NodeId -> Target URL)
    active_links: Vec<(NodeId, String)>,
}

impl Default for Surf {
    fn default() -> Self {
        let initial_url = Url::parse("about:home");
        Surf {
            win: 0,
            btn_back: 0,
            btn_fwd: 0,
            btn_reload: 0,
            btn_home: 0,
            url_input: 0,
            btn_go: 0,

            bm_home: 0,
            bm_arch: 0,
            bm_kernel: 0,
            bm_shortcuts: 0,
            bm_net: 0,
            bm_about: 0,

            viewport_container: 0,

            current_url: initial_url.clone(),
            history: alloc::vec![initial_url],
            history_idx: 0,
            page_title: String::from("Surf - Home"),

            active_links: Vec::new(),
        }
    }
}

impl Surf {
    pub fn new() -> Self {
        Self::default()
    }

    /// Navigate to a new address (resolves relative links against current URL).
    pub fn navigate(&mut self, cx: &mut Ctx, target: &str) {
        let new_url = self.current_url.resolve(target);
        self.current_url = new_url;

        // Truncate forward history if navigating from middle
        if self.history_idx + 1 < self.history.len() {
            self.history.truncate(self.history_idx + 1);
        }
        self.history.push(self.current_url.clone());
        self.history_idx = self.history.len() - 1;

        self.render_current_page(cx);
    }

    /// Reload the current page.
    pub fn reload(&mut self, cx: &mut Ctx) {
        self.render_current_page(cx);
    }

    /// Go back in history.
    pub fn back(&mut self, cx: &mut Ctx) {
        if self.history_idx > 0 {
            self.history_idx -= 1;
            self.current_url = self.history[self.history_idx].clone();
            self.render_current_page(cx);
        }
    }

    /// Go forward in history.
    pub fn forward(&mut self, cx: &mut Ctx) {
        if self.history_idx + 1 < self.history.len() {
            self.history_idx += 1;
            self.current_url = self.history[self.history_idx].clone();
            self.render_current_page(cx);
        }
    }

    /// Render the current document into the viewport.
    fn render_current_page(&mut self, cx: &mut Ctx) {
        let win = self.win;
        let theme = *cx.theme();

        // 1. Fetch document
        let response = DocumentFetcher::fetch(&self.current_url);
        self.page_title = response.title;

        // 2. Parse HTML
        let doc = HtmlDocument::parse(&response.html);

        let Some(ui) = cx.ui(win) else { return };

        // 3. Update address bar
        ui.set_text(self.url_input, &self.current_url.as_str());

        // 4. Clear viewport and reset scroll position
        ui.clear_children(self.viewport_container);
        ui.set_scroll(self.viewport_container, 0);
        self.active_links.clear();

        let engine = LayoutEngine::new(ui, &theme);
        let layout_result = engine.render_document(&doc, self.viewport_container);
        self.active_links = layout_result.links;
    }
}

impl Application for Surf {
    fn info(&self) -> AppInfo {
        AppInfo::new("org.ospab.surf", "Surf", Icon::Network)
    }

    fn start(&mut self, cx: &mut Ctx, arg: Option<&str>) {
        let theme = *cx.theme();
        let col = theme.color;

        let mut ui = Ui::new(Axis::Column, col.bg0);
        let root = ui.root();
        ui.padding(root, Insets::new(8, 12, 10, 12));
        ui.gap(root, 6);

        // ─── 1. Navigation Toolbar ─────────────────────────────────────────
        let nav_bar = ui.row(root);
        ui.size(nav_bar, Length::Fill(1), Length::Px(34));
        ui.align(nav_bar, Align::Start, Align::Center);
        ui.gap(nav_bar, 6);

        self.btn_back = ui.button(nav_bar, "◄", ButtonKind::Secondary);
        self.btn_fwd = ui.button(nav_bar, "►", ButtonKind::Secondary);
        self.btn_reload = ui.button(nav_bar, "⟳", ButtonKind::Secondary);
        self.btn_home = ui.button(nav_bar, "🏠", ButtonKind::Secondary);

        self.url_input = ui.text_field(nav_bar, "about:home", "Enter URL (https://..., doc://..., file://...)");
        ui.size(self.url_input, Length::Fill(1), Length::Px(32));

        self.btn_go = ui.button(nav_bar, "Go", ButtonKind::Primary);

        // ─── 2. Quick Bookmarks Bar ─────────────────────────────────────────
        let bm_bar = ui.row(root);
        ui.size(bm_bar, Length::Fill(1), Length::Px(26));
        ui.align(bm_bar, Align::Start, Align::Center);
        ui.gap(bm_bar, 6);

        self.bm_home = ui.button(bm_bar, "🏠 Home", ButtonKind::Ghost);
        self.bm_arch = ui.button(bm_bar, "📖 Architecture", ButtonKind::Ghost);
        self.bm_kernel = ui.button(bm_bar, "⚙️ Kernel", ButtonKind::Ghost);
        self.bm_shortcuts = ui.button(bm_bar, "⌨️ Shortcuts", ButtonKind::Ghost);
        self.bm_net = ui.button(bm_bar, "🌐 Networking", ButtonKind::Ghost);
        self.bm_about = ui.button(bm_bar, "ℹ️ About Surf", ButtonKind::Ghost);

        ui.separator(root);

        // ─── 3. Scrollable Viewport Container ──────────────────────────────
        self.viewport_container = ui.scroll_container(
            root,
            Axis::Column,
            BoxStyle {
                bg: Some(col.surface),
                border: Some(col.hairline),
                radius: theme.radius.md,
            },
        );
        ui.size(self.viewport_container, Length::Fill(1), Length::Fill(1));
        ui.padding(self.viewport_container, Insets::new(14, 18, 14, 18));
        ui.gap(self.viewport_container, 8);

        // ─── 4. Open Browser Window ────────────────────────────────────────
        let win = cx.open_window(
            WindowSpec::new("Surf Browser", 880, 600).min_size(600, 400),
            ui,
        );
        self.win = win;

        if let Some(target) = arg {
            self.current_url = Url::parse(target);
            self.history = alloc::vec![self.current_url.clone()];
        }

        self.render_current_page(cx);
    }

    fn event(&mut self, cx: &mut Ctx, win: WinId, ev: &AppEvent) {
        match ev {
            AppEvent::CloseRequested => cx.close_window(win),
            AppEvent::Key(oos_ui::event::Event::KeyDown { key: oos_ui::event::Key::Enter, .. }) => {
                let text = if let Some(ui) = cx.ui(win) {
                    String::from(ui.text(self.url_input).trim())
                } else {
                    String::new()
                };
                if !text.is_empty() {
                    self.navigate(cx, &text);
                }
            }
            AppEvent::Action(Action::Clicked(n)) => {
                let n = *n;
                if n == self.btn_go {
                    let text = if let Some(ui) = cx.ui(win) {
                        String::from(ui.text(self.url_input).trim())
                    } else {
                        String::new()
                    };
                    if !text.is_empty() {
                        self.navigate(cx, &text);
                    }
                } else if n == self.btn_back {
                    self.back(cx);
                } else if n == self.btn_fwd {
                    self.forward(cx);
                } else if n == self.btn_reload {
                    self.reload(cx);
                } else if n == self.btn_home {
                    self.navigate(cx, "about:home");
                } else if n == self.bm_home {
                    self.navigate(cx, "about:home");
                } else if n == self.bm_arch {
                    self.navigate(cx, "doc://architecture");
                } else if n == self.bm_kernel {
                    self.navigate(cx, "doc://kernel");
                } else if n == self.bm_shortcuts {
                    self.navigate(cx, "doc://shortcuts");
                } else if n == self.bm_net {
                    self.navigate(cx, "doc://networking");
                } else if n == self.bm_about {
                    self.navigate(cx, "about:surf");
                } else {
                    // Check if clicked node was a page hyperlink
                    let mut clicked_href = None;
                    for (node_id, href) in &self.active_links {
                        if *node_id == n {
                            clicked_href = Some(href.clone());
                            break;
                        }
                    }
                    if let Some(href) = clicked_href {
                        self.navigate(cx, &href);
                    }
                }
            }
            _ => {}
        }
    }
}
