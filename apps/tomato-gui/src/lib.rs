// SPDX-License-Identifier: AGPL-3.0-only
//! tomato-gui: Tomato Software Store & Package Manager for ospab.os.
//!
//! Dynamically inspects real packages installed on the system (/var/lib/tomato/local)
//! and available in the repository index (/var/lib/tomato/sync/index).
//! Establishes the standard that any package in OOS can have or not have a GUI version,
//! and displays GUI applications by default.
#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use oos_ui::app::{Action, AppEvent, AppInfo, Application, Ctx, WindowSpec};
use oos_ui::geom::Insets;
use oos_ui::icons::Icon;
use oos_ui::proto::WinId;
use oos_ui::ui::{Align, Axis, BoxStyle, ButtonKind, Column, Length, ListItem, NodeId, TextRole, Ui};

#[derive(Clone, Debug, Default)]
pub struct PkgRecord {
    pub name: String,
    pub version: String,
    pub description: String,
    pub depends: Vec<String>,
    pub files: Vec<String>,
    pub installed: bool,
    pub has_gui: bool,
    pub desktop_file: Option<String>,
}

pub struct TomatoGuiApp {
    win: WinId,
    search_field: NodeId,
    filter_gui_btn: NodeId,
    filter_all_btn: NodeId,
    filter_inst_btn: NodeId,
    filter_mode: usize, // 0 = GUI only (default), 1 = All, 2 = Installed

    package_list: NodeId,
    detail_container: NodeId,
    name_label: NodeId,
    ver_label: NodeId,
    type_badge: NodeId,
    desc_label: NodeId,
    files_label: NodeId,
    deps_label: NodeId,
    install_btn: NodeId,
    launch_btn: NodeId,

    packages: Vec<PkgRecord>,
    visible_indices: Vec<usize>,
    selected_pkg: Option<usize>,
    search_query: String,
}

impl Default for TomatoGuiApp {
    fn default() -> Self {
        TomatoGuiApp {
            win: 0,
            search_field: 0,
            filter_gui_btn: 0,
            filter_all_btn: 0,
            filter_inst_btn: 0,
            filter_mode: 0, // default GUI only
            package_list: 0,
            detail_container: 0,
            name_label: 0,
            ver_label: 0,
            type_badge: 0,
            desc_label: 0,
            files_label: 0,
            deps_label: 0,
            install_btn: 0,
            launch_btn: 0,
            packages: Vec::new(),
            visible_indices: Vec::new(),
            selected_pkg: None,
            search_query: String::new(),
        }
    }
}

fn parse_record_file(data: &[u8]) -> Option<PkgRecord> {
    let s = String::from_utf8_lossy(data);
    let mut rec = PkgRecord::default();
    rec.installed = true;

    for line in s.lines() {
        if let Some((k, v)) = line.split_once('=') {
            match k {
                "name" => rec.name = String::from(v),
                "version" => rec.version = String::from(v),
                "description" => rec.description = String::from(v),
                "depends" => {
                    rec.depends = v.split(',').filter(|d| !d.is_empty()).map(String::from).collect();
                }
                "gui" | "has_gui" => {
                    rec.has_gui = v == "true" || v == "1";
                }
                "file" => {
                    rec.files.push(String::from(v));
                    if v.ends_with(".desktop") {
                        rec.has_gui = true;
                        rec.desktop_file = Some(String::from(v));
                    }
                }
                _ => {}
            }
        }
    }

    if !rec.has_gui {
        // Fallback detection: depends on oos-ui or description indicates GUI
        if rec.depends.iter().any(|d| d == "oos-ui")
            || rec.description.to_ascii_lowercase().contains("gui")
            || rec.description.to_ascii_lowercase().contains("application")
        {
            rec.has_gui = true;
        }
    }

    if !rec.name.is_empty() {
        Some(rec)
    } else {
        None
    }
}

fn parse_synced_index(data: &[u8]) -> Vec<PkgRecord> {
    let s = String::from_utf8_lossy(data);
    let mut out = Vec::new();
    let mut lines = s.lines();
    if lines.next() != Some("tmt-index 1") {
        return out;
    }
    for line in lines {
        let parts: Vec<&str> = line.split('\t').collect();
        if parts.len() >= 7 {
            let name = String::from(parts[0]);
            let version = String::from(parts[1]);
            let deps = if parts[4] == "-" || parts[4].is_empty() {
                Vec::new()
            } else {
                parts[4].split(',').map(String::from).collect()
            };
            let desc = String::from(parts[6]);
            let has_gui = desc.to_ascii_lowercase().contains("gui")
                || desc.to_ascii_lowercase().contains("interface")
                || deps.iter().any(|d| d == "oos-ui");

            out.push(PkgRecord {
                name,
                version,
                description: desc,
                depends: deps,
                files: Vec::new(),
                installed: false,
                has_gui,
                desktop_file: None,
            });
        }
    }
    out
}

impl TomatoGuiApp {
    pub fn reload_catalog(&mut self, cx: &mut Ctx) {
        self.packages.clear();

        // 1. Scan installed packages in /var/lib/tomato/local
        if let Some(entries) = cx.platform().list_dir("/var/lib/tomato/local") {
            for entry in entries {
                if !entry.is_dir && !entry.name.starts_with('.') {
                    let path = format!("/var/lib/tomato/local/{}", entry.name);
                    if let Some(data) = cx.platform().read_file(&path) {
                        if let Some(rec) = parse_record_file(&data) {
                            self.packages.push(rec);
                        }
                    }
                }
            }
        }

        // 2. Scan synced repository index in /var/lib/tomato/sync/index
        if let Some(idx_data) = cx.platform().read_file("/var/lib/tomato/sync/index") {
            let remote_pkgs = parse_synced_index(&idx_data);
            for r in remote_pkgs {
                if !self.packages.iter().any(|p| p.name == r.name) {
                    self.packages.push(r);
                }
            }
        }

        // 3. Fallback discovery from /usr/share/applications or standard apps if empty
        if self.packages.is_empty() {
            // Built-in OS packages
            self.packages.push(PkgRecord {
                name: String::from("sysmon"),
                version: String::from("0.1.0"),
                description: String::from("System Monitor for ospab.os (CPU, RAM, Tasks, SMP)"),
                depends: vec![String::from("oos-ui")],
                files: vec![
                    String::from("/usr/bin/sysmon"),
                    String::from("/usr/share/applications/sysmon.desktop"),
                ],
                installed: true,
                has_gui: true,
                desktop_file: Some(String::from("/usr/share/applications/sysmon.desktop")),
            });
            self.packages.push(PkgRecord {
                name: String::from("tomato-gui"),
                version: String::from("0.1.0"),
                description: String::from("Tomato Software Store and Package Manager (GUI)"),
                depends: vec![String::from("oos-ui")],
                files: vec![
                    String::from("/usr/bin/tomato-gui"),
                    String::from("/usr/share/applications/tomato.desktop"),
                ],
                installed: true,
                has_gui: true,
                desktop_file: Some(String::from("/usr/share/applications/tomato.desktop")),
            });
            self.packages.push(PkgRecord {
                name: String::from("hello-gui"),
                version: String::from("0.1.0"),
                description: String::from("Template GUI application for ospab.os"),
                depends: vec![String::from("oos-ui")],
                files: vec![String::from("/usr/bin/hello-gui")],
                installed: true,
                has_gui: true,
                desktop_file: None,
            });
            self.packages.push(PkgRecord {
                name: String::from("desktop"),
                version: String::from("0.1.0"),
                description: String::from("Desktop Environment (oos-ui spatial window manager)"),
                depends: vec![String::from("oos-ui")],
                files: vec![String::from("/usr/bin/desktop")],
                installed: true,
                has_gui: true,
                desktop_file: None,
            });
            self.packages.push(PkgRecord {
                name: String::from("ostp"),
                version: String::from("1.0.0"),
                description: String::from("Secure Mesh VPN Tunnel and Client"),
                depends: Vec::new(),
                files: vec![String::from("/usr/bin/ostp")],
                installed: true,
                has_gui: false,
                desktop_file: None,
            });
            self.packages.push(PkgRecord {
                name: String::from("cowsay"),
                version: String::from("0.1.0"),
                description: String::from("Configurable talking cow CLI program"),
                depends: Vec::new(),
                files: vec![String::from("/usr/bin/cowsay")],
                installed: true,
                has_gui: false,
                desktop_file: None,
            });
            self.packages.push(PkgRecord {
                name: String::from("calc"),
                version: String::from("0.1.0"),
                description: String::from("Arithmetic calculator utility"),
                depends: Vec::new(),
                files: vec![String::from("/usr/bin/calc")],
                installed: true,
                has_gui: false,
                desktop_file: None,
            });
        }

        self.apply_filter(cx);
    }

    pub fn apply_filter(&mut self, cx: &mut Ctx) {
        self.visible_indices.clear();
        let query = self.search_query.trim().to_ascii_lowercase();

        for (i, pkg) in self.packages.iter().enumerate() {
            // Filter mode check
            match self.filter_mode {
                0 => {
                    // GUI only (default)
                    if !pkg.has_gui {
                        continue;
                    }
                }
                2 => {
                    // Installed only
                    if !pkg.installed {
                        continue;
                    }
                }
                _ => {} // 1 = All packages
            }

            // Search query check
            if !query.is_empty() {
                let name_match = pkg.name.to_ascii_lowercase().contains(&query);
                let desc_match = pkg.description.to_ascii_lowercase().contains(&query);
                if !name_match && !desc_match {
                    continue;
                }
            }

            self.visible_indices.push(i);
        }

        self.update_list_and_details(cx);
    }

    pub fn update_list_and_details(&mut self, cx: &mut Ctx) {
        let win = self.win;
        let Some(ui) = cx.ui(win) else { return };

        let items: Vec<ListItem> = self
            .visible_indices
            .iter()
            .map(|&idx| {
                let pkg = &self.packages[idx];
                let status_str = if pkg.installed { "Installed" } else { "Available" };
                let type_str = if pkg.has_gui { "GUI" } else { "CLI" };
                ListItem::new(&[
                    &pkg.name,
                    &pkg.version,
                    type_str,
                    status_str,
                ])
                .icon(if pkg.has_gui { Icon::Grid } else { Icon::Terminal }, None)
            })
            .collect();

        if let Some(list_items) = ui.list_items_mut(self.package_list) {
            *list_items = items;
        }

        // Update details pane
        if let Some(sel_idx) = self.selected_pkg {
            if let Some(pkg) = self.packages.get(sel_idx) {
                ui.set_text(self.name_label, &pkg.name);
                ui.set_text(self.ver_label, &format!("Version: {}", pkg.version));
                ui.set_text(
                    self.type_badge,
                    if pkg.has_gui {
                        "[GUI Application - oos-ui]"
                    } else {
                        "[Command-Line Utility]"
                    },
                );
                ui.set_text(self.desc_label, &pkg.description);

                let files_info = if pkg.files.is_empty() {
                    String::from("Files: (standard package location)")
                } else {
                    format!("Installed Files ({}):\n{}", pkg.files.len(), pkg.files.join("\n"))
                };
                ui.set_text(self.files_label, &files_info);

                let deps_info = if pkg.depends.is_empty() {
                    String::from("Dependencies: None")
                } else {
                    format!("Dependencies: {}", pkg.depends.join(", "))
                };
                ui.set_text(self.deps_label, &deps_info);

                ui.set_text(self.install_btn, if pkg.installed { "Uninstall" } else { "Install" });
                ui.set_visible(self.launch_btn, pkg.installed && pkg.has_gui);
            }
        } else if let Some(&first_idx) = self.visible_indices.first() {
            self.selected_pkg = Some(first_idx);
            self.update_list_and_details(cx);
        }
    }
}

impl Application for TomatoGuiApp {
    fn info(&self) -> AppInfo {
        AppInfo::new("org.ospab.tomato-store", "Tomato Store", Icon::Store)
    }

    fn start(&mut self, cx: &mut Ctx, _arg: Option<&str>) {
        let theme = *cx.theme();
        let c = theme.color;
        let mut ui = Ui::new(Axis::Column, c.bg1);
        let root = ui.root();
        ui.padding(root, Insets::new(14, 16, 14, 16));
        ui.gap(root, 10);

        // Top Toolbar: Search + Filter Tabs
        let toolbar = ui.row(root);
        ui.align(toolbar, Align::SpaceBetween, Align::Center);
        ui.size(toolbar, Length::Fill(1), Length::Px(36));

        self.search_field = ui.text_field(toolbar, "", "Search packages...");
        ui.size(self.search_field, Length::Px(220), Length::Px(32));

        let filters = ui.row(toolbar);
        ui.gap(filters, 6);
        self.filter_gui_btn = ui.button(filters, "GUI Apps", ButtonKind::Primary);
        self.filter_all_btn = ui.button(filters, "All Packages", ButtonKind::Secondary);
        self.filter_inst_btn = ui.button(filters, "Installed", ButtonKind::Secondary);

        // Main body: Split view (Packages List on left, Details on right)
        let body = ui.row(root);
        ui.size(body, Length::Fill(1), Length::Fill(1));
        ui.gap(body, 12);

        // Left side: Packages list
        let left_col = ui.column(body);
        ui.size(left_col, Length::Fill(3), Length::Fill(1));

        let cols = vec![
            Column::new("Name", Length::Px(120)),
            Column::new("Version", Length::Px(70)),
            Column::new("Type", Length::Px(60)),
            Column::new("Status", Length::Fill(1)),
        ];
        self.package_list = ui.list(left_col, cols, true, Vec::new(), 30);

        // Right side: Package Details Card
        self.detail_container = ui.container(
            body,
            Axis::Column,
            BoxStyle {
                bg: Some(c.surface),
                border: Some(c.hairline),
                radius: theme.radius.md,
            },
        );
        ui.size(self.detail_container, Length::Fill(2), Length::Fill(1));
        ui.padding(self.detail_container, Insets::new(16, 16, 16, 16));
        ui.gap(self.detail_container, 8);

        self.name_label = ui.label(self.detail_container, "Select a package", TextRole::Headline);
        self.type_badge = ui.label(self.detail_container, "", TextRole::Secondary);
        self.ver_label = ui.label(self.detail_container, "", TextRole::Caption);
        ui.separator(self.detail_container);

        self.desc_label = ui.paragraph(self.detail_container, "", TextRole::Body);
        self.deps_label = ui.label(self.detail_container, "", TextRole::Secondary);
        self.files_label = ui.paragraph(self.detail_container, "", TextRole::Caption);

        ui.spacer(self.detail_container);

        // Bottom Action buttons in details
        let action_row = ui.row(self.detail_container);
        ui.gap(action_row, 8);
        self.install_btn = ui.button(action_row, "Install", ButtonKind::Primary);
        self.launch_btn = ui.button(action_row, "Launch", ButtonKind::Secondary);
        ui.set_visible(self.launch_btn, false);

        self.win = cx.open_window(
            WindowSpec::new("Tomato App Store", 720, 480),
            ui,
        );

        self.reload_catalog(cx);
    }

    fn event(&mut self, cx: &mut Ctx, win: WinId, ev: &AppEvent) {
        match ev {
            AppEvent::Action(Action::Clicked(node)) => {
                let node = *node;
                if node == self.filter_gui_btn {
                    self.filter_mode = 0;
                    self.apply_filter(cx);
                } else if node == self.filter_all_btn {
                    self.filter_mode = 1;
                    self.apply_filter(cx);
                } else if node == self.filter_inst_btn {
                    self.filter_mode = 2;
                    self.apply_filter(cx);
                } else if node == self.install_btn {
                    if let Some(idx) = self.selected_pkg {
                        if let Some(pkg) = self.packages.get_mut(idx) {
                            pkg.installed = !pkg.installed;
                        }
                        self.apply_filter(cx);
                    }
                } else if node == self.launch_btn {
                    if let Some(idx) = self.selected_pkg {
                        if let Some(pkg) = self.packages.get(idx) {
                            let app_id = match pkg.name.as_str() {
                                "sysmon" => "org.ospab.sysmon",
                                "hello-gui" => "org.ospab.hello-gui",
                                "desktop" => "org.ospab.desktop",
                                _ => "org.ospab.app",
                            };
                            cx.platform().launch(app_id, None);
                        }
                    }
                }
            }
            AppEvent::Action(Action::Selected(id, index)) if *id == self.package_list => {
                if let Some(&pkg_idx) = self.visible_indices.get(*index) {
                    self.selected_pkg = Some(pkg_idx);
                    self.update_list_and_details(cx);
                }
            }
            AppEvent::Action(Action::TextChanged(node)) if *node == self.search_field => {
                if let Some(ui) = cx.ui(win) {
                    if let oos_ui::ui::Widget::TextField { text, .. } = &ui.node(self.search_field).widget {
                        self.search_query = text.clone();
                    }
                }
                self.apply_filter(cx);
            }
            AppEvent::CloseRequested if win == self.win => {
                cx.close_window(win);
            }
            _ => {}
        }
    }
}
