// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Packages: the window version of `tomato`.
//!
//! The list is what tomato itself keeps: the records of installed packages
//! (/var/lib/tomato/local) and the index of the repository (/var/lib/tomato/sync/index). The
//! buttons run `tomato update`, `install` and `remove` and show what it prints; after that the
//! records are read again, so the window shows what is on the disk and not what was asked for.
#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use oos_ui::app::prelude::*;
use oos_ui::app::{DialogId, DialogResult};

const LOCAL: &str = "/var/lib/tomato/local";
const INDEX: &str = "/var/lib/tomato/sync/index";

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Package {
    pub name: String,
    pub description: String,
    pub depends: String,
    /// Version on this computer.
    pub installed: Option<String>,
    /// Version in the repository.
    pub offered: Option<String>,
    /// The files of an installed package.
    pub files: Vec<String>,
}

impl Package {
    /// The program that "Open" starts: the one named like the package, or its only one.
    fn program(&self) -> Option<&str> {
        let mut bin = self.files.iter().filter_map(|f| f.strip_prefix("/usr/bin/"));
        let first = bin.clone().next()?;
        let name = bin.clone().find(|b| *b == self.name).or(if bin.nth(1).is_none() { Some(first) } else { None })?;
        self.files.iter().map(String::as_str).find(|f| f.strip_prefix("/usr/bin/") == Some(name))
    }

    fn newer(&self) -> bool {
        match (&self.installed, &self.offered) { (Some(i), Some(o)) => older(i, o), _ => false }
    }

    fn state(&self) -> String {
        match (&self.installed, &self.offered) {
            (Some(v), Some(o)) if self.newer() => format!("{} → {}", v, o),
            (Some(v), _) => format!("{} installed", v),
            (None, Some(o)) => o.clone(),
            _ => String::new(),
        }
    }
}

/// Is version `a` older than `b`? Numbers are compared as numbers.
fn older(a: &str, b: &str) -> bool {
    let cut = |c| c == '.' || c == '-' || c == '+';
    let (mut x, mut y) = (a.split(cut), b.split(cut));
    loop {
        match (x.next(), y.next()) {
            (None, None) | (Some(_), None) => return false,
            (None, Some(q)) => return q.parse::<u64>() != Ok(0),
            (Some(p), Some(q)) if p == q => {}
            (Some(p), Some(q)) => return match (p.parse::<u64>(), q.parse::<u64>()) { (Ok(p), Ok(q)) => p < q, _ => p < q },
        }
    }
}

/// The catalogue from tomato's own files, by name.
pub fn load(fs: &mut dyn oos_ui::app::Platform) -> Vec<Package> {
    let mut list: Vec<Package> = Vec::new();
    for e in fs.list_dir(LOCAL).unwrap_or_default() {
        if e.is_dir || e.name.starts_with('.') { continue; }
        let Some(data) = fs.read_file(&format!("{}/{}", LOCAL, e.name)) else { continue };
        let mut p = Package { name: e.name, installed: Some(String::new()), ..Package::default() };
        for (k, v) in String::from_utf8_lossy(&data).lines().filter_map(|l| l.split_once('=')) {
            match k {
                "version" => p.installed = Some(v.into()),
                "description" => p.description = v.into(),
                "depends" => p.depends = v.into(),
                "file" => p.files.push(v.into()),
                _ => {}
            }
        }
        list.push(p);
    }
    let index = fs.read_file(INDEX).map(|d| String::from_utf8_lossy(&d).into_owned()).unwrap_or_default();
    let mut lines = index.lines();
    if lines.next() == Some("tmt-index 1") {
        for f in lines.map(|l| l.split('\t').collect::<Vec<_>>()).filter(|f| f.len() >= 7) {
            let offered = Some(String::from(f[1]));
            match list.iter_mut().find(|p| p.name == f[0]) {
                Some(p) => p.offered = offered,
                None => list.push(Package {
                    name: f[0].into(), description: f[6].into(), depends: if f[4] == "-" { String::new() } else { f[4].into() },
                    offered, ..Package::default()
                }),
            }
        }
    }
    list.sort_by(|a, b| a.name.cmp(&b.name));
    list
}

/// The last line of a command's output. A progress bar draws over itself with \r.
fn last_line(out: &str) -> String {
    let mut s = String::new();
    let mut esc = false;
    let line = out.trim_end().rsplit(|c| c == '\n' || c == '\r').find(|l| !l.trim().is_empty()).unwrap_or("");
    for c in line.chars() {
        if c == '\x1b' { esc = true; } else if esc { esc = !c.is_ascii_alphabetic(); } else if !c.is_control() { s.push(c); }
    }
    s
}

#[derive(Default)]
pub struct TomatoGuiApp {
    win: WinId,
    search: NodeId,
    tabs: NodeId,
    update: NodeId,
    list: NodeId,
    name: NodeId,
    version: NodeId,
    about: NodeId,
    more: NodeId,
    get: NodeId,
    drop: NodeId,
    open: NodeId,
    status: NodeId,

    packages: Vec<Package>,
    /// Packages in the list, in its order.
    shown: Vec<usize>,
    /// Name of the selected package: it stays selected when the list changes.
    current: Option<String>,
    tab: usize,
    /// The command that is running.
    job: Option<u32>,
    dialog: Option<(DialogId, String)>,
}

const TABS: [&str; 3] = ["All", "Installed", "Updates"];

impl TomatoGuiApp {
    fn selected(&self) -> Option<&Package> { self.packages.iter().find(|p| Some(&p.name) == self.current.as_ref()) }

    fn reload(&mut self, cx: &mut Ctx) {
        self.packages = load(cx.platform());
        self.fill(cx);
    }

    /// Fill the list for the tab and the search text.
    fn fill(&mut self, cx: &mut Ctx) {
        let Some(ui) = cx.ui(self.win) else { return };
        let want = ui.text(self.search).trim().to_lowercase();
        self.shown = (0..self.packages.len()).filter(|&i| {
            let p = &self.packages[i];
            let tab = match self.tab { 1 => p.installed.is_some(), 2 => p.newer(), _ => true };
            tab && (p.name.to_lowercase().contains(&want) || p.description.to_lowercase().contains(&want))
        }).collect();
        let rows = self.shown.iter().map(|&i| ListItem::new(&[&self.packages[i].name, &self.packages[i].state()])).collect();
        if let Some(l) = ui.list_items_mut(self.list) { *l = rows; }
        let at = self.shown.iter().position(|&i| Some(&self.packages[i].name) == self.current.as_ref()).or(if self.shown.is_empty() { None } else { Some(0) });
        ui.set_selected(self.list, at);
        self.current = at.map(|a| self.packages[self.shown[a]].name.clone());
        self.details(cx);
    }

    fn details(&mut self, cx: &mut Ctx) {
        let p = self.selected().cloned();
        let idle = self.job.is_none();
        let Some(ui) = cx.ui(self.win) else { return };
        ui.set_enabled(self.update, idle);
        let Some(p) = p else {
            let empty = if self.tab != 2 {
                "Nothing found"
            } else if !self.packages.iter().any(|p| p.offered.is_some()) {
                "Update status unknown. Update the list first."
            } else if !ui.text(self.search).trim().is_empty() {
                "No matching updates"
            } else {
                "No updates found in the cached list"
            };
            ui.set_text(self.name, empty);
            for n in [self.version, self.about, self.more] { ui.set_text(n, ""); }
            for n in [self.get, self.drop, self.open] { ui.set_visible(n, false); }
            return;
        };
        ui.set_text(self.name, &p.name);
        ui.set_text(self.version, &match (&p.installed, &p.offered) {
            (Some(i), Some(o)) if p.newer() => format!("Version {} is installed, {} is available", i, o),
            (Some(i), _) => format!("Version {} is installed", i),
            (None, Some(o)) => format!("Version {}, not installed", o),
            _ => String::new(),
        });
        ui.set_text(self.about, &p.description);
        let mut more = if p.depends.is_empty() { String::new() } else { format!("Needs: {}. ", p.depends.replace(',', ", ")) };
        match p.files.len() {
            0 => {}
            1 => more.push_str(&format!("File: {}", p.files[0])),
            n => more.push_str(&format!("{} files, the first is {}", n, p.files[0])),
        }
        ui.set_text(self.more, &more);
        ui.set_visible(self.get, p.installed.is_none() || p.newer());
        ui.set_text(self.get, if p.installed.is_some() { "Update" } else { "Install" });
        ui.set_visible(self.drop, p.installed.is_some());
        ui.set_visible(self.open, p.program().is_some());
        ui.set_enabled(self.get, idle);
        ui.set_enabled(self.drop, idle);
    }

    /// Run tomato and display its own output when it finishes.
    fn tomato(&mut self, cx: &mut Ctx, args: &[&str], doing: &str) {
        let mut argv = vec!["tomato"];
        argv.extend_from_slice(args);
        let msg = match cx.platform().run(&argv) {
            Some(id) => { self.job = Some(id); doing }
            None => "The command tomato could not be started",
        };
        if let Some(ui) = cx.ui(self.win) { ui.set_text(self.status, msg); }
        self.details(cx);
    }
}

impl Application for TomatoGuiApp {
    fn info(&self) -> AppInfo { AppInfo::new("org.ospab.tomato-store", "Packages", Icon::Store) }

    fn start(&mut self, cx: &mut Ctx, _arg: Option<&str>) {
        let c = cx.theme().color;
        let mut ui = Ui::new(Axis::Column, c.bg1);
        let root = ui.root();
        let bar = ui.row(root);
        ui.size(bar, Length::Fill(1), Length::Px(44));
        ui.padding(bar, Insets::xy(12, 8));
        ui.gap(bar, 8);
        ui.align(bar, Align::Start, Align::Center);
        self.search = ui.text_field(bar, "", "Find a package");
        ui.width(self.search, Length::Px(200));
        self.tabs = ui.tabs(bar, &TABS, 0);
        ui.spacer(bar);
        self.update = ui.button(bar, "Update the list", ButtonKind::Secondary);
        ui.separator(root);

        let body = ui.row(root);
        ui.size(body, Length::Fill(1), Length::Fill(1));
        let left = ui.column(body);
        ui.size(left, Length::Px(290), Length::Fill(1));
        self.list = ui.list(left, vec![Column::new("Package", Length::Fill(1)), Column::new("Version", Length::Px(130)).right()], true, Vec::new(), 26);
        let sep = ui.separator(body);
        ui.size(sep, Length::Px(1), Length::Fill(1));
        let right = ui.column(body);
        ui.size(right, Length::Fill(1), Length::Fill(1));
        ui.padding(right, Insets::new(20, 16, 20, 16));
        ui.gap(right, 8);
        self.name = ui.label(right, "", TextRole::Headline);
        self.version = ui.label(right, "", TextRole::Secondary);
        self.about = ui.paragraph(right, "", TextRole::Body);
        ui.width(self.about, Length::Fill(1));
        self.more = ui.paragraph(right, "", TextRole::Secondary);
        ui.width(self.more, Length::Fill(1));
        ui.spacer(right);
        let row = ui.row(right);
        ui.gap(row, 8);
        self.get = ui.button(row, "Install", ButtonKind::Primary);
        self.open = ui.button(row, "Open", ButtonKind::Secondary);
        self.drop = ui.button(row, "Remove", ButtonKind::Secondary);

        ui.separator(root);
        let foot = ui.row(root);
        ui.size(foot, Length::Fill(1), Length::Px(28));
        ui.padding(foot, Insets::xy(12, 5));
        self.status = ui.label(foot, "", TextRole::Caption);
        ui.width(self.status, Length::Fill(1));
        ui.set_focus(Some(self.search));
        self.win = cx.open_window(WindowSpec::new("Packages", 740, 460).min_size(600, 320), ui);
        self.reload(cx);
    }

    fn event(&mut self, cx: &mut Ctx, win: WinId, ev: &AppEvent) {
        match ev {
            AppEvent::CloseRequested => cx.close_window(win),
            AppEvent::Action(Action::TextChanged(n)) if *n == self.search => self.fill(cx),
            AppEvent::Action(Action::Selected(n, i)) if *n == self.tabs => {
                self.tab = *i;
                self.fill(cx);
            }
            AppEvent::Action(Action::Selected(n, i)) if *n == self.list => {
                self.current = self.shown.get(*i).map(|&i| self.packages[i].name.clone());
                self.details(cx);
            }
            AppEvent::Action(Action::Clicked(n)) if *n == self.update => {
                self.tomato(cx, &["update"], "Asking the repository…");
            }
            AppEvent::Action(Action::Clicked(n)) => {
                let Some(p) = self.selected().cloned() else { return };
                if *n == self.get {
                    self.tomato(cx, &["install", &p.name, "-y"], &format!("Installing {}…", p.name));
                } else if *n == self.drop {
                    let msg = format!("{} and its {} files will be removed.", p.name, p.files.len());
                    self.dialog = Some((cx.confirm(win, "Remove", &msg, "Remove", true), p.name));
                } else if *n == self.open {
                    if let Some(f) = p.program() { cx.platform().launch(f, None); }
                }
            }
            AppEvent::Dialog(id, res) => {
                if let Some((_, name)) = self.dialog.take_if(|d| d.0 == *id) {
                    if *res == DialogResult::Ok {
                        self.tomato(cx, &["remove", &name], &format!("Removing {}…", name));
                    }
                }
            }
            _ => {}
        }
    }

    fn tick(&mut self, cx: &mut Ctx) {
        let Some(id) = self.job else { return };
        let Some((status, out)) = cx.platform().poll(id) else { return };
        self.job = None;
        // tomato reports a failure in words, not with its exit status.
        let error = out.lines().rev().find(|l| l.contains("tomato: ") && !l.contains("warning"));
        let last = last_line(&out);
        let msg = match error {
            Some(l) => last_line(l),
            None if status != 0 && last.is_empty() => format!("tomato exited with status {}", status),
            None if status != 0 => format!("tomato exited with status {}: {}", status, last),
            None if last.is_empty() => "tomato returned no result".into(),
            None => last,
        };
        if let Some(ui) = cx.ui(self.win) { ui.set_text(self.status, &msg); }
        self.reload(cx);
    }
}

/// Checks of the parsers, run by the host preview.
pub fn self_check() {
    assert!(older("0.1.0", "0.2.0") && older("0.9", "0.10") && !older("1.0", "1.0.0") && !older("2", "1.9"));
    assert_eq!(last_line("a\r\x1b[31mtomato: no\x1b[0m\n"), "tomato: no");
    let p = Package { name: "x".into(), files: vec!["/usr/bin/a".into(), "/usr/bin/b".into()], ..Package::default() };
    assert_eq!(p.program(), None);
    let p = Package { name: "c".into(), files: vec!["/usr/share/z".into(), "/usr/bin/b".into()], ..Package::default() };
    assert_eq!(p.program(), Some("/usr/bin/b"));
}
