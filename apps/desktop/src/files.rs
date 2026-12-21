/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab

Files — a small file browser written only against the oos-ui application API
(Platform::list_dir / mkdir / remove) so it can run unchanged as a ring-3 app.
*/

use alloc::string::String;
use alloc::vec::Vec;

use oos_ui::app::prelude::*;
use oos_ui::app::{fmt_size, DialogId, DialogResult};

/// What the open dialog is about. The names are entries of the current folder.
enum Pending {
    Delete(String),
    Rename(String),
    NewFolder,
}

#[derive(Clone, Copy)]
enum Sort {
    Name,
    Kind,
    Size,
}

impl Sort {
    fn next(self) -> Self {
        match self { Self::Name => Self::Kind, Self::Kind => Self::Size, Self::Size => Self::Name }
    }

    fn label(self) -> &'static str {
        match self { Self::Name => "Sort: Name", Self::Kind => "Sort: Kind", Self::Size => "Sort: Size" }
    }
}

pub struct Files {
    dir: String,
    back: Vec<String>,
    forward: Vec<String>,
    items: Vec<oos_ui::app::DirItem>,
    pending: Option<(DialogId, Pending)>,
    /// The entry to select after the next refresh.
    keep: Option<String>,
    sort: Sort,
    // widgets
    b_sort: NodeId,
    b_refresh: NodeId,
    b_rename: NodeId,
    b_delete: NodeId,
    win: WinId,
    b_back: NodeId,
    b_fwd: NodeId,
    b_up: NodeId,
    b_new: NodeId,
    path: NodeId,
    list: NodeId,
    status: NodeId,
}

impl Files {
    pub fn new(start: &str) -> Files {
        Files {
            dir: start.into(), back: Vec::new(), forward: Vec::new(), items: Vec::new(), pending: None, keep: None, sort: Sort::Name,
            b_sort: 0, b_refresh: 0, win: 0, b_rename: 0, b_delete: 0, b_back: 0, b_fwd: 0, b_up: 0, b_new: 0, path: 0, list: 0, status: 0,
        }
    }

    fn join(&self, name: &str) -> String {
        if self.dir.ends_with('/') { alloc::format!("{}{}", self.dir, name) } else { alloc::format!("{}/{}", self.dir, name) }
    }

    fn parent(&self) -> String {
        let t = self.dir.trim_end_matches('/');
        match t.rfind('/') { Some(0) | None => "/".into(), Some(i) => t[..i].into() }
    }

    /// Read the directory and refill the list.
    fn refresh(&mut self, cx: &mut Ctx) {
        let reading = cx.platform().list_dir(&self.dir);
        let readable = reading.is_some();
        let mut v = reading.unwrap_or_default();
        v.sort_by(|a, b| {
            b.is_dir.cmp(&a.is_dir)
                .then_with(|| match self.sort {
                    Sort::Kind if !a.is_dir => kind_of(&a.name).cmp(kind_of(&b.name)),
                    Sort::Size if !a.is_dir => a.size.cmp(&b.size),
                    _ => core::cmp::Ordering::Equal,
                })
                .then_with(|| a.name.to_lowercase().cmp(&b.name.to_lowercase()))
                .then_with(|| a.name.cmp(&b.name))
        });
        let accent = cx.theme().color.accent_text;
        let rows: Vec<ListItem> = v.iter().map(|e| {
            let size = if e.is_dir { String::from("—") } else { fmt_size(e.size) };
            let kind = if e.is_dir { "Folder" } else { kind_of(&e.name) };
            let it = ListItem::new(&[&e.name, kind, &size]);
            if e.is_dir { it.icon(Icon::Folder, Some(accent)) } else { it.icon(icon_of(&e.name), None) }
        }).collect();
        let n = v.len();
        // The same entry stays selected; after a deletion it is the one that took its place.
        let old = cx.ui(self.win).and_then(|u| u.selected(self.list)).unwrap_or(0);
        let name = self.keep.take().or_else(|| self.items.get(old).map(|e| e.name.clone()));
        let sel = name.and_then(|k| v.iter().position(|e| e.name == k)).unwrap_or(old.min(n.saturating_sub(1)));
        self.items = v;
        let (win, list, path, status) = (self.win, self.list, self.path, self.status);
        let (can_back, can_fwd, at_root) = (!self.back.is_empty(), !self.forward.is_empty(), self.dir == "/");
        let (b_back, b_fwd, b_up) = (self.b_back, self.b_fwd, self.b_up);
        let dir = self.dir.clone();
        if let Some(ui) = cx.ui(win) {
            if let Some(l) = ui.list_items_mut(list) { *l = rows; }
            ui.set_selected(list, if n == 0 { None } else { Some(sel) });
            ui.set_focus(Some(list));
            ui.set_text(path, &dir);
            let summary = if readable {
                alloc::format!("{} item{}", n, if n == 1 { "" } else { "s" })
            } else {
                String::from("Cannot read this folder")
            };
            ui.set_text(status, &summary);
            ui.set_text(self.b_sort, self.sort.label());
            ui.set_enabled(self.b_new, readable);
            ui.set_enabled(b_back, can_back);
            ui.set_enabled(b_fwd, can_fwd);
            ui.set_enabled(b_up, !at_root);
            ui.set_enabled(self.b_rename, n > 0);
            ui.set_enabled(self.b_delete, n > 0);
        }
        let title = alloc::format!("Files — {}", if dir == "/" { "/" } else { dir.rsplit('/').next().unwrap_or("/") });
        cx.set_title(win, &title);
    }

    fn go(&mut self, cx: &mut Ctx, to: &str, record: bool) {
        if cx.platform().list_dir(to).is_none() {
            let dir = self.dir.clone();
            if let Some(ui) = cx.ui(self.win) { ui.set_text(self.path, &dir); }
            cx.alert(self.win, "Cannot open", &alloc::format!("{} is not a folder or cannot be read.", to));
            return;
        }
        // Going up selects the folder we came from, going down starts at the top.
        self.keep = Some(if self.parent() == to { self.dir.rsplit('/').next().unwrap_or("").into() } else { String::new() });
        if let Some(ui) = cx.ui(self.win) { ui.set_selected(self.list, None); }
        if record {
            self.back.push(core::mem::replace(&mut self.dir, to.into()));
            self.forward.clear();
        } else {
            self.dir = to.into();
        }
        self.refresh(cx);
    }

    fn back(&mut self, cx: &mut Ctx) {
        if let Some(p) = self.back.pop() {
            self.forward.push(core::mem::replace(&mut self.dir, p));
            self.refresh(cx);
        }
    }

    fn forward(&mut self, cx: &mut Ctx) {
        if let Some(p) = self.forward.pop() {
            self.back.push(core::mem::replace(&mut self.dir, p));
            self.refresh(cx);
        }
    }

    fn cycle_sort(&mut self, cx: &mut Ctx) {
        self.sort = self.sort.next();
        self.refresh(cx);
    }

    fn focus_path(&self, cx: &mut Ctx, win: WinId) {
        if let Some(ui) = cx.ui(win) {
            ui.set_focus(Some(self.path));
            ui.select_all(self.path);
        }
    }

    fn cancel_path(&self, cx: &mut Ctx, win: WinId) {
        if let Some(ui) = cx.ui(win) {
            if ui.focused() == Some(self.path) {
                ui.set_text(self.path, &self.dir);
                ui.set_focus(Some(self.list));
            }
        }
    }

    fn selected(&self, cx: &mut Ctx) -> Option<String> {
        let i = cx.ui(self.win).and_then(|u| u.selected(self.list))?;
        self.items.get(i).map(|e| e.name.clone())
    }

    fn rename(&mut self, cx: &mut Ctx) {
        if let Some(n) = self.selected(cx) {
            self.pending = Some((cx.ask(self.win, "Rename", "New name:", &n, "Rename"), Pending::Rename(n)));
        }
    }

    fn delete(&mut self, cx: &mut Ctx) {
        if let Some(n) = self.selected(cx) {
            let msg = alloc::format!("{} will be deleted. There is no way to bring it back.", n);
            self.pending = Some((cx.confirm(self.win, "Delete", &msg, "Delete", true), Pending::Delete(n)));
        }
    }

    fn open_selected(&mut self, cx: &mut Ctx, i: usize) {
        let Some(e) = self.items.get(i).cloned() else { return };
        let p = self.join(&e.name);
        if e.is_dir {
            self.go(cx, &p, true);
        } else if crate::shell::is_program(&p) {
            cx.platform().launch(&p, None); // a program is run
        } else {
            cx.platform().launch("org.ospab.editor", Some(&p));
        }
    }
}

fn kind_of(name: &str) -> &'static str {
    match ext(name) {
        "txt" | "md" | "cfg" | "toml" | "log" | "conf" => "Text",
        "rs" | "c" | "h" | "sh" | "py" => "Source",
        "png" | "jpg" | "bmp" => "Image",
        "tmt" | "tar" | "gz" | "zip" => "Archive",
        "" => "File",
        _ => "File",
    }
}

fn icon_of(name: &str) -> Icon {
    match ext(name) {
        "rs" | "c" | "h" | "sh" | "py" | "toml" | "cfg" | "conf" => Icon::FileCode,
        "png" | "jpg" | "bmp" => Icon::FileImage,
        "tmt" | "tar" | "gz" | "zip" => Icon::FileArchive,
        _ => Icon::File,
    }
}

fn ext(name: &str) -> &str { name.rsplit_once('.').map(|(_, e)| e).unwrap_or("") }

impl Application for Files {
    fn info(&self) -> AppInfo { AppInfo::new("org.ospab.files", "Files", Icon::Folder) }

    fn start(&mut self, cx: &mut Ctx, arg: Option<&str>) {
        if let Some(a) = arg { self.dir = a.into(); }
        let c = cx.theme().color;
        let mut ui = Ui::new(Axis::Column, c.bg1);
        let root = ui.root();
        let bar = ui.row(root);
        ui.size(bar, Length::Fill(1), Length::Px(46));
        ui.padding(bar, Insets::xy(10, 8));
        ui.align(bar, Align::Start, Align::Center);
        ui.gap(bar, 6);
        self.b_back = ui.icon_button(bar, Icon::ChevronLeft);
        self.b_fwd = ui.icon_button(bar, Icon::ChevronRight);
        self.b_up = ui.icon_button(bar, Icon::ArrowUp);
        self.path = ui.text_field(bar, &self.dir, "Path (Ctrl+L)");
        ui.width(self.path, Length::Fill(1));
        self.b_new = ui.button(bar, "New folder", ButtonKind::Secondary);
        self.b_rename = ui.button(bar, "Rename", ButtonKind::Secondary);
        self.b_delete = ui.button(bar, "Delete", ButtonKind::Secondary);
        ui.separator(root);
        self.list = ui.list(root, alloc::vec![
            Column::new("Name", Length::Fill(1)),
            Column::new("Kind", Length::Px(90)),
            Column::new("Size", Length::Px(96)).right(),
        ], true, Vec::new(), 28);
        ui.separator(root);
        let foot = ui.row(root);
        ui.size(foot, Length::Fill(1), Length::Px(38));
        ui.padding(foot, Insets::xy(14, 4));
        ui.gap(foot, 8);
        ui.align(foot, Align::Start, Align::Center);
        self.status = ui.label(foot, "", TextRole::Caption);
        ui.width(self.status, Length::Fill(1));
        self.b_sort = ui.button(foot, self.sort.label(), ButtonKind::Secondary);
        self.b_refresh = ui.button(foot, "Refresh", ButtonKind::Secondary);
        ui.set_focus(Some(self.list));
        self.win = cx.open_window(WindowSpec::new("Files", 720, 480).min_size(420, 280), ui);
        self.refresh(cx);
    }

    fn event(&mut self, cx: &mut Ctx, win: WinId, ev: &AppEvent) {
        match ev {
            AppEvent::CloseRequested => cx.close_window(win),
            AppEvent::Action(Action::Clicked(n)) => {
                let n = *n;
                if n == self.b_back {
                    self.back(cx);
                } else if n == self.b_fwd {
                    self.forward(cx);
                } else if n == self.b_up {
                    let p = self.parent();
                    if p != self.dir { self.go(cx, &p, true); }
                } else if n == self.b_sort {
                    self.cycle_sort(cx);
                } else if n == self.b_refresh {
                    self.refresh(cx);
                } else if n == self.b_new {
                    let mut name = String::from("New folder");
                    let mut i = 1;
                    while self.items.iter().any(|e| e.name == name) { i += 1; name = alloc::format!("New folder {}", i); }
                    self.pending = Some((cx.ask(win, "New folder", "Name of the folder:", &name, "Create"), Pending::NewFolder));
                } else if n == self.b_rename {
                    self.rename(cx);
                } else if n == self.b_delete {
                    self.delete(cx);
                }
            }
            AppEvent::Action(Action::Activated(n, i)) if *n == self.list => self.open_selected(cx, *i),
            AppEvent::Action(Action::Submitted(n)) if *n == self.path => {
                let p = cx.ui(win).map(|u| String::from(u.text(self.path))).unwrap_or_default();
                if !p.is_empty() { self.go(cx, &p, true); }
                if let Some(ui) = cx.ui(win) { ui.set_focus(Some(self.list)); }
            }
            AppEvent::Key(Event::KeyDown { key, mods, .. }) => {
                let on_list = cx.ui(win).and_then(|u| u.focused()) == Some(self.list);
                match key {
                    Key::Char(c) if *mods == Modifiers::CTRL && c.eq_ignore_ascii_case(&'l') => self.focus_path(cx, win),
                    Key::Escape if *mods == Modifiers::NONE => self.cancel_path(cx, win),
                    Key::Left if mods.alt && !mods.shift && !mods.ctrl && !mods.meta => self.back(cx),
                    Key::Right if mods.alt && !mods.shift && !mods.ctrl && !mods.meta => self.forward(cx),
                    Key::Backspace => { let p = self.parent(); if p != self.dir { self.go(cx, &p, true); } }
                    Key::Enter => {
                        let sel = cx.ui(win).and_then(|u| u.selected(self.list));
                        if let Some(i) = sel { self.open_selected(cx, i); }
                    }
                    Key::Char(c) if on_list && mods.ctrl && mods.shift && !mods.alt && !mods.meta
                        && c.eq_ignore_ascii_case(&'s') => self.cycle_sort(cx),
                    Key::Char(c) if on_list && *mods == Modifiers::CTRL
                        && c.eq_ignore_ascii_case(&'r') => self.refresh(cx),
                    Key::F(5) if on_list && *mods == Modifiers::NONE => self.refresh(cx),
                    Key::F(2) => self.rename(cx),
                    Key::Delete => self.delete(cx),
                    _ => {}
                }
            },
            AppEvent::Dialog(id, res) => {
                let Some((_, what)) = self.pending.take_if(|p| p.0 == *id) else { return };
                // Back to the list: Enter must open the entry, not press the button once more.
                if let Some(ui) = cx.ui(win) { ui.set_focus(Some(self.list)); }
                let (what, ok) = match (what, res) {
                    (Pending::Delete(n), DialogResult::Ok) => (alloc::format!("{} was not deleted. A folder must be empty.", n), cx.platform().remove(&self.join(&n))),
                    (Pending::NewFolder | Pending::Rename(_), DialogResult::Text(t)) if t.contains('/') => (String::from("A name cannot contain the character /."), false),
                    (Pending::NewFolder | Pending::Rename(_), DialogResult::Text(t)) if self.items.iter().any(|e| e.name == *t) => (alloc::format!("{} already exists here.", t), false),
                    (Pending::Rename(n), DialogResult::Text(t)) => (alloc::format!("{} was not renamed.", n), cx.platform().rename(&self.join(&n), &self.join(t))),
                    (Pending::NewFolder, DialogResult::Text(t)) => (alloc::format!("{} was not created. This place may be read-only.", t), cx.platform().mkdir(&self.join(t))),
                    _ => return,
                };
                if let (true, DialogResult::Text(t)) = (ok, res) { self.keep = Some(t.clone()); }
                self.refresh(cx);
                if !ok { cx.alert(win, "Not done", &what); }
            }
            _ => {}
        }
    }
}
