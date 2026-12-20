/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab

Text Editor — a plain-text editor on the oos-ui application API.
Ctrl+S saves, Ctrl+W closes (asks first when there are unsaved changes).
*/

use alloc::string::String;

use oos_ui::app::prelude::*;
use oos_ui::app::{DialogId, DialogResult};

pub struct Editor {
    path: Option<String>,
    saved: String,
    win: WinId,
    editor: NodeId,
    status: NodeId,
    save_btn: NodeId,
    timer: u32,
    dirty: bool,
    close_dialog: Option<DialogId>,
    save_dialog: Option<DialogId>,
    /// The file that replaces another one once the user agrees.
    replace: Option<(DialogId, String)>,
    open_dialog: Option<DialogId>,
    open_btn: NodeId,
    save_as_btn: NodeId,
    path_label: NodeId,
}

impl Editor {
    pub fn new() -> Editor {
        Editor { path: None, saved: String::new(), win: 0, editor: 0, status: 0, save_btn: 0, timer: 0, dirty: false, close_dialog: None,
                 save_dialog: None, replace: None, open_dialog: None, open_btn: 0, save_as_btn: 0, path_label: 0 }
    }

    fn name(&self) -> &str {
        self.path.as_deref().and_then(|p| p.rsplit('/').next()).unwrap_or("Untitled")
    }

    fn save(&mut self, cx: &mut Ctx) {
        let Some(path) = self.path.clone() else { return self.save_as(cx) };
        let text = cx.ui(self.win).map(|u| u.editor_text(self.editor)).unwrap_or_default();
        if cx.platform().write_file(&path, text.as_bytes()) {
            self.saved = text;
        } else {
            cx.alert(self.win, "Not saved", &alloc::format!("{} could not be written.", path));
        }
        self.sync(cx);
    }

    fn save_as(&mut self, cx: &mut Ctx) {
        let p = self.path.clone().unwrap_or_else(|| alloc::format!("{}/untitled.txt", cx.platform().home()));
        self.save_dialog = Some(cx.ask(self.win, "Save as", "File name with the full path:", &p, "Save"));
    }

    fn set_path(&mut self, cx: &mut Ctx, p: &str) {
        self.path = Some(p.into());
        if let Some(ui) = cx.ui(self.win) { ui.set_text(self.path_label, p); }
        let t = alloc::format!("{} — Text Editor", self.name());
        cx.set_title(self.win, &t);
        self.dirty = false;
    }

    /// Refresh dirty flag, title and status line.
    fn sync(&mut self, cx: &mut Ctx) {
        let (win, ed, st) = (self.win, self.editor, self.status);
        let Some(ui) = cx.ui(win) else { return };
        let text = ui.editor_text(ed);
        let dirty = text != self.saved;
        let (row, col) = ui.editor_pos(ed);
        let lines = text.lines().count().max(1);
        let msg = alloc::format!("Ln {}, Col {}    {} lines    {} bytes{}", row + 1, col + 1, lines, text.len(), if dirty { "    modified" } else { "" });
        ui.set_text(st, &msg);
        let save = self.save_btn;
        ui.set_enabled(save, dirty || self.path.is_none());
        if dirty != self.dirty {
            self.dirty = dirty;
            let t = alloc::format!("{}{} — Text Editor", if dirty { "• " } else { "" }, self.name());
            cx.set_title(win, &t);
        }
    }
}

impl Application for Editor {
    fn info(&self) -> AppInfo { AppInfo::new("org.ospab.editor", "Text Editor", Icon::FileCode) }

    fn start(&mut self, cx: &mut Ctx, arg: Option<&str>) {
        let mut body = String::new();
        let mut not_text = None;
        if let Some(p) = arg {
            match cx.platform().read_file(p).map(String::from_utf8) {
                // Saving would destroy a file that is not text, so it is not tied to the window.
                Some(Err(_)) => not_text = Some(alloc::format!("{} is not a text file.", p)),
                d => {
                    self.path = Some(p.into());
                    if let Some(Ok(t)) = d { body = t; }
                }
            }
        }
        self.saved = body.replace('\r', "");
        let c = cx.theme().color;
        let mut ui = Ui::new(Axis::Column, c.bg1);
        let root = ui.root();
        let bar = ui.row(root);
        ui.size(bar, Length::Fill(1), Length::Px(44));
        ui.padding(bar, Insets::xy(12, 8));
        ui.align(bar, Align::Start, Align::Center);
        ui.gap(bar, 8);
        self.save_btn = ui.button(bar, "Save", ButtonKind::Primary);
        self.save_as_btn = ui.button(bar, "Save as", ButtonKind::Secondary);
        self.open_btn = ui.button(bar, "Open", ButtonKind::Secondary);
        let p = self.path.clone().unwrap_or_else(|| "Not saved to a file yet".into());
        self.path_label = ui.label(bar, &p, TextRole::Secondary);
        ui.width(self.path_label, Length::Fill(1));
        ui.separator(root);
        self.editor = ui.editor(root, &self.saved);
        ui.separator(root);
        let foot = ui.row(root);
        ui.size(foot, Length::Fill(1), Length::Px(28));
        ui.padding(foot, Insets::xy(14, 5));
        ui.align(foot, Align::Start, Align::Center);
        self.status = ui.label(foot, "", TextRole::Caption);
        ui.set_focus(Some(self.editor));
        let title = alloc::format!("{} — Text Editor", self.name());
        self.win = cx.open_window(WindowSpec::new(&title, 700, 480).min_size(360, 240), ui);
        self.timer = cx.set_timer(300, true);
        self.sync(cx);
        if let Some(msg) = not_text { cx.alert(self.win, "Cannot open", &msg); }
    }

    fn event(&mut self, cx: &mut Ctx, win: WinId, ev: &AppEvent) {
        match ev {
            AppEvent::CloseRequested if win == self.win => {
                self.sync(cx);
                if self.dirty && self.close_dialog.is_none() {
                    self.close_dialog = Some(cx.confirm(win, "Discard changes?", "The document has unsaved changes.", "Discard", true));
                } else if !self.dirty { cx.close_window(win); }
            }
            AppEvent::Dialog(id, res) if Some(*id) == self.close_dialog => {
                self.close_dialog = None;
                if *res == DialogResult::Ok { cx.close_window(self.win); }
            }
            AppEvent::Dialog(id, res) if Some(*id) == self.save_dialog => {
                self.save_dialog = None;
                let DialogResult::Text(p) = res else { return };
                let p = if p.starts_with('/') { p.clone() } else { alloc::format!("{}/{}", cx.platform().home(), p) };
                if self.path.as_deref() != Some(&p) && cx.platform().read_file(&p).is_some() {
                    let msg = alloc::format!("{} already exists. Its contents will be replaced.", p);
                    self.replace = Some((cx.confirm(self.win, "Replace", &msg, "Replace", true), p));
                } else {
                    self.set_path(cx, &p);
                    self.save(cx);
                }
            }
            AppEvent::Dialog(id, res) if self.replace.as_ref().is_some_and(|r| r.0 == *id) => {
                if let (Some((_, p)), DialogResult::Ok) = (self.replace.take(), res) {
                    self.set_path(cx, &p);
                    self.save(cx);
                }
            }
            AppEvent::Dialog(id, res) if Some(*id) == self.open_dialog => {
                self.open_dialog = None;
                // A document with changes stays: the file opens in a window of its own.
                if let DialogResult::Path(p) = res { cx.platform().launch("org.ospab.editor", Some(p)); }
            }
            AppEvent::Action(Action::Clicked(n)) if *n == self.save_btn => self.save(cx),
            AppEvent::Action(Action::Clicked(n)) if *n == self.save_as_btn => self.save_as(cx),
            AppEvent::Action(Action::Clicked(n)) if *n == self.open_btn => {
                let dir = match self.path.as_deref().and_then(|p| p.rfind('/').map(|i| String::from(&p[..i.max(1)]))) { Some(d) => d, None => cx.platform().home() };
                self.open_dialog = Some(cx.open_file(self.win, &dir));
            }
            AppEvent::Timer(_) => self.sync(cx),
            AppEvent::Key(Event::KeyDown { key: Key::Char('s'), mods, .. }) if mods.ctrl => self.save(cx),
            AppEvent::Key(Event::KeyDown { key: Key::Char('w'), mods, .. }) if mods.ctrl => {
                self.event(cx, win, &AppEvent::CloseRequested);
            }
            _ => {}
        }
    }
}
