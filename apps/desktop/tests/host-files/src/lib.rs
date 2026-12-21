// SPDX-License-Identifier: AGPL-3.0-only
// This host harness drives the real Files window; only its directory platform is substituted.
#![cfg(test)]
extern crate alloc;

use std::collections::VecDeque;
use oos_ui::app::{set_platform, AppHost, DirItem, Event, Key, Modifiers, Platform};
use oos_ui::fonts::default_text_engine;
use oos_ui::proto::{ToClient, WinId};
use oos_ui::theme::DAY;
use oos_ui::window::{Client, Cx};

#[path = "../../../src/files.rs"]
mod files;

mod shell {
    pub fn is_program(_path: &str) -> bool {
        panic!("this directory-only test must not execute a program");
    }
}

use std::sync::{Arc, atomic::{AtomicU8, Ordering}};

struct DirectoryFixture(Arc<AtomicU8>);

fn item(name: &str, size: u64) -> DirItem {
    DirItem { name: name.into(), is_dir: false, size }
}
impl Platform for DirectoryFixture {
    fn list_dir(&mut self, path: &str) -> Option<Vec<DirItem>> {
        match path {
            "/work" => {
                let state = self.0.load(Ordering::Relaxed);
                if state == 2 { return None; }
                let mut rows = vec![item("z.png", 5), item("a.txt", 30), item("c.rs", 10),
                    DirItem { name: "sub".into(), is_dir: true, size: 0 }];
                if state == 1 { rows.push(item("new.zip", 1)); }
                Some(rows)
            },
            "/work/sub" => Some(Vec::new()),
            _ => None,
        }
    }
}

fn key(host: &mut AppHost, cx: &mut Cx, id: WinId, key: Key, mods: Modifiers, text: Option<char>) {
    let events = host.window_mut(id).unwrap().handle(
        &ToClient::Input { id, ev: Event::KeyDown { key, mods, text } }, cx);
    host.update(id, &events, cx);
}

#[test]
fn files_address_editing_and_history_work_through_window_input() {
    let state = Arc::new(AtomicU8::new(0));
    set_platform(Box::new(DirectoryFixture(state.clone())));
    let mut host = AppHost::new(Box::new(files::Files::new("/work")), None);
    let mut text = default_text_engine();
    let mut out = VecDeque::new();
    let mut cx = Cx { text: &mut text, theme: &DAY, out: &mut out, now: 1 };
    host.tick(&mut cx);
    let id = host.window_ids()[0];
    let list = host.window_mut(id).unwrap().ui.focused().unwrap();
    let alt = Modifiers { alt: true, ..Modifiers::NONE };
    let ctrl_alt = Modifiers { alt: true, ..Modifiers::CTRL };

    key(&mut host, &mut cx, id, Key::Char('l'), ctrl_alt, None);
    assert_eq!(host.window_mut(id).unwrap().ui.focused(), Some(list));
    key(&mut host, &mut cx, id, Key::Char('L'), Modifiers::CTRL, None);
    let path = host.window_mut(id).unwrap().ui.focused().unwrap();
    assert_ne!(path, list);
    assert_eq!(host.window_mut(id).unwrap().ui.text(path), "/work");

    key(&mut host, &mut cx, id, Key::Char('x'), Modifiers::NONE, Some('x'));
    assert_eq!(host.window_mut(id).unwrap().ui.text(path), "x", "Ctrl+L selects the whole path");
    key(&mut host, &mut cx, id, Key::Escape, Modifiers::NONE, None);
    assert_eq!(host.window_mut(id).unwrap().ui.focused(), Some(list));
    assert_eq!(host.window_mut(id).unwrap().ui.text(path), "/work");

    key(&mut host, &mut cx, id, Key::Char('l'), Modifiers::CTRL, None);
    for c in "/work/sub".chars() {
        key(&mut host, &mut cx, id, Key::Char(c), Modifiers::NONE, Some(c));
    }
    key(&mut host, &mut cx, id, Key::Enter, Modifiers::NONE, None);
    assert_eq!(host.window_mut(id).unwrap().ui.focused(), Some(list));
    assert_eq!(host.window_mut(id).unwrap().ui.text(path), "/work/sub");

    key(&mut host, &mut cx, id, Key::Left, alt, None);
    assert_eq!(host.window_mut(id).unwrap().ui.text(path), "/work");
    key(&mut host, &mut cx, id, Key::Left, alt, None);
    assert_eq!(host.window_mut(id).unwrap().ui.text(path), "/work", "empty history is a no-op");
    key(&mut host, &mut cx, id, Key::Right, alt, None);
    assert_eq!(host.window_mut(id).unwrap().ui.text(path), "/work/sub");

    key(&mut host, &mut cx, id, Key::Char('l'), Modifiers::CTRL, None);
    key(&mut host, &mut cx, id, Key::Left, alt, None);
    assert_eq!(host.window_mut(id).unwrap().ui.focused(), Some(path));
    assert_eq!(host.window_mut(id).unwrap().ui.text(path), "/work/sub", "editing arrows do not navigate");

    key(&mut host, &mut cx, id, Key::Escape, Modifiers::NONE, None);
    key(&mut host, &mut cx, id, Key::Left, alt, None);
    let selected = |host: &mut AppHost| host.window_mut(id).unwrap().ui.selected(list);
    key(&mut host, &mut cx, id, Key::Home, Modifiers::NONE, None);
    key(&mut host, &mut cx, id, Key::Down, Modifiers::NONE, None);
    assert_eq!(selected(&mut host), Some(1), "select a.txt in name order");
    let sort = Modifiers { shift: true, ..Modifiers::CTRL };
    key(&mut host, &mut cx, id, Key::Char('S'), sort, None);
    assert_eq!(selected(&mut host), Some(3), "selected a.txt moves after Image and Source");
    key(&mut host, &mut cx, id, Key::Char('S'), sort, None);
    assert_eq!(selected(&mut host), Some(3), "selected a.txt moves to last by size");
    state.store(1, Ordering::Relaxed);
    key(&mut host, &mut cx, id, Key::F(5), Modifiers::NONE, None);
    assert_eq!(selected(&mut host), Some(4), "new file inserted ahead of selection");
    key(&mut host, &mut cx, id, Key::Char('l'), Modifiers::CTRL, None);
    key(&mut host, &mut cx, id, Key::Char('x'), Modifiers::NONE, Some('x'));
    key(&mut host, &mut cx, id, Key::F(5), Modifiers::NONE, None);
    assert_eq!(host.window_mut(id).unwrap().ui.text(path), "x", "refresh does not discard an address draft");
    key(&mut host, &mut cx, id, Key::Escape, Modifiers::NONE, None);
    state.store(2, Ordering::Relaxed);
    key(&mut host, &mut cx, id, Key::F(5), Modifiers::NONE, None);
    assert_eq!(selected(&mut host), None, "refresh failure clears stale entries/selection");
    state.store(0, Ordering::Relaxed);
    key(&mut host, &mut cx, id, Key::Char('R'), Modifiers::CTRL, None);
    key(&mut host, &mut cx, id, Key::End, Modifiers::NONE, None);
    assert_eq!(selected(&mut host), Some(3), "retry restores the real directory list");

}
