// SPDX-License-Identifier: AGPL-3.0-only
//! The desktop on the host: the real shell and the real applications of apps/desktop and
//! apps/tomato-gui, on a small made-up file system and with recorded command output.
//!
//!   cargo run --release --features std --example mockups [outdir]
//!
//! Writes PNG pictures (default outdir: gui/mockups), runs the self checks of the modules and
//! clicks through the windows. The pictures show sample data, not a running system.

extern crate alloc;

use std::collections::{BTreeMap, VecDeque};
use std::time::Instant;

use oos_ui::app::{set_platform, AppHost, AppInfo, Application, Ctx, DirItem, Platform, WindowSpec};
use oos_ui::backdrop::Background;
use oos_ui::canvas::Canvas;
use oos_ui::desktop::{ShellAction, ShellStatus};
use oos_ui::event::{Event, Key, Modifiers, MouseButton};
use oos_ui::fonts::default_text_engine;
use oos_ui::geom::{Insets, Point, Rect};
use oos_ui::icons::Icon;
use oos_ui::menu::MenuItem;
use oos_ui::proto::WinId;
use oos_ui::session::Session;
use oos_ui::style::{self, Style};
use oos_ui::surface::Surface;
use oos_ui::text::TextEngine;
use oos_ui::theme::{Theme, ACCENTS, DAY, NIGHT};
use oos_ui::ui::*;
use oos_ui::window::AppEvent;

#[path = "../../apps/desktop/src/editor.rs"]
mod editor;
#[path = "../../apps/desktop/src/files.rs"]
mod files;
#[path = "../../apps/desktop/src/settings.rs"]
mod settings;
#[path = "../../apps/desktop/src/shell.rs"]
mod shell;
#[path = "../../apps/tomato-gui/src/lib.rs"]
#[allow(unused_attributes)]
mod store;
#[path = "../../apps/desktop/src/vt.rs"]
mod vt;

use shell::{App, Shell, Target};

fn save_png(path: &str, s: &Surface) {
    let mut bytes = Vec::with_capacity((s.width * s.height * 4) as usize);
    for y in 0..s.height {
        for x in 0..s.width {
            let p = s.pixel(x, y);
            let a = p >> 24;
            let un = |c: u32| if a == 0 { 0 } else { ((c * 255 + a / 2) / a).min(255) as u8 };
            bytes.extend_from_slice(&[un((p >> 16) & 0xFF), un((p >> 8) & 0xFF), un(p & 0xFF), a as u8]);
        }
    }
    let f = std::fs::File::create(path).expect("create png");
    let mut enc = png::Encoder::new(std::io::BufWriter::new(f), s.width as u32, s.height as u32);
    enc.set_color(png::ColorType::Rgba);
    enc.set_depth(png::BitDepth::Eight);
    enc.set_compression(png::Compression::High);
    enc.write_header().unwrap().write_image_data(&bytes).unwrap();
    println!("wrote {path}");
}

// ─── A small system ──────────────────────────────────────────────────────────────────────────

#[derive(Default)]
struct Sample {
    files: BTreeMap<String, Vec<u8>>,
    dirs: Vec<String>,
    done: BTreeMap<u32, (i32, String)>,
    launched: Vec<(String, Option<String>)>,
    ran: Vec<String>,
    next: u32,
}

static mut SAMPLE: Option<Sample> = None;

#[allow(static_mut_refs)]
fn sample() -> &'static mut Sample { unsafe { SAMPLE.get_or_insert_with(Sample::new) } }

impl Sample {
    fn new() -> Sample {
        let mut s = Sample::default();
        for d in ["/bin", "/boot", "/dev", "/etc", "/home", "/home/live", "/proc", "/tmp", "/usr", "/usr/bin", "/usr/share", "/var", "/var/lib", "/var/lib/tomato", "/var/lib/tomato/local", "/var/lib/tomato/sync"] { s.dirs.push(d.into()); }
        for p in ["calc", "desktop", "drift", "hello-gui", "lua", "ostp", "surf", "sysmon", "testbox", "tomato-gui"] { s.files.insert(format!("/usr/bin/{p}"), vec![0; 90_000]); }
        let note = "Desk\n\n- windows lie on a plane without an end\n- the arrows with the Aet key go to the next one\n- Aet + Space shows everything\n\nshopping: bread, coffee\n";
        s.files.insert("/home/notes.txt".into(), note.into());
        s.files.insert("/home/tide.lua".into(), b"print('tide')\n".to_vec());
        s.files.insert("/etc/timezone".into(), b"Europe/Berlin\n".to_vec());
        s.files.insert("/etc/hostname".into(), b"aeterna\n".to_vec());
        s.files.insert("/proc/meminfo".into(), b"MemTotal:  1048576 kB\nMemFree:  790528 kB\n".to_vec());
        s.files.insert("/proc/cpuinfo".into(), b"processor : 0\nmodel name : QEMU Virtual CPU\nprocessor : 1\nmodel name : QEMU Virtual CPU\n".to_vec());
        for (n, v, d) in [("calc", "0.1.0", "Calculator for the command line"), ("drift", "0.1.9", "Space trading and combat game"), ("lua", "5.4.7", "The Lua language"), ("surf", "0.3.0", "Small web browser")] {
            s.files.insert(format!("/var/lib/tomato/local/{n}"), format!("name={n}\nversion={v}\ndescription={d}\nfile=/usr/bin/{n}\n").into_bytes());
        }
        let index = "tmt-index 1\ncalc\t0.1.0\tf\t1\t-\tx\tCalculator for the command line\ncowsay\t0.1.0\tf\t1\t-\tx\tA cow that says what you type\ndrift\t0.2.0\tf\t1\t-\tx\tSpace trading and combat game with a story campaign and a tutorial\nolang\t0.1.0\tf\t1\t-\tx\tInterpreter of the O language\n";
        s.files.insert("/var/lib/tomato/sync/index".into(), index.into());
        s
    }
}

struct Link;
impl Platform for Link {
    fn list_dir(&mut self, path: &str) -> Option<Vec<DirItem>> {
        let s = sample();
        let base = path.trim_end_matches('/');
        if !base.is_empty() && !s.dirs.iter().any(|d| d == base) { return None; }
        let child = |p: &str| p.strip_prefix(base).and_then(|r| r.strip_prefix('/')).filter(|r| !r.contains('/')).map(String::from);
        let mut v: Vec<DirItem> = s.dirs.iter().filter_map(|d| child(d)).map(|name| DirItem { name, is_dir: true, size: 0 }).collect();
        v.extend(s.files.iter().filter_map(|(p, d)| child(p).map(|name| DirItem { name, is_dir: false, size: d.len() as u64 })));
        Some(v)
    }
    fn read_file(&mut self, path: &str) -> Option<Vec<u8>> { sample().files.get(path).cloned() }
    fn write_file(&mut self, path: &str, data: &[u8]) -> bool { sample().files.insert(path.into(), data.into()); true }
    fn rename(&mut self, from: &str, to: &str) -> bool {
        let s = sample();
        if let Some(d) = s.dirs.iter_mut().find(|d| *d == from) { *d = to.into(); return true; }
        s.files.remove(from).map(|d| s.files.insert(to.into(), d)).is_some()
    }
    fn remove(&mut self, path: &str) -> bool { let s = sample(); let n = s.dirs.len(); s.dirs.retain(|d| d != path); s.files.remove(path).is_some() || s.dirs.len() < n }
    fn mkdir(&mut self, path: &str) -> bool { sample().dirs.push(path.into()); true }
    fn launch(&mut self, app: &str, arg: Option<&str>) -> bool {
        if let Some(line) = arg.and_then(|a| a.strip_prefix("style ")) {
            let mut s = style::current();
            assert!(s.set(line), "unknown style {line}");
            style::set_current(s);
        }
        sample().launched.push((app.into(), arg.map(String::from)));
        true
    }
    fn run(&mut self, argv: &[&str]) -> Option<u32> {
        let line = argv.join(" ");
        let s = sample();
        let out = match line.as_str() {
            "ip a" => (0, "1: lo: <LOOPBACK,UP> mtu 65536 (software loopback in the IPv4 layer)\n    inet 127.0.0.1/8 scope host lo\n\n2: eth0: <BROADCAST,MULTICAST,UP,LOWER_UP> mtu 1500 state UP\n    driver: USB RNDIS\n    link/ether 52:54:00:12:34:56 brd ff:ff:ff:ff:ff:ff\n    inet 10.0.2.15/24 brd 10.0.2.255 scope global eth0\n"),
            "ip r" => (0, "default via 10.0.2.2 dev eth0\n10.0.2.0/24 dev eth0 proto kernel scope link src 10.0.2.15\n"),
            "vol" => (0, "vol: no audio driver active\n"),
            "date" => (0, "2026-12-09 14:28:03 UTC+1  (NTP)\n"),
            "ntpdate" => (0, "Querying NTP servers...\nClock set\n"),
            "uname -a" => (0, "AETERNA aeterna 1.1.0 build 225 x86_64 ospab.os\n"),
            "tomato install cowsay -y" => {
                s.files.insert("/var/lib/tomato/local/cowsay".into(), b"name=cowsay\nversion=0.1.0\ndescription=A cow\nfile=/usr/bin/cowsay\n".to_vec());
                (0, "Packages (1): cowsay-0.1.0\n")
            }
            "tomato remove cowsay" => { s.files.remove("/var/lib/tomato/local/cowsay"); (0, "removed cowsay: 1 file(s) deleted\n") }
            "tomato update" => (0, "tomato: synchronization failed: no network\n"),
            other => panic!("the desktop ran an unknown command: {other}"),
        };
        s.next += 1;
        s.done.insert(s.next, (out.0, out.1.into()));
        s.ran.push(line);
        Some(s.next)
    }
    fn poll(&mut self, job: u32) -> Option<(i32, String)> { sample().done.remove(&job) }
}

/// The terminal window without a shell: what a session looks like.
struct TermPicture;
impl Application for TermPicture {
    fn info(&self) -> AppInfo { AppInfo::new("org.ospab.terminal", "Terminal", Icon::Terminal) }
    fn start(&mut self, cx: &mut Ctx, _arg: Option<&str>) {
        let c = cx.theme().color;
        let mut v = vt::Vt::new(80, 24);
        v.write(b"\x1b[32mlive\x1b[0m@aeterna:\x1b[34m/\x1b[0m$ ls /\nbin  boot  dev  etc  home  proc  tmp  usr  var\n\x1b[32mlive\x1b[0m@aeterna:\x1b[34m/\x1b[0m$ ip r\ndefault via 10.0.2.2 dev eth0\n10.0.2.0/24 dev eth0 proto kernel scope link src 10.0.2.15\n\x1b[32mlive\x1b[0m@aeterna:\x1b[34m/\x1b[0m$ ");
        let (lines, cur) = v.spans(&c);
        let (cw, ch) = cx.mono_cell();
        let mut ui = Ui::new(Axis::Column, c.bg1);
        let root = ui.root();
        let t = ui.terminal(root, Vec::new());
        ui.padding(t, Insets::all(10));
        ui.set_terminal(t, lines, Some(cur));
        cx.open_window(WindowSpec::new("Terminal", 80 * cw + 20, 24 * ch + 48), ui);
    }
    fn event(&mut self, _cx: &mut Ctx, _win: WinId, _ev: &AppEvent) {}
}

// ─── The session, as apps/desktop/src/main.rs runs it ────────────────────────────────────────

struct Rig {
    s: Session,
    text: TextEngine,
    theme: Theme,
    shell: Shell,
    style: Style,
    now: u64,
}

impl Rig {
    fn new(w: i32, h: i32) -> Rig {
        let mut s = Session::new(w, h);
        s.desktop.set_status(ShellStatus { clock: "14:28".into() });
        s.desktop.show_cursor = false;
        style::set_current(style::DEFAULT);
        Rig { s, text: default_text_engine(), theme: DAY, shell: Shell::new(), style: style::DEFAULT, now: 0 }
    }

    fn open(&mut self, app: App, arg: Option<&str>) {
        let a: Box<dyn Application> = match app {
            App::Terminal => Box::new(TermPicture),
            App::Files => Box::new(files::Files::new("/home")),
            App::Editor => Box::new(editor::Editor::new()),
            App::Settings => Box::new(settings::Settings::new()),
            App::Store => Box::new(store::TomatoGuiApp::default()),
            other => panic!("{other:?} is not part of the preview"),
        };
        self.s.add_app(Box::new(AppHost::new(a, arg)), VecDeque::new());
        self.run(2000);
    }

    /// Let `ms` milliseconds pass.
    fn run(&mut self, ms: u64) {
        let end = self.now + ms;
        while self.now < end {
            self.now += 16;
            for a in std::mem::take(&mut self.s.desktop.actions) {
                match a {
                    ShellAction::Query => {
                        let q = self.s.desktop.prompt_text().to_string();
                        let e = self.shell.query(&q, &mut Link);
                        self.s.desktop.set_entries(e);
                    }
                    ShellAction::Open(id) => if let Some(Target::App(a, arg)) = self.shell.target(id) { self.open(a, arg.as_deref()); },
                    _ => {}
                }
            }
            if self.style != style::current() {
                self.style = style::current();
                let to = self.style.theme();
                self.s.retheme(&self.theme, &to);
                self.theme = to;
                self.s.desktop.set_style(self.style);
            }
            self.s.frame(self.now, &mut self.text, &self.theme);
        }
    }

    fn input(&mut self, ev: Event) { self.s.input(&ev, &mut self.text, &self.theme); }

    fn key(&mut self, key: Key, mods: Modifiers) {
        let text = match key { Key::Char(c) if !mods.ctrl && !mods.meta => Some(c), _ => None };
        self.input(Event::KeyDown { key, mods, text });
        self.input(Event::KeyUp { key, mods });
        self.run(32);
    }

    fn type_text(&mut self, s: &str) { for c in s.chars() { self.key(Key::Char(c), Modifiers::NONE); } }

    fn click(&mut self, p: Point) {
        self.input(Event::PointerMove { x: p.x, y: p.y });
        self.run(16);
        self.input(Event::PointerDown { x: p.x, y: p.y, button: MouseButton::Left });
        self.input(Event::PointerUp { x: p.x, y: p.y, button: MouseButton::Left });
        self.run(700);
    }

    /// Click the button with this label in the focused window.
    fn press(&mut self, label: &str) {
        let id = self.s.desktop.focused().expect("a focused window");
        let at = self.s.desktop.window_screen_rect(self.s.desktop.window(id).unwrap());
        let ui = &self.s.apps.iter_mut().find_map(|a| a.window_mut(id)).unwrap().ui;
        let mut found = None;
        let mut todo = vec![ui.root()];
        while let Some(n) = todo.pop() {
            let node = ui.node(n);
            if !node.visible { continue; }
            if matches!(&node.widget, Widget::Button { label: l, .. } if l == label) {
                assert!(node.enabled, "button {label} is off");
                found = Some(node.bounds.center());
            }
            todo.extend(&node.children);
        }
        let p = found.unwrap_or_else(|| panic!("no button {label}"));
        self.click(Point::new(at.x + p.x, at.y + p.y));
    }

    fn save(&mut self, path: &str) {
        self.s.desktop.invalidate_all();
        self.run(16);
        save_png(path, &self.s.desktop.back);
    }
}

/// Use the windows like a person and look at the result in the sample system.
fn click_through() {
    let aet = Modifiers::AET;
    let mut r = Rig::new(1280, 800);

    // Files: create, rename, delete, open.
    r.open(App::Files, None);
    r.press("New folder");
    r.type_text("work");
    r.key(Key::Enter, Modifiers::NONE);
    r.run(100);
    assert!(sample().dirs.iter().any(|d| d == "/home/work"), "{:?}", sample().dirs);
    r.press("Rename"); // the new folder is selected
    r.type_text("job");
    r.press("Rename");
    assert!(sample().dirs.iter().any(|d| d == "/home/job"), "{:?}", sample().dirs);
    r.press("Delete");
    r.press("Delete");
    assert_eq!(sample().dirs.iter().filter(|d| d.starts_with("/home/")).count(), 1, "{:?}", sample().dirs);
    for _ in 0..2 { r.key(Key::Down, Modifiers::NONE); } // live, notes.txt, tide.lua
    r.key(Key::Enter, Modifiers::NONE);
    assert!(sample().launched.iter().any(|l| l.0 == "org.ospab.editor" && l.1.as_deref() == Some("/home/tide.lua")), "{:?}", sample().launched);

    // Editor: a new document gets a name and is saved.
    r.open(App::Editor, None);
    r.type_text("hello");
    r.key(Key::Char('s'), Modifiers { ctrl: true, ..Modifiers::NONE });
    r.run(100);
    r.type_text("/home/new.txt");
    r.key(Key::Enter, Modifiers::NONE);
    r.run(400);
    assert_eq!(sample().files.get("/home/new.txt").map(Vec::as_slice), Some(&b"hello"[..]));
    sample().files.remove("/home/new.txt");

    // Packages: the buttons run tomato, the list follows the records.
    r.open(App::Store, None);
    r.type_text("cow");
    r.press("Install");
    assert!(sample().files.contains_key("/var/lib/tomato/local/cowsay"));
    r.press("Open");
    assert_eq!(sample().launched.last().unwrap().0, "/usr/bin/cowsay");
    r.press("Remove");
    r.press("Remove");
    assert!(!sample().files.contains_key("/var/lib/tomato/local/cowsay"));

    // Settings: the style and the clock.
    r.open(App::Settings, None);
    r.press("Teal");
    assert_eq!(style::current(), Style { accent: 1, ..style::DEFAULT });
    for _ in 0..2 { r.key(Key::Tab, Modifiers { shift: true, ..Modifiers::NONE }); } // back over the first colour to day/night
    r.key(Key::Right, Modifiers::NONE);
    assert!(style::current().night);
    settings::show_page("time");
    r.run(100);
    r.press("Set the clock now");
    assert!(sample().ran.iter().any(|l| l == "ntpdate"));

    // Every window closes with Æ + Q.
    for _ in 0..4 { r.key(Key::Char('q'), aet); r.run(800); }
    assert!(r.s.desktop.windows.is_empty(), "{} windows left", r.s.desktop.windows.len());
    println!("click-through ok");
}

fn pictures(out: &str) {
    let aet = Modifiers::AET;
    let mut r = Rig::new(1280, 800);
    r.run(32);
    r.save(&format!("{out}/desk-empty.png"));
    r.open(App::Terminal, None);
    r.open(App::Files, None);
    r.s.desktop.open_prompt(None);
    r.run(50);
    r.save(&format!("{out}/prompt.png"));
    r.type_text("/etc/");
    r.save(&format!("{out}/prompt-path.png"));
    r.key(Key::Escape, Modifiers::NONE);
    r.open(App::Editor, Some("/home/notes.txt"));
    r.save(&format!("{out}/desk.png"));
    r.open(App::Store, None);
    r.save(&format!("{out}/packages.png"));
    r.input(Event::KeyDown { key: Key::Down, mods: Modifiers::NONE, text: None }); // held: opens below
    r.open(App::Settings, Some("network"));
    r.save(&format!("{out}/settings.png"));
    for p in ["sound", "time", "keys", "about", "look"] {
        settings::show_page(p);
        r.run(1500);
        r.save(&format!("{out}/settings-{p}.png"));
    }
    // Every background, by day and by night, in a colour of its own.
    for (i, b) in Background::ALL.iter().enumerate() {
        for night in [false, true] {
            style::set_current(Style { night, accent: i % ACCENTS.len(), background: *b, place: true });
            r.save(&format!("{out}/style-{}{}.png", b.id(), if night { "-night" } else { "" }));
        }
    }
    style::set_current(style::DEFAULT);
    r.key(Key::Char(' '), aet);
    r.run(1500);
    r.save(&format!("{out}/overview.png"));
    style::set_current(Style { night: true, ..style::DEFAULT });
    r.save(&format!("{out}/overview-night.png"));
    r.key(Key::Enter, Modifiers::NONE);
    r.key(Key::Up, aet);
    r.run(1500);
    r.key(Key::Left, aet);
    r.run(1500);
    r.save(&format!("{out}/desk-night.png"));

    // How long a frame takes here, with everything repainted.
    let t = Instant::now();
    for _ in 0..50 { r.s.desktop.invalidate_all(); r.run(16); }
    println!("host: full frame {:?}", t.elapsed() / 50);
}

// ─── Widget gallery ──────────────────────────────────────────────────────────────────────────

fn section(ui: &mut Ui, parent: NodeId, title: &str) -> NodeId {
    let col = ui.column(parent);
    ui.gap(col, 10);
    ui.label(col, title, TextRole::Caption);
    let row = ui.row(col);
    ui.gap(row, 10);
    ui.align(row, Align::Start, Align::Center);
    row
}

fn gallery(path: &str, text: &mut TextEngine, theme: &Theme) {
    let (w, h) = (1100, 780);
    let c = &theme.color;
    let mut ui = Ui::new(Axis::Column, c.bg1);
    let root = ui.root();
    ui.padding(root, Insets::all(28));
    ui.gap(root, 20);
    ui.align(root, Align::Start, Align::Start);

    let r = section(&mut ui, root, "Buttons: normal, hover, pressed, focus, off");
    let b = |ui: &mut Ui, l: &str, k: ButtonKind, f: u8, en: bool| {
        let id = ui.button(r, l, k);
        ui.force_state(id, f);
        ui.set_enabled(id, en);
    };
    b(&mut ui, "Apply", ButtonKind::Primary, 0, true);
    b(&mut ui, "Apply", ButtonKind::Primary, FORCE_HOVER, true);
    b(&mut ui, "Apply", ButtonKind::Primary, FORCE_HOVER | FORCE_PRESSED, true);
    b(&mut ui, "Apply", ButtonKind::Primary, FORCE_FOCUS, true);
    b(&mut ui, "Cancel", ButtonKind::Secondary, 0, true);
    b(&mut ui, "Cancel", ButtonKind::Secondary, FORCE_HOVER, true);
    b(&mut ui, "Cancel", ButtonKind::Secondary, FORCE_HOVER | FORCE_PRESSED, true);
    b(&mut ui, "Delete", ButtonKind::Danger, 0, true);
    b(&mut ui, "More", ButtonKind::Ghost, FORCE_HOVER, true);
    b(&mut ui, "Off", ButtonKind::Secondary, 0, false);

    let r = section(&mut ui, root, "Text fields: hint, caret, selection, off");
    for (t, hint, sel, on) in [("", "Find a file", None, true), ("aeterna", "", Some((7, 7)), true), ("ospab.os", "", Some((0, 5)), true), ("fixed", "", None, false)] {
        let f = ui.text_field(r, t, hint);
        ui.width(f, Length::Px(190));
        if let Some((a, b)) = sel { ui.force_state(f, FORCE_FOCUS); ui.set_selection(f, a, b); }
        ui.set_enabled(f, on);
    }

    let r = section(&mut ui, root, "Choices and progress");
    ui.checkbox(r, "No", false);
    ui.checkbox(r, "Yes", true);
    ui.toggle(r, false);
    ui.toggle(r, true);
    let s = ui.slider(r, 400);
    ui.width(s, Length::Px(160));
    let pg = ui.progress(r, 0.62);
    ui.width(pg, Length::Px(140));
    ui.tabs(r, &["All", "Installed", "Updates"], 1);

    let row = ui.row(root);
    ui.gap(row, 28);
    ui.size(row, Length::Fill(1), Length::Px(270));
    let card = ui.container(row, Axis::Column, BoxStyle { bg: Some(c.field), border: Some(c.hairline_strong), radius: 0 });
    ui.size(card, Length::Px(400), Length::Fill(1));
    let items = ["bin", "etc", "home", "kernel.elf", "notes.md", "tide.lua", "build.log", "readme.txt", "init.cfg", "x.tmt"].iter().enumerate().map(|(i, n)| {
        let it = ListItem::new(&[n, if i < 3 { "" } else { "12 KB" }]);
        it.icon(if i < 3 { Icon::Folder } else { Icon::File }, None)
    }).collect();
    let list = ui.list(card, vec![Column::new("Name", Length::Fill(1)), Column::new("Size", Length::Px(80)).right()], true, items, 28);
    ui.set_selected(list, Some(2));
    ui.force_state(list, FORCE_FOCUS | FORCE_HOVER);
    let mb = ui.button(row, "Menu", ButtonKind::Secondary);
    let tc = ui.column(row);
    ui.padding(tc, Insets::new(150, 0, 0, 0));
    ui.width(tc, Length::Fill(1));
    ui.gap(tc, 6);
    for (t, role) in [("Headline 20", TextRole::Headline), ("Title 15", TextRole::Title), ("Body 13: text of a window", TextRole::Body), ("Strong 13", TextRole::Strong),
                      ("Secondary 13", TextRole::Secondary), ("Caption 11", TextRole::Caption), ("Mono 13: 0O1lI {}", TextRole::Mono)] { ui.label(tc, t, role); }

    let sw = section(&mut ui, root, "Colours");
    for (name, color) in [("mat", c.mat), ("line", c.mat_line_strong), ("mark", c.mark), ("bg1", c.bg1), ("surface", c.surface), ("field", c.field), ("control", c.control),
                          ("text", c.text), ("secondary", c.text_secondary), ("accent", c.accent), ("danger", c.danger), ("success", c.success)] {
        let col = ui.column(sw);
        ui.gap(col, 6);
        let chip = ui.container(col, Axis::Stack, BoxStyle { bg: Some(color), border: Some(c.hairline_strong), radius: 0 });
        ui.size(chip, Length::Px(66), Length::Px(32));
        ui.label(col, name, TextRole::Caption);
    }
    let sw = section(&mut ui, root, "Terminal colours");
    for color in c.ansi {
        let chip = ui.container(sw, Axis::Stack, BoxStyle { bg: Some(color), border: None, radius: 0 });
        ui.size(chip, Length::Px(40), Length::Px(20));
    }

    let mut s = Surface::new(w, h);
    ui.layout(text, theme, Rect::from_size(w, h));
    let anchor = ui.node(mb).bounds;
    ui.open_menu(mb, anchor, vec![MenuItem::new("Open").shortcut("Enter"), MenuItem::new("Hidden files").checked(true), MenuItem::separator(), MenuItem::new("Delete").disabled()], text, theme);
    ui.set_menu_hover(Some(0));
    ui.set_hover_row(list, Some(5));
    ui.invalidate_all();
    ui.render(&mut Canvas::new(s.view_mut()), text, theme);
    save_png(path, &s);
}

fn main() {
    let out = std::env::args().nth(1).unwrap_or_else(|| concat!(env!("CARGO_MANIFEST_DIR"), "/mockups").to_string());
    std::fs::create_dir_all(&out).unwrap();
    set_platform(Box::new(Link));
    vt::self_check();
    store::self_check();
    shell::self_check(&mut Link);
    println!("self checks ok");
    click_through();
    pictures(&out);
    let mut text = default_text_engine();
    gallery(&format!("{out}/gallery.png"), &mut text, &DAY);
    gallery(&format!("{out}/gallery-night.png"), &mut text, &NIGHT);
}
