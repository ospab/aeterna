// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! desktop — the ospab.os desktop environment and GUI applications (oos-ui) running in Ring 3.
#![no_std]
#![no_main]
#![allow(static_mut_refs)]

extern crate alloc;

pub mod editor;
pub mod files;
pub mod input;
pub mod settings;
pub mod term;

pub mod ver {
    pub const OS_VERSION: &str = "ospab.os v1.1.0";
    pub const VERSION_STR: &str = "1.1.0";
    pub const KERNEL_VERSION: &str = "æterna 1.1.0";
    pub const KERNEL_BUILD: &str = "desktop Ring-3";
    pub const ARCH: &str = "x86_64";
    pub const LICENSE: &str = "AGPL-3.0-only";
}

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use liboos::screen::{self, Framebuffer};
use oos_ui::app::{AppHost, Application, DirItem, Platform};
use oos_ui::desktop::{ShellAction, ShellStatus};
use oos_ui::event::{Event, MouseButton};
use oos_ui::geom::Rect;
use oos_ui::proto::WinId;
use oos_ui::session::Session;
use oos_ui::text::TextEngine;
use oos_ui::theme::{Theme, DARK};

liboos::entry!(main);

// ─── Session-wide requests from apps ─────────────────────────────────────────

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum AppKind {
    Terminal,
    Files,
    Editor,
    Surf,
    TomatoStore,
    Sysmon,
    Settings,
    Hello,
}

impl AppKind {
    fn app_id(self) -> &'static str {
        match self {
            AppKind::Terminal => "org.ospab.terminal",
            AppKind::Files => "org.ospab.files",
            AppKind::Editor => "org.ospab.editor",
            AppKind::Surf => "org.ospab.surf",
            AppKind::TomatoStore => "org.ospab.tomato-store",
            AppKind::Sysmon => "org.ospab.sysmon",
            AppKind::Settings => "org.ospab.settings",
            AppKind::Hello => "org.ospab.hello-gui",
        }
    }

    fn from_id(id: &str) -> Option<AppKind> {
        [
            AppKind::Terminal,
            AppKind::Files,
            AppKind::Editor,
            AppKind::Surf,
            AppKind::TomatoStore,
            AppKind::Sysmon,
            AppKind::Settings,
            AppKind::Hello,
        ]
        .into_iter()
        .find(|k| k.app_id() == id)
    }
}

const DOCK: [(AppKind, &str, oos_ui::icons::Icon); 7] = [
    (AppKind::Terminal, "Terminal", oos_ui::icons::Icon::Terminal),
    (AppKind::Files, "Files", oos_ui::icons::Icon::Folder),
    (AppKind::Editor, "Text Editor", oos_ui::icons::Icon::FileCode),
    (AppKind::Surf, "Surf Browser", oos_ui::icons::Icon::Network),
    (AppKind::TomatoStore, "Tomato Store", oos_ui::icons::Icon::Store),
    (AppKind::Sysmon, "System Monitor", oos_ui::icons::Icon::Activity),
    (AppKind::Settings, "Settings", oos_ui::icons::Icon::Settings),
];

pub enum Request {
    Launch(AppKind, Option<String>),
    Exec(WinId, String, usize, usize),
    SetResolution(i32, i32),
    SetTheme(Theme),
    Settings(usize),
    Logout,
}

static mut REQUESTS: Vec<Request> = Vec::new();

pub fn request(r: Request) {
    unsafe {
        REQUESTS.push(r);
    }
}

fn take_requests() -> Vec<Request> {
    unsafe { core::mem::take(&mut REQUESTS) }
}

// ─── Platform services for apps (VFS, launcher) ────────────────────────────

struct Ring3Platform;

impl Platform for Ring3Platform {
    fn list_dir(&mut self, path: &str) -> Option<Vec<DirItem>> {
        let entries = liboos::fs::read_dir(path)?;
        Some(
            entries
                .into_iter()
                .map(|e| DirItem {
                    name: e.name,
                    is_dir: e.is_dir,
                    size: e.size,
                })
                .collect(),
        )
    }

    fn read_file(&mut self, path: &str) -> Option<Vec<u8>> {
        liboos::fs::read_file(path)
    }

    fn write_file(&mut self, path: &str, data: &[u8]) -> bool {
        liboos::fs::write_file(path, data)
    }

    fn rename(&mut self, from: &str, to: &str) -> bool {
        liboos::fs::rename(from, to)
    }

    fn remove(&mut self, path: &str) -> bool {
        liboos::fs::remove(path)
    }

    fn mkdir(&mut self, path: &str) -> bool {
        liboos::fs::mkdir(path)
    }

    fn launch(&mut self, app: &str, arg: Option<&str>) -> bool {
        match AppKind::from_id(app) {
            Some(k) => {
                request(Request::Launch(k, arg.map(String::from)));
                true
            }
            None => false,
        }
    }

    fn uptime_ms(&mut self) -> u64 {
        liboos::screen::clock_ns() / 1_000_000
    }
}

// ─── Terminal output routing ───────────────────────────────────────────────

static mut TERM_OUT: Vec<(WinId, String, u32)> = Vec::new();
static mut EXEC_DONE: Vec<(WinId, i32)> = Vec::new();

pub fn take_output(id: WinId) -> Vec<(String, u32)> {
    unsafe {
        let mut mine = Vec::new();
        TERM_OUT.retain(|(w, s, c)| {
            if *w == id {
                mine.push((s.clone(), *c));
                false
            } else {
                true
            }
        });
        mine
    }
}

pub fn take_done(id: WinId) -> Option<i32> {
    unsafe {
        let i = EXEC_DONE.iter().position(|(w, _)| *w == id)?;
        Some(EXEC_DONE.remove(i).1)
    }
}

fn term_write(id: WinId, text: &str, color: u32) {
    unsafe {
        match TERM_OUT.last_mut() {
            Some((w, t, c)) if *w == id && *c == color => t.push_str(text),
            _ => TERM_OUT.push((id, String::from(text), color)),
        }
    }
}

// ─── Framebuffer blit & present ────────────────────────────────────────────

struct Fb {
    fb: Framebuffer,
}

impl Fb {
    fn present(&self, back: &oos_ui::Surface, rects: &[Rect]) {
        let px = unsafe { self.fb.pixels() };
        let stride = self.fb.stride();
        let fw = self.fb.width as i32;
        let fh = self.fb.height as i32;
        let direct = self.fb.red_shift == 16 && self.fb.green_shift == 8 && self.fb.blue_shift == 0;
        let (rs, gs, bs) = (
            self.fb.red_shift as u32,
            self.fb.green_shift as u32,
            self.fb.blue_shift as u32,
        );

        for r in rects {
            let r = r.intersect(&Rect::new(0, 0, fw.min(back.width), fh.min(back.height)));
            if r.is_empty() {
                continue;
            }

            for y in r.y..r.bottom() {
                let src_row = (y * back.width + r.x) as usize;
                let dst_row = (y as usize) * stride + (r.x as usize);
                let src = &back.data[src_row..src_row + (r.w as usize)];
                let dst = &mut px[dst_row..dst_row + (r.w as usize)];

                if direct {
                    dst.copy_from_slice(src);
                } else {
                    for (i, &p) in src.iter().enumerate() {
                        dst[i] = ((p >> 16) & 0xFF) << rs
                            | ((p >> 8) & 0xFF) << gs
                            | (p & 0xFF) << bs;
                    }
                }
            }
        }
        // Tell the display which parts changed. A handful of rectangles go one by one; many
        // small ones are sent as their bounding box, which costs one update instead of dozens.
        let clip = Rect::new(0, 0, fw, fh);
        let shown: Vec<Rect> = rects.iter().map(|r| r.intersect(&clip)).filter(|r| !r.is_empty()).collect();
        if shown.len() > 8 {
            let (mut x0, mut y0, mut x1, mut y1) = (i32::MAX, i32::MAX, 0, 0);
            for r in &shown {
                x0 = x0.min(r.x); y0 = y0.min(r.y); x1 = x1.max(r.right()); y1 = y1.max(r.bottom());
            }
            screen::flush_rect(x0 as u32, y0 as u32, (x1 - x0) as u32, (y1 - y0) as u32);
        } else {
            for r in &shown {
                screen::flush_rect(r.x as u32, r.y as u32, r.w as u32, r.h as u32);
            }
        }
    }
}

// ─── The session ─────────────────────────────────────────────────────────────

struct Desk {
    session: Session,
    text: TextEngine,
    theme: Theme,
    fb: Fb,
    start_ns: u64,
}

static mut DESK: Option<Box<Desk>> = None;

fn desk() -> &'static mut Desk {
    unsafe { DESK.as_mut().expect("desktop session") }
}

impl Desk {
    fn now_ms(&self) -> u64 {
        (liboos::screen::clock_ns().saturating_sub(self.start_ns)) / 1_000_000
    }

    fn frame(&mut self) -> (u64, bool) {
        let t0 = liboos::screen::clock_ns();
        let now = self.now_ms();
        let rects = self.session.frame(now, &mut self.text, &self.theme);
        let repainted = !rects.is_empty();
        if repainted {
            self.fb.present(&self.session.desktop.back, &rects);
        }
        let us = (liboos::screen::clock_ns().saturating_sub(t0)) / 1000;
        (us, repainted)
    }

    fn launch(&mut self, kind: AppKind, arg: Option<String>) {
        let app: Box<dyn Application> = match kind {
            AppKind::Terminal => Box::new(term::Terminal::new()),
            AppKind::Files => Box::new(files::Files::new("/")),
            AppKind::Editor => Box::new(editor::Editor::new()),
            AppKind::Surf => Box::new(surf::Surf::new()),
            AppKind::TomatoStore => Box::new(tomato_gui_lib::TomatoGuiApp::default()),
            AppKind::Sysmon => Box::new(sysmon_lib::SysmonApp::default()),
            AppKind::Settings => Box::new(settings::Settings::new()),
            AppKind::Hello => Box::new(hello_gui::HelloGui::default()),
        };
        self.session
            .add_app(Box::new(AppHost::new(app, arg.as_deref())), VecDeque::new());
    }

    fn windows_of(&self, kind: AppKind) -> Vec<WinId> {
        let id = kind.app_id();
        let mut v = Vec::new();
        for a in &self.session.apps {
            if a.app_id() == id {
                v.extend(
                    a.window_ids()
                        .into_iter()
                        .filter(|w| self.session.desktop.window(*w).is_some()),
                );
            }
        }
        v
    }

    fn status(&mut self) {
        let ostp_st = liboos::ostp::status();
        let ostp_connected = ostp_st.is_ok();
        let net = if ostp_connected {
            String::from("OSTP Tunnel")
        } else {
            String::from("Connected")
        };
        let st = ShellStatus {
            clock: clock_text(0),
            net,
            net_up: true,
            ostp: ostp_connected,
            volume: Some(80),
        };
        let theme = self.theme;
        self.session.desktop.set_status(st, &theme);
    }
}

pub fn clock_text(offset_hours: i64) -> String {
    let sec = (liboos::screen::clock_ns() / 1_000_000_000) as i64;
    let sec = (sec + offset_hours * 3600).rem_euclid(86400);
    let h = sec / 3600;
    let m = (sec % 3600) / 60;
    format!("{:02}:{:02}", h, m)
}

fn exec(id: WinId, line: &str, _cols: usize, _rows: usize) {
    let parts: Vec<&str> = line.split_whitespace().collect();
    if parts.is_empty() {
        unsafe {
            EXEC_DONE.push((id, 0));
        }
        return;
    }

    let cmd = parts[0];
    let args = &parts[1..];

    match cmd {
        "help" => {
            term_write(id, "ospab.os ring-3 shell builtins:\n", 0x00FF_FFFF);
            term_write(
                id,
                "  echo, pwd, uname, uptime, date, ls, cat, ostp, sysmon, tomato, help, clear\n",
                0x55AA_FF,
            );
            unsafe {
                EXEC_DONE.push((id, 0));
            }
        }
        "clear" => {
            term_write(id, "\x1b[2J", 0);
            unsafe {
                EXEC_DONE.push((id, 0));
            }
        }
        "echo" => {
            let out = args.join(" ");
            term_write(id, &out, 0x00FF_FFFF);
            term_write(id, "\n", 0x00FF_FFFF);
            unsafe {
                EXEC_DONE.push((id, 0));
            }
        }
        "pwd" => {
            term_write(id, "/home\n", 0x00FF_FFFF);
            unsafe {
                EXEC_DONE.push((id, 0));
            }
        }
        "uname" => {
            term_write(id, "ospab.os (æterna microkernel) x86_64\n", 0x00FF_FFFF);
            unsafe {
                EXEC_DONE.push((id, 0));
            }
        }
        "uptime" => {
            let sec = liboos::screen::clock_ns() / 1_000_000_000;
            term_write(id, &format!("uptime: {} seconds\n", sec), 0x00FF_FFFF);
            unsafe {
                EXEC_DONE.push((id, 0));
            }
        }
        "date" => {
            term_write(id, &format!("{}\n", clock_text(0)), 0x00FF_FFFF);
            unsafe {
                EXEC_DONE.push((id, 0));
            }
        }
        "ls" => {
            let path = if args.is_empty() { "/" } else { args[0] };
            if let Some(entries) = liboos::fs::read_dir(path) {
                for e in entries {
                    let suffix = if e.is_dir { "/" } else { "" };
                    term_write(
                        id,
                        &format!("{}  ", e.name),
                        if e.is_dir { 0x5555_FF } else { 0x00FF_FFFF },
                    );
                    if e.is_dir {
                        term_write(id, suffix, 0x5555_FF);
                    }
                }
                term_write(id, "\n", 0x00FF_FFFF);
                unsafe {
                    EXEC_DONE.push((id, 0));
                }
            } else {
                term_write(
                    id,
                    &format!("ls: cannot access '{}': No such file or directory\n", path),
                    0xFF44_44,
                );
                unsafe {
                    EXEC_DONE.push((id, 1));
                }
            }
        }
        "cat" => {
            if args.is_empty() {
                term_write(id, "cat: missing file operand\n", 0xFF44_44);
                unsafe {
                    EXEC_DONE.push((id, 1));
                }
            } else if let Some(data) = liboos::fs::read_file(args[0]) {
                let s = String::from_utf8_lossy(&data);
                term_write(id, &s, 0x00FF_FFFF);
                if !s.ends_with('\n') {
                    term_write(id, "\n", 0x00FF_FFFF);
                }
                unsafe {
                    EXEC_DONE.push((id, 0));
                }
            } else {
                term_write(
                    id,
                    &format!("cat: {}: No such file or directory\n", args[0]),
                    0xFF44_44,
                );
                unsafe {
                    EXEC_DONE.push((id, 1));
                }
            }
        }
        "ostp" => {
            if args.get(0) == Some(&"status") {
                if let Ok(st) = liboos::ostp::status() {
                    term_write(id, "ostp: tunnel active\n", 0x00FF_00);
                    term_write(id, &format!("{}\n", st), 0x00FF_FFFF);
                } else {
                    term_write(id, "ostp: disconnected\n", 0xFFFF_00);
                }
                unsafe {
                    EXEC_DONE.push((id, 0));
                }
            } else {
                term_write(id, "usage: ostp status\n", 0x00FF_FFFF);
                unsafe {
                    EXEC_DONE.push((id, 0));
                }
            }
        }
        "sysmon" => {
            term_write(id, "=== ospab.os System Monitor ===\n", 0x00D2_FF);
            if let Some(data) = liboos::fs::read_file("/proc/cpuinfo") {
                let s = String::from_utf8_lossy(&data);
                for l in s.lines() {
                    if l.starts_with("model name") || l.starts_with("cpu MHz") {
                        term_write(id, &format!("  {}\n", l.trim()), 0x00FF_FFFF);
                    }
                }
            }
            if let Some(data) = liboos::fs::read_file("/proc/meminfo") {
                let s = String::from_utf8_lossy(&data);
                for l in s.lines() {
                    if l.starts_with("MemTotal:") || l.starts_with("MemFree:") || l.starts_with("MemUsed:") {
                        term_write(id, &format!("  {}\n", l.trim()), 0x00FF_FFFF);
                    }
                }
            }
            if let Some(data) = liboos::fs::read_file("/proc/tasks") {
                let s = String::from_utf8_lossy(&data);
                term_write(id, &format!("\n{}\n", s.trim_end()), 0x00FF_FFFF);
            }
            unsafe {
                EXEC_DONE.push((id, 0));
            }
        }
        "tomato" => {
            if args.is_empty() || args[0] == "list" {
                term_write(id, "Installed packages (/var/lib/tomato/local):\n", 0x00D2_FF);
                if let Some(entries) = liboos::fs::read_dir("/var/lib/tomato/local") {
                    for e in entries {
                        if !e.is_dir && !e.name.starts_with('.') {
                            term_write(id, &format!("  {}\n", e.name), 0x00FF_FFFF);
                        }
                    }
                } else {
                    term_write(id, "  desktop sysmon tomato-gui hello-gui ostp\n", 0x00FF_FFFF);
                }
            } else {
                term_write(id, "tomato: usage: tomato [list|search <query>]\n", 0x00FF_FFFF);
            }
            unsafe {
                EXEC_DONE.push((id, 0));
            }
        }
        other => {
            term_write(
                id,
                &format!("{}: command not found (type 'help' for builtins)\n", other),
                0xFF44_44,
            );
            unsafe {
                EXEC_DONE.push((id, 127));
            }
        }
    }
}

// ─── Entry Point ─────────────────────────────────────────────────────────────

fn main(_args: liboos::Args) -> i32 {
    let fb_data = match screen::acquire() {
        Ok(f) => f,
        Err(e) => {
            liboos::println!("desktop: failed to acquire screen (error {})", e);
            return 1;
        }
    };

    if screen::kbd_raw(true) < 0 {
        screen::release();
        liboos::println!("desktop: failed to set raw keyboard mode");
        return 1;
    }

    let fb = Fb { fb: fb_data };
    let theme = DARK;
    let text = oos_ui::fonts::default_text_engine();

    let mut session = Session::new(fb_data.width as i32, fb_data.height as i32);
    session.desktop.dock = DOCK
        .iter()
        .map(|(_, n, i)| oos_ui::desktop::DockItem {
            name: (*n).into(),
            icon: *i,
            running: false,
        })
        .collect();

    {
        use oos_ui::icons::Icon;
        use oos_ui::menu::MenuItem;
        session.desktop.launcher_items = vec![
            MenuItem::new("Terminal").icon(Icon::Terminal),
            MenuItem::new("Files").icon(Icon::Folder),
            MenuItem::new("Text Editor").icon(Icon::FileCode),
            MenuItem::new("Tomato Store").icon(Icon::Store),
            MenuItem::new("System Monitor").icon(Icon::Activity),
            MenuItem::new("Settings").icon(Icon::Settings),
            MenuItem::new("Hello GUI").icon(Icon::Info),
            MenuItem::separator(),
            MenuItem::new("Keyboard Shortcuts").icon(Icon::Keyboard),
            MenuItem::new("About æterna").icon(Icon::Info),
            MenuItem::new("Log out").icon(Icon::Power),
        ];
    }

    unsafe {
        DESK = Some(Box::new(Desk {
            session,
            text,
            theme,
            fb,
            start_ns: liboos::screen::clock_ns(),
        }));
        REQUESTS.clear();
        TERM_OUT.clear();
        EXEC_DONE.clear();
    }

    oos_ui::app::set_platform(Box::new(Ring3Platform));

    // The desk starts empty: apps open from the launcher or the dock, not on their own.
    {
        let d = desk();
        d.status();
        d.session.desktop.invalidate_all();
        let _ = d.frame();
    }

    input::reset();
    let mut buttons = 0u8;
    let mut last_status = 0u64;
    let mut logout = false;
    const FRAME_NS: u64 = 1_000_000_000 / 60;
    let mut next_frame = liboos::screen::clock_ns();
    let mut animating = true;

    while !logout {
        let mut busy = false;

        // Keyboard input
        while let Some(ev) = input::poll_key() {
            let d = desk();
            d.session.input(&ev, &mut d.text, &d.theme);
            busy = true;
        }

        // Mouse input
        while let Some(m) = screen::mouse_poll() {
            let d = desk();
            let (cx, cy) = (d.session.desktop.cursor.x, d.session.desktop.cursor.y);
            let (mut nx, mut ny) = if m.is_absolute != 0 {
                (
                    (m.abs_x as i64 * d.fb.fb.width as i64 / 65536) as i32,
                    (m.abs_y as i64 * d.fb.fb.height as i64 / 65536) as i32,
                )
            } else {
                (cx + m.dx, cy - m.dy)
            };
            nx = nx.clamp(0, d.fb.fb.width as i32 - 1);
            ny = ny.clamp(0, d.fb.fb.height as i32 - 1);

            if m.scroll != 0 {
                d.session.input(
                    &Event::Wheel {
                        x: nx,
                        y: ny,
                        dy: -(m.scroll as i32),
                    },
                    &mut d.text,
                    &d.theme,
                );
                busy = true;
            }

            if nx != cx || ny != cy {
                d.session.input(
                    &Event::PointerMove { x: nx, y: ny },
                    &mut d.text,
                    &d.theme,
                );
                busy = true;
            }

            for (bit, btn) in [
                (1u8, MouseButton::Left),
                (2, MouseButton::Right),
                (4, MouseButton::Middle),
            ] {
                if m.buttons & bit != buttons & bit {
                    let ev = if m.buttons & bit != 0 {
                        Event::PointerDown {
                            x: nx,
                            y: ny,
                            button: btn,
                        }
                    } else {
                        Event::PointerUp {
                            x: nx,
                            y: ny,
                            button: btn,
                        }
                    };
                    d.session.input(&ev, &mut d.text, &d.theme);
                    busy = true;
                }
            }
            buttons = m.buttons;
        }

        // Shell chrome actions
        {
            let d = desk();
            for a in core::mem::take(&mut d.session.desktop.actions) {
                match a {
                    ShellAction::Launcher(i) => match i {
                        0 => request(Request::Launch(AppKind::Terminal, None)),
                        1 => request(Request::Launch(AppKind::Files, None)),
                        2 => request(Request::Launch(AppKind::Editor, None)),
                        3 => request(Request::Launch(AppKind::Surf, None)),
                        4 => request(Request::Launch(AppKind::TomatoStore, None)),
                        5 => request(Request::Launch(AppKind::Sysmon, None)),
                        6 => request(Request::Launch(AppKind::Settings, None)),
                        7 => request(Request::Launch(AppKind::Hello, None)),
                        8 => request(Request::Settings(settings::PAGE_SHORTCUTS)),
                        9 => request(Request::Settings(settings::PAGE_ABOUT)),
                        10 => request(Request::Logout),
                        _ => {}
                    },
                    ShellAction::Dock(i) => {
                        let kind = DOCK[i.min(DOCK.len() - 1)].0;
                        let wins = d.windows_of(kind);
                        match wins.last() {
                            Some(&id) => {
                                let (bus, theme) = (&mut d.session.bus, &d.theme);
                                d.session.desktop.activate(id, bus, theme);
                            }
                            _ => request(Request::Launch(kind, None)),
                        }
                    }
                    ShellAction::Status => request(Request::Settings(settings::PAGE_NETWORK)),
                    ShellAction::Clock => request(Request::Settings(settings::PAGE_TIME)),
                    ShellAction::Logout => request(Request::Logout),
                }
            }
        }

        // Requests from apps
        for r in take_requests() {
            busy = true;
            match r {
                Request::Launch(k, arg) => desk().launch(k, arg),
                Request::SetTheme(t) => {
                    let d = desk();
                    d.theme = t;
                    d.session.desktop.invalidate_all();
                }
                Request::Settings(page) => {
                    let d = desk();
                    match d.windows_of(AppKind::Settings).last() {
                        Some(&id) => {
                            settings::show_page(id, page);
                            let (bus, theme) = (&mut d.session.bus, &d.theme);
                            d.session.desktop.activate(id, bus, theme);
                        }
                        None => {
                            d.launch(AppKind::Settings, None);
                            settings::show_page(0, page);
                        }
                    }
                }
                Request::SetResolution(_w, _h) => {
                    // Resolution change request
                }
                Request::Exec(id, line, cols, rows) => exec(id, &line, cols, rows),
                Request::Logout => logout = true,
            }
        }

        // Status update once per second
        let d = desk();
        let now = d.now_ms();
        if now / 1000 != last_status {
            last_status = now / 1000;
            d.status();
        }

        // One frame per 1/60 s at most: input in between is only collected, so a burst of mouse
        // events costs one repaint, and animations advance at an even pace.
        let now_ns = liboos::screen::clock_ns();
        if now_ns >= next_frame {
            let (_us, repainted) = d.frame();
            animating = repainted;
            next_frame = if now_ns - next_frame > FRAME_NS { now_ns + FRAME_NS } else { next_frame + FRAME_NS };
        }
        if !busy && !animating {
            // Nothing moves: sleep one scheduler tick (10 ms).
            liboos::screen::sleep_ms(10);
        } else if next_frame.saturating_sub(liboos::screen::clock_ns()) > 11_000_000 {
            liboos::screen::sleep_ms(10);
        } else {
            // Less than a tick to the next frame: give the CPU away without oversleeping.
            liboos::yield_now();
        }
    }

    // Cleanup and exit
    unsafe {
        let _ = DESK.take();
    }
    screen::kbd_raw(false);
    screen::release();
    0
}
