// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! desktop: the desk of ospab.os and its windows, one ring-3 program.
//!
//! This file is the link to the system: screen, keyboard, mouse, files, commands, frame loop.
//! What can be opened is decided in `shell.rs`, how the desk behaves in `oos_ui::desktop`.
#![no_std]
#![no_main]
#![allow(static_mut_refs)]

extern crate alloc;

mod editor;
mod files;
mod input;
mod job;
mod preferences;
mod settings;
mod shell;
mod term;
mod user;
mod vt;

use alloc::boxed::Box;
use alloc::collections::VecDeque;
use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use liboos::account;
use liboos::process::{self, SpawnOptions};
use liboos::rights;
use liboos::screen::{self, Framebuffer};
use oos_ui::app::{AppHost, Application, DirItem, Platform};
use oos_ui::desktop::{ShellAction, ShellStatus};
use oos_ui::event::{Event, MouseButton};
use oos_ui::geom::Rect;
use oos_ui::proto::WinId;
use oos_ui::session::Session;
use oos_ui::text::TextEngine;
use oos_ui::style::{self, Style};
use oos_ui::theme::{Theme, DAY};

use shell::{Act, App, Shell, Target, APPS};
use preferences::{Snapshot, Status as PreferenceStatus, Store as PreferenceStore};

liboos::entry!(main);

/// The style of users who have not chosen one, and of the login form.
const CONF: &str = "/etc/desktop.conf";
fn own_conf() -> Option<String> { user::me().map(|me| format!("{}/.config/desktop.conf", me.home())) }

/// Exit status for "Console" at the login form (desktop_sessions in src/terminal.rs).
const TO_CONSOLE: i32 = 3;
const LOGIN_BUTTONS: [&str; 3] = ["Console", "Restart", "Power off"];
const LOCK_BUTTONS: [&str; 2] = ["Restart", "Power off"];
const SYSTEM_BUTTONS: [&str; 1] = ["Cancel"];

// ─── Requests from the windows ───────────────────────────────────────────────────────────────

enum Request {
    Open(Target),
    Style(String),
    /// The time or the time zone was changed: read the clock again.
    Clock,
}

static mut REQUESTS: Vec<Request> = Vec::new();
static mut JOBS: Option<job::Jobs> = None;

fn request(r: Request) { unsafe { REQUESTS.push(r); } }
fn jobs() -> &'static mut job::Jobs { unsafe { JOBS.get_or_insert_with(job::Jobs::default) } }

struct System;

impl PreferenceStore for System {
    fn snapshot(&mut self, path: &str) -> Snapshot {
        let Some(info) = liboos::fs::stat(path) else { return Snapshot::Missing };
        if info.is_dir || info.size > preferences::MAX_BYTES as u64 { return Snapshot::Unavailable; }
        let fd = liboos::open(path, liboos::O_READ);
        if fd < 0 { return Snapshot::Unavailable; }
        let fd = fd as u64;
        // Bound the read even if another editor replaces or grows the file after stat.
        let mut bytes = alloc::vec![0; preferences::MAX_BYTES + 1];
        let mut size = 0;
        let snapshot = loop {
            if size == bytes.len() { break Snapshot::Unavailable; }
            match liboos::read(fd, &mut bytes[size..]) {
                n if n < 0 => break Snapshot::Unavailable,
                0 => { bytes.truncate(size); break Snapshot::Contents(bytes); }
                n => size += n as usize,
            }
        };
        liboos::close(fd);
        snapshot
    }

    fn write(&mut self, path: &str, data: &[u8]) -> bool { liboos::fs::write_file(path, data) }
    fn replace(&mut self, from: &str, to: &str) -> bool { liboos::fs::rename(from, to) }
    fn remove_staging(&mut self, path: &str) { let _ = liboos::fs::remove(path); }
}

impl Platform for System {
    fn list_dir(&mut self, path: &str) -> Option<Vec<DirItem>> {
        Some(liboos::fs::read_dir(path)?.into_iter().map(|e| DirItem { name: e.name, is_dir: e.is_dir, size: e.size }).collect())
    }
    fn read_file(&mut self, path: &str) -> Option<Vec<u8>> {
        if path.starts_with("/proc/") {
            liboos::fs::read_proc(path).ok()
        } else {
            liboos::fs::read_file(path)
        }
    }
    fn write_file(&mut self, path: &str, data: &[u8]) -> bool { liboos::fs::write_file(path, data) }
    fn rename(&mut self, from: &str, to: &str) -> bool { liboos::fs::rename(from, to) }
    fn remove(&mut self, path: &str) -> bool { liboos::fs::remove(path) }
    fn mkdir(&mut self, path: &str) -> bool { liboos::fs::mkdir(path) }
    fn home(&mut self) -> String { user::home() }

    fn launch(&mut self, app: &str, arg: Option<&str>) -> bool {
        if app == settings::DESK {
            if arg == Some("clock") {
                request(Request::Clock);
            } else {
                let Some(line) = arg.and_then(|a| a.strip_prefix("style ")) else { return false };
                let mut valid = style::DEFAULT;
                if !valid.set(line) { return false; }
                request(Request::Style(line.into()));
            }
        } else if app.starts_with('/') {
            request(Request::Open(shell::program(app)));
        } else if let Some(a) = APPS.iter().find(|a| a.id == app) {
            request(Request::Open(Target::App(a.app, arg.map(String::from))));
        } else {
            return false;
        }
        true
    }

    fn run(&mut self, argv: &[&str]) -> Option<u32> { jobs().run(argv) }
    fn run_surf_fixture_module(&mut self, source: &[u8], vite: bool) -> Option<u32> { jobs().run_surf_fixture_module(source, vite) }
    fn poll_bytes(&mut self, job: u32) -> Option<(i32, Vec<u8>)> { jobs().poll(job) }
    fn forget(&mut self, job: u32) { jobs().drop_job(job) }
    fn uptime_ms(&mut self) -> u64 { screen::clock_ns() / 1_000_000 }
}

// ─── Framebuffer ─────────────────────────────────────────────────────────────────────────────

struct Fb {
    fb: Framebuffer,
}

impl Fb {
    fn present(&self, back: &oos_ui::Surface, rects: &[Rect]) {
        let px = unsafe { self.fb.pixels() };
        let stride = self.fb.stride();
        let clip = Rect::new(0, 0, (self.fb.width as i32).min(back.width), (self.fb.height as i32).min(back.height));
        let (rs, gs, bs) = (self.fb.red_shift as u32, self.fb.green_shift as u32, self.fb.blue_shift as u32);
        let direct = (rs, gs, bs) == (16, 8, 0);
        let shown: Vec<Rect> = rects.iter().map(|r| r.intersect(&clip)).filter(|r| !r.is_empty()).collect();
        for r in &shown {
            let w = r.w as usize;
            for y in r.y..r.bottom() {
                let from = (y * back.width + r.x) as usize;
                let to = y as usize * stride + r.x as usize;
                let (src, dst) = (&back.data[from..from + w], &mut px[to..to + w]);
                if direct {
                    dst.copy_from_slice(src);
                } else {
                    for (d, &p) in dst.iter_mut().zip(src) {
                        *d = ((p >> 16) & 0xFF) << rs | ((p >> 8) & 0xFF) << gs | (p & 0xFF) << bs;
                    }
                }
            }
        }
        // Tell the display which parts changed. A handful of rectangles go one by one; many small
        // ones are sent as their bounding box, which costs one update instead of dozens.
        let flush = |r: &Rect| { screen::flush_rect(r.x as u32, r.y as u32, r.w as u32, r.h as u32); };
        if shown.len() > 8 {
            flush(&shown.iter().skip(1).fold(shown[0], |a, r| a.union(r)));
        } else {
            shown.iter().for_each(flush);
        }
    }
}

// ─── The session ─────────────────────────────────────────────────────────────────────────────

struct Desk {
    session: Session,
    text: TextEngine,
    theme: Theme,
    fb: Fb,
    shell: Shell,
    /// What this session loaded or last saved, for detecting an outside edit.
    appearance: Snapshot,
    /// The exit status, once the session is over.
    end: Option<i32>,
    /// The display driver reports the gap between two pictures.
    vsync: bool,

    /// Local time of day in seconds at monotonic time `.1` (seconds).
    clock: Option<(u64, u64)>,
    date_job: Option<u32>,
    next_date: u64,
    /// A program waits for this answer.
    question: Option<rights::Question>,
    question_shown: bool,
}

fn now_s() -> u64 { screen::clock_ns() / 1_000_000_000 }

impl Desk {
    fn input(&mut self, ev: &Event) { self.session.input(ev, &mut self.text, &self.theme); }

    /// Draw a frame if something changed.
    fn frame(&mut self) -> bool {
        let rects = self.session.frame(screen::clock_ns() / 1_000_000, &mut self.text, &self.theme);
        if rects.is_empty() { return false; }
        // Copy while the display is between two pictures, ahead of its beam: no torn frames.
        // Without support for that in the display driver the timer alone sets the pace.
        self.vsync = self.vsync && screen::wait_vblank() == 0;
        self.fb.present(&self.session.desktop.back, &rects);
        true
    }

    fn window_of(&self, app: App) -> Option<WinId> {
        let id = APPS.iter().find(|a| a.app == app)?.id;
        self.session.apps.iter().filter(|a| a.app_id() == id).flat_map(|a| a.window_ids()).find(|w| self.session.desktop.window(*w).is_some())
    }

    fn open(&mut self, t: Target) {
        match t {
            Target::App(app, arg) => {
                // One window is enough for these.
                if matches!(app, App::Settings | App::Store | App::Sysmon) {
                    if let Some(w) = self.window_of(app) {
                        if let (App::Settings, Some(page)) = (app, &arg) { settings::show_page(page); }
                        let d = &mut self.session.desktop;
                        d.drop_place();
                        d.activate(w, &mut self.session.bus);
                        return d.go_to(w);
                    }
                }
                let a: Box<dyn Application> = match app {
                    App::Terminal => Box::new(term::Terminal::new()),
                    App::Files => Box::new(files::Files::new(&user::home())),
                    App::Editor => Box::new(editor::Editor::new()),
                    App::Surf => Box::new(surf::Surf::new()),
                    App::Store => Box::new(tomato_gui_lib::TomatoGuiApp::default()),
                    App::Sysmon => Box::new(sysmon_lib::SysmonApp::default()),
                    App::Settings => Box::new(settings::Settings::new()),
                };
                self.session.add_app(Box::new(AppHost::new(a, arg.as_deref())), VecDeque::new());
            }
            Target::Terminal(line) => self.open(Target::App(App::Terminal, Some(line))),
            Target::FullScreen(path) => {
                self.session.desktop.drop_place();
                self.full_screen(&path);
            }
            Target::Do(act) => {
                let windows = !self.session.desktop.windows.is_empty();
                self.session.desktop.drop_place();
                match act {
                    Act::Overview => self.session.desktop.toggle_overview(),
                    Act::SwitchTheme => self.change_style(if self.shell.night { "theme=day" } else { "theme=night" }),
                    Act::Lock => self.lock(),
                    Act::LogOut if !windows => self.end = Some(0),
                    Act::LogOut | Act::Restart | Act::PowerOff => {
                        let what = match act { Act::Restart => "Restart", Act::PowerOff => "Power off", _ => "Log out" };
                        let question = format!("{}? {}", what, if windows { "Unsaved text in open windows is lost." } else { "No windows are open." });
                        let answers = self.shell.confirm(act);
                        self.session.desktop.ask(&question, answers);
                    }
                    Act::Cancel => {}
                    Act::Right(a) => if let Some(q) = self.question.take() { rights::answer(q.id, a) },
                    Act::Sure("") => self.end = Some(0),
                    Act::Sure(cmd) => if jobs().run(&[cmd]).is_none() {
                        self.session.desktop.say(&format!("The command {} could not be started", cmd));
                    },
                }
            }
        }
    }

    /// Give the screen and the keyboard to a program and wait until it ends.
    fn full_screen(&mut self, path: &str) {
        screen::kbd_raw(false);
        screen::release();
        let env = user::env();
        let run = process::spawn_with(&SpawnOptions {
            path, args: &[path], env: &env.iter().map(String::as_str).collect::<Vec<_>>(),
            fd_map: &[(0, 0), (1, 1), (2, 2)], inherit: false, caps: 0,
        }).and_then(process::wait_pid);
        while let Err(_) = screen::acquire().map(|fb| self.fb.fb = fb) { screen::sleep_ms(50); }
        screen::kbd_raw(true);
        while screen::key_event().is_some() {}
        input::reset();
        self.session.desktop.invalidate_all();
        match run {
            Ok(s) if s.success() => {}
            Ok(s) => self.session.desktop.say(&format!("{} ended with an error ({})", path, s.code().unwrap_or(-s.signal().unwrap_or(0)))),
            Err(e) => self.session.desktop.say(&format!("{} could not be started (error {})", path, e)),
        }
    }

    fn set_style(&mut self, s: Style) {
        let to = s.theme();
        self.session.retheme(&self.theme, &to);
        self.theme = to;
        self.session.desktop.set_style(s);
        self.shell.night = s.night;
        style::set_current(s);
    }

    fn change_style(&mut self, line: &str) {
        // Resolve each queued setting against the style already applied by earlier actions.
        let mut style = style::current();
        if !style.set(line) { return; }
        self.set_style(style);
        let status = if let Some(path) = own_conf() {
            let id = format!("{}-{}", liboos::getpid(), screen::clock_ns());
            preferences::save(&mut System, &mut self.appearance, &path, &id, style.to_text().as_bytes())
        } else {
            PreferenceStatus::Failed
        };
        preferences::set_status(status);
        if matches!(status, PreferenceStatus::Failed | PreferenceStatus::ChangedOutsideDesktop) {
            self.session.desktop.say(status.text());
        }
    }

    /// The style of the user, or the common one.
    fn load_style(&mut self) {
        let mut store = System;
        self.appearance = own_conf().map_or(Snapshot::Unavailable, |p| store.snapshot(&p));
        let common = if self.appearance.bytes().is_none() { store.snapshot(CONF) } else { Snapshot::Unavailable };
        let bytes = self.appearance.bytes().or_else(|| common.bytes()).unwrap_or_default();
        self.set_style(Style::parse(&String::from_utf8_lossy(bytes)));
        preferences::set_status(PreferenceStatus::Ready);
    }

    /// Nobody is logged in: ask who it is.
    fn login_form(&mut self) {
        let users = account::users().into_iter().map(|u| u.0).collect();
        self.session.desktop.open_gate("Log in", users, &LOGIN_BUTTONS, &mut self.session.bus);
    }

    fn lock(&mut self) {
        let Some(me) = user::me() else { return };
        // The password may have been set or removed since the start.
        if !account::me().is_some_and(|m| m.has_password) {
            return self.session.desktop.say("There is no password to unlock with. Set one with passwd.");
        }
        account::lock();
        self.session.desktop.open_gate("Locked", alloc::vec![me.name.clone()], &LOCK_BUTTONS, &mut self.session.bus);
    }

    /// A command waits for an administrator: the form asks for one of them.
    fn system_question(&self) -> Option<&rights::Question> {
        self.question.as_ref().filter(|q| matches!(q.system, Some(rights::Approval::Password(_))))
    }

    /// The system dialog: who of the administrators approves the change, with their password.
    fn open_system_form(&mut self, user: &str) {
        let mut admins: Vec<String> = account::users().into_iter().filter(|u| u.1).map(|u| u.0).collect();
        if let Some(i) = admins.iter().position(|a| a == user) {
            let me = admins.remove(i);
            admins.insert(0, me);
        }
        self.session.desktop.open_gate("Change of the system", admins, &SYSTEM_BUTTONS, &mut self.session.bus);
        if let Some(q) = &self.question {
            let note = format!("{} wants to {}", q.program, q.what);
            self.session.desktop.gate_note(&note);
        }
    }

    /// A password was entered at the form.
    fn enter(&mut self) {
        let (name, password) = self.session.desktop.gate_answer();
        self.session.desktop.gate_note("One moment");
        self.frame(); // the check takes a while
        if let Some(q) = self.system_question() {
            let (id, note) = (q.id, format!("Wrong name or password. {} wants to {}", q.program, q.what));
            match rights::approve(id, &name, &password) {
                Ok(()) => {
                    self.session.desktop.close_gate();
                    self.question = None;
                }
                Err(()) => self.session.desktop.gate_note(&note),
            }
            return;
        }
        let locked = user::me().is_some();
        match if locked { account::unlock(&password) } else { account::login(&name, &password) } {
            Ok(()) => {
                self.session.desktop.close_gate();
                if !locked {
                    user::load();
                    self.load_style();
                }
                // What was typed meanwhile is not meant for a window.
                while screen::key_event().is_some() {}
                input::reset();
            }
            Err(e) => self.session.desktop.gate_note(&e),
        }
    }

    /// A button of the form.
    fn form_button(&mut self, n: usize) {
        if let Some(id) = self.system_question().map(|q| q.id) {
            // Cancel.
            rights::answer(id, rights::Answer::No);
            self.session.desktop.close_gate();
            self.question = None;
            return;
        }
        let list: &[&str] = if user::me().is_some() { &LOCK_BUTTONS } else { &LOGIN_BUTTONS };
        match list.get(n) {
            Some(&"Console") => self.end = Some(TO_CONSOLE),
            Some(&"Restart") => { jobs().run(&["reboot"]); }
            Some(&"Power off") => { jobs().run(&["poweroff"]); }
            _ => {}
        }
    }

    /// Programs that want something their start did not give them (docs/en/rights.md). One
    /// question at a time, and not over a prompt the user is typing in.
    fn rights(&mut self) {
        if let Some(id) = self.system_question().map(|q| q.id) {
            // The command was ended meanwhile.
            if !rights::is_open(id) {
                self.session.desktop.close_gate();
                self.question = None;
            }
            return;
        }
        if self.session.desktop.gate_open() { return; }
        let desk = &mut self.session.desktop;
        if let Some(q) = &self.question {
            if !rights::is_open(q.id) {
                if self.question_shown { desk.close_prompt(); }
                self.question = None;
            } else if !self.question_shown && !desk.prompt_open() {
                desk.ask(&format!("{} wants to {}", q.program, q.what), self.shell.rights());
                self.question_shown = true;
            } else if self.question_shown && !desk.prompt_open() {
                rights::answer(q.id, rights::Answer::No); // closed without a choice
                self.question = None;
            }
            return;
        }
        self.question = rights::take(rights::Taker::Desktop);
        self.question_shown = false;
        if let Some(rights::Approval::Password(user)) = self.question.as_ref().and_then(|q| q.system.clone()) {
            self.open_system_form(&user);
            self.question_shown = true;
        }
    }

    /// The clock of the corner block, read with a background command.
    fn status(&mut self) {
        let now = now_s();
        if let Some((_, out)) = self.date_job.and_then(|j| jobs().poll(j)) {
            self.date_job = None;
            let out = String::from_utf8_lossy(&out);
            // "2026-12-09 14:28:03 ...  (NTP)"
            let hms = out.split_whitespace().nth(1).unwrap_or("");
            let mut p = hms.split(|c: char| !c.is_ascii_digit()).map(|v| v.parse::<u64>().ok());
            self.clock = match (p.next().flatten(), p.next().flatten(), p.next().flatten()) {
                (Some(h), Some(m), Some(s)) if !out.contains("clock not set") => Some((h * 3600 + m * 60 + s, now)),
                _ => None,
            };
        }
        // Not while a package is being installed: the system runs one command at a time.
        if !jobs().busy() && now >= self.next_date {
            self.next_date = now + 60;
            self.date_job = jobs().run(&["date"]);
        }
        let clock = match self.clock {
            Some((s, at)) => { let t = (s + now - at) % 86400; format!("{:02}:{:02}", t / 3600, t / 60 % 60) }
            None => "--:--".into(),
        };
        self.session.desktop.set_status(ShellStatus { clock });
    }

    fn shell_action(&mut self, a: ShellAction) {
        match a {
            ShellAction::Query => {
                let text = String::from(self.session.desktop.prompt_text());
                let list = self.shell.query(&text, &mut System);
                self.session.desktop.set_entries(list);
            }
            ShellAction::Open(id) => if let Some(t) = self.shell.target(id) { self.open(t) },
            ShellAction::Clock => self.open(Target::App(App::Settings, Some("time".into()))),
            ShellAction::Login => self.enter(),
            ShellAction::Button(n) => self.form_button(n),
            ShellAction::Key('l') => self.lock(),
            ShellAction::Key(c) => if let Some(a) = APPS.iter().find(|a| a.key == c) { self.open(Target::App(a.app, None)) },
        }
    }

    /// Read the mouse. Returns true if there was something.
    fn mouse(&mut self, buttons: &mut u8) -> bool {
        let mut any = false;
        while let Some(m) = screen::mouse_poll() {
            any = true;
            let (w, h) = (self.fb.fb.width as i32, self.fb.fb.height as i32);
            let at = self.session.desktop.cursor;
            let (x, y) = if m.is_absolute != 0 {
                ((m.abs_x as i64 * w as i64 / 65536) as i32, (m.abs_y as i64 * h as i64 / 65536) as i32)
            } else {
                (at.x + m.dx, at.y - m.dy)
            };
            let (x, y) = (x.clamp(0, w - 1), y.clamp(0, h - 1));
            if (x, y) != (at.x, at.y) { self.input(&Event::PointerMove { x, y }); }
            if m.scroll != 0 { self.input(&Event::Wheel { x, y, dy: -(m.scroll as i32) }); }
            for (bit, button) in [(1u8, MouseButton::Left), (2, MouseButton::Right), (4, MouseButton::Middle)] {
                if m.buttons & bit != *buttons & bit {
                    self.input(&if m.buttons & bit != 0 { Event::PointerDown { x, y, button } } else { Event::PointerUp { x, y, button } });
                }
            }
            *buttons = m.buttons;
        }
        any
    }
}

fn main(_args: liboos::Args) -> i32 {
    let fb = match screen::acquire() {
        Ok(f) => f,
        Err(e) => {
            liboos::println!("desktop: the screen is in use (error {})", e);
            return 1;
        }
    };
    if screen::kbd_raw(true) < 0 {
        screen::release();
        liboos::println!("desktop: the keyboard is in use");
        return 1;
    }
    // Ctrl+C belongs to the windows; it does not end the desktop.
    if screen::superprogram(true) < 0 {
        screen::kbd_raw(false);
        screen::release();
        liboos::println!("desktop: another superprogram is running");
        return 1;
    }
    oos_ui::app::set_platform(Box::new(System));
    input::reset();

    let mut d = Box::new(Desk {
        session: Session::new(fb.width as i32, fb.height as i32),
        text: oos_ui::fonts::default_text_engine(),
        theme: DAY,
        fb: Fb { fb },
        shell: Shell::new(),
        appearance: Snapshot::Unavailable,
        end: None,
        vsync: true,
        clock: None,
        date_job: None,
        next_date: 0,
        question: None,
        question_shown: false,
    });
    let known = user::load();
    d.load_style();
    if !known { d.login_form(); }

    const FRAME_NS: u64 = 1_000_000_000 / 60;
    let mut next_frame = screen::clock_ns();
    let mut animating = true;
    let mut buttons = 0u8;
    while d.end.is_none() {
        let mut busy = false;
        while let Some(ev) = input::poll_key() {
            d.input(&ev);
            busy = true;
        }
        busy |= d.mouse(&mut buttons);
        // An action can cause others (choosing an entry opens a question).
        while !d.session.desktop.actions.is_empty() {
            for a in core::mem::take(&mut d.session.desktop.actions) { d.shell_action(a); }
            busy = true;
        }
        // What windows ask for behind the form waits until it is closed.
        let wait = d.session.desktop.gate_open();
        for r in if wait { Vec::new() } else { unsafe { core::mem::take(&mut REQUESTS) } } {
            busy = true;
            match r {
                Request::Open(t) => d.open(t),
                Request::Style(line) => d.change_style(&line),
                Request::Clock => d.next_date = 0,
            }
        }

        // One frame per 1/60 s at most: input in between is only collected, so a burst of mouse
        // events costs one repaint, and animations advance at an even pace.
        let now = screen::clock_ns();
        if now >= next_frame {
            jobs().pump();
            d.rights();
            d.status();
            animating = d.frame();
            next_frame = if animating && d.vsync {
                screen::clock_ns() + FRAME_NS / 3 // the display sets the pace, only collect input
            } else if now - next_frame > FRAME_NS { now + FRAME_NS } else { next_frame + FRAME_NS };
        }
        if (!busy && !animating) || next_frame.saturating_sub(screen::clock_ns()) > 11_000_000 {
            screen::sleep_ms(10); // one scheduler tick
        } else {
            // Less than a tick to the next frame: give the CPU away without oversleeping.
            liboos::yield_now();
        }
    }

    let end = d.end.unwrap_or(0);
    drop(d);
    screen::kbd_raw(false);
    screen::release();
    end
}
