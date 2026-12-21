// SPDX-License-Identifier: AGPL-3.0-only
// Copyright (c) 2026 ospab
//! Settings. Every value on a page is read from the system and every control changes it: the
//! pages run the same commands a user would (`ip`, `vol`, `date`, `ntpdate`, `uname`) in
//! the background and show what they print. A thing that cannot be changed has no control.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use oos_ui::app::prelude::*;
use oos_ui::backdrop::Background;
use oos_ui::style::{self, Style};
use oos_ui::theme::ACCENTS;
use crate::preferences::{self, Status as PreferenceStatus};

/// The desktop itself as a launch target: `style <key>=<value>` (see `oos_ui::style`), `clock`.
pub const DESK: &str = "org.ospab.desktop";

pub struct Page {
    pub id: &'static str,
    pub name: &'static str,
    pub icon: Icon,
    /// More words the prompt finds it by.
    pub words: &'static str,
}

pub const PAGES: &[Page] = &[
    Page { id: "look", name: "Look", icon: Icon::Palette, words: "theme style colour accent background wallpaper picture grid coordinates dark light night day" },
    Page { id: "network", name: "Network", icon: Icon::Network, words: "ip address internet proxy" },
    Page { id: "sound", name: "Sound", icon: Icon::Sound, words: "volume audio" },
    Page { id: "time", name: "Time", icon: Icon::Clock, words: "clock date zone ntp" },
    Page { id: "keys", name: "Keys", icon: Icon::Keyboard, words: "shortcuts keyboard help" },
    Page { id: "about", name: "About", icon: Icon::Info, words: "version system kernel" },
];
const LOOK: usize = 0;
const NETWORK: usize = 1;
const SOUND: usize = 2;
const TIME: usize = 3;
const ABOUT: usize = 5;

/// The kernel's HTTP client and the programs on it use the proxy of this file.
const PROXY_CONF: &str = "/etc/proxy.conf";

/// Names that /etc/timezone accepts (`ZONES` in src/time.rs), west to east.
const ZONES: &[(&str, &str)] = &[
    ("Pacific/Honolulu", "−10"), ("America/Anchorage", "−9"), ("America/Los_Angeles", "−8"), ("America/Denver", "−7"),
    ("America/Chicago", "−6"), ("America/Mexico_City", "−6"), ("America/New_York", "−5"), ("America/Toronto", "−5"),
 ("America/Sao_Paulo", "−3"), ("America/Buenos_Aires", "−3"), ("UTC", "0"),
    ("Europe/London", "0"), ("Europe/Dublin", "0"), ("Europe/Lisbon", "0"), ("Europe/Berlin", "+1"), ("Europe/Paris", "+1"),
    ("Europe/Madrid", "+1"), ("Europe/Rome", "+1"), ("Europe/Warsaw", "+1"), ("Europe/Prague", "+1"), ("Europe/Stockholm", "+1"),
    ("Africa/Lagos", "+1"), ("Europe/Athens", "+2"), ("Europe/Helsinki", "+2"), ("Europe/Kyiv", "+2"), ("Europe/Kaliningrad", "+2"),
    ("Africa/Cairo", "+2"), ("Africa/Johannesburg", "+2"), ("Europe/Istanbul", "+3"), ("Europe/Moscow", "+3"), ("Europe/Minsk", "+3"),
    ("Europe/Samara", "+4"), ("Asia/Dubai", "+4"), ("Asia/Yekaterinburg", "+5"), ("Asia/Tashkent", "+5"), ("Asia/Karachi", "+5"),
    ("Asia/Kolkata", "+5:30"), ("Asia/Omsk", "+6"), ("Asia/Dhaka", "+6"), ("Asia/Novosibirsk", "+7"), ("Asia/Krasnoyarsk", "+7"),
    ("Asia/Bangkok", "+7"), ("Asia/Irkutsk", "+8"), ("Asia/Shanghai", "+8"), ("Asia/Singapore", "+8"), ("Asia/Yakutsk", "+9"),
    ("Asia/Tokyo", "+9"), ("Asia/Seoul", "+9"), ("Asia/Vladivostok", "+10"), ("Australia/Sydney", "+10"), ("Asia/Magadan", "+11"),
    ("Pacific/Auckland", "+12"), ("Asia/Kamchatka", "+12"),
];
const ZONE_FILE: &str = "/etc/timezone";

static mut GO_TO: Option<String> = None;

/// Show a page in the window that is already open.
pub fn show_page(id: &str) { unsafe { GO_TO = Some(id.into()); } }

#[derive(Clone, Copy, PartialEq)]
enum Ask {
    Address,
    Route,
    Volume,
    Date,
    Sync,
    Uname,
    Memory,
}

#[derive(Default)]
pub struct Settings {
    win: WinId,
    side: NodeId,
    pages: Vec<NodeId>,
    page: usize,
    jobs: Vec<(u32, Ask)>,
    last: u64,

    theme: NodeId,
    accents: Vec<NodeId>,
    background: NodeId,
    place: NodeId,
    /// The style the controls show.
    style: Option<Style>,
    appearance_note: NodeId,
    appearance_shown: Option<PreferenceStatus>,

    link: NodeId,
    address: NodeId,
    gateway: NodeId,
    adapter: NodeId,
    mac: NodeId,
    proxy: NodeId,
    proxy_off: NodeId,

    volume: NodeId,
    volume_note: NodeId,
    /// Volume the slider was moved to and not yet sent.
    volume_to: Option<u16>,

    now: NodeId,
    source: NodeId,
    sync: NodeId,
    sync_note: NodeId,
    zones: NodeId,
    zone: NodeId,

    system: NodeId,
    build: NodeId,
    cpu: NodeId,
    memory: NodeId,
}

fn value(ui: &mut Ui, parent: NodeId, key: &str) -> NodeId {
    let row = ui.row(parent);
    ui.size(row, Length::Fill(1), Length::Px(26));
    ui.align(row, Align::Start, Align::Center);
    let k = ui.label(row, key, TextRole::Secondary);
    ui.width(k, Length::Px(130));
    let v = ui.label(row, "…", TextRole::Body);
    ui.width(v, Length::Fill(1));
    v
}

/// Ask the desktop for another style. The note reports the file-save result.
fn change(cx: &mut Ctx, key: &str, value: &str) { cx.platform().launch(DESK, Some(&format!("style {}={}", key, value))); }

/// The word after `key` in a command's output.
fn after<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let i = text.find(key)? + key.len();
    text[i..].split_whitespace().next()
}

impl Settings {
    pub fn new() -> Settings { Settings::default() }

    fn ask(&mut self, cx: &mut Ctx, what: Ask, argv: &[&str]) {
        if self.jobs.iter().any(|j| j.1 == what) { return; }
        match cx.platform().run(argv) {
            Some(id) => self.jobs.push((id, what)),
            None => self.answer(cx, what, -1, &format!("{} is not available", argv[0])),
        }
    }

    /// The system proxy, whoever set it.
    fn show_proxy(&mut self, cx: &mut Ctx) {
        let conf = cx.platform().read_file(PROXY_CONF).unwrap_or_default();
        let conf = String::from_utf8_lossy(&conf);
        let proxy = after(&conf, "http_proxy=");
        let Some(ui) = cx.ui(self.win) else { return };
        ui.set_text(self.proxy, proxy.unwrap_or("None, programs connect directly"));
        ui.set_visible(self.proxy_off, proxy.is_some());
    }

    /// Read the values of the page that is shown.
    fn refresh(&mut self, cx: &mut Ctx) {
        self.last = cx.now();
        match self.page {
            NETWORK => {
                self.ask(cx, Ask::Address, &["ip", "a"]);
                self.ask(cx, Ask::Route, &["ip", "r"]);
                self.show_proxy(cx);
            }
            SOUND => self.ask(cx, Ask::Volume, &["vol"]),
            TIME => self.ask(cx, Ask::Date, &["date"]),
            ABOUT => {
                self.ask(cx, Ask::Uname, &["uname", "-a"]);
                self.answer(cx, Ask::Memory, 0, "");
            }
            _ => {}
        }
    }

    fn answer(&mut self, cx: &mut Ctx, what: Ask, status: i32, text: &str) {
        let text = text.trim();
        let cpu = if what == Ask::Uname { cx.platform().read_file("/proc/cpuinfo") } else { None };
        let mem = if what == Ask::Memory { cx.platform().read_file("/proc/meminfo") } else { None };
        let Some(ui) = cx.ui(self.win) else { return };
        match what {
            Ask::Address => {
                // The part after "eth0" is the network card, the one before it the loopback.
                let eth = if status == 0 { text.find("eth0").map(|i| &text[i..]) } else { None };
                let Some(eth) = eth else {
                    ui.set_text(self.link, if status != 0 || !text.contains("lo:") { "Network status unavailable" } else { "No network card" });
                    for n in [self.address, self.adapter, self.mac] { ui.set_text(n, "—"); }
                    return;
                };
                let up = eth.contains("state UP");
                let ip = after(eth, "inet ").unwrap_or("—");
                let known = up && !ip.starts_with("0.") && ip != "—";
                ui.set_text(self.link, if !up { "No link: the cable or the phone is not connected" }
                    else if ip.starts_with("169.254.") { "Connected, but the router gave no address" }
                    else if known { "Connected" } else { "Waiting for an address" });
                ui.set_text(self.address, if known { ip } else { "—" });
                ui.set_text(self.mac, after(eth, "link/ether ").unwrap_or("—"));
                let model = eth.lines().find_map(|l| l.trim().strip_prefix("driver: ")).unwrap_or("—");
                ui.set_text(self.adapter, model);
            }
            Ask::Route => ui.set_text(self.gateway, if status == 0 { after(text, "default via ").unwrap_or("—") } else { "Unavailable" }),
            Ask::Volume => {
                let v = if status == 0 { after(text, "Volume: ").and_then(|s| s.trim_end_matches('%').parse::<u16>().ok()).filter(|&v| v <= 100) } else { None };
                ui.set_enabled(self.volume, v.is_some());
                match v {
                    Some(v) => {
                        if self.volume_to.is_none() { ui.set_slider(self.volume, v * 10); }
                        ui.set_text(self.volume_note, &format!("{}%", v));
                    }
                    None => ui.set_text(self.volume_note, "Volume unavailable"),
                }
            }
            Ask::Date => {
                if status != 0 || text.is_empty() {
                    ui.set_text(self.now, "Time unavailable");
                    ui.set_text(self.source, "—");
                    return;
                }
                let (time, source) = match text.find("  (") { Some(i) => (&text[..i], text[i..].trim().trim_matches(|c| c == '(' || c == ')')), None => (text, "") };
                ui.set_text(self.now, time.get(..19).unwrap_or(time));
                ui.set_text(self.source, match source.split(|c| c == ';' || c == ' ').next().unwrap_or("") {
                    "NTP" => "Time server on the internet",
                    "CMOS" => "Clock of the computer",
                    _ => "The clock is not set",
                });
            }
            Ask::Sync => {
                ui.set_enabled(self.sync, true);
                ui.set_text(self.sync_note, text.lines().last().unwrap_or("No answer"));
                self.ask(cx, Ask::Date, &["date"]);
                cx.platform().launch(DESK, Some("clock"));
            }
            Ask::Uname => {
                // "AETERNA <host> <version> <build...> x86_64 ospab.os"
                let w: Vec<&str> = text.split_whitespace().collect();
                if w.len() >= 6 {
                    ui.set_text(self.system, &format!("ospab.os, kernel {} {}", w[0], w[2]));
                    ui.set_text(self.build, w[3..w.len() - 1].join(" ").trim_start_matches("build "));
                } else {
                    ui.set_text(self.system, if text.is_empty() { "—" } else { text });
                    ui.set_text(self.build, "—");
                }
                let info = cpu.map(|d| String::from_utf8_lossy(&d).into_owned()).unwrap_or_default();
                let name = info.lines().find(|l| l.starts_with("model name")).and_then(|l| l.split(':').nth(1)).map(str::trim).unwrap_or("—");
                let n = info.lines().filter(|l| l.starts_with("processor")).count();
                ui.set_text(self.cpu, &if n > 1 { format!("{}, {} threads", name, n) } else { name.into() });
            }
            Ask::Memory => {
                let info = mem.map(|d| String::from_utf8_lossy(&d).into_owned()).unwrap_or_default();
                let kb = |k: &str| info.lines().find(|l| l.starts_with(k)).and_then(|l| l.split_whitespace().nth(1)).and_then(|v| v.parse::<u64>().ok());
                ui.set_text(self.memory, &match (kb("MemTotal:"), kb("MemFree:")) {
                    (Some(t), Some(f)) => format!("{} MB, {} MB free", t / 1024, f / 1024),
                    _ => "—".into(),
                });
            }
        }
    }

    fn show(&mut self, cx: &mut Ctx, page: usize) {
        self.page = page;
        if let Some(ui) = cx.ui(self.win) {
            for (i, &p) in self.pages.iter().enumerate() { ui.set_visible(p, i == page); }
            ui.set_selected(self.side, Some(page));
        }
        self.refresh(cx);
    }

    /// Show the style in use. It also changes outside this window, from the prompt.
    fn show_style(&mut self, cx: &mut Ctx) {
        let s = style::current();
        let saved = preferences::status();
        if self.style == Some(s) && self.appearance_shown == Some(saved) { return; }
        let Some(ui) = cx.ui(self.win) else { return };
        if self.appearance_shown != Some(saved) {
            ui.set_text(self.appearance_note, saved.text());
            self.appearance_shown = Some(saved);
        }
        if self.style == Some(s) { return; }
        self.style = Some(s);
        ui.set_selected(self.theme, Some(s.night as usize));
        for (i, &b) in self.accents.iter().enumerate() { ui.set_button_kind(b, ButtonKind::Swatch(Color::hex(ACCENTS[i].fill), i == s.accent)); }
        ui.set_selected(self.background, Background::ALL.iter().position(|b| *b == s.background));
        ui.set_selected(self.place, Some(!s.place as usize));
    }
}

impl Application for Settings {
    fn info(&self) -> AppInfo { AppInfo::new("org.ospab.settings", "Settings", Icon::Settings) }

    fn start(&mut self, cx: &mut Ctx, arg: Option<&str>) {
        let t = *cx.theme();
        let zone = cx.platform().read_file(ZONE_FILE).map(|d| String::from(String::from_utf8_lossy(&d).trim())).filter(|z| !z.is_empty()).unwrap_or_else(|| "UTC".into());
        let mut ui = Ui::new(Axis::Row, t.color.bg1);
        let root = ui.root();
        let side = ui.container(root, Axis::Column, BoxStyle { bg: Some(t.color.surface), border: None, radius: 0 });
        ui.size(side, Length::Px(160), Length::Fill(1));
        ui.padding(side, Insets::xy(0, 8));
        let items = PAGES.iter().map(|p| ListItem::new(&[p.name]).icon(p.icon, None)).collect();
        self.side = ui.list(side, alloc::vec![Column::new("", Length::Fill(1))], false, items, 28);
        let sep = ui.separator(root);
        ui.size(sep, Length::Px(1), Length::Fill(1));
        let body = ui.column(root);
        ui.size(body, Length::Fill(1), Length::Fill(1));

        let page = |ui: &mut Ui| {
            let p = ui.column(body);
            ui.size(p, Length::Fill(1), Length::Fill(1));
            ui.padding(p, Insets::new(20, 18, 20, 18));
            ui.gap(p, 4);
            p
        };
        let gap = |ui: &mut Ui, p: NodeId, h: i32| { let s = ui.spacer(p); ui.size(s, Length::Px(1), Length::Px(h)); };

        // Look
        let p = page(&mut ui);
        let names: Vec<&str> = Background::ALL.iter().map(|b| b.name()).collect();
        ui.label(p, "Windows", TextRole::Secondary);
        self.theme = ui.tabs(p, &["Day", "Night"], 0);
        ui.width(self.theme, Length::Px(180));
        gap(&mut ui, p, 10);
        ui.label(p, "Colour", TextRole::Secondary);
        let r = ui.row(p);
        ui.gap(r, 4);
        self.accents = ACCENTS.iter().map(|a| {
            let b = ui.button(r, a.name, ButtonKind::Swatch(Color::hex(a.fill), false));
            ui.width(b, Length::Px(70));
            b
        }).collect();
        gap(&mut ui, p, 10);
        ui.label(p, "Background", TextRole::Secondary);
        self.background = ui.tabs(p, &names, 0);
        ui.width(self.background, Length::Px(440));
        gap(&mut ui, p, 10);
        ui.label(p, "Coordinates and scale in the corner", TextRole::Secondary);
        self.place = ui.tabs(p, &["Show", "Hide"], 0);
        ui.width(self.place, Length::Px(180));
        gap(&mut ui, p, 10);
        self.appearance_note = ui.label(p, "", TextRole::Secondary);
        ui.width(self.appearance_note, Length::Fill(1));
        self.pages.push(p);

        // Network
        let p = page(&mut ui);
        self.link = value(&mut ui, p, "State");
        self.address = value(&mut ui, p, "Address");
        self.gateway = value(&mut ui, p, "Router");
        self.adapter = value(&mut ui, p, "Adapter");
        self.mac = value(&mut ui, p, "Adapter address");
        gap(&mut ui, p, 8);
        ui.separator(p);
        gap(&mut ui, p, 8);
        self.proxy = value(&mut ui, p, "Proxy");
        let r = ui.row(p);
        self.proxy_off = ui.button(r, "Connect directly", ButtonKind::Secondary);
        ui.set_visible(self.proxy_off, false);
        self.pages.push(p);

        // Sound
        let p = page(&mut ui);
        let r = ui.row(p);
        ui.size(r, Length::Fill(1), Length::Px(32));
        ui.align(r, Align::Start, Align::Center);
        ui.gap(r, 12);
        ui.label(r, "Volume", TextRole::Secondary);
        self.volume = ui.slider(r, 0);
        ui.width(self.volume, Length::Px(240));
        ui.set_enabled(self.volume, false);
        self.volume_note = ui.label(r, "…", TextRole::Body);
        self.pages.push(p);

        // Time
        let p = page(&mut ui);
        self.now = value(&mut ui, p, "Local time");
        self.source = value(&mut ui, p, "Source");
        let r = ui.row(p);
        ui.size(r, Length::Fill(1), Length::Px(34));
        ui.align(r, Align::Start, Align::Center);
        ui.gap(r, 12);
        self.sync = ui.button(r, "Set the clock now",ButtonKind::Secondary);
        self.sync_note = ui.label(r, "", TextRole::Secondary);
        ui.width(self.sync_note, Length::Fill(1));
        gap(&mut ui, p, 8);
        self.zone = value(&mut ui, p, "Time zone");
        ui.set_text(self.zone, &zone);
        let items = ZONES.iter().map(|z| ListItem::new(&[z.0, z.1])).collect();
        let frame = ui.container(p, Axis::Column, BoxStyle { bg: Some(t.color.field), border: Some(t.color.hairline_strong), radius: 0 });
        ui.size(frame, Length::Fill(1), Length::Fill(1));
        ui.padding(frame, Insets::all(1));
        self.zones = ui.list(frame, alloc::vec![Column::new("", Length::Fill(1)), Column::new("", Length::Px(60)).right()], false, items, 24);
        let at = ZONES.iter().position(|z| z.0 == zone);
        ui.set_selected(self.zones, at);
        self.pages.push(p);

        // Keys
        let p = page(&mut ui);
        ui.padding(p, Insets::all(0));
        let apps = crate::shell::APPS.iter().map(|a| (format!("Æ + {}", a.key.to_ascii_uppercase()), format!("Open {}", a.name)));
        let keys = oos_ui::desktop::KEYS.iter().map(|k| (String::from(k.0), String::from(k.1)));
        let items = keys.chain(apps).map(|(k, d)| ListItem::new(&[&k, &d])).collect();
        ui.list(p, alloc::vec![Column::new("Key", Length::Px(190)), Column::new("What it does", Length::Fill(1))], true, items, 26);
        self.pages.push(p);

        // About
        let p = page(&mut ui);
        self.system = value(&mut ui, p, "System");
        self.build = value(&mut ui, p, "Build");
        self.cpu = value(&mut ui, p, "Processor");
        self.memory = value(&mut ui, p, "Memory");
        self.pages.push(p);

        self.win = cx.open_window(WindowSpec::new("Settings", 660, 440).min_size(650, 360), ui);
        self.show_style(cx);
        let page = arg.and_then(|a| PAGES.iter().position(|p| p.id == a)).unwrap_or(LOOK);
        self.show(cx, page);
    }

    fn event(&mut self, cx: &mut Ctx, win: WinId, ev: &AppEvent) {
        match *ev {
            AppEvent::CloseRequested => cx.close_window(win),
            AppEvent::Action(Action::Selected(n, i)) if n == self.side => self.show(cx, i),
            AppEvent::Action(Action::Selected(n, i)) if n == self.theme => change(cx, "theme", ["day", "night"][i.min(1)]),
            AppEvent::Action(Action::Selected(n, i)) if n == self.background => change(cx, "background", Background::ALL[i].id()),
            AppEvent::Action(Action::Selected(n, i)) if n == self.place => change(cx, "place", ["yes", "no"][i.min(1)]),
            AppEvent::Action(Action::Selected(n, i) | Action::Activated(n, i)) if n == self.zones => {
                let z = ZONES[i].0;
                if cx.platform().write_file(ZONE_FILE, format!("{}\n", z).as_bytes()) {
                    if let Some(ui) = cx.ui(win) { ui.set_text(self.zone, z); }
                    self.ask(cx, Ask::Date, &["date"]);
                    cx.platform().launch(DESK, Some("clock"));
                } else {
                    cx.alert(win, "Not changed", "The time zone could not be written to /etc/timezone.");
                }
            }
            AppEvent::Action(Action::ValueChanged(n, v)) if n == self.volume => {
                self.volume_to = Some((v + 5) / 10);
                if let Some(ui) = cx.ui(win) { ui.set_text(self.volume_note, "Setting volume…"); }
            }
            AppEvent::Action(Action::Clicked(n)) => {
                if let Some(i) = self.accents.iter().position(|&a| a == n) {
                    change(cx, "accent", ACCENTS[i].id);
                } else if n == self.sync {
                    if let Some(ui) = cx.ui(win) {
                        ui.set_enabled(n, false);
                        ui.set_text(self.sync_note, "Asking the time server…");
                    }
                    self.ask(cx, Ask::Sync, &["ntpdate"]);
                } else if n == self.proxy_off {
                    cx.platform().remove(PROXY_CONF);
                    self.show_proxy(cx);
                }
            }
            _ => {}
        }
    }

    fn tick(&mut self, cx: &mut Ctx) {
        if self.win == 0 { return; }
        if let Some(id) = unsafe { (*core::ptr::addr_of_mut!(GO_TO)).take() } {
            if let Some(i) = PAGES.iter().position(|p| p.id == id) { self.show(cx, i); }
        }
        self.show_style(cx);
        for i in (0..self.jobs.len()).rev() {
            let (id, what) = self.jobs[i];
            if let Some((st, text)) = cx.platform().poll(id) {
                self.jobs.remove(i);
                self.answer(cx, what, st, &text);
            }
        }
        // One volume command at a time, always with the latest position of the slider.
        if !self.jobs.iter().any(|j| j.1 == Ask::Volume) {
            if let Some(v) = self.volume_to.take() { self.ask(cx, Ask::Volume, &["vol", &format!("{}", v)]); }
        }
        let every = if self.page == TIME { 1000 } else { 5000 };
        if self.page != LOOK && cx.now() > self.last + every { self.refresh(cx); }
    }
}
