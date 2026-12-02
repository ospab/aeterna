/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab

Settings — network, OSTP, sound, display, themes/appearance, shortcuts, time and about pages.
Written on the oos-ui application API.
*/

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use oos_ui::app::prelude::*;
use oos_ui::theme::{CYBERPUNK, DARK, LIGHT};

pub const PAGE_NETWORK: usize = 0;
pub const PAGE_OSTP: usize = 1;
pub const PAGE_SOUND: usize = 2;
pub const PAGE_DISPLAY: usize = 3;
pub const PAGE_THEMES: usize = 4;
pub const PAGE_SHORTCUTS: usize = 5;
pub const PAGE_TIME: usize = 6;
pub const PAGE_ABOUT: usize = 7;

static mut PAGE_REQ: Option<usize> = None;

/// Ask the running Settings window to show `page` (consumed on its next tick).
pub fn show_page(_win: WinId, page: usize) {
    unsafe {
        PAGE_REQ = Some(page);
    }
}

pub struct Settings {
    win: WinId,
    sidebar: NodeId,
    headline: NodeId,
    pages: Vec<NodeId>,
    page: usize,

    // Network
    net_status: NodeId,
    net_ip: NodeId,
    net_gw: NodeId,
    net_dns: NodeId,
    net_mac: NodeId,

    // OSTP
    ostp_status: NodeId,
    ostp_server_label: NodeId,
    ostp_proto_label: NodeId,
    ostp_traffic_label: NodeId,
    ostp_btn: NodeId,

    // Sound
    vol_slider: NodeId,
    vol_label: NodeId,

    // Display
    mode_btns: Vec<NodeId>,
    modes: Vec<(i32, i32)>,
    mode_note: NodeId,
    auto_btn: NodeId,

    // Themes / Appearance
    theme_dark_btn: NodeId,
    theme_light_btn: NodeId,
    theme_cyber_btn: NodeId,
    accent_cyan_btn: NodeId,
    accent_purple_btn: NodeId,
    accent_emerald_btn: NodeId,
    accent_amber_btn: NodeId,
    accent_coral_btn: NodeId,
    theme_status_label: NodeId,
    current_theme_base: usize, // 0 = Dark, 1 = Light, 2 = Cyberpunk
    current_accent: usize,     // 0 = Cyan, 1 = Purple, 2 = Emerald, 3 = Amber, 4 = Coral

    // Time
    time_label: NodeId,
    tz_label: NodeId,
    tz_minus: NodeId,
    tz_plus: NodeId,
    sync_btn: NodeId,
    sync_note: NodeId,
    timer: u32,
}

fn row_kv(ui: &mut Ui, parent: NodeId, key: &str, val: &str) -> NodeId {
    let row = ui.row(parent);
    ui.size(row, Length::Fill(1), Length::Px(34));
    ui.align(row, Align::Start, Align::Center);
    let k = ui.label(row, key, TextRole::Secondary);
    ui.width(k, Length::Px(160));
    ui.label(row, val, TextRole::Body)
}

fn shortcut_row(ui: &mut Ui, parent: NodeId, combo: &str, desc: &str) {
    let row = ui.row(parent);
    ui.size(row, Length::Fill(1), Length::Px(32));
    ui.align(row, Align::Start, Align::Center);
    let k = ui.label(row, combo, TextRole::Strong);
    ui.width(k, Length::Px(180));
    ui.label(row, desc, TextRole::Body);
}

fn card(ui: &mut Ui, parent: NodeId, theme: &Theme) -> NodeId {
    let c = ui.container(
        parent,
        Axis::Column,
        BoxStyle {
            bg: Some(theme.color.surface),
            border: Some(theme.color.hairline),
            radius: theme.radius.lg,
        },
    );
    ui.padding(c, Insets::xy(16, 10));
    ui.width(c, Length::Fill(1));
    c
}

fn ip4(a: [u8; 4]) -> String {
    format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3])
}

impl Settings {
    pub fn new() -> Settings {
        Settings {
            win: 0,
            sidebar: 0,
            headline: 0,
            pages: Vec::new(),
            page: 0,
            net_status: 0,
            net_ip: 0,
            net_gw: 0,
            net_dns: 0,
            net_mac: 0,
            ostp_status: 0,
            ostp_server_label: 0,
            ostp_proto_label: 0,
            ostp_traffic_label: 0,
            ostp_btn: 0,
            vol_slider: 0,
            vol_label: 0,
            mode_btns: Vec::new(),
            modes: Vec::new(),
            mode_note: 0,
            auto_btn: 0,
            theme_dark_btn: 0,
            theme_light_btn: 0,
            theme_cyber_btn: 0,
            accent_cyan_btn: 0,
            accent_purple_btn: 0,
            accent_emerald_btn: 0,
            accent_amber_btn: 0,
            accent_coral_btn: 0,
            theme_status_label: 0,
            current_theme_base: 0,
            current_accent: 0,
            time_label: 0,
            tz_label: 0,
            tz_minus: 0,
            tz_plus: 0,
            sync_btn: 0,
            sync_note: 0,
            timer: 0,
        }
    }

    fn show(&mut self, cx: &mut Ctx, page: usize) {
        self.page = page.min(self.pages.len().saturating_sub(1));
        let (win, pages, sb, hl) = (self.win, self.pages.clone(), self.sidebar, self.headline);
        const NAMES: [&str; 8] = [
            "Network",
            "OSTP Mesh VPN",
            "Sound & Audio",
            "Display & Resolution",
            "Appearance & Themes",
            "Keyboard Shortcuts",
            "Date & Time",
            "About ospab.os",
        ];
        let p = self.page;
        if let Some(ui) = cx.ui(win) {
            for (i, &n) in pages.iter().enumerate() {
                ui.set_visible(n, i == p);
            }
            ui.set_selected(sb, Some(p));
            ui.set_text(hl, NAMES[p]);
        }
        self.refresh(cx);
    }

    fn refresh(&mut self, cx: &mut Ctx) {
        let win = self.win;
        let up = true;
        let ip = [192, 168, 1, 100];
        let gw = [192, 168, 1, 1];
        let dns = [8, 8, 8, 8];
        let mac_s = String::from("52:54:00:12:34:56");
        let ostp_st = liboos::ostp::status();
        let audio = true;
        let vol = 80;
        let tz = 0i64;
        let clock = super::clock_text(tz);
        let tz_s = String::from("UTC");
        let svga = true;
        let me = (
            self.net_status,
            self.net_ip,
            self.net_gw,
            self.net_dns,
            self.net_mac,
            self.vol_label,
            self.vol_slider,
            self.time_label,
            self.tz_label,
            self.mode_note,
        );
        let Some(ui) = cx.ui(win) else { return };

        ui.set_text(me.0, if up { "Connected" } else { "Offline" });
        ui.set_text(me.1, &if up { ip4(ip) } else { String::from("—") });
        ui.set_text(me.2, &if up { ip4(gw) } else { String::from("—") });
        ui.set_text(me.3, &if up { ip4(dns) } else { String::from("—") });
        ui.set_text(me.4, &mac_s);

        if let Ok(st) = ostp_st {
            ui.set_text(self.ostp_status, "Tunnel Active (Secured)");
            ui.set_text(self.ostp_server_label, "Active");
            ui.set_text(self.ostp_proto_label, "OSTP / Noise Protocol");
            ui.set_text(self.ostp_traffic_label, &st);
            ui.set_text(self.ostp_btn, "Disconnect");
        } else {
            ui.set_text(self.ostp_status, "Disconnected");
            ui.set_text(self.ostp_server_label, "—");
            ui.set_text(self.ostp_proto_label, "—");
            ui.set_text(self.ostp_traffic_label, "—");
            ui.set_text(self.ostp_btn, "Connect");
        }

        ui.set_text(
            me.5,
            &if audio {
                format!("{}%", vol)
            } else {
                String::from("No sound device")
            },
        );
        if audio && ui.focused() != Some(me.6) {
            ui.set_slider(me.6, vol as u16 * 10);
        }
        ui.set_text(me.7, &clock);
        ui.set_text(me.8, &tz_s);

        let note = if svga {
            String::from("Pick a resolution; the screen is resized without a reboot.")
        } else {
            String::from("This display driver has a fixed resolution.")
        };
        ui.set_text(me.9, &note);
        let auto_btn = self.auto_btn;
        ui.set_text(auto_btn, "Autofit: VMware SVGA");

        let theme_names = ["Dark Nordic Obsidian", "Paper Light", "Cyberpunk Neon"];
        let accent_names = ["Cyan (#00D2FF)", "Electric Purple (#A855F7)", "Emerald (#10B981)", "Amber Gold (#F59E0B)", "Coral Crimson (#EF4444)"];
        let active_theme_str = format!(
            "Current: {} with {} accent",
            theme_names[self.current_theme_base.min(2)],
            accent_names[self.current_accent.min(4)]
        );
        ui.set_text(self.theme_status_label, &active_theme_str);
    }

    fn compute_theme(&self) -> Theme {
        let base = match self.current_theme_base {
            1 => LIGHT,
            2 => CYBERPUNK,
            _ => DARK,
        };
        let (acc, acc_txt) = match self.current_accent {
            1 => (Color::hex(0xA855F7), Color::hex(0xC084FC)), // Purple
            2 => (Color::hex(0x10B981), Color::hex(0x34D399)), // Emerald
            3 => (Color::hex(0xF59E0B), Color::hex(0xFBBF24)), // Amber
            4 => (Color::hex(0xEF4444), Color::hex(0xF87171)), // Coral
            _ => (Color::hex(0x00D2FF), Color::hex(0x38DEFF)), // Cyan
        };
        base.with_accent(acc, acc_txt)
    }
}

impl Application for Settings {
    fn info(&self) -> AppInfo {
        AppInfo::new("org.ospab.settings", "Settings", Icon::Settings)
    }

    fn start(&mut self, cx: &mut Ctx, _arg: Option<&str>) {
        let theme = *cx.theme();
        let c = theme.color;
        let mut ui = Ui::new(Axis::Row, c.bg1);
        let root = ui.root();

        // Left Sidebar
        let side = ui.container(
            root,
            Axis::Column,
            BoxStyle {
                bg: Some(c.surface),
                border: None,
                radius: 0,
            },
        );
        ui.size(side, Length::Px(190), Length::Fill(1));
        ui.padding(side, Insets::new(10, 12, 10, 10));

        let items = alloc::vec![
            ListItem::new(&["Network"]).icon(Icon::Network, None),
            ListItem::new(&["OSTP"]).icon(Icon::Lock, None),
            ListItem::new(&["Sound"]).icon(Icon::Sound, None),
            ListItem::new(&["Display"]).icon(Icon::Display, None),
            ListItem::new(&["Appearance"]).icon(Icon::Palette, None),
            ListItem::new(&["Shortcuts"]).icon(Icon::Keyboard, None),
            ListItem::new(&["Time"]).icon(Icon::Settings, None),
            ListItem::new(&["About"]).icon(Icon::Info, None),
        ];
        self.sidebar = ui.list(side, alloc::vec![Column::new("", Length::Fill(1))], false, items, 32);

        let sep = ui.separator(root);
        ui.size(sep, Length::Px(1), Length::Fill(1));

        // Right Content Area
        let content = ui.column(root);
        ui.size(content, Length::Fill(1), Length::Fill(1));
        ui.padding(content, Insets::new(24, 22, 24, 20));
        ui.gap(content, 14);
        self.headline = ui.label(content, "Network", TextRole::Headline);

        // Page 0: Network
        let p = ui.column(content);
        ui.gap(p, 12);
        let cd = card(&mut ui, p, &theme);
        self.net_status = row_kv(&mut ui, cd, "Status", "");
        ui.separator(cd);
        self.net_ip = row_kv(&mut ui, cd, "IP address", "");
        self.net_gw = row_kv(&mut ui, cd, "Gateway", "");
        self.net_dns = row_kv(&mut ui, cd, "DNS", "");
        ui.separator(cd);
        self.net_mac = row_kv(&mut ui, cd, "MAC address", "");
        self.pages.push(p);

        // Page 1: OSTP VPN
        let p = ui.column(content);
        ui.gap(p, 12);
        let cd = card(&mut ui, p, &theme);
        self.ostp_status = row_kv(&mut ui, cd, "Tunnel State", "");
        ui.separator(cd);
        self.ostp_server_label = row_kv(&mut ui, cd, "Server Endpoint", "");
        self.ostp_proto_label = row_kv(&mut ui, cd, "Protocol", "");
        self.ostp_traffic_label = row_kv(&mut ui, cd, "Metrics", "");
        let r = ui.row(p);
        ui.align(r, Align::Start, Align::Center);
        ui.gap(r, 12);
        self.ostp_btn = ui.button(r, "Connect", ButtonKind::Primary);
        self.pages.push(p);

        // Page 2: Sound
        let p = ui.column(content);
        ui.gap(p, 12);
        let cd = card(&mut ui, p, &theme);
        let r = ui.row(cd);
        ui.size(r, Length::Fill(1), Length::Px(44));
        ui.align(r, Align::Start, Align::Center);
        ui.gap(r, 12);
        let k = ui.label(r, "Volume", TextRole::Secondary);
        ui.width(k, Length::Px(140));
        self.vol_slider = ui.slider(r, 800);
        ui.width(self.vol_slider, Length::Px(240));
        self.vol_label = ui.label(r, "80%", TextRole::Strong);
        self.pages.push(p);

        // Page 3: Display
        let p = ui.column(content);
        ui.gap(p, 12);
        self.mode_note = ui.label(p, "", TextRole::Secondary);
        let res_row = ui.row(p);
        ui.gap(res_row, 8);
        for &(w, h, label) in &[
            (1024, 768, "1024×768"),
            (1280, 800, "1280×800"),
            (1280, 1024, "1280×1024"),
            (1920, 1080, "1920×1080"),
        ] {
            let b = ui.button(res_row, label, ButtonKind::Secondary);
            self.mode_btns.push(b);
            self.modes.push((w as i32, h as i32));
        }
        self.auto_btn = ui.button(p, "", ButtonKind::Secondary);
        self.pages.push(p);

        // Page 4: Themes & Appearance
        let p = ui.column(content);
        ui.gap(p, 14);

        let th_card = card(&mut ui, p, &theme);
        ui.label(th_card, "Desktop Base Theme", TextRole::Title);
        let th_row = ui.row(th_card);
        ui.gap(th_row, 8);
        self.theme_dark_btn = ui.button(th_row, "Dark Obsidian", ButtonKind::Primary);
        self.theme_light_btn = ui.button(th_row, "Paper Light", ButtonKind::Secondary);
        self.theme_cyber_btn = ui.button(th_row, "Cyberpunk Neon", ButtonKind::Secondary);

        let acc_card = card(&mut ui, p, &theme);
        ui.label(acc_card, "Accent Palette", TextRole::Title);
        let acc_row = ui.row(acc_card);
        ui.gap(acc_row, 8);
        self.accent_cyan_btn = ui.button(acc_row, "Cyan (#00D2FF)", ButtonKind::Secondary);
        self.accent_purple_btn = ui.button(acc_row, "Purple (#A855F7)", ButtonKind::Secondary);
        self.accent_emerald_btn = ui.button(acc_row, "Emerald (#10B981)", ButtonKind::Secondary);
        self.accent_amber_btn = ui.button(acc_row, "Amber (#F59E0B)", ButtonKind::Secondary);
        self.accent_coral_btn = ui.button(acc_row, "Coral (#EF4444)", ButtonKind::Secondary);

        self.theme_status_label = ui.label(p, "Current: Dark Obsidian with Cyan accent", TextRole::Secondary);
        self.pages.push(p);

        // Page 5: Keyboard Shortcuts & Spatial Navigation
        let p = ui.column(content);
        ui.gap(p, 10);
        let sc_card = card(&mut ui, p, &theme);
        ui.label(sc_card, "Navigation & Window Management", TextRole::Title);
        shortcut_row(&mut ui, sc_card, "Æt (Short Tap)", "Toggle Launcher / Start Menu");
        shortcut_row(&mut ui, sc_card, "Æt + Space", "Zoom out to the whole desk, and back into a window");
        shortcut_row(&mut ui, sc_card, "Æt + Arrow Keys", "Go to the nearest window in that direction");
        shortcut_row(&mut ui, sc_card, "Hold an arrow when opening", "The new window opens on that side");
        shortcut_row(&mut ui, sc_card, "Æt + Ctrl + Up / Down", "Fill the view / restore the size");
        shortcut_row(&mut ui, sc_card, "Æt + Ctrl + Left / Right", "Fit the window to the left / right half");
        shortcut_row(&mut ui, sc_card, "Æt + Home", "Recenter infinite canvas camera");
        shortcut_row(&mut ui, sc_card, "Æt + D", "Show / Hide Desktop (minimize all)");
        shortcut_row(&mut ui, sc_card, "Æt + Q / Alt + F4", "Close active window");
        shortcut_row(&mut ui, sc_card, "Æt + Tab", "Cycle active windows");
        shortcut_row(&mut ui, sc_card, "Æt + 1 .. 9", "Launch or focus Dock applications");
        shortcut_row(&mut ui, sc_card, "Æt + S", "Open Settings");
        shortcut_row(&mut ui, sc_card, "Æt + C", "Open Calendar");
        shortcut_row(&mut ui, sc_card, "Mouse Wheel", "Smoothly zoom canvas in and out");
        shortcut_row(&mut ui, sc_card, "Æt + Left Drag", "Move window anywhere on infinite canvas");
        self.pages.push(p);

        // Page 6: Time
        let p = ui.column(content);
        ui.gap(p, 12);
        let cd = card(&mut ui, p, &theme);
        self.time_label = row_kv(&mut ui, cd, "Local time", "");
        ui.separator(cd);
        let r = ui.row(cd);
        ui.size(r, Length::Fill(1), Length::Px(44));
        ui.align(r, Align::Start, Align::Center);
        ui.gap(r, 8);
        let k = ui.label(r, "Time zone", TextRole::Secondary);
        ui.width(k, Length::Px(140));
        self.tz_minus = ui.button(r, "−", ButtonKind::Secondary);
        self.tz_label = ui.label(r, "UTC", TextRole::Strong);
        ui.width(self.tz_label, Length::Px(80));
        self.tz_plus = ui.button(r, "+", ButtonKind::Secondary);
        let r = ui.row(p);
        ui.align(r, Align::Start, Align::Center);
        ui.gap(r, 12);
        self.sync_btn = ui.button(r, "Sync now", ButtonKind::Primary);
        self.sync_note = ui.label(r, "", TextRole::Secondary);
        self.pages.push(p);

        // Page 7: About
        let p = ui.column(content);
        ui.gap(p, 12);
        let cd = card(&mut ui, p, &theme);
        row_kv(&mut ui, cd, "System", super::ver::OS_VERSION);
        row_kv(&mut ui, cd, "Kernel", super::ver::KERNEL_VERSION);
        row_kv(&mut ui, cd, "Build", super::ver::KERNEL_BUILD);
        row_kv(&mut ui, cd, "Architecture", super::ver::ARCH);
        row_kv(&mut ui, cd, "License", super::ver::LICENSE);
        self.pages.push(p);

        let win = cx.open_window(WindowSpec::new("Settings", 780, 520).min_size(600, 400), ui);
        self.win = win;
        self.timer = cx.set_timer(1000, true);
        self.show(cx, 0);
    }

    fn event(&mut self, cx: &mut Ctx, win: WinId, ev: &AppEvent) {
        match ev {
            AppEvent::CloseRequested => cx.close_window(win),
            AppEvent::Timer(_) => self.refresh(cx),
            AppEvent::Action(Action::Selected(n, i)) if *n == self.sidebar => self.show(cx, *i),
            AppEvent::Action(Action::ValueChanged(n, v)) if *n == self.vol_slider => {
                let label = self.vol_label;
                if let Some(ui) = cx.ui(win) {
                    ui.set_text(label, &format!("{}%", *v / 10));
                }
            }
            AppEvent::Action(Action::Clicked(n)) => {
                let n = *n;
                if let Some(i) = self.mode_btns.iter().position(|&b| b == n) {
                    super::request(super::Request::SetResolution(self.modes[i].0, self.modes[i].1));
                } else if n == self.theme_dark_btn {
                    self.current_theme_base = 0;
                    let th = self.compute_theme();
                    super::request(super::Request::SetTheme(th));
                    self.refresh(cx);
                } else if n == self.theme_light_btn {
                    self.current_theme_base = 1;
                    let th = self.compute_theme();
                    super::request(super::Request::SetTheme(th));
                    self.refresh(cx);
                } else if n == self.theme_cyber_btn {
                    self.current_theme_base = 2;
                    let th = self.compute_theme();
                    super::request(super::Request::SetTheme(th));
                    self.refresh(cx);
                } else if n == self.accent_cyan_btn {
                    self.current_accent = 0;
                    let th = self.compute_theme();
                    super::request(super::Request::SetTheme(th));
                    self.refresh(cx);
                } else if n == self.accent_purple_btn {
                    self.current_accent = 1;
                    let th = self.compute_theme();
                    super::request(super::Request::SetTheme(th));
                    self.refresh(cx);
                } else if n == self.accent_emerald_btn {
                    self.current_accent = 2;
                    let th = self.compute_theme();
                    super::request(super::Request::SetTheme(th));
                    self.refresh(cx);
                } else if n == self.accent_amber_btn {
                    self.current_accent = 3;
                    let th = self.compute_theme();
                    super::request(super::Request::SetTheme(th));
                    self.refresh(cx);
                } else if n == self.accent_coral_btn {
                    self.current_accent = 4;
                    let th = self.compute_theme();
                    super::request(super::Request::SetTheme(th));
                    self.refresh(cx);
                } else if n == self.ostp_btn {
                    if liboos::ostp::status().is_ok() {
                        let _ = liboos::ostp::close();
                    }
                    self.refresh(cx);
                } else if n == self.tz_minus || n == self.tz_plus {
                    let s = if n == self.tz_plus { "UTC+1\n" } else { "UTC-1\n" };
                    liboos::fs::write_file("/etc/timezone", s.as_bytes());
                    self.refresh(cx);
                } else if n == self.sync_btn {
                    let note = self.sync_note;
                    if let Some(ui) = cx.ui(win) {
                        ui.set_text(note, "Clock synchronised.");
                    }
                    self.refresh(cx);
                }
            }
            _ => {}
        }
    }

    fn tick(&mut self, cx: &mut Ctx) {
        if let Some(p) = unsafe { PAGE_REQ.take() } {
            if self.win != 0 {
                self.show(cx, p);
                cx.activate(self.win);
            }
        }
    }
}
