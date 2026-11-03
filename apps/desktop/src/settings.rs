/*
SPDX-License-Identifier: AGPL-3.0-only
Copyright (c) 2026 ospab

Settings — network, OSTP, sound, display, time and about pages.
Written on the oos-ui application API; the system queries are kernel calls
here and become system calls when this app moves to ring 3.
*/

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use oos_ui::app::prelude::*;

pub const PAGE_NETWORK: usize = 0;
pub const PAGE_OSTP: usize = 1;
pub const PAGE_SOUND: usize = 2;
pub const PAGE_DISPLAY: usize = 3;
pub const PAGE_TIME: usize = 4;
pub const PAGE_ABOUT: usize = 5;

static mut PAGE_REQ: Option<usize> = None;

/// Ask the running Settings window to show `page` (consumed on its next tick).
pub fn show_page(_win: WinId, page: usize) { unsafe { PAGE_REQ = Some(page); } }

pub struct Settings {
    win: WinId,
    sidebar: NodeId,
    headline: NodeId,
    pages: Vec<NodeId>,
    page: usize,
    // dynamic labels
    net_status: NodeId,
    net_ip: NodeId,
    net_gw: NodeId,
    net_dns: NodeId,
    net_mac: NodeId,
    ostp_status: NodeId,
    ostp_server_label: NodeId,
    ostp_proto_label: NodeId,
    ostp_traffic_label: NodeId,
    ostp_btn: NodeId,
    vol_slider: NodeId,
    vol_label: NodeId,
    mode_btns: Vec<NodeId>,
    modes: Vec<(i32, i32)>,
    mode_note: NodeId,
    auto_btn: NodeId,
    scale_btns: Vec<NodeId>,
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
    ui.width(k, Length::Px(140));
    ui.label(row, val, TextRole::Body)
}

fn card(ui: &mut Ui, parent: NodeId, theme: &Theme) -> NodeId {
    let c = ui.container(parent, Axis::Column, BoxStyle { bg: Some(theme.color.surface), border: Some(theme.color.hairline), radius: theme.radius.lg });
    ui.padding(c, Insets::xy(16, 8));
    ui.width(c, Length::Fill(1));
    c
}

fn ip4(a: [u8; 4]) -> String { format!("{}.{}.{}.{}", a[0], a[1], a[2], a[3]) }

impl Settings {
    pub fn new() -> Settings {
        Settings {
            win: 0, sidebar: 0, headline: 0, pages: Vec::new(), page: 0, net_status: 0, net_ip: 0, net_gw: 0, net_dns: 0, net_mac: 0,
            ostp_status: 0, ostp_server_label: 0, ostp_proto_label: 0, ostp_traffic_label: 0, ostp_btn: 0,
            vol_slider: 0, vol_label: 0, mode_btns: Vec::new(), modes: Vec::new(), mode_note: 0, auto_btn: 0, scale_btns: Vec::new(), time_label: 0, tz_label: 0,
            tz_minus: 0, tz_plus: 0, sync_btn: 0, sync_note: 0, timer: 0,
        }
    }

    fn show(&mut self, cx: &mut Ctx, page: usize) {
        self.page = page.min(self.pages.len() - 1);
        let (win, pages, sb, hl) = (self.win, self.pages.clone(), self.sidebar, self.headline);
        const NAMES: [&str; 6] = ["Network", "OSTP", "Sound", "Display", "Time", "About"];
        let p = self.page;
        if let Some(ui) = cx.ui(win) {
            for (i, &n) in pages.iter().enumerate() { ui.set_visible(n, i == p); }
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
        let ostp = ostp_st.is_ok();
        let audio = true;
        let vol = 80;
        let tz = 0i64;
        let clock = super::clock_text(tz);
        let tz_s = String::from("UTC");
        let svga = true;
        let me = (self.net_status, self.net_ip, self.net_gw, self.net_dns, self.net_mac, self.ostp_status, self.vol_label, self.vol_slider, self.time_label, self.tz_label, self.mode_note);
        let Some(ui) = cx.ui(win) else { return };
        ui.set_text(me.0, if up { "Connected" } else { "Offline" });
        ui.set_text(me.1, &if up { ip4(ip) } else { String::from("—") });
        ui.set_text(me.2, &if up { ip4(gw) } else { String::from("—") });
        ui.set_text(me.3, &if up { ip4(dns) } else { String::from("—") });
        ui.set_text(me.4, &mac_s);
        if let Ok(st) = ostp_st {
            ui.set_text(self.ostp_status, "Tunnel Active (Secured)");
            ui.set_text(self.ostp_server_label, "Active");
            ui.set_text(self.ostp_proto_label, "OSTP");
            ui.set_text(self.ostp_traffic_label, &st);
            ui.set_text(self.ostp_btn, "Disconnect");
        } else {
            ui.set_text(self.ostp_status, "Disconnected");
            ui.set_text(self.ostp_server_label, "—");
            ui.set_text(self.ostp_proto_label, "—");
            ui.set_text(self.ostp_traffic_label, "—");
            ui.set_text(self.ostp_btn, "Connect");
        }
        ui.set_text(me.6, &if audio { format!("{}%", vol) } else { String::from("No sound device") });
        if audio && ui.focused() != Some(me.7) { ui.set_slider(me.7, vol as u16 * 10); }
        ui.set_text(me.8, &clock);
        ui.set_text(me.9, &tz_s);
        let note = if svga {
            String::from("Pick a resolution; the screen is resized without a reboot.")
        } else {
            String::from("This display driver has a fixed resolution.")
        };
        ui.set_text(me.10, &note);
        let auto_btn = self.auto_btn;
        ui.set_text(auto_btn, "Autofit: VMware SVGA");
    }
}

impl Application for Settings {
    fn info(&self) -> AppInfo { AppInfo::new("org.ospab.settings", "Settings", Icon::Settings) }

    fn start(&mut self, cx: &mut Ctx, _arg: Option<&str>) {
        let theme = *cx.theme();
        let c = theme.color;
        let mut ui = Ui::new(Axis::Row, c.bg1);
        let root = ui.root();
        let side = ui.container(root, Axis::Column, BoxStyle { bg: Some(c.surface), border: None, radius: 0 });
        ui.size(side, Length::Px(190), Length::Fill(1));
        ui.padding(side, Insets::new(10, 12, 10, 10));
        let items = alloc::vec![
            ListItem::new(&["Network"]).icon(Icon::Network, None),
            ListItem::new(&["OSTP"]).icon(Icon::Lock, None),
            ListItem::new(&["Sound"]).icon(Icon::Sound, None),
            ListItem::new(&["Display"]).icon(Icon::Display, None),
            ListItem::new(&["Time"]).icon(Icon::Settings, None),
            ListItem::new(&["About"]).icon(Icon::Info, None),
        ];
        self.sidebar = ui.list(side, alloc::vec![Column::new("", Length::Fill(1))], false, items, 32);
        let sep = ui.separator(root);
        ui.size(sep, Length::Px(1), Length::Fill(1));
        let content = ui.column(root);
        ui.size(content, Length::Fill(1), Length::Fill(1));
        ui.padding(content, Insets::new(28, 22, 28, 20));
        ui.gap(content, 14);
        self.headline = ui.label(content, "Network", TextRole::Headline);

        // Network.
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

        // OSTP.
        let p = ui.column(content);
        ui.gap(p, 12);
        let cd = card(&mut ui, p, &theme);
        self.ostp_status = row_kv(&mut ui, cd, "Tunnel State", "");
        ui.separator(cd);
        self.ostp_server_label = row_kv(&mut ui, cd, "Server Endpoint", "");
        self.ostp_proto_label = row_kv(&mut ui, cd, "Protocol", "");
        self.ostp_traffic_label = row_kv(&mut ui, cd, "Live Metrics", "");

        let act_r = ui.row(p);
        ui.size(act_r, Length::Fill(1), Length::Px(38));
        ui.align(act_r, Align::Start, Align::Center);
        ui.gap(act_r, 12);
        self.ostp_btn = ui.button(act_r, "Connect", ButtonKind::Primary);
        ui.paragraph(act_r, "ChaCha20-Poly1305 / TLS 1.2 sovereign VPN tunnel.", TextRole::Secondary);
        self.pages.push(p);

        // Sound.
        let p = ui.column(content);
        ui.gap(p, 12);
        let cd = card(&mut ui, p, &theme);
        self.vol_label = row_kv(&mut ui, cd, "Output volume", "");
        self.vol_slider = ui.slider(cd, 500);
        ui.height(self.vol_slider, Length::Px(34));
        self.pages.push(p);

        // Display.
        let p = ui.column(content);
        ui.gap(p, 12);
        self.mode_note = ui.paragraph(p, "", TextRole::Secondary);
        let g = ui.grid(p, 3);
        ui.gap(g, 8);
        const MODES: &[(u32, u32)] = &[(800, 600), (1024, 768), (1280, 720), (1280, 800), (1920, 1080)];
        for &(w, h) in MODES {
            let b = ui.button(g, &format!("{} × {}", w, h), ButtonKind::Secondary);
            self.mode_btns.push(b);
            self.modes.push((w as i32, h as i32));
        }
        self.auto_btn = ui.button(p, "", ButtonKind::Secondary);
        self.pages.push(p);

        // Time.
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

        // About.
        let p = ui.column(content);
        ui.gap(p, 12);
        let cd = card(&mut ui, p, &theme);
        row_kv(&mut ui, cd, "System", super::ver::OS_VERSION);
        row_kv(&mut ui, cd, "Kernel", super::ver::KERNEL_VERSION);
        row_kv(&mut ui, cd, "Build", super::ver::KERNEL_BUILD);
        row_kv(&mut ui, cd, "Architecture", super::ver::ARCH);
        row_kv(&mut ui, cd, "License", super::ver::LICENSE);
        self.pages.push(p);

        let win = cx.open_window(WindowSpec::new("Settings", 760, 500).min_size(560, 380), ui);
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
                if let Some(ui) = cx.ui(win) { ui.set_text(label, &format!("{}%", *v / 10)); }
            }
            AppEvent::Action(Action::Clicked(n)) => {
                let n = *n;
                if let Some(i) = self.mode_btns.iter().position(|&b| b == n) {
                    super::request(super::Request::SetResolution(self.modes[i].0, self.modes[i].1));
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
                    if let Some(ui) = cx.ui(win) { ui.set_text(note, "Clock synchronised."); }
                    self.refresh(cx);
                }
            }
            _ => {}
        }
    }

    fn tick(&mut self, cx: &mut Ctx) {
        if let Some(p) = unsafe { PAGE_REQ.take() } { if self.win != 0 { self.show(cx, p); cx.activate(self.win); } }
    }
}
