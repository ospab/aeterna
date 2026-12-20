// SPDX-License-Identifier: AGPL-3.0-only
//! sysmon: system monitor for ospab.os. `data` reads /proc and is shared with the full-screen
//! text version (src/main.rs); `SysmonApp` is the desktop version.
#![no_std]

extern crate alloc;

pub mod data;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use data::{fmt_bytes, fmt_pct, fmt_rate, fmt_tsc, fmt_uptime, fmt_usage, Monitor, Sort, HISTORY};
use oos_ui::app::{Action, AppEvent, AppInfo, Application, Ctx, WindowSpec};
use oos_ui::color::Color;
use oos_ui::geom::{Insets, Rect};
use oos_ui::icons::Icon;
use oos_ui::page::{PageBox, PageContent, PageRun};
use oos_ui::proto::WinId;
use oos_ui::theme::{Theme, UI, UI_SEMIBOLD};
use oos_ui::ui::{Align, Axis, ButtonKind, Column, Length, ListItem, NodeId, TextRole, Ui};

const TAB_PROCS: usize = 0;
const TAB_PERF: usize = 1;
const TAB_NET: usize = 2;
const TAB_DISKS: usize = 3;

pub struct SysmonApp {
    win: WinId,
    tabs: NodeId,
    page_procs: NodeId,
    page_perf: NodeId,
    page_net: NodeId,
    page_disks: NodeId,
    proc_list: NodeId,
    status: NodeId,
    sort_cpu: NodeId,
    sort_mem: NodeId,
    sort_pid: NodeId,
    kill_btn: NodeId,
    confirm_row: NodeId,
    confirm_label: NodeId,
    confirm_yes: NodeId,
    confirm_no: NodeId,
    active_tab: usize,
    sort: Sort,
    selected_pid: Option<u32>,
    mon: Monitor,
    last_ms: u64,
}

impl Default for SysmonApp {
    fn default() -> Self {
        SysmonApp {
            win: 0,
            tabs: 0,
            page_procs: 0,
            page_perf: 0,
            page_net: 0,
            page_disks: 0,
            proc_list: 0,
            status: 0,
            sort_cpu: 0,
            sort_mem: 0,
            sort_pid: 0,
            kill_btn: 0,
            confirm_row: 0,
            confirm_label: 0,
            confirm_yes: 0,
            confirm_no: 0,
            active_tab: TAB_PROCS,
            sort: Sort::Cpu,
            selected_pid: None,
            mon: Monitor::new(),
            last_ms: 0,
        }
    }
}

/// Builder for a `PageContent` (cards, text, line graphs).
struct Gfx<'a> {
    c: PageContent,
    th: &'a Theme,
}

impl<'a> Gfx<'a> {
    fn new(th: &'a Theme) -> Self {
        Gfx { c: PageContent::new(), th }
    }

    fn rect(&mut self, r: Rect, fill: Option<Color>, stroke: Option<Color>, radius: i32) {
        self.c.boxes.push(PageBox { rect: r, fill, stroke, radius });
    }

    fn text(&mut self, x: i32, y: i32, s: &str, size: u16, color: Color, bold: bool) {
        self.c.runs.push(PageRun {
            x,
            y,
            text: String::from(s),
            font: if bold { UI_SEMIBOLD } else { UI },
            size,
            color,
            underline: false,
        });
    }

    /// A card with a title and a line graph of `hist` (newest on the right). `max` is the
    /// value at the top of the graph. Returns the y below the card.
    fn graph(&mut self, x: i32, y: i32, w: i32, h: i32, title: &str, value: &str, hist: &[u64], max: u64, color: Color) -> i32 {
        let col = self.th.color;
        self.rect(Rect::new(x, y, w, h), Some(col.surface), Some(col.hairline), self.th.radius.md);
        self.text(x + 12, y + 8, title, 13, col.text_secondary, false);
        self.text(x + 12, y + 26, value, 20, col.text, true);
        let (gx, gy, gw, gh) = (x + 12, y + 58, w - 24, h - 70);
        if gw < 10 || gh < 10 {
            return y + h;
        }
        self.rect(Rect::new(gx, gy, gw, gh), Some(col.field), Some(col.hairline), 3);
        for q in 1..4 {
            self.rect(Rect::new(gx, gy + gh * q / 4, gw, 1), Some(col.hairline), None, 0);
        }
        let max = max.max(1);
        let bw = (gw / HISTORY as i32).max(1);
        let start = HISTORY.saturating_sub(hist.len()) as i32;
        let mut prev_top: Option<i32> = None;
        for (i, &v) in hist.iter().enumerate() {
            let bh = ((v.min(max) * gh as u64) / max) as i32;
            let top = gy + gh - bh;
            let bx = gx + (start + i as i32) * bw;
            if bx + bw > gx + gw {
                break;
            }
            if bh > 0 {
                self.rect(Rect::new(bx, top, bw, bh), Some(color.with_alpha(60)), None, 0);
            }
            // The line: a 2 px cap on each column, joined to the previous one.
            let t = top.min(gy + gh - 2);
            let (a, b) = match prev_top {
                Some(p) => (t.min(p), t.max(p)),
                None => (t, t),
            };
            self.rect(Rect::new(bx, a, bw, (b - a).max(0) + 2), Some(color), None, 0);
            prev_top = Some(t);
        }
        y + h
    }

    fn card(&mut self, x: i32, y: i32, w: i32, h: i32) {
        let col = self.th.color;
        self.rect(Rect::new(x, y, w, h), Some(col.surface), Some(col.hairline), self.th.radius.md);
    }
}

impl SysmonApp {
    fn refresh(&mut self, cx: &mut Ctx) {
        let now = cx.platform().uptime_ms();
        self.last_ms = now;
        let plat = cx.platform();
        self.mon.update(now, &mut |p| plat.read_file(p));
        self.mon.sort(self.sort);
        self.update_views(cx);
    }

    fn update_views(&mut self, cx: &mut Ctx) {
        let theme = *cx.theme();
        let win = self.win;
        let Some(ui) = cx.ui(win) else { return };

        let items: Vec<ListItem> = self
            .mon
            .procs
            .iter()
            .map(|p| {
                let cells = [
                    format!("{}", p.pid),
                    p.name.clone(),
                    p.state.clone(),
                    fmt_pct(p.cpu_pm),
                    format!("{}", p.mem_kb),
                    format!("{}", p.threads),
                ];
                let refs: Vec<&str> = cells.iter().map(|s| s.as_str()).collect();
                ListItem::new(&refs)
            })
            .collect();
        if let Some(l) = ui.list_items_mut(self.proc_list) {
            *l = items;
        }
        if let Some(pid) = self.selected_pid {
            match self.mon.procs.iter().position(|p| p.pid == pid) {
                Some(i) => ui.set_selected(self.proc_list, Some(i)),
                None => {
                    self.selected_pid = None;
                    ui.set_selected(self.proc_list, None);
                    ui.set_visible(self.confirm_row, false);
                }
            }
        }
        let m = &self.mon;
        let procs = if m.procs_available { format!("{} processes", m.procs.len()) }
            else { String::from("Process data unavailable") };
        let s = format!(
            "{}   CPU {}   Memory {}   Up {}",
            procs,
            fmt_pct(m.cpu_pm),
            fmt_usage(m.mem_kb, 1024, "MiB"),
            fmt_uptime(m.uptime_s)
        );
        ui.set_text(self.status, &s);

        let w_of = |ui: &Ui, id: NodeId| ui.node(id).bounds.w.max(320) - 4;

        // Performance.
        let w = w_of(ui, self.page_perf);
        let mut g = Gfx::new(&theme);
        let col = theme.color;
        let half = (w - 12) / 2;
        let cpu: Vec<u64> = m.cpu_hist.iter().map(|&v| v as u64).collect();
        let mem: Vec<u64> = m.mem_hist.iter().map(|&v| v as u64).collect();
        g.graph(0, 0, half, 150, "CPU", &fmt_pct(m.cpu_pm), &cpu, 1000, col.accent_text);
        g.graph(half + 12, 0, half, 150, "Memory", &fmt_usage(m.mem_kb, 1024, "MiB"), &mem, 1000, col.success);
        g.card(0, 162, w, 110);
        let model = if m.cpu_model.is_empty() { "unknown CPU" } else { m.cpu_model.as_str() };
        g.text(12, 170, model, 14, col.text, true);
        let l1 = format!("{}   uptime {}   {}", fmt_tsc(m.cpu_mhz), fmt_uptime(m.uptime_s), procs);
        g.text(12, 192, &l1, 13, col.text_secondary, false);
        let l2 = format!("Kernel heap {}", fmt_usage(m.heap_kb, 1, "KiB"));
        g.text(12, 212, &l2, 13, col.text_secondary, false);
        g.text(12, 232, "Load is the share of timer ticks spent outside the idle task.", 12, col.text_disabled, false);
        g.c.height = 280;
        ui.set_page(self.page_perf, g.c);

        // Network.
        let w = w_of(ui, self.page_net);
        let mut g = Gfx::new(&theme);
        match &m.net {
            Some(n) => {
                let half = (w - 12) / 2;
                let max = m.rx_hist.iter().chain(m.tx_hist.iter()).copied().max().unwrap_or(0).max(1024);
                g.graph(0, 0, half, 150, "Receive", &fmt_rate(n.rx_bps), &m.rx_hist, max, col.accent_text);
                g.graph(half + 12, 0, half, 150, "Send", &fmt_rate(n.tx_bps), &m.tx_hist, max, col.warning);
                g.card(0, 162, w, 100);
                g.text(12, 170, &format!("{}  link {}", n.iface, if n.link_up { "up" } else { "down" }), 14, col.text, true);
                g.text(12, 192, &format!("Received {} in {} packets", fmt_bytes(n.rx_bytes), n.rx_packets), 13, col.text_secondary, false);
                g.text(12, 212, &format!("Sent {} in {} packets", fmt_bytes(n.tx_bytes), n.tx_packets), 13, col.text_secondary, false);
                g.text(12, 232, &format!("Graph scale: {}/s", fmt_bytes(max)), 12, col.text_disabled, false);
            }
            None => {
                g.card(0, 0, w, 60);
                let info = if m.net_available { "No active network interface." } else { "Network data unavailable." };
                g.text(12, 20, info, 14, col.text_secondary, false);
            }
        }
        g.c.height = 280;
        ui.set_page(self.page_net, g.c);

        // Disks.
        let w = w_of(ui, self.page_disks);
        let mut g = Gfx::new(&theme);
        let half = (w - 12) / 2;
        let max = m.disk_r_hist.iter().chain(m.disk_w_hist.iter()).copied().max().unwrap_or(0).max(4096);
        let (rn, wn) = m.disk_rates();
        g.graph(0, 0, half, 150, "Read", &fmt_rate(rn), &m.disk_r_hist, max, col.accent_text);
        g.graph(half + 12, 0, half, 150, "Write", &fmt_rate(wn), &m.disk_w_hist, max, col.warning);
        let mut y = 162;
        if m.disks.is_empty() {
            g.card(0, y, w, 50);
            let info = if m.disks_available { "No disks found." } else { "Disk data unavailable." };
            g.text(12, y + 16, info, 14, col.text_secondary, false);
            y += 62;
        }
        for d in &m.disks {
            g.card(0, y, w, 62);
            g.text(12, y + 8, &format!("{}   {} MB", d.name, d.size_mb), 14, col.text, true);
            g.text(
                12,
                y + 32,
                &format!(
                    "read {} ({} ops)   write {} ({} ops)   now {} read, {} write",
                    fmt_bytes(d.sectors_read.saturating_mul(512)), d.reads,
                    fmt_bytes(d.sectors_written.saturating_mul(512)), d.writes,
                    fmt_rate(d.read_bps), fmt_rate(d.write_bps)
                ),
                12,
                col.text_secondary,
                false,
            );
            y += 72;
        }
        g.c.height = y + 8;
        ui.set_page(self.page_disks, g.c);
    }

    fn show_tab(&mut self, cx: &mut Ctx, tab: usize) {
        self.active_tab = tab;
        let win = self.win;
        let Some(ui) = cx.ui(win) else { return };
        ui.set_visible(self.page_procs, tab == TAB_PROCS);
        ui.set_visible(self.page_perf, tab == TAB_PERF);
        ui.set_visible(self.page_net, tab == TAB_NET);
        ui.set_visible(self.page_disks, tab == TAB_DISKS);
        self.update_views(cx);
    }
}

impl Application for SysmonApp {
    fn info(&self) -> AppInfo {
        AppInfo::new("org.ospab.sysmon", "System Monitor", Icon::Activity)
    }

    fn start(&mut self, cx: &mut Ctx, _arg: Option<&str>) {
        let theme = *cx.theme();
        let c = theme.color;
        let mut ui = Ui::new(Axis::Column, c.bg1);
        let root = ui.root();
        ui.padding(root, Insets::new(14, 14, 14, 14));
        ui.gap(root, 10);

        self.tabs = ui.tabs(root, &["Processes", "Performance", "Network", "Disks"], 0);

        // Processes
        self.page_procs = ui.column(root);
        ui.size(self.page_procs, Length::Fill(1), Length::Fill(1));
        ui.gap(self.page_procs, 8);
        let bar = ui.row(self.page_procs);
        ui.gap(bar, 6);
        ui.size(bar, Length::Fill(1), Length::Px(34));
        ui.align(bar, Align::Start, Align::Center);
        ui.label(bar, "Sort by", TextRole::Secondary);
        self.sort_cpu = ui.button(bar, "CPU", ButtonKind::Secondary);
        self.sort_mem = ui.button(bar, "Memory", ButtonKind::Secondary);
        self.sort_pid = ui.button(bar, "PID", ButtonKind::Secondary);
        ui.spacer(bar);
        self.kill_btn = ui.button(bar, "End process", ButtonKind::Danger);
        self.confirm_row = ui.row(self.page_procs);
        ui.gap(self.confirm_row, 8);
        ui.size(self.confirm_row, Length::Fill(1), Length::Px(34));
        ui.align(self.confirm_row, Align::Start, Align::Center);
        self.confirm_label = ui.label(self.confirm_row, "", TextRole::Body);
        self.confirm_yes = ui.button(self.confirm_row, "End it", ButtonKind::Danger);
        self.confirm_no = ui.button(self.confirm_row, "Cancel", ButtonKind::Secondary);
        ui.set_visible(self.confirm_row, false);
        let cols = vec![
            Column::new("PID", Length::Px(56)),
            Column::new("Name", Length::Fill(1)),
            Column::new("State", Length::Px(80)),
            Column::new("CPU share", Length::Px(80)).right(),
            Column::new("Charged KiB", Length::Px(96)).right(),
            Column::new("Thr", Length::Px(44)).right(),
        ];
        self.proc_list = ui.list(self.page_procs, cols, true, Vec::new(), 26);
        ui.size(self.proc_list, Length::Fill(1), Length::Fill(1));

        self.page_perf = ui.page(root);
        self.page_net = ui.page(root);
        self.page_disks = ui.page(root);
        for p in [self.page_perf, self.page_net, self.page_disks] {
            ui.size(p, Length::Fill(1), Length::Fill(1));
            ui.set_visible(p, false);
        }

        self.status = ui.label(root, "", TextRole::Secondary);

        self.win = cx.open_window(WindowSpec::new("System Monitor", 720, 520), ui);
        self.refresh(cx);
    }

    fn event(&mut self, cx: &mut Ctx, win: WinId, ev: &AppEvent) {
        match ev {
            AppEvent::Action(Action::Selected(id, i)) if *id == self.tabs => {
                self.show_tab(cx, *i);
            }
            AppEvent::Action(Action::Selected(id, i)) if *id == self.proc_list => {
                self.selected_pid = self.mon.procs.get(*i).map(|p| p.pid);
            }
            AppEvent::Action(Action::Clicked(n)) => {
                let n = *n;
                if n == self.sort_cpu || n == self.sort_mem || n == self.sort_pid {
                    self.sort = if n == self.sort_cpu { Sort::Cpu } else if n == self.sort_mem { Sort::Mem } else { Sort::Pid };
                    self.mon.sort(self.sort);
                    self.update_views(cx);
                } else if n == self.kill_btn {
                    let target = self.selected_pid.and_then(|pid| self.mon.procs.iter().find(|p| p.pid == pid));
                    let msg = match target {
                        Some(p) => format!("End process {} ({})?", p.pid, p.name),
                        None => String::from("Select a process first."),
                    };
                    let show = target.is_some();
                    let win = self.win;
                    if let Some(ui) = cx.ui(win) {
                        ui.set_text(self.confirm_label, &msg);
                        ui.set_visible(self.confirm_row, true);
                        ui.set_visible(self.confirm_yes, show);
                    }
                } else if n == self.confirm_yes || n == self.confirm_no {
                    let mut msg = String::new();
                    if n == self.confirm_yes {
                        if let Some(pid) = self.selected_pid {
                            let r = data::kill(pid, 9);
                            msg = match r {
                                0 => format!("Process {} ended.", pid),
                                -2 => String::from("Not allowed."),
                                _ => format!("Cannot end process {}: kernel task or already gone.", pid),
                            };
                        }
                    }
                    let win = self.win;
                    if let Some(ui) = cx.ui(win) {
                        ui.set_visible(self.confirm_row, !msg.is_empty());
                        ui.set_text(self.confirm_label, &msg);
                        ui.set_visible(self.confirm_yes, false);
                    }
                    self.refresh(cx);
                }
            }
            AppEvent::CloseRequested if win == self.win => {
                cx.close_window(win);
            }
            _ => {}
        }
    }

    fn tick(&mut self, cx: &mut Ctx) {
        if cx.platform().uptime_ms().saturating_sub(self.last_ms) >= 1000 {
            self.refresh(cx);
        }
    }
}
