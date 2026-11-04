// SPDX-License-Identifier: AGPL-3.0-only
//! sysmon: System Monitor for ospab.os (GUI & CLI)
//!
//! Provides live CPU, SMP cores, memory frames, and task scheduler monitoring.
#![no_std]

extern crate alloc;

use alloc::format;
use alloc::string::String;
use alloc::vec;
use alloc::vec::Vec;

use oos_ui::app::{Action, AppEvent, AppInfo, Application, Ctx, WindowSpec};
use oos_ui::geom::Insets;
use oos_ui::icons::Icon;
use oos_ui::proto::WinId;
use oos_ui::ui::{Align, Axis, BoxStyle, ButtonKind, Column, Length, ListItem, NodeId, TextRole, Ui};

#[derive(Clone, Default)]
pub struct TaskInfo {
    pub pid: u64,
    pub priority: String,
    pub state: String,
    pub cpu_ticks: u64,
    pub name: String,
}

#[derive(Clone, Default)]
pub struct SysStats {
    pub cpu_brand: String,
    pub cpu_mhz: u64,
    pub cpus_online: usize,
    pub mem_total_kb: u64,
    pub mem_free_kb: u64,
    pub mem_used_kb: u64,
    pub frames_used: u64,
    pub frames_free: u64,
    pub uptime_secs: u64,
    pub tasks: Vec<TaskInfo>,
}

pub struct SysmonApp {
    win: WinId,
    tab_overview_btn: NodeId,
    tab_procs_btn: NodeId,
    tab_hw_btn: NodeId,
    refresh_btn: NodeId,
    kill_btn: NodeId,
    active_tab: usize,
    page_overview: NodeId,
    page_procs: NodeId,
    page_hw: NodeId,

    // Dynamic labels in Overview
    cpu_label: NodeId,
    mem_label: NodeId,
    mem_bar: NodeId,
    uptime_label: NodeId,
    tasks_count_label: NodeId,

    // Process list
    proc_list: NodeId,
    selected_pid: Option<u64>,

    // Hardware details labels
    hw_cpu_flags: NodeId,
    hw_mem_regions: NodeId,
    hw_frames_detail: NodeId,

    stats: SysStats,
    last_tick: u32,
}

impl Default for SysmonApp {
    fn default() -> Self {
        SysmonApp {
            win: 0,
            tab_overview_btn: 0,
            tab_procs_btn: 0,
            tab_hw_btn: 0,
            refresh_btn: 0,
            kill_btn: 0,
            active_tab: 0,
            page_overview: 0,
            page_procs: 0,
            page_hw: 0,
            cpu_label: 0,
            mem_label: 0,
            mem_bar: 0,
            uptime_label: 0,
            tasks_count_label: 0,
            proc_list: 0,
            selected_pid: None,
            hw_cpu_flags: 0,
            hw_mem_regions: 0,
            hw_frames_detail: 0,
            stats: SysStats::default(),
            last_tick: 0,
        }
    }
}

fn parse_proc_meminfo(data: &[u8], stats: &mut SysStats) {
    let s = String::from_utf8_lossy(data);
    for line in s.lines() {
        let mut parts = line.split_whitespace();
        let key = parts.next().unwrap_or("");
        let val = parts.next().unwrap_or("0").parse::<u64>().unwrap_or(0);
        match key {
            "MemTotal:" => stats.mem_total_kb = val,
            "MemFree:" => stats.mem_free_kb = val,
            "MemUsed:" => stats.mem_used_kb = val,
            "FramesUsed:" => stats.frames_used = val,
            "FramesFree:" => stats.frames_free = val,
            _ => {}
        }
    }
}

fn parse_proc_cpuinfo(data: &[u8], stats: &mut SysStats) {
    let s = String::from_utf8_lossy(data);
    for line in s.lines() {
        if let Some((k, v)) = line.split_once(':') {
            let k = k.trim();
            let v = v.trim();
            match k {
                "model name" => stats.cpu_brand = String::from(v),
                "cpu MHz" => {
                    let mhz_str = v.split_whitespace().next().unwrap_or("0");
                    stats.cpu_mhz = mhz_str.parse().unwrap_or(0);
                }
                "cpus online" => {
                    let c_str = v.split_whitespace().next().unwrap_or("1");
                    stats.cpus_online = c_str.parse().unwrap_or(1);
                }
                _ => {}
            }
        }
    }
}

fn parse_proc_tasks(data: &[u8], stats: &mut SysStats) {
    stats.tasks.clear();
    let s = String::from_utf8_lossy(data);
    for (i, line) in s.lines().enumerate() {
        if i == 0 || line.trim().is_empty() {
            continue;
        }
        let parts: Vec<&str> = line.split_whitespace().collect();
        if parts.len() >= 5 {
            let pid = parts[0].parse::<u64>().unwrap_or(0);
            let prio = String::from(parts[1]);
            let state = String::from(parts[2]);
            let ticks = parts[3].parse::<u64>().unwrap_or(0);
            let name = parts[4..].join(" ");
            stats.tasks.push(TaskInfo {
                pid,
                priority: prio,
                state,
                cpu_ticks: ticks,
                name,
            });
        }
    }
}

impl SysmonApp {
    pub fn reload_data(&mut self, cx: &mut Ctx) {
        if let Some(mem_bytes) = cx.platform().read_file("/proc/meminfo") {
            parse_proc_meminfo(&mem_bytes, &mut self.stats);
        }
        if let Some(cpu_bytes) = cx.platform().read_file("/proc/cpuinfo") {
            parse_proc_cpuinfo(&cpu_bytes, &mut self.stats);
        }
        if let Some(task_bytes) = cx.platform().read_file("/proc/tasks") {
            parse_proc_tasks(&task_bytes, &mut self.stats);
        }
        self.stats.uptime_secs = cx.platform().uptime_ms() / 1000;

        self.update_views(cx);
    }

    pub fn update_views(&mut self, cx: &mut Ctx) {
        let win = self.win;
        let Some(ui) = cx.ui(win) else { return };

        // CPU text
        let cpu_info = format!(
            "{} @ {} MHz (SMP: {} active core(s))",
            if self.stats.cpu_brand.is_empty() {
                "x86_64 Processor"
            } else {
                &self.stats.cpu_brand
            },
            self.stats.cpu_mhz,
            self.stats.cpus_online.max(1)
        );
        ui.set_text(self.cpu_label, &cpu_info);

        // Memory text & bar
        let used_mb = self.stats.mem_used_kb / 1024;
        let total_mb = self.stats.mem_total_kb / 1024;
        let free_mb = self.stats.mem_free_kb / 1024;
        let pct = if total_mb > 0 {
            (used_mb * 100) / total_mb
        } else {
            0
        };
        let mem_info = format!(
            "{} MB used of {} MB ({}% used, {} MB free)",
            used_mb, total_mb, pct, free_mb
        );
        ui.set_text(self.mem_label, &mem_info);

        // Adjust bar fill
        let bar_width_px = ((pct.min(100) as i32 * 580) / 100).max(8);
        ui.size(self.mem_bar, Length::Px(bar_width_px), Length::Fill(1));

        // System labels
        let uptime_str = format!("Uptime: {}m {}s", self.stats.uptime_secs / 60, self.stats.uptime_secs % 60);
        ui.set_text(self.uptime_label, &uptime_str);
        let task_cnt = format!("Active tasks: {}", self.stats.tasks.len());
        ui.set_text(self.tasks_count_label, &task_cnt);

        // Process list update
        let list_items: Vec<ListItem> = self
            .stats
            .tasks
            .iter()
            .map(|t| {
                let pid_s = format!("{}", t.pid);
                let ticks_s = format!("{}", t.cpu_ticks);
                ListItem::new(&[
                    &pid_s,
                    &t.name,
                    &t.state,
                    &t.priority,
                    &ticks_s,
                ])
                .icon(Icon::Activity, None)
            })
            .collect();
        if let Some(items) = ui.list_items_mut(self.proc_list) {
            *items = list_items;
        }

        // Hardware details
        let frames_str = format!(
            "Frames Used: {} ({} KiB)\nFrames Free: {} ({} KiB)\nPage Size: 4096 bytes",
            self.stats.frames_used,
            self.stats.frames_used * 4,
            self.stats.frames_free,
            self.stats.frames_free * 4
        );
        ui.set_text(self.hw_frames_detail, &frames_str);
    }

    pub fn switch_tab(&mut self, cx: &mut Ctx, tab: usize) {
        self.active_tab = tab;
        let win = self.win;
        let Some(ui) = cx.ui(win) else { return };
        ui.set_visible(self.page_overview, tab == 0);
        ui.set_visible(self.page_procs, tab == 1);
        ui.set_visible(self.page_hw, tab == 2);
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
        ui.padding(root, Insets::new(16, 16, 16, 16));
        ui.gap(root, 12);

        // Header with Tabs & Refresh
        let header = ui.row(root);
        ui.align(header, Align::SpaceBetween, Align::Center);
        ui.size(header, Length::Fill(1), Length::Px(36));

        let tabs = ui.row(header);
        ui.gap(tabs, 6);
        self.tab_overview_btn = ui.button(tabs, "Overview", ButtonKind::Primary);
        self.tab_procs_btn = ui.button(tabs, "Processes", ButtonKind::Secondary);
        self.tab_hw_btn = ui.button(tabs, "Hardware", ButtonKind::Secondary);

        let actions = ui.row(header);
        ui.gap(actions, 8);
        self.refresh_btn = ui.button(actions, "Refresh", ButtonKind::Secondary);
        self.kill_btn = ui.button(actions, "End Task", ButtonKind::Danger);

        // Page 0: Overview
        self.page_overview = ui.column(root);
        ui.size(self.page_overview, Length::Fill(1), Length::Fill(1));
        ui.gap(self.page_overview, 12);

        let cpu_card = ui.container(
            self.page_overview,
            Axis::Column,
            BoxStyle {
                bg: Some(c.surface),
                border: Some(c.hairline),
                radius: theme.radius.md,
            },
        );
        ui.padding(cpu_card, Insets::new(14, 14, 14, 14));
        ui.gap(cpu_card, 6);
        ui.label(cpu_card, "Processor (CPU & SMP)", TextRole::Title);
        self.cpu_label = ui.label(cpu_card, "Scanning CPU...", TextRole::Body);

        let mem_card = ui.container(
            self.page_overview,
            Axis::Column,
            BoxStyle {
                bg: Some(c.surface),
                border: Some(c.hairline),
                radius: theme.radius.md,
            },
        );
        ui.padding(mem_card, Insets::new(14, 14, 14, 14));
        ui.gap(mem_card, 8);
        ui.label(mem_card, "Memory (Physical RAM)", TextRole::Title);
        self.mem_label = ui.label(mem_card, "Calculating...", TextRole::Body);

        // Progress bar background container
        let bar_bg = ui.container(
            mem_card,
            Axis::Row,
            BoxStyle {
                bg: Some(c.field),
                border: Some(c.hairline),
                radius: theme.radius.sm,
            },
        );
        ui.size(bar_bg, Length::Fill(1), Length::Px(16));
        self.mem_bar = ui.container(
            bar_bg,
            Axis::Row,
            BoxStyle {
                bg: Some(c.accent),
                border: None,
                radius: theme.radius.sm,
            },
        );
        ui.size(self.mem_bar, Length::Px(50), Length::Fill(1));

        let sys_row = ui.row(self.page_overview);
        ui.gap(sys_row, 12);
        self.uptime_label = ui.label(sys_row, "Uptime: 0s", TextRole::Secondary);
        self.tasks_count_label = ui.label(sys_row, "Active tasks: 0", TextRole::Secondary);

        // Page 1: Processes
        self.page_procs = ui.column(root);
        ui.size(self.page_procs, Length::Fill(1), Length::Fill(1));
        ui.gap(self.page_procs, 8);
        ui.set_visible(self.page_procs, false);

        let proc_cols = vec![
            Column::new("PID", Length::Px(50)),
            Column::new("Name", Length::Fill(1)),
            Column::new("State", Length::Px(80)),
            Column::new("Priority", Length::Px(80)),
            Column::new("CPU Ticks", Length::Px(90)),
        ];
        self.proc_list = ui.list(self.page_procs, proc_cols, true, Vec::new(), 28);

        // Page 2: Hardware
        self.page_hw = ui.column(root);
        ui.size(self.page_hw, Length::Fill(1), Length::Fill(1));
        ui.gap(self.page_hw, 12);
        ui.set_visible(self.page_hw, false);

        let hw_card = ui.container(
            self.page_hw,
            Axis::Column,
            BoxStyle {
                bg: Some(c.surface),
                border: Some(c.hairline),
                radius: theme.radius.md,
            },
        );
        ui.padding(hw_card, Insets::new(14, 14, 14, 14));
        ui.gap(hw_card, 6);
        ui.label(hw_card, "Hardware Architecture & Features", TextRole::Title);
        self.hw_cpu_flags = ui.label(hw_card, "Architecture: x86_64\nInstruction sets: FPU, TSC, APIC, MTRR, SSE, SSE2, AVX, AVX2, AES, NX", TextRole::Body);

        let frames_card = ui.container(
            self.page_hw,
            Axis::Column,
            BoxStyle {
                bg: Some(c.surface),
                border: Some(c.hairline),
                radius: theme.radius.md,
            },
        );
        ui.padding(frames_card, Insets::new(14, 14, 14, 14));
        ui.gap(frames_card, 6);
        ui.label(frames_card, "Physical Memory Frames & Allocator", TextRole::Title);
        self.hw_frames_detail = ui.label(frames_card, "4 KiB Paging: Active", TextRole::Body);
        self.hw_mem_regions = ui.label(frames_card, "NUMA / Memory Regions: Unified", TextRole::Secondary);

        self.win = cx.open_window(
            WindowSpec::new("System Monitor", 640, 440),
            ui,
        );

        self.reload_data(cx);
    }

    fn event(&mut self, cx: &mut Ctx, win: WinId, ev: &AppEvent) {
        match ev {
            AppEvent::Action(Action::Clicked(node)) => {
                let node = *node;
                if node == self.tab_overview_btn {
                    self.switch_tab(cx, 0);
                } else if node == self.tab_procs_btn {
                    self.switch_tab(cx, 1);
                } else if node == self.tab_hw_btn {
                    self.switch_tab(cx, 2);
                } else if node == self.refresh_btn {
                    self.reload_data(cx);
                } else if node == self.kill_btn {
                    if let Some(pid) = self.selected_pid {
                        let _ = pid;
                        self.reload_data(cx);
                    }
                }
            }
            AppEvent::Action(Action::Selected(id, index)) if *id == self.proc_list => {
                if let Some(t) = self.stats.tasks.get(*index) {
                    self.selected_pid = Some(t.pid);
                }
            }
            AppEvent::CloseRequested if win == self.win => {
                cx.close_window(win);
            }
            _ => {}
        }
    }

    fn tick(&mut self, cx: &mut Ctx) {
        self.last_tick = self.last_tick.wrapping_add(1);
        if self.last_tick % 60 == 0 {
            self.reload_data(cx);
        }
    }
}
