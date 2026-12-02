// SPDX-License-Identifier: AGPL-3.0-only
//! Compositor and window manager for ospab.os (server side of [`crate::proto`]).
//!
//! Windows 11 / KDE Plasma inspired desktop environment with an Endless Spatial Canvas:
//! - Bottom Taskbar with Start (Aet) menu, search, task view, window tabs with active indicators, system tray & calendar.
//! - Aero Snap (edge snapping to left/right/maximize with acrylic preview overlay).
//! - Quick Settings flyout with interactive volume slider and toggles.
//! - Calendar & Clock flyout with monthly grid.
//! - Toast notifications system.
//! - Desktop right-click context menu.
//! - Endless 2D Canvas with smooth camera lerp, spatial navigation (Aet + Arrows) and minimap radar.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::canvas::Canvas;
use crate::color::Color;
use crate::cursor;
use crate::damage::Damage;
use crate::event::{CursorShape, Event, Key, Modifiers, MouseButton};
use crate::geom::{Point, Rect};
use crate::icons::{self, Icon};
use crate::math;
use crate::menu::{MenuItem};
use crate::proto::{Bus, SharedSurface, ToClient, ToServer, WinId};
use crate::shadow::{Shadow, ShadowCache};
use crate::surface::Surface;
use crate::text::TextEngine;
use crate::theme::Theme;

pub const TASKBAR_H: i32 = 46;

/// Shell status shown in the taskbar tray (provided by the session).
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShellStatus {
    pub clock: String,
    /// "10.0.2.15", "Offline", ...
    pub net: String,
    pub net_up: bool,
    pub ostp: bool,
    pub volume: Option<u8>,
}

#[derive(Clone, Debug)]
pub struct DockItem {
    pub name: String,
    pub icon: Icon,
    pub running: bool,
}

/// Actions the shell chrome emits to the system session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShellAction {
    Launcher(usize),
    Dock(usize),
    Status,
    Clock,
    Logout,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShellFlyout {
    None,
    Start,
    QuickSettings,
    Calendar,
    ContextMenu { x: i32, y: i32 },
}

#[derive(Clone, Copy, Debug, PartialEq)]
enum Grab {
    Move { id: WinId, dx: i32, dy: i32 },
    Resize { id: WinId, edges: u8, start: Rect, px: i32, py: i32 },
    PanCanvas { start_px: i32, start_py: i32, start_cam_x: f32, start_cam_y: f32 },
    VolumeSlider,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Left,
    Right,
    Up,
    Down,
}

fn arrow_dir(k: Key) -> Option<Direction> {
    match k {
        Key::Left => Some(Direction::Left),
        Key::Right => Some(Direction::Right),
        Key::Up => Some(Direction::Up),
        Key::Down => Some(Direction::Down),
        _ => None,
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SnapSide {
    Left,
    Right,
    Maximize,
    Restore,
}

#[derive(Clone, Debug)]
pub struct Toast {
    pub title: String,
    pub body: String,
    pub icon: Icon,
    pub expire_at: u64,
}

const E_L: u8 = 1;
const E_R: u8 = 2;
const E_T: u8 = 4;
const E_B: u8 = 8;
const RESIZE_OUT: i32 = 6;
const RESIZE_IN: i32 = 3;

pub struct WmWindow {
    pub id: WinId,
    pub title: String,
    pub icon: Icon,
    pub rect: Rect,
    pub min: (i32, i32),
    pub surface: SharedSurface,
    pub minimized: bool,
    pub saved: Option<Rect>,
    pub focused: bool,
    pub cursor: CursorShape,
    pub resizable: bool,
    mapped: bool,
}

pub struct Desktop {
    pub width: i32,
    pub height: i32,
    pub back: Surface,
    pub windows: Vec<WmWindow>,
    /// Stacking order, last = topmost.
    pub order: Vec<WinId>,
    shadows: ShadowCache,
    pub cursor: Point,
    pub cursor_shape: CursorShape,
    pub show_cursor: bool,
    grab: Option<Grab>,
    capture: Option<WinId>,
    hover_win: Option<WinId>,
    buttons: u8,
    pub mods: Modifiers,

    // Taskbar and Flyouts
    pub flyout: ShellFlyout,
    pub search_input: String,
    pub snap_preview: Option<Rect>,
    pub overview_mode: bool,
    pub toasts: Vec<Toast>,
    pub launcher_items: Vec<MenuItem>,
    pub dock: Vec<DockItem>,
    pub status: ShellStatus,
    pub actions: Vec<ShellAction>,
    switcher: Option<usize>,
    damage: Damage,
    placed: i32,

    // Endless Spatial Canvas Camera & Zoom
    pub cam_x: f32,
    pub cam_y: f32,
    pub target_cam_x: f32,
    pub target_cam_y: f32,
    pub zoom: f32,
    pub target_zoom: f32,
    last_click_pos: Point,
    last_click_win: Option<WinId>,

    // Aet / Meta Key tap vs hold combo detection
    aet_down: bool,
    aet_combo: bool,
    /// Arrow key held right now: a window created meanwhile opens on that side of the focused one.
    held_dir: Option<Direction>,

    // Hover detection on Taskbar & Flyouts
    hover_start: bool,
    hover_search: bool,
    hover_overview: bool,
    hover_taskbar_item: Option<WinId>,
    hover_dock_item: Option<usize>,
    hover_tray: bool,
    hover_clock: bool,
    hover_peek: bool,
    start_hover_app: Option<usize>,
    start_hover_power: bool,
    quick_hover_tile: Option<usize>,
    ctx_hover_item: Option<usize>,
}

impl Desktop {
    pub fn new(width: i32, height: i32) -> Desktop {
        let mut d = Desktop {
            width, height, back: Surface::new(width, height), windows: Vec::new(), order: Vec::new(),
            shadows: ShadowCache::new(), cursor: Point::new(width / 2, height / 2), cursor_shape: CursorShape::Arrow,
            show_cursor: true, grab: None, capture: None, hover_win: None, buttons: 0, mods: Modifiers::NONE,
            flyout: ShellFlyout::None, search_input: String::new(), snap_preview: None, overview_mode: false,
            toasts: Vec::new(), launcher_items: Vec::new(), dock: Vec::new(), status: ShellStatus::default(),
            actions: Vec::new(), switcher: None, damage: Damage::new(), placed: 0,
            cam_x: 0.0, cam_y: 0.0, target_cam_x: 0.0, target_cam_y: 0.0,
            zoom: 1.0, target_zoom: 1.0,
            last_click_pos: Point::new(0, 0), last_click_win: None,
            aet_down: false, aet_combo: false, held_dir: None,
            hover_start: false, hover_search: false, hover_overview: false, hover_taskbar_item: None,
            hover_dock_item: None,
            hover_tray: false, hover_clock: false, hover_peek: false, start_hover_app: None,
            start_hover_power: false, quick_hover_tile: None, ctx_hover_item: None,
        };
        d.damage.max_rects = 32;
        d.damage.add(Rect::from_size(width, height));
        d
    }

    pub fn screen(&self) -> Rect { Rect::from_size(self.width, self.height) }
    pub fn invalidate_all(&mut self) { self.damage.add(self.screen()); }

    /// Area windows maximize into (full screen above bottom taskbar).
    pub fn work_area(&self, _theme: &Theme) -> Rect {
        Rect::new(0, 0, self.width, (self.height - TASKBAR_H).max(0))
    }

    pub fn taskbar_rect(&self) -> Rect {
        Rect::new(0, self.height - TASKBAR_H, self.width, TASKBAR_H)
    }

    pub fn taskbar_layout(&self, avail: i32, count: usize) -> (i32, bool, usize) {
        if count == 0 || avail <= 0 { return (0, false, 0); }
        let per_tab = avail / count as i32;
        if per_tab >= 80 {
            (per_tab.min(160), false, count)
        } else {
            let icon_w = per_tab.clamp(32, 42);
            let mut visible = (avail / icon_w) as usize;
            if visible < count {
                visible = ((avail - 38) / icon_w).max(1) as usize;
            }
            (icon_w, true, visible.min(count))
        }
    }

    pub fn start_menu_rect(&self) -> Rect {
        Rect::new(8, (self.height - TASKBAR_H - 450).max(10), 360, 442)
    }

    pub fn quick_settings_rect(&self) -> Rect {
        Rect::new((self.width - 328).max(10), (self.height - TASKBAR_H - 260).max(10), 318, 250)
    }

    pub fn calendar_rect(&self) -> Rect {
        Rect::new((self.width - 280).max(10), (self.height - TASKBAR_H - 280).max(10), 270, 270)
    }

    pub fn context_menu_rect(&self, x: i32, y: i32) -> Rect {
        let (w, h) = (200, 190);
        let rx = x.min(self.width - w - 8).max(8);
        let ry = y.min(self.height - TASKBAR_H - h - 8).max(8);
        Rect::new(rx, ry, w, h)
    }

    pub fn radar_rect(&self) -> Rect {
        Rect::new(self.width - 128, self.height - TASKBAR_H - 84, 120, 76)
    }

    /// Change the screen size (display mode switch).
    pub fn resize_screen(&mut self, w: i32, h: i32, bus: &mut Bus, theme: &Theme) {
        self.width = w;
        self.height = h;
        self.back = Surface::new(w, h);
        let wa = self.work_area(theme);
        for win in self.windows.iter_mut() {
            if win.saved.is_some() {
                win.rect = wa;
                bus.to_client.push_back(ToClient::Configure { id: win.id, w: win.rect.w, h: win.rect.h });
            }
        }
        self.cursor = Point::new(self.cursor.x.min(w - 1), self.cursor.y.min(h - 1));
        self.invalidate_all();
    }

    fn idx(&self, id: WinId) -> Option<usize> { self.windows.iter().position(|w| w.id == id) }
    pub fn window(&self, id: WinId) -> Option<&WmWindow> { self.windows.iter().find(|w| w.id == id) }

    #[inline]
    pub fn window_screen_rect(&self, w: &WmWindow) -> Rect {
        if (self.zoom - 1.0).abs() < 0.005 {
            Rect::new(
                w.rect.x - math::round(self.cam_x),
                w.rect.y - math::round(self.cam_y),
                w.rect.w,
                w.rect.h,
            )
        } else {
            let scx = self.width as f32 * 0.5;
            let scy = (self.height - TASKBAR_H) as f32 * 0.5;
            let cx = self.cam_x + scx;
            let cy = self.cam_y + scy;
            let sx = math::round(scx + (w.rect.x as f32 - cx) * self.zoom);
            let sy = math::round(scy + (w.rect.y as f32 - cy) * self.zoom);
            let sw = math::round(w.rect.w as f32 * self.zoom).max(48);
            let sh = math::round(w.rect.h as f32 * self.zoom).max(36);
            Rect::new(sx, sy, sw, sh)
        }
    }

    fn extent(r: Rect) -> Rect { r.outset(40).offset(0, 12) }

    fn damage_win(&mut self, id: WinId) {
        if let Some(i) = self.idx(id) {
            let sr = self.window_screen_rect(&self.windows[i]);
            self.damage.add(Self::extent(sr));
        }
    }

    pub fn center_on_window(&mut self, id: WinId) {
        if let Some(w) = self.window(id) {
            let (rx, ry, rw, rh) = (w.rect.x, w.rect.y, w.rect.w, w.rect.h);
            self.target_cam_x = (rx + rw / 2 - self.width / 2) as f32;
            self.target_cam_y = (ry + rh / 2 - (self.height - TASKBAR_H) / 2) as f32;
        }
    }

    pub fn snap_focused(&mut self, side: SnapSide, bus: &mut Bus, theme: &Theme) {
        let Some(id) = self.focused() else { return };
        let Some(i) = self.idx(id) else { return };
        if !self.windows[i].resizable { return; }
        let wa = self.work_area(theme);
        self.damage_win(id);
        let w = &mut self.windows[i];
        if w.saved.is_none() {
            w.saved = Some(w.rect);
        }
        let cam_ix = math::round(self.cam_x);
        let cam_iy = math::round(self.cam_y);
        match side {
            SnapSide::Left => w.rect = Rect::new(cam_ix, cam_iy, self.width / 2, wa.h),
            SnapSide::Right => w.rect = Rect::new(cam_ix + self.width / 2, cam_iy, self.width / 2, wa.h),
            SnapSide::Maximize => w.rect = Rect::new(cam_ix, cam_iy, wa.w, wa.h),
            SnapSide::Restore => {
                if let Some(saved) = w.saved.take() {
                    w.rect = saved;
                }
            }
        }
        let (nw, nh) = (w.rect.w, w.rect.h);
        bus.to_client.push_back(ToClient::Configure { id, w: nw, h: nh });
        self.damage_win(id);
        self.invalidate_all();
    }

    pub fn tick(&mut self, now: u64) {
        // Camera smooth lerp
        let dx = self.target_cam_x - self.cam_x;
        let dy = self.target_cam_y - self.cam_y;
        if dx.abs() > 0.5 || dy.abs() > 0.5 {
            let factor = 0.28;
            self.cam_x += dx * factor;
            self.cam_y += dy * factor;
            self.invalidate_all();
        } else if self.cam_x != self.target_cam_x || self.cam_y != self.target_cam_y {
            self.cam_x = self.target_cam_x;
            self.cam_y = self.target_cam_y;
            self.invalidate_all();
        }

        // Zoom smooth lerp
        let dz = self.target_zoom - self.zoom;
        if dz.abs() > 0.004 {
            self.zoom += dz * 0.25;
            self.invalidate_all();
        } else if self.zoom != self.target_zoom {
            self.zoom = self.target_zoom;
            self.invalidate_all();
        }

        // Expire toast notifications
        let old_count = self.toasts.len();
        self.toasts.retain(|t| t.expire_at > now);
        if self.toasts.len() != old_count {
            self.invalidate_all();
        }
    }

    pub fn toggle_overview(&mut self) {
        if self.overview_mode || self.target_zoom < 0.85 {
            self.target_zoom = 1.0;
            self.overview_mode = false;
            if let Some(f) = self.focused() {
                self.center_on_window(f);
            }
        } else {
            self.target_zoom = 0.55;
            self.overview_mode = true;
        }
        self.invalidate_all();
    }

    pub fn push_toast(&mut self, title: &str, body: &str, icon: Icon, duration_ms: u64, now: u64) {
        self.toasts.push(Toast {
            title: title.into(),
            body: body.into(),
            icon,
            expire_at: now + duration_ms,
        });
        self.invalidate_all();
    }

    pub fn navigate_direction(&mut self, dir: Direction, bus: &mut Bus, theme: &Theme) {
        let Some(cur_id) = self.focused().or_else(|| self.order.last().copied()) else { return };
        let Some(cur_win) = self.window(cur_id) else { return };
        let cur_c = cur_win.rect.center();

        let mut best_id: Option<WinId> = None;
        let mut best_score = i64::MAX;

        for w in &self.windows {
            if w.id == cur_id || !w.mapped || w.minimized { continue; }
            let c = w.rect.center();
            let dx = c.x - cur_c.x;
            let dy = c.y - cur_c.y;

            let in_dir = match dir {
                Direction::Left => dx < 0,
                Direction::Right => dx > 0,
                Direction::Up => dy < 0,
                Direction::Down => dy > 0,
            };

            if !in_dir { continue; }

            let (primary, secondary) = match dir {
                Direction::Left | Direction::Right => (dx.abs() as i64, dy.abs() as i64),
                Direction::Up | Direction::Down => (dy.abs() as i64, dx.abs() as i64),
            };

            let score = primary * primary + secondary * secondary * 3;
            if score < best_score {
                best_score = score;
                best_id = Some(w.id);
            }
        }

        if let Some(target_id) = best_id {
            self.activate(target_id, bus, theme);
            self.center_on_window(target_id);
        }
    }

    /// Where a new `w`x`h` window goes on the endless desk: next to the focused window on side
    /// `dir`, top or left edges aligned, never overlapping another window (it moves further in
    /// that direction until there is room). The first window sits in the middle of the view.
    fn place_new(&self, w: i32, h: i32, dir: Direction) -> Rect {
        const GAP: i32 = 48;
        let anchor = self.focused().or_else(|| self.order.last().copied()).and_then(|id| self.window(id)).map(|f| f.rect);
        let Some(a) = anchor else {
            let vx = math::round(self.cam_x) + (self.width - w) / 2;
            let vy = math::round(self.cam_y) + (self.height - TASKBAR_H - h) / 2;
            return Rect::new(vx, vy.max(math::round(self.cam_y) + 16), w, h);
        };
        let mut r = match dir {
            Direction::Right => Rect::new(a.right() + GAP, a.y, w, h),
            Direction::Left => Rect::new(a.x - GAP - w, a.y, w, h),
            Direction::Down => Rect::new(a.x, a.bottom() + GAP, w, h),
            Direction::Up => Rect::new(a.x, a.y - GAP - h, w, h),
        };
        // Step past every window in the way (bounded: the desk has a finite number of windows).
        for _ in 0..self.windows.len() + 1 {
            let hit = self.windows.iter().filter(|o| o.mapped).map(|o| o.rect).find(|o| o.outset(GAP / 2).intersects(&r));
            let Some(o) = hit else { break };
            r = match dir {
                Direction::Right => Rect::new(o.right() + GAP, r.y, w, h),
                Direction::Left => Rect::new(o.x - GAP - w, r.y, w, h),
                Direction::Down => Rect::new(r.x, o.bottom() + GAP, w, h),
                Direction::Up => Rect::new(r.x, o.y - GAP - h, w, h),
            };
        }
        r
    }

    fn visible(&self, id: WinId) -> bool {
        self.window(id).map_or(false, |w| w.mapped && !w.minimized)
    }

    pub fn focused(&self) -> Option<WinId> { self.windows.iter().find(|w| w.focused).map(|w| w.id) }

    /// Raise, un-minimise and focus a window.
    pub fn activate(&mut self, id: WinId, bus: &mut Bus, _theme: &Theme) {
        let Some(i) = self.idx(id) else { return };
        self.windows[i].minimized = false;
        let cam_ix = math::round(self.cam_x);
        let cam_iy = math::round(self.cam_y);
        for w in self.windows.iter_mut() {
            let f = w.id == id;
            if w.focused != f {
                w.focused = f;
                bus.to_client.push_back(ToClient::Focus { id: w.id, focused: f });
                let sr = Rect::new(w.rect.x - cam_ix, w.rect.y - cam_iy, w.rect.w, w.rect.h);
                self.damage.add(Self::extent(sr));
            }
        }
        self.order.retain(|&o| o != id);
        self.order.push(id);
        self.damage_win(id);
        self.damage_taskbar();
    }

    fn focus_next(&mut self, bus: &mut Bus, theme: &Theme) {
        let next = self.order.iter().rev().copied().find(|&o| self.visible(o) && !self.windows[self.idx(o).unwrap()].focused);
        for w in self.windows.iter_mut() {
            if w.focused && (w.minimized || Some(w.id) != next) {
                w.focused = false;
                bus.to_client.push_back(ToClient::Focus { id: w.id, focused: false });
            }
        }
        if let Some(n) = next { self.activate(n, bus, theme); }
        self.damage_taskbar();
    }

    pub fn damage_taskbar(&mut self) {
        self.damage.add(self.taskbar_rect());
    }

    pub fn set_dock_running(&mut self, running: &[bool]) {
        let mut changed = false;
        for (d, &r) in self.dock.iter_mut().zip(running.iter()) {
            if d.running != r { d.running = r; changed = true; }
        }
        if changed { self.damage_taskbar(); }
    }

    pub fn set_status(&mut self, s: ShellStatus, _theme: &Theme) {
        if s != self.status {
            self.status = s;
            self.damage_taskbar();
        }
    }

    fn edges_at(&self, i: usize, x: i32, y: i32) -> u8 {
        let w = &self.windows[i];
        if w.saved.is_some() || !w.resizable { return 0; }
        let r = self.window_screen_rect(w);
        if !r.outset(RESIZE_OUT).contains(x, y) || r.inset(RESIZE_IN).contains(x, y) { return 0; }
        let corner = 14;
        let mut e = 0;
        if x < r.x + RESIZE_IN || (x < r.x + corner && (y < r.y + RESIZE_IN || y >= r.bottom() - RESIZE_IN)) { e |= E_L; }
        if x >= r.right() - RESIZE_IN || (x >= r.right() - corner && (y < r.y + RESIZE_IN || y >= r.bottom() - RESIZE_IN)) { e |= E_R; }
        if y < r.y + RESIZE_IN || (y < r.y + corner && (x < r.x + RESIZE_IN || x >= r.right() - RESIZE_IN)) { e |= E_T; }
        if y >= r.bottom() - RESIZE_IN || (y >= r.bottom() - corner && (x < r.x + RESIZE_IN || x >= r.right() - RESIZE_IN)) { e |= E_B; }
        e
    }

    fn edge_cursor(e: u8) -> CursorShape {
        match e {
            x if x == E_L | E_T || x == E_R | E_B => CursorShape::ResizeNwse,
            x if x == E_R | E_T || x == E_L | E_B => CursorShape::ResizeNesw,
            E_L | E_R => CursorShape::ResizeH,
            _ => CursorShape::ResizeV,
        }
    }

    fn window_at(&self, x: i32, y: i32, with_border: bool) -> Option<usize> {
        for &id in self.order.iter().rev() {
            let i = self.idx(id).unwrap();
            let w = &self.windows[i];
            if !w.mapped || w.minimized { continue; }
            let sr = self.window_screen_rect(w);
            let r = if with_border && w.saved.is_none() { sr.outset(RESIZE_OUT) } else { sr };
            if r.contains(x, y) { return Some(i); }
        }
        None
    }

    fn set_cursor_shape(&mut self, s: CursorShape) {
        if s != self.cursor_shape {
            self.damage.add(cursor::bounds(self.cursor_shape, self.cursor.x, self.cursor.y));
            self.cursor_shape = s;
            self.damage.add(cursor::bounds(s, self.cursor.x, self.cursor.y));
        }
    }

    fn send_input(&mut self, i: usize, ev: Event, bus: &mut Bus) {
        let w = &self.windows[i];
        let sr = self.window_screen_rect(w);
        let ev = ev.translated(-sr.x, -sr.y);
        bus.to_client.push_back(ToClient::Input { id: w.id, ev });
    }

    pub fn toggle_flyout(&mut self, target: ShellFlyout) {
        if self.flyout == target {
            self.flyout = ShellFlyout::None;
        } else {
            self.flyout = target;
            if target == ShellFlyout::Start {
                self.search_input.clear();
            }
        }
        self.invalidate_all();
    }

    pub fn open_launcher(&mut self, _text: &mut TextEngine, _theme: &Theme) {
        self.toggle_flyout(ShellFlyout::Start);
    }

    fn switch_list(&self) -> Vec<WinId> {
        self.order.iter().rev().copied().filter(|&id| self.window(id).map_or(false, |w| w.mapped)).collect()
    }

    fn switcher_rect(&self, n: usize) -> Rect {
        let item = 104;
        let w = n as i32 * item + 24;
        Rect::new((self.width - w) / 2, (self.height - 128) / 2, w, 128)
    }

    /// Feed a device event (screen coordinates).
    pub fn handle(&mut self, ev: &Event, bus: &mut Bus, text: &mut TextEngine, theme: &Theme) {
        if let Some((x, y)) = ev.pos() {
            let (x, y) = (x.clamp(0, self.width - 1), y.clamp(0, self.height - 1));
            if x != self.cursor.x || y != self.cursor.y {
                self.damage.add(cursor::bounds(self.cursor_shape, self.cursor.x, self.cursor.y));
                self.cursor = Point::new(x, y);
                self.damage.add(cursor::bounds(self.cursor_shape, x, y));
            }
        }
        let (px, py) = (self.cursor.x, self.cursor.y);
        let ev = ev.translated(0, 0);
        match ev {
            Event::PointerDown { button: MouseButton::Left, .. } => self.buttons |= 1,
            Event::PointerUp { button: MouseButton::Left, .. } => self.buttons &= !1,
            Event::PointerDown { button: MouseButton::Right, .. } => self.buttons |= 2,
            Event::PointerUp { button: MouseButton::Right, .. } => self.buttons &= !2,
            _ => {}
        }

        if let Event::KeyDown { mods, .. } | Event::KeyUp { mods, .. } = ev {
            self.mods = mods;
        }
        // Remember a held arrow for the placement of the next window.
        match ev {
            Event::KeyDown { key, .. } => if let Some(d) = arrow_dir(key) { self.held_dir = Some(d); },
            Event::KeyUp { key, .. } => if arrow_dir(key).is_some() && arrow_dir(key) == self.held_dir { self.held_dir = None; },
            _ => {}
        }

        // ── Keyboard shell shortcuts ──────────────────────────────────────────
        if let Event::KeyDown { key, mods, .. } = ev {
            // Track Aet/Meta tap vs combo
            if key == Key::Meta {
                self.aet_down = true;
                self.aet_combo = false;
                return;
            }
            if self.aet_down {
                self.aet_combo = true;
            }

            // Aet + Digit (1..9): Launch or switch dock item
            if mods.meta {
                if let Key::Char(c) = key {
                    if ('1'..='9').contains(&c) {
                        let idx = (c as u8 - b'1') as usize;
                        self.actions.push(ShellAction::Dock(idx));
                        return;
                    }
                }
            }

            // Aet + Space / Aet + O: Toggle Endless Canvas Overview
            if mods.meta && (key == Key::Char(' ') || key == Key::Char('o') || key == Key::Char('O')) {
                self.toggle_overview();
                return;
            }

            // Aet + D: Show Desktop / Minimize All
            if mods.meta && (key == Key::Char('d') || key == Key::Char('D')) {
                let any_unminimized = self.windows.iter().any(|w| w.mapped && !w.minimized);
                for w in self.windows.iter_mut() {
                    if w.mapped {
                        w.minimized = any_unminimized;
                    }
                }
                if any_unminimized {
                    for w in self.windows.iter_mut() {
                        if w.focused {
                            w.focused = false;
                            bus.to_client.push_back(ToClient::Focus { id: w.id, focused: false });
                        }
                    }
                } else {
                    self.focus_next(bus, theme);
                }
                self.invalidate_all();
                return;
            }

            // Aet + Q / Alt + F4: Close active window
            if (mods.meta && (key == Key::Char('q') || key == Key::Char('Q'))) || (mods.alt && key == Key::F(4)) {
                if let Some(f) = self.focused() {
                    bus.to_client.push_back(ToClient::CloseRequested { id: f });
                }
                return;
            }

            // Aet + S: Open Settings
            if mods.meta && (key == Key::Char('s') || key == Key::Char('S')) {
                self.actions.push(ShellAction::Launcher(6));
                return;
            }

            // Aet + T: Open Terminal
            if mods.meta && (key == Key::Char('t') || key == Key::Char('T')) {
                self.actions.push(ShellAction::Launcher(0));
                return;
            }

            // Aet + E: Open Files
            if mods.meta && (key == Key::Char('e') || key == Key::Char('E')) {
                self.actions.push(ShellAction::Launcher(1));
                return;
            }

            // Aet + B / Aet + W: Open Browser (Surf)
            if mods.meta && (key == Key::Char('b') || key == Key::Char('B') || key == Key::Char('w') || key == Key::Char('W')) {
                self.actions.push(ShellAction::Launcher(3));
                return;
            }

            // Aet + A: Toggle Quick Settings / Action Center
            if mods.meta && (key == Key::Char('a') || key == Key::Char('A')) {
                self.toggle_flyout(ShellFlyout::QuickSettings);
                return;
            }

            // Aet + C: Toggle Calendar
            if mods.meta && (key == Key::Char('c') || key == Key::Char('C')) {
                self.toggle_flyout(ShellFlyout::Calendar);
                return;
            }

            // Aet + Home: Reset canvas camera origin
            if mods.meta && key == Key::Home {
                self.target_cam_x = 0.0;
                self.target_cam_y = 0.0;
                self.invalidate_all();
                return;
            }

            // Aet + Arrow: move to the nearest window in that direction on the endless desk.
            if mods.meta && !mods.ctrl {
                if let Some(d) = arrow_dir(key) {
                    self.navigate_direction(d, bus, theme);
                    return;
                }
            }

            // Aet + Ctrl + Arrow: fit the focused window to the left/right half or the whole view.
            if mods.meta && mods.ctrl {
                match key {
                    Key::Left => { self.snap_focused(SnapSide::Left, bus, theme); return; }
                    Key::Right => { self.snap_focused(SnapSide::Right, bus, theme); return; }
                    Key::Up => { self.snap_focused(SnapSide::Maximize, bus, theme); return; }
                    Key::Down => { self.snap_focused(SnapSide::Restore, bus, theme); return; }
                    _ => {}
                }
            }

            // Overview Mode Spatial Keyboard Navigation
            if (self.overview_mode || self.zoom < 0.85) && self.flyout == ShellFlyout::None {
                match key {
                    Key::Left => { self.navigate_direction(Direction::Left, bus, theme); return; }
                    Key::Right => { self.navigate_direction(Direction::Right, bus, theme); return; }
                    Key::Up => { self.navigate_direction(Direction::Up, bus, theme); return; }
                    Key::Down => { self.navigate_direction(Direction::Down, bus, theme); return; }
                    Key::Enter | Key::Escape => {
                        self.toggle_overview();
                        return;
                    }
                    _ => {}
                }
            }

            // Alt+Tab / Aet+Tab Window Switcher
            if key == Key::Tab && (mods.alt || mods.meta) {
                let list = self.switch_list();
                if list.is_empty() { return; }
                let n = list.len();
                let cur = self.switcher.unwrap_or(0);
                let next = if self.switcher.is_none() { if n > 1 { 1 } else { 0 } } else if mods.shift { (cur + n - 1) % n } else { (cur + 1) % n };
                self.switcher = Some(next);
                self.damage.add(self.switcher_rect(n).outset(40));
                return;
            }
            if self.switcher.is_some() && key == Key::Escape {
                self.switcher = None;
                self.invalidate_all();
                return;
            }

            // Start Menu search input & keyboard navigation
            if self.flyout == ShellFlyout::Start {
                match key {
                    Key::Up => {
                        self.start_hover_app = Some(self.start_hover_app.map_or(0, |i| i.saturating_sub(1)));
                        self.damage.add(self.start_menu_rect());
                        return;
                    }
                    Key::Down => {
                        self.start_hover_app = Some(self.start_hover_app.map_or(0, |i| (i + 1).min(5)));
                        self.damage.add(self.start_menu_rect());
                        return;
                    }
                    Key::Char(c) => {
                        self.search_input.push(c);
                        self.damage.add(self.start_menu_rect());
                        return;
                    }
                    Key::Backspace => {
                        self.search_input.pop();
                        self.damage.add(self.start_menu_rect());
                        return;
                    }
                    Key::Escape => {
                        self.flyout = ShellFlyout::None;
                        self.invalidate_all();
                        return;
                    }
                    Key::Enter => {
                        let idx = self.start_hover_app.unwrap_or(0);
                        self.actions.push(ShellAction::Launcher(idx));
                        self.flyout = ShellFlyout::None;
                        self.invalidate_all();
                        return;
                    }
                    _ => {}
                }
            }
        }

        if let Event::KeyUp { key, .. } = ev {
            // Short tap of Aet/Meta without combos opens/closes Start Menu
            if key == Key::Meta {
                let was_down = self.aet_down;
                let had_combo = self.aet_combo;
                self.aet_down = false;
                self.aet_combo = false;
                if was_down && !had_combo {
                    self.toggle_flyout(ShellFlyout::Start);
                }
                return;
            }

            if key == Key::Alt || (key == Key::Meta && self.switcher.is_some()) {
                if let Some(sel) = self.switcher.take() {
                    let list = self.switch_list();
                    self.damage.add(self.switcher_rect(list.len()).outset(40));
                    if let Some(&id) = list.get(sel) { self.activate(id, bus, theme); }
                    return;
                }
            }
        }

        // ── Flyout active click & dismiss handling ───────────────────────────
        if self.flyout != ShellFlyout::None {
            if let Event::PointerDown { button: MouseButton::Left, .. } = ev {
                let sm = self.start_menu_rect();
                let qs = self.quick_settings_rect();
                let cal = self.calendar_rect();

                match self.flyout {
                    ShellFlyout::Start if sm.contains(px, py) => {
                        // Clicked inside Start Menu
                        if let Some(app_idx) = self.start_hover_app {
                            self.actions.push(ShellAction::Launcher(app_idx));
                            self.flyout = ShellFlyout::None;
                            self.invalidate_all();
                        } else if self.start_hover_power {
                            self.actions.push(ShellAction::Logout);
                            self.flyout = ShellFlyout::None;
                            self.invalidate_all();
                        }
                        return;
                    }
                    ShellFlyout::QuickSettings if qs.contains(px, py) => {
                        // Quick Settings interaction
                        let slider_track = Rect::new(qs.x + 36, qs.y + 160, qs.w - 90, 8);
                        if slider_track.outset(10).contains(px, py) {
                            let rel = (px - slider_track.x).clamp(0, slider_track.w);
                            let vol = (rel * 100 / slider_track.w.max(1)) as u8;
                            self.status.volume = Some(vol);
                            self.grab = Some(Grab::VolumeSlider);
                            self.damage.add(qs);
                            self.actions.push(ShellAction::Status);
                            return;
                        }
                        if let Some(tile) = self.quick_hover_tile {
                            match tile {
                                0 => self.status.ostp = !self.status.ostp,
                                1 => self.actions.push(ShellAction::Status),
                                2 => self.invalidate_all(),
                                3 => {}
                                _ => {}
                            }
                            self.damage.add(qs);
                            return;
                        }
                        return;
                    }
                    ShellFlyout::Calendar if cal.contains(px, py) => {
                        return;
                    }
                    ShellFlyout::ContextMenu { x, y } => {
                        let cm = self.context_menu_rect(x, y);
                        if cm.contains(px, py) {
                            if let Some(item) = self.ctx_hover_item {
                                match item {
                                    0 => self.actions.push(ShellAction::Launcher(0)), // Terminal
                                    1 => self.actions.push(ShellAction::Launcher(1)), // Files
                                    2 => { self.overview_mode = !self.overview_mode; self.invalidate_all(); }
                                    3 => { self.target_cam_x = 0.0; self.target_cam_y = 0.0; }
                                    4 => self.actions.push(ShellAction::Launcher(3)), // Settings
                                    _ => {}
                                }
                            }
                            self.flyout = ShellFlyout::None;
                            self.invalidate_all();
                            return;
                        }
                    }
                    _ => {}
                }

                // If clicked outside flyout (and outside taskbar buttons that opened it), close flyout
                let tb = self.taskbar_rect();
                if !tb.contains(px, py) {
                    self.flyout = ShellFlyout::None;
                    self.invalidate_all();
                }
            }
        }

        // ── Mouse & Pointer Event Handling ───────────────────────────────────
        match ev {
            Event::PointerMove { .. } => {
                if let Some(g) = self.grab {
                    self.drag_to(g, px, py, bus, theme);
                    return;
                }
                if let Some(id) = self.capture {
                    if let Some(i) = self.idx(id) { self.send_input(i, Event::PointerMove { x: px, y: py }, bus); }
                    return;
                }

                let tb = self.taskbar_rect();
                let in_taskbar = tb.contains(px, py);

                // Update Taskbar Hover items
                let old_h_start = self.hover_start;
                let old_h_search = self.hover_search;
                let old_h_overview = self.hover_overview;
                let old_h_tray = self.hover_tray;
                let old_h_clock = self.hover_clock;
                let old_h_peek = self.hover_peek;
                let old_h_item = self.hover_taskbar_item;
                let old_h_dock = self.hover_dock_item;

                self.hover_start = in_taskbar && Rect::new(6, tb.y + 4, 38, 38).contains(px, py);
                self.hover_search = in_taskbar && Rect::new(48, tb.y + 4, 36, 38).contains(px, py);
                self.hover_overview = in_taskbar && Rect::new(88, tb.y + 4, 36, 38).contains(px, py);
                self.hover_peek = in_taskbar && Rect::new(self.width - 8, tb.y, 8, TASKBAR_H).contains(px, py);

                let cw = text.measure(theme.text.body.font, theme.text.body.size, &self.status.clock) + 20;
                let clock_r = Rect::new(self.width - 8 - cw - 8, tb.y + 4, cw, 38);
                self.hover_clock = in_taskbar && clock_r.contains(px, py);
                let tray_r = Rect::new(clock_r.x - 94, tb.y + 4, 90, 38);
                self.hover_tray = in_taskbar && tray_r.contains(px, py);

                self.hover_dock_item = None;
                self.hover_taskbar_item = None;

                let mut dock_end_x = 138;
                if !self.dock.is_empty() {
                    let dock_len = self.dock.len() as i32;
                    let dock_total_w = dock_len * 42;
                    if in_taskbar && px >= 138 && px < 138 + dock_total_w {
                        let idx = ((px - 138) / 42) as usize;
                        if idx < self.dock.len() {
                            self.hover_dock_item = Some(idx);
                        }
                    }
                    dock_end_x = 138 + dock_total_w + 8;
                }

                if in_taskbar && px >= dock_end_x && px < tray_r.x - 8 {
                    let items = self.windows.iter().filter(|w| w.mapped).collect::<Vec<_>>();
                    let n = items.len();
                    if n > 0 {
                        let avail = (tray_r.x - 8 - dock_end_x).max(40);
                        let (item_w, _, visible_count) = self.taskbar_layout(avail, n);
                        let rel_x = px - dock_end_x;
                        let idx = (rel_x / item_w) as usize;
                        if idx < visible_count && idx < n {
                            self.hover_taskbar_item = Some(items[idx].id);
                        }
                    }
                }

                if old_h_start != self.hover_start || old_h_search != self.hover_search || old_h_overview != self.hover_overview
                    || old_h_tray != self.hover_tray || old_h_clock != self.hover_clock || old_h_peek != self.hover_peek
                    || old_h_item != self.hover_taskbar_item || old_h_dock != self.hover_dock_item {
                    self.damage_taskbar();
                }

                // Start Menu hover items
                if self.flyout == ShellFlyout::Start {
                    let sm = self.start_menu_rect();
                    self.start_hover_app = None;
                    self.start_hover_power = false;
                    for i in 0..6 {
                        let r = Rect::new(sm.x + 16, sm.y + 64 + i as i32 * 50, sm.w - 32, 44);
                        if r.contains(px, py) { self.start_hover_app = Some(i); break; }
                    }
                    let pwr_r = Rect::new(sm.right() - 44, sm.bottom() - 44, 34, 34);
                    self.start_hover_power = pwr_r.contains(px, py);
                    self.damage.add(sm);
                }

                // Window under pointer
                let target = if in_taskbar { None } else { self.window_at(px, py, true) };
                let tid = target.map(|i| self.windows[i].id);
                if tid != self.hover_win {
                    if let Some(o) = self.hover_win { bus.to_client.push_back(ToClient::Input { id: o, ev: Event::PointerLeave }); }
                    self.hover_win = tid;
                }

                let shape = match target {
                    Some(i) => {
                        let e = self.edges_at(i, px, py);
                        if e != 0 { Self::edge_cursor(e) } else {
                            self.send_input(i, Event::PointerMove { x: px, y: py }, bus);
                            self.windows[i].cursor
                        }
                    }
                    None => CursorShape::Arrow,
                };
                self.set_cursor_shape(shape);
            }

            Event::PointerDown { button, .. } => {
                if self.aet_down {
                    self.aet_combo = true;
                }
                let tb = self.taskbar_rect();

                // 1. Taskbar interaction
                if tb.contains(px, py) {
                    if self.hover_start {
                        self.toggle_flyout(ShellFlyout::Start);
                        return;
                    }
                    if self.hover_search {
                        self.flyout = ShellFlyout::Start;
                        self.invalidate_all();
                        return;
                    }
                    if self.hover_overview {
                        self.toggle_overview();
                        return;
                    }
                    if self.hover_tray {
                        self.toggle_flyout(ShellFlyout::QuickSettings);
                        return;
                    }
                    if self.hover_clock {
                        self.toggle_flyout(ShellFlyout::Calendar);
                        return;
                    }
                    if self.hover_peek {
                        self.target_cam_x = 0.0;
                        self.target_cam_y = 0.0;
                        return;
                    }
                    if let Some(i) = self.hover_dock_item {
                        self.actions.push(ShellAction::Dock(i));
                        return;
                    }
                    if let Some(id) = self.hover_taskbar_item {
                        if let Some(i) = self.idx(id) {
                            if self.windows[i].focused && !self.windows[i].minimized {
                                // Minimize active window
                                self.windows[i].minimized = true;
                                self.focus_next(bus, theme);
                            } else {
                                // Activate and center camera
                                self.activate(id, bus, theme);
                                self.center_on_window(id);
                            }
                        }
                        return;
                    }
                    return;
                }

                // 2. Middle click or Aet + Left Click anywhere pans the canvas
                if button == MouseButton::Middle || (button == MouseButton::Left && self.mods.meta) {
                    self.grab = Some(Grab::PanCanvas {
                        start_px: px,
                        start_py: py,
                        start_cam_x: self.cam_x,
                        start_cam_y: self.cam_y,
                    });
                    self.set_cursor_shape(CursorShape::Move);
                    return;
                }

                // 3. Right-click on empty desktop -> Context Menu
                if button == MouseButton::Right && self.window_at(px, py, true).is_none() {
                    self.flyout = ShellFlyout::ContextMenu { x: px, y: py };
                    self.invalidate_all();
                    return;
                }

                // 4. Click on window
                if let Some(i) = self.window_at(px, py, true) {
                    let id = self.windows[i].id;
                    if self.overview_mode || self.zoom < 0.85 {
                        self.activate(id, bus, theme);
                        self.toggle_overview();
                        return;
                    }
                    if !self.windows[i].focused || self.order.last() != Some(&id) { self.activate(id, bus, theme); }

                    let is_double_click = (px - self.last_click_pos.x).abs() < 8
                        && (py - self.last_click_pos.y).abs() < 8
                        && self.last_click_win == Some(id);

                    if is_double_click {
                        self.last_click_win = None;
                        self.center_on_window(id);
                    } else {
                        self.last_click_win = Some(id);
                    }
                    self.last_click_pos = Point::new(px, py);

                    let e = self.edges_at(i, px, py);
                    if e != 0 && button == MouseButton::Left {
                        self.grab = Some(Grab::Resize { id, edges: e, start: self.windows[i].rect, px, py });
                    } else {
                        self.capture = Some(id);
                        self.send_input(i, Event::PointerDown { x: px, y: py, button }, bus);
                    }
                } else {
                    // Click on empty canvas background
                    let is_double_click = (px - self.last_click_pos.x).abs() < 8
                        && (py - self.last_click_pos.y).abs() < 8
                        && self.last_click_win.is_none();

                    if is_double_click {
                        if self.overview_mode || self.zoom < 0.85 {
                            self.toggle_overview();
                        } else if let Some(f) = self.focused() {
                            self.center_on_window(f);
                        } else {
                            self.target_cam_x = 0.0;
                            self.target_cam_y = 0.0;
                        }
                    } else if button == MouseButton::Left {
                        self.grab = Some(Grab::PanCanvas {
                            start_px: px,
                            start_py: py,
                            start_cam_x: self.cam_x,
                            start_cam_y: self.cam_y,
                        });
                        self.set_cursor_shape(CursorShape::Move);
                    }
                    self.last_click_win = None;
                    self.last_click_pos = Point::new(px, py);
                }
            }

            Event::PointerUp { button, .. } => {
                // If snapping window on drop
                if let Some(target) = self.snap_preview.take() {
                    if let Some(Grab::Move { id, .. }) = self.grab.take() {
                        if let Some(i) = self.idx(id) {
                            self.damage_win(id);
                            let w = &mut self.windows[i];
                            if w.saved.is_none() { w.saved = Some(w.rect); }
                            w.rect = target;
                            bus.to_client.push_back(ToClient::Configure { id, w: target.w, h: target.h });
                            self.damage_win(id);
                            self.invalidate_all();
                            return;
                        }
                    }
                }

                if let Some(Grab::PanCanvas { .. }) = self.grab {
                    self.grab = None;
                    self.set_cursor_shape(CursorShape::Arrow);
                    return;
                }
                if let Some(Grab::VolumeSlider) = self.grab {
                    self.grab = None;
                    return;
                }
                if self.grab.take().is_some() { return; }
                if let Some(id) = self.capture.take() {
                    if let Some(i) = self.idx(id) { self.send_input(i, Event::PointerUp { x: px, y: py, button }, bus); }
                }
            }

            Event::Wheel { dy, .. } => {
                let on_win = self.window_at(px, py, false);
                if self.mods.ctrl || on_win.is_none() {
                    let step = if dy > 0 { 0.1 } else { -0.1 };
                    self.target_zoom = (self.target_zoom + step).clamp(0.4, 1.4);
                    self.overview_mode = self.target_zoom < 0.85;
                    self.invalidate_all();
                } else if let Some(i) = on_win {
                    self.send_input(i, Event::Wheel { x: px, y: py, dy }, bus);
                }
            }

            Event::KeyDown { .. } | Event::KeyUp { .. } => {
                if let Some(f) = self.focused() { bus.to_client.push_back(ToClient::Input { id: f, ev }); }
            }
            _ => {}
        }
    }

    fn drag_to(&mut self, g: Grab, px: i32, py: i32, bus: &mut Bus, theme: &Theme) {
        match g {
            Grab::PanCanvas { start_px, start_py, start_cam_x, start_cam_y } => {
                let ddx = px - start_px;
                let ddy = py - start_py;
                self.cam_x = start_cam_x - ddx as f32;
                self.cam_y = start_cam_y - ddy as f32;
                self.target_cam_x = self.cam_x;
                self.target_cam_y = self.cam_y;
                self.invalidate_all();
            }
            Grab::VolumeSlider => {
                let qs = self.quick_settings_rect();
                let slider_track = Rect::new(qs.x + 36, qs.y + 160, qs.w - 90, 8);
                let rel = (px - slider_track.x).clamp(0, slider_track.w);
                let vol = (rel * 100 / slider_track.w.max(1)) as u8;
                self.status.volume = Some(vol);
                self.damage.add(qs);
                self.actions.push(ShellAction::Status);
            }
            Grab::Move { id, dx, dy } => {
                let Some(i) = self.idx(id) else { return };
                let mut r = self.windows[i].rect;
                let cam_ix = math::round(self.cam_x);
                let cam_iy = math::round(self.cam_y);

                // Aero Snap Edge detection while dragging
                let wa = self.work_area(theme);
                let old_preview = self.snap_preview;
                if px <= 8 {
                    self.snap_preview = Some(Rect::new(0, 0, self.width / 2, wa.h));
                } else if px >= self.width - 8 {
                    self.snap_preview = Some(Rect::new(self.width / 2, 0, self.width / 2, wa.h));
                } else if py <= 6 {
                    self.snap_preview = Some(wa);
                } else {
                    self.snap_preview = None;
                }
                if old_preview != self.snap_preview {
                    self.invalidate_all();
                }

                if let Some(saved) = self.windows[i].saved.take() {
                    let sr_x = r.x - cam_ix;
                    let fx = (px - sr_x) * saved.w / r.w.max(1);
                    r = Rect::new(px + cam_ix - fx, py + cam_iy - dy, saved.w, saved.h);
                    self.grab = Some(Grab::Move { id, dx: fx, dy });
                    bus.to_client.push_back(ToClient::Configure { id, w: r.w, h: r.h });
                } else {
                    r.x = px + cam_ix - dx;
                    r.y = py + cam_iy - dy;
                }
                if r != self.windows[i].rect {
                    self.damage_win(id);
                    self.windows[i].rect = r;
                    self.damage_win(id);
                }
            }
            Grab::Resize { id, edges, start, px: sx, py: sy } => {
                let Some(i) = self.idx(id) else { return };
                let (mw, mh) = self.windows[i].min;
                let (ddx, ddy) = (px - sx, py - sy);
                let mut l = start.x;
                let mut t = start.y;
                let mut r = start.right();
                let mut b = start.bottom();
                if edges & E_L != 0 { l = (start.x + ddx).min(r - mw); }
                if edges & E_R != 0 { r = (start.right() + ddx).max(l + mw); }
                if edges & E_T != 0 { t = (start.y + ddy).min(b - mh); }
                if edges & E_B != 0 { b = (start.bottom() + ddy).max(t + mh); }
                let nr = Rect::from_ltrb(l, t, r, b);
                if nr != self.windows[i].rect {
                    self.damage_win(id);
                    self.windows[i].rect = nr;
                    self.damage_win(id);
                    bus.to_client.push_back(ToClient::Configure { id, w: nr.w, h: nr.h });
                }
            }
        }
    }

    /// Apply client requests.
    pub fn apply(&mut self, bus: &mut Bus, theme: &Theme) {
        while let Some(m) = bus.to_server.pop_front() {
            match m {
                ToServer::Create { id, title, icon, size, min, resizable, surface } => {
                    let wa = self.work_area(theme);
                    let (w, h) = (size.0.min(wa.w - 20).max(min.0.min(wa.w)), size.1.min(wa.h - 10).max(min.1.min(wa.h)));
                    let rect = self.place_new(w, h, self.held_dir.unwrap_or(Direction::Right));
                    let is_initial = self.placed == 0;
                    self.placed += 1;
                    self.windows.push(WmWindow {
                        id, title, icon, rect, min, surface, minimized: false, saved: None,
                        focused: false, cursor: CursorShape::Arrow, resizable, mapped: true,
                    });
                    self.order.push(id);
                    if (w, h) != size { bus.to_client.push_back(ToClient::Configure { id, w, h }); }
                    self.activate(id, bus, theme);
                    if is_initial {
                        self.cam_x = 0.0;
                        self.cam_y = 0.0;
                        self.target_cam_x = 0.0;
                        self.target_cam_y = 0.0;
                    } else {
                        self.center_on_window(id);
                    }
                }
                ToServer::SetTitle { id, title } => {
                    if let Some(i) = self.idx(id) { self.windows[i].title = title; }
                    self.damage_taskbar();
                }
                ToServer::Damage { id, rects } => {
                    if let Some(i) = self.idx(id) {
                        let w = &self.windows[i];
                        if w.mapped && !w.minimized {
                            let sr = self.window_screen_rect(w);
                            for r in rects { self.damage.add(r.offset(sr.x, sr.y).intersect(&sr)); }
                        }
                    }
                }
                ToServer::BeginMove { id } => {
                    if self.buttons & 1 != 0 {
                        if let Some(i) = self.idx(id) {
                            let sr = self.window_screen_rect(&self.windows[i]);
                            self.grab = Some(Grab::Move { id, dx: self.cursor.x - sr.x, dy: self.cursor.y - sr.y });
                            self.capture = None;
                        }
                    }
                }
                ToServer::Minimize { id } => {
                    if let Some(i) = self.idx(id) {
                        self.damage_win(id);
                        self.windows[i].minimized = true;
                        self.focus_next(bus, theme);
                        self.damage_taskbar();
                    }
                }
                ToServer::ToggleMaximize { id } => {
                    if let Some(i) = self.idx(id).filter(|&i| self.windows[i].resizable) {
                        self.damage_win(id);
                        let wa = self.work_area(theme);
                        let w = &mut self.windows[i];
                        match w.saved.take() {
                            Some(s) => w.rect = s,
                            None => {
                                w.saved = Some(w.rect);
                                w.rect = wa;
                            }
                        }
                        let r = w.rect;
                        bus.to_client.push_back(ToClient::Configure { id, w: r.w, h: r.h });
                        self.damage_win(id);
                    }
                }
                ToServer::SetCursor { id, shape } => {
                    if let Some(i) = self.idx(id) {
                        self.windows[i].cursor = shape;
                        if self.hover_win == Some(id) && self.grab.is_none() { self.set_cursor_shape(shape); }
                    }
                }
                ToServer::Destroy { id } => {
                    self.damage_win(id);
                    let was_focused = self.window(id).map_or(false, |w| w.focused);
                    self.windows.retain(|w| w.id != id);
                    self.order.retain(|&o| o != id);
                    if self.capture == Some(id) { self.capture = None; }
                    if self.hover_win == Some(id) { self.hover_win = None; }
                    if matches!(self.grab, Some(Grab::Move { id: g, .. }) | Some(Grab::Resize { id: g, .. }) if g == id) { self.grab = None; }
                    if was_focused { self.focus_next(bus, theme); }
                    self.damage_taskbar();
                }
                ToServer::Activate { id } => self.activate(id, bus, theme),
            }
        }
    }

    /// Composite every damaged area. Returns the changed screen rectangles.
    pub fn render(&mut self, text: &mut TextEngine, theme: &Theme) -> Vec<Rect> {
        self.damage.clip(self.screen());
        let rects = self.damage.take();
        for r in &rects { self.compose(*r, text, theme); }
        rects
    }

    fn compose(&mut self, r: Rect, text: &mut TextEngine, theme: &Theme) {
        let col = theme.color;
        let mut back = core::mem::replace(&mut self.back, Surface::new(0, 0));
        {
            let mut c = Canvas::new(back.view_mut());
            c.set_clip(r);
            c.clear_rect(r, col.bg0.premul());

            // 1. Procedural spatial dot-grid on the canvas with camera parallax
            let grid_spacing = 40;
            let dot_color = Color::hex(0x20232A);
            let cam_ix = math::round(self.cam_x);
            let cam_iy = math::round(self.cam_y);
            let start_x = ((-cam_ix) % grid_spacing + grid_spacing) % grid_spacing;
            let start_y = ((-cam_iy) % grid_spacing + grid_spacing) % grid_spacing;
            let mut gx = start_x;
            while gx < self.width {
                let mut gy = start_y;
                while gy < self.height {
                    let dot_rect = Rect::new(gx, gy, 2, 2);
                    if r.intersects(&dot_rect) {
                        c.fill_rect(dot_rect, dot_color);
                    }
                    gy += grid_spacing;
                }
                gx += grid_spacing;
            }

            // 2. Aero Snap Preview Box (Translucent glowing acrylic overlay)
            if let Some(snap) = self.snap_preview {
                if snap.intersects(&r) {
                    c.fill_round_rect(snap, 8, col.accent.with_alpha(40));
                    c.stroke_round_rect(snap, 8, 2, col.accent.with_alpha(200));
                }
            }

            // 3. Render Windows in world coordinates translated by camera
            let rad = theme.radius.window;
            for &id in &self.order {
                let Some(w) = self.windows.iter().find(|w| w.id == id) else { continue };
                let sr = self.window_screen_rect(w);
                if !w.mapped || w.minimized || !Self::extent(sr).intersects(&r) { continue; }
                let occ = Some(sr.inset(rad));
                let (ambient, key) = if w.focused {
                    (Shadow { dx: 0, dy: 14, blur: 30, spread: -2, color: Color::black_a(160) },
                     Shadow { dx: 0, dy: 2, blur: 5, spread: 0, color: Color::black_a(120) })
                } else {
                    (Shadow { dx: 0, dy: 8, blur: 20, spread: -4, color: Color::black_a(120) },
                     Shadow { dx: 0, dy: 1, blur: 3, spread: 0, color: Color::black_a(100) })
                };
                if w.saved.is_none() {
                    self.shadows.draw(&mut c, sr, rad, &ambient, occ);
                    self.shadows.draw(&mut c, sr, rad, &key, occ);
                }
                let s = w.surface.borrow();
                let v = s.view();
                let src = Rect::new(0, 0, sr.w.min(v.width), sr.h.min(v.height));
                c.blit(&v, src, sr.x, sr.y);
            }

            // 4. Render Spatial Radar (Minimap) if multiple windows exist
            if self.windows.len() > 1 && self.radar_rect().outset(12).intersects(&r) {
                self.paint_radar(&mut c, theme);
            }

            // 5. Render Windows 11 / KDE Plasma Taskbar at bottom
            let tb = self.taskbar_rect();
            if tb.intersects(&r) {
                self.paint_taskbar(&mut c, text, theme);
            }

            // 6. Render Active Flyouts
            match self.flyout {
                ShellFlyout::Start => {
                    let sm = self.start_menu_rect();
                    if sm.outset(20).intersects(&r) { self.paint_start_menu(&mut c, text, theme); }
                }
                ShellFlyout::QuickSettings => {
                    let qs = self.quick_settings_rect();
                    if qs.outset(20).intersects(&r) { self.paint_quick_settings(&mut c, text, theme); }
                }
                ShellFlyout::Calendar => {
                    let cal = self.calendar_rect();
                    if cal.outset(20).intersects(&r) { self.paint_calendar(&mut c, text, theme); }
                }
                ShellFlyout::ContextMenu { x, y } => {
                    let cm = self.context_menu_rect(x, y);
                    if cm.outset(20).intersects(&r) { self.paint_context_menu(&mut c, text, theme, x, y); }
                }
                ShellFlyout::None => {}
            }

            // 7. Alt+Tab Switcher
            if let Some(sel) = self.switcher {
                self.paint_switcher(&mut c, text, theme, sel);
            }

            // 8. Cursor
            if self.show_cursor {
                cursor::draw(&mut c, self.cursor_shape, self.cursor.x, self.cursor.y);
            }
        }
        self.back = back;
    }

    fn paint_radar(&mut self, c: &mut Canvas, theme: &Theme) {
        let rd = self.radar_rect();
        let col = theme.color;
        self.shadows.draw(c, rd, 8, &Shadow { dx: 0, dy: 4, blur: 12, spread: 0, color: Color::black_a(140) }, Some(rd.inset(8)));
        c.fill_round_rect(rd, 8, Color::hex(0x101216).with_alpha(220));
        c.stroke_round_rect(rd, 8, 1, col.hairline);

        let cam_ix = math::round(self.cam_x);
        let cam_iy = math::round(self.cam_y);
        let mut min_x = cam_ix;
        let mut min_y = cam_iy;
        let mut max_x = cam_ix + self.width;
        let mut max_y = cam_iy + self.height;

        for w in &self.windows {
            if !w.mapped || w.minimized { continue; }
            min_x = min_x.min(w.rect.x);
            min_y = min_y.min(w.rect.y);
            max_x = max_x.max(w.rect.right());
            max_y = max_y.max(w.rect.bottom());
        }

        let world_w = (max_x - min_x).max(self.width);
        let world_h = (max_y - min_y).max(self.height);

        let pad = 8;
        let inner_w = rd.w - 2 * pad;
        let inner_h = rd.h - 2 * pad;

        let scale_x = inner_w as f32 / world_w as f32;
        let scale_y = inner_h as f32 / world_h as f32;
        let scale = scale_x.min(scale_y);

        let map_x = |wx: i32| -> i32 { rd.x + pad + ((wx - min_x) as f32 * scale) as i32 };
        let map_y = |wy: i32| -> i32 { rd.y + pad + ((wy - min_y) as f32 * scale) as i32 };

        for w in &self.windows {
            if !w.mapped || w.minimized { continue; }
            let x = map_x(w.rect.x);
            let y = map_y(w.rect.y);
            let ww = ((w.rect.w as f32 * scale) as i32).max(4);
            let wh = ((w.rect.h as f32 * scale) as i32).max(4);
            let r = Rect::new(x, y, ww, wh);
            if w.focused {
                c.fill_round_rect(r, 2, col.accent.with_alpha(200));
            } else {
                c.fill_round_rect(r, 2, Color::hex(0x404552).with_alpha(180));
            }
        }

        let vx = map_x(cam_ix);
        let vy = map_y(cam_iy);
        let vw = ((self.width as f32 * scale) as i32).max(6);
        let vh = ((self.height as f32 * scale) as i32).max(6);
        let cam_rect = Rect::new(vx, vy, vw, vh);
        c.stroke_round_rect(cam_rect, 2, 1, col.accent_text);
    }

    /// Renders the Windows 11 / KDE Plasma unified bottom taskbar.
    fn paint_taskbar(&mut self, c: &mut Canvas, text: &mut TextEngine, theme: &Theme) {
        let col = &theme.color;
        let tb = self.taskbar_rect();
        c.fill_rect(tb, Color::hex(0x101216));
        c.hline(0, self.width, tb.y, col.hairline);

        // 1. Start Button (Aet Æ button)
        let start_r = Rect::new(6, tb.y + 4, 38, 38);
        if self.hover_start || self.flyout == ShellFlyout::Start {
            c.fill_round_rect(start_r, 6, Color::white_a(24));
        }
        icons::draw(c, Icon::Aet, Rect::new(start_r.x + 11, start_r.y + 11, 16, 16), col.accent_text);

        // 2. Search Pill Button
        let search_r = Rect::new(48, tb.y + 4, 36, 38);
        if self.hover_search {
            c.fill_round_rect(search_r, 6, Color::white_a(20));
        }
        icons::draw(c, Icon::Search, Rect::new(search_r.x + 10, search_r.y + 11, 16, 16), col.text_secondary);

        // 3. Task View / Overview Button
        let overview_r = Rect::new(88, tb.y + 4, 36, 38);
        if self.hover_overview || self.overview_mode {
            c.fill_round_rect(overview_r, 6, Color::white_a(20));
        }
        icons::draw(c, Icon::Grid, Rect::new(overview_r.x + 10, overview_r.y + 11, 16, 16), if self.overview_mode { col.accent_text } else { col.text_secondary });

        // Hairline separator
        c.vline(128, tb.y + 10, tb.bottom() - 10, col.hairline);

        // 4. Right: Desktop Peek, Clock, Quick Settings Tray
        let peek_r = Rect::new(self.width - 8, tb.y, 8, TASKBAR_H);
        c.vline(peek_r.x, tb.y + 8, tb.bottom() - 8, col.hairline);
        if self.hover_peek {
            c.fill_rect(peek_r, Color::white_a(30));
        }

        let st = theme.text.body;
        let lm = text.metrics(st.font, st.size);
        let cw = text.measure(st.font, st.size, &self.status.clock) + 20;
        let clock_r = Rect::new(self.width - 8 - cw - 8, tb.y + 4, cw, 38);
        if self.hover_clock || self.flyout == ShellFlyout::Calendar {
            c.fill_round_rect(clock_r, 6, Color::white_a(20));
        }
        text.draw(c, clock_r.x + 10, clock_r.y + (clock_r.h - lm.height) / 2, st.font, st.size, col.text, &self.status.clock);

        let tray_r = Rect::new(clock_r.x - 94, tb.y + 4, 90, 38);
        if self.hover_tray || self.flyout == ShellFlyout::QuickSettings {
            c.fill_round_rect(tray_r, 6, Color::white_a(20));
        }
        icons::draw(c, if self.status.ostp { Icon::Lock } else if self.status.net_up { Icon::Network } else { Icon::Close },
                    Rect::new(tray_r.x + 8, tray_r.y + 11, 16, 16),
                    if self.status.ostp { col.accent_text } else if self.status.net_up { col.text_secondary } else { col.text_disabled });
        icons::draw(c, Icon::Volume, Rect::new(tray_r.x + 32, tray_r.y + 11, 16, 16), col.text_secondary);
        if let Some(v) = self.status.volume {
            let cap = theme.text.caption;
            let cm = text.metrics(cap.font, cap.size);
            text.draw(c, tray_r.x + 52, tray_r.y + (tray_r.h - cm.height) / 2, cap.font, cap.size, col.text_secondary, &format!("{}%", v));
        }

        // 5. Pinned Application Icons (Windows 11 / KDE Plasma Taskbar)
        let mut cur_x = 138;
        if !self.dock.is_empty() {
            for (i, d) in self.dock.iter().enumerate() {
                let item_r = Rect::new(cur_x, tb.y + 4, 38, 38);
                let is_hovered = self.hover_dock_item == Some(i);
                if is_hovered {
                    c.fill_round_rect(item_r, 6, Color::white_a(24));
                }
                icons::draw(c, d.icon, Rect::new(item_r.x + 10, item_r.y + 10, 18, 18), if d.running { col.accent_text } else { col.text });
                if d.running {
                    c.fill_round_rect(Rect::new(item_r.x + 11, tb.bottom() - 3, 16, 2), 1, col.accent);
                }
                cur_x += 42;
            }
            c.vline(cur_x, tb.y + 10, tb.bottom() - 10, col.hairline);
            cur_x += 8;
        }

        // 6. Running Window Tabs on Taskbar
        let items: Vec<&WmWindow> = self.windows.iter().filter(|w| w.mapped).collect();
        let n = items.len();
        if n > 0 {
            let start_x = cur_x;
            let avail = (tray_r.x - 12 - start_x).max(40);
            let (item_w, is_compact, visible_count) = self.taskbar_layout(avail, n);

            for (i, w) in items.iter().take(visible_count).enumerate() {
                let tab_r = Rect::new(start_x + i as i32 * item_w, tb.y + 4, item_w - 4, 38);
                let is_hovered = self.hover_taskbar_item == Some(w.id);
                let fill = if w.focused {
                    Color::hex(0x22262E)
                } else if is_hovered {
                    Color::white_a(24)
                } else {
                    Color::hex(0x15171B)
                };
                c.fill_round_rect(tab_r, 6, fill);
                c.stroke_round_rect(tab_r, 6, 1, if w.focused { col.accent.with_alpha(100) } else { col.hairline });

                if is_compact {
                    icons::draw(c, w.icon, Rect::new(tab_r.x + (tab_r.w - 18) / 2, tab_r.y + (tab_r.h - 18) / 2, 18, 18),
                                if w.minimized { col.text_disabled } else if w.focused { col.accent_text } else { col.text });
                } else {
                    icons::draw(c, w.icon, Rect::new(tab_r.x + 8, tab_r.y + (tab_r.h - 16) / 2, 16, 16),
                                if w.minimized { col.text_disabled } else { col.text });
                    let tw_max = tab_r.w - 36;
                    if tw_max > 20 {
                        text.draw_ellipsis(c, tab_r.x + 28, tab_r.y + (tab_r.h - lm.height) / 2, tw_max, st.font, st.size,
                                           if w.focused { col.text } else { col.text_secondary }, &w.title);
                    }
                }

                // Active bottom indicator line
                if w.focused {
                    c.fill_round_rect(Rect::new(tab_r.x + 6, tb.bottom() - 3, tab_r.w - 12, 2), 1, col.accent);
                } else if !w.minimized {
                    c.fill_round_rect(Rect::new(tab_r.x + tab_r.w / 2 - 8, tb.bottom() - 3, 16, 2), 1, col.text_disabled);
                }
            }

            // If windows overflow, show compact "+N" pill
            if visible_count < n {
                let overflow = n - visible_count;
                let badge_r = Rect::new(start_x + visible_count as i32 * item_w, tb.y + 6, 34, 34);
                c.fill_round_rect(badge_r, 6, Color::white_a(24));
                let cap = theme.text.caption;
                let cm = text.metrics(cap.font, cap.size);
                let badge_txt = format!("+{}", overflow);
                let bw = text.measure(cap.font, cap.size, &badge_txt);
                text.draw(c, badge_r.x + (badge_r.w - bw) / 2, badge_r.y + (badge_r.h - cm.height) / 2,
                          cap.font, cap.size, col.accent_text, &badge_txt);
            }
        }
    }

    /// Renders the Windows 11 / KDE Plasma floating Start Menu.
    fn paint_start_menu(&mut self, c: &mut Canvas, text: &mut TextEngine, theme: &Theme) {
        let sm = self.start_menu_rect();
        let col = &theme.color;

        self.shadows.draw(c, sm, 12, &Shadow { dx: 0, dy: 10, blur: 28, spread: 0, color: Color::black_a(180) }, Some(sm.inset(12)));
        c.fill_round_rect(sm, 12, Color::hex(0x16181D));
        c.stroke_round_rect(sm, 12, 1, col.hairline_strong);

        // Search Input Field
        let search_box = Rect::new(sm.x + 16, sm.y + 16, sm.w - 32, 38);
        c.fill_round_rect(search_box, 6, Color::hex(0x0E0F12));
        c.stroke_round_rect(search_box, 6, 1, col.accent.with_alpha(120));
        icons::draw(c, Icon::Search, Rect::new(search_box.x + 10, search_box.y + 11, 16, 16), col.accent_text);

        let st = theme.text.body;
        let lm = text.metrics(st.font, st.size);
        if self.search_input.is_empty() {
            text.draw(c, search_box.x + 34, search_box.y + (search_box.h - lm.height) / 2, st.font, st.size, col.text_disabled, "Search apps, files, tools...");
        } else {
            text.draw(c, search_box.x + 34, search_box.y + (search_box.h - lm.height) / 2, st.font, st.size, col.text, &self.search_input);
        }

        // Pinned Apps Grid
        let apps: [(&str, Icon, &str); 6] = [
            ("Terminal", Icon::Terminal, "plum shell & command line"),
            ("Files", Icon::Folder, "VFS & AeternaFS file manager"),
            ("Text Editor", Icon::FileCode, "code and document editor"),
            ("Settings", Icon::Settings, "system configuration & display"),
            ("DOOM", Icon::Grid, "classic game engine"),
            ("About", Icon::Info, "ospab.os 1.1.0 (AETERNA)"),
        ];

        let cap = theme.text.caption;

        for (i, (name, icon, desc)) in apps.iter().enumerate() {
            let row = Rect::new(sm.x + 14, sm.y + 66 + i as i32 * 50, sm.w - 28, 44);
            let hov = self.start_hover_app == Some(i);
            if hov {
                c.fill_round_rect(row, 6, Color::white_a(20));
            }
            icons::draw(c, *icon, Rect::new(row.x + 10, row.y + 12, 20, 20), if hov { col.accent_text } else { col.text });
            text.draw(c, row.x + 38, row.y + 6, theme.text.body_strong.font, theme.text.body_strong.size, col.text, name);
            text.draw(c, row.x + 38, row.y + 24, cap.font, cap.size, col.text_secondary, desc);
        }

        // Footer Bar: User Profile & Power button
        c.hline(sm.x, sm.right(), sm.bottom() - 50, col.hairline);
        let user_pill = Rect::new(sm.x + 14, sm.bottom() - 44, 180, 36);
        icons::draw(c, Icon::Logo, Rect::new(user_pill.x + 6, user_pill.y + 8, 20, 20), col.accent_text);
        text.draw(c, user_pill.x + 32, user_pill.y + (user_pill.h - lm.height) / 2, theme.text.body_strong.font, theme.text.body_strong.size, col.text, "ospab");

        let pwr_r = Rect::new(sm.right() - 44, sm.bottom() - 44, 34, 34);
        if self.start_hover_power {
            c.fill_round_rect(pwr_r, 6, col.danger.with_alpha(180));
        }
        icons::draw(c, Icon::Power, Rect::new(pwr_r.x + 9, pwr_r.y + 9, 16, 16), if self.start_hover_power { Color::WHITE } else { col.text_secondary });
    }

    /// Renders the Windows Quick Settings / Action Center Flyout.
    fn paint_quick_settings(&mut self, c: &mut Canvas, text: &mut TextEngine, theme: &Theme) {
        let qs = self.quick_settings_rect();
        let col = &theme.color;

        self.shadows.draw(c, qs, 12, &Shadow { dx: 0, dy: 10, blur: 28, spread: 0, color: Color::black_a(180) }, Some(qs.inset(12)));
        c.fill_round_rect(qs, 12, Color::hex(0x16181D));
        c.stroke_round_rect(qs, 12, 1, col.hairline_strong);

        let st = theme.text.body_strong;
        let lm = text.metrics(st.font, st.size);
        text.draw(c, qs.x + 18, qs.y + 16, st.font, st.size, col.text, "Quick Settings");

        // 2x2 Quick Action Tiles
        let tiles = [
            ("OSTP VPN", self.status.ostp, Icon::Lock),
            ("Network", self.status.net_up, Icon::Network),
            ("Canvas Grid", true, Icon::Grid),
            ("Aero Snap", true, Icon::Display),
        ];

        let tw = (qs.w - 44) / 2;
        let th = 42;
        for (i, (name, on, icon)) in tiles.iter().enumerate() {
            let tx = qs.x + 16 + (i % 2) as i32 * (tw + 12);
            let ty = qs.y + 44 + (i / 2) as i32 * (th + 10);
            let tr = Rect::new(tx, ty, tw, th);

            c.fill_round_rect(tr, 8, if *on { col.accent.with_alpha(160) } else { Color::white_a(16) });
            c.stroke_round_rect(tr, 8, 1, if *on { col.accent } else { col.hairline });
            icons::draw(c, *icon, Rect::new(tr.x + 10, tr.y + 13, 16, 16), if *on { Color::WHITE } else { col.text_secondary });
            text.draw(c, tr.x + 32, tr.y + (tr.h - lm.height) / 2, theme.text.caption.font, theme.text.caption.size,
                      if *on { Color::WHITE } else { col.text }, name);
        }

        // Interactive Volume Slider
        let slider_y = qs.y + 160;
        icons::draw(c, Icon::Volume, Rect::new(qs.x + 16, slider_y - 4, 20, 20), col.text);
        let track_w = qs.w - 100;
        let track_r = Rect::new(qs.x + 44, slider_y + 4, track_w, 6);
        c.fill_round_rect(track_r, 3, Color::white_a(30));

        let vol = self.status.volume.unwrap_or(70) as i32;
        let fill_w = track_w * vol / 100;
        c.fill_round_rect(Rect::new(track_r.x, track_r.y, fill_w, 6), 3, col.accent);
        c.fill_circle((track_r.x + fill_w) as f32, (track_r.y + 3) as f32, 6.0, Color::WHITE);
        text.draw(c, track_r.right() + 12, slider_y - 2, theme.text.caption.font, theme.text.caption.size, col.text, &format!("{}%", vol));

        // Footer system banner
        c.hline(qs.x, qs.right(), qs.bottom() - 36, col.hairline);
        let cap = theme.text.caption;
        text.draw(c, qs.x + 18, qs.bottom() - 24, cap.font, cap.size, col.text_secondary, "ospab.os 1.1.0 · AETERNA x86_64");
    }

    /// Renders the Windows Calendar Flyout.
    fn paint_calendar(&mut self, c: &mut Canvas, text: &mut TextEngine, theme: &Theme) {
        let cal = self.calendar_rect();
        let col = &theme.color;

        self.shadows.draw(c, cal, 12, &Shadow { dx: 0, dy: 10, blur: 28, spread: 0, color: Color::black_a(180) }, Some(cal.inset(12)));
        c.fill_round_rect(cal, 12, Color::hex(0x16181D));
        c.stroke_round_rect(cal, 12, 1, col.hairline_strong);

        // Big Digital Clock
        let hl = theme.text.headline;
        let hm = text.metrics(hl.font, hl.size);
        text.draw(c, cal.x + 18, cal.y + 16, hl.font, hl.size, col.text, &self.status.clock);
        let cap = theme.text.caption;
        text.draw(c, cal.x + 18, cal.y + 18 + hm.height, cap.font, cap.size, col.text_secondary, "Tuesday, Nov 3, 2026");

        c.hline(cal.x + 14, cal.right() - 14, cal.y + 68, col.hairline);

        // Calendar Grid Header
        let days = ["Mo", "Tu", "We", "Th", "Fr", "Sa", "Su"];
        let col_w = (cal.w - 28) / 7;
        for (i, d) in days.iter().enumerate() {
            text.draw(c, cal.x + 14 + i as i32 * col_w + 6, cal.y + 78, cap.font, cap.size, col.accent_text, d);
        }

        // Calendar Day Numbers (Nov 2026 starts on Sunday = offset 6)
        let offset = 6;
        for day in 1..=30 {
            let slot = day + offset - 1;
            let row = slot / 7;
            let col_i = slot % 7;
            let dx = cal.x + 14 + col_i as i32 * col_w;
            let dy = cal.y + 104 + row as i32 * 26;

            if day == 3 {
                // Today highlighted with accent circle
                c.fill_circle((dx + 12) as f32, (dy + 8) as f32, 10.0, col.accent);
                text.draw(c, dx + 8, dy, cap.font, cap.size, Color::WHITE, "3");
            } else {
                let s = format!("{}", day);
                text.draw(c, if day < 10 { dx + 8 } else { dx + 4 }, dy, cap.font, cap.size, col.text, &s);
            }
        }
    }

    /// Renders the Desktop Right-click Context Menu.
    fn paint_context_menu(&mut self, c: &mut Canvas, text: &mut TextEngine, theme: &Theme, x: i32, y: i32) {
        let cm = self.context_menu_rect(x, y);
        let col = &theme.color;

        self.shadows.draw(c, cm, 8, &Shadow { dx: 0, dy: 6, blur: 18, spread: 0, color: Color::black_a(160) }, Some(cm.inset(8)));
        c.fill_round_rect(cm, 8, Color::hex(0x181A1F));
        c.stroke_round_rect(cm, 8, 1, col.hairline_strong);

        let items = [
            ("Terminal", Icon::Terminal),
            ("New File", Icon::FileCode),
            ("Overview (Aet + Space)", Icon::Grid),
            ("Center Canvas (Aet + Home)", Icon::Aet),
            ("Display Settings", Icon::Settings),
        ];

        let st = theme.text.body;
        let lm = text.metrics(st.font, st.size);

        for (i, (name, icon)) in items.iter().enumerate() {
            let row = Rect::new(cm.x + 6, cm.y + 8 + i as i32 * 34, cm.w - 12, 30);
            let hov = self.ctx_hover_item == Some(i);
            if hov {
                c.fill_round_rect(row, 4, Color::white_a(24));
            }
            icons::draw(c, *icon, Rect::new(row.x + 8, row.y + 7, 16, 16), if hov { col.accent_text } else { col.text_secondary });
            text.draw(c, row.x + 32, row.y + (row.h - lm.height) / 2, st.font, st.size, col.text, name);
        }
    }

    fn paint_switcher(&mut self, c: &mut Canvas, text: &mut TextEngine, theme: &Theme, sel: usize) {
        let list = self.switch_list();
        if list.is_empty() { return; }
        let col = theme.color;
        let r = self.switcher_rect(list.len());
        self.shadows.draw(c, r, 16, &Shadow { dx: 0, dy: 10, blur: 28, spread: 0, color: Color::black_a(160) }, Some(r.inset(16)));
        c.fill_round_rect(r, 16, col.elevated);
        c.stroke_round_rect(r, 16, 1, col.hairline_strong);
        let st = theme.text.small;
        let lm = text.metrics(st.font, st.size);
        for (i, id) in list.iter().enumerate() {
            let Some(w) = self.window(*id) else { continue };
            let cell = Rect::new(r.x + 12 + i as i32 * 104, r.y + 12, 104, 104);
            if i == sel { c.fill_round_rect(cell.inset(4), 12, col.accent_wash.mix(col.accent, 70)); }
            icons::draw(c, w.icon, Rect::new(cell.x + 34, cell.y + 18, 36, 36), if w.minimized { col.text_secondary } else { col.text });
            let tw = text.measure(st.font, st.size, &w.title).min(92);
            text.draw_ellipsis(c, cell.x + (cell.w - tw) / 2, cell.y + 70 + (18 - lm.height) / 2, 92, st.font, st.size, col.text, &w.title);
        }
    }
}
