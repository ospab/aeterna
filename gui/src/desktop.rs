// SPDX-License-Identifier: AGPL-3.0-only
//! The endless desk: compositor and window manager (server side of [`crate::proto`]).
//!
//! The desk is an unbounded plane. Every window has a place on it and no two windows overlap
//! (dialogs lie on their parent). The screen is a camera over the plane:
//!
//! - at scale 1 the windows are used;
//! - zoomed out the desk is seen as a whole: windows are picked and moved, not used.
//!
//! There is no notification tray or minimise. To get back to a real window:
//!
//! - *markers*: a label on the screen edge for each window that is out of view, on the side
//!   where it lies. A click flies there;
//! - the *prompt*: one text line that lists what can be opened. The session fills it
//!   ([`Desktop::set_entries`]); the desk only shows it and reports the choice by id;
//! - the *bottom panel*: a short strip of open windows, position, scale and clock.
//!
//! The desk never decides what an entry means: choices go out as [`ShellAction`] with the id the
//! session gave, so the list on the screen and the code that runs cannot get out of step.

use alloc::format;
use alloc::string::String;
use alloc::vec::Vec;

use crate::backdrop::{Backdrop, Background};
use crate::canvas::{Canvas, Filter};
use crate::cursor;
use crate::damage::Damage;
use crate::event::{CursorShape, Event, Key, Modifiers, MouseButton};
use crate::geom::{Point, Rect};
use crate::icons::{self, Icon};
use crate::math;
use crate::proto::{Bus, SharedSurface, ToClient, ToServer, WinId};
use crate::style::{self, Style};
use crate::surface::Surface;
use crate::text::TextEngine;
use crate::theme::{Theme, ACCENTS, MONO};

/// Positions are shown in this unit; it is also the distance between fine grid lines.
pub const CELL: i32 = 40;
/// Every n-th line is a strong one.
const STRONG: i32 = 5;
/// Free space kept between windows.
const GAP: i32 = 40;
/// Screen margin a filled window leaves for the markers and the corner block.
const MARGIN_X: i32 = 34;
const MARGIN_Y: i32 = 32;
const LABEL_H: i32 = 24;
/// Row the bottom bar ("Open", clock) keeps free under a filled window.
const FILL_BAR: i32 = LABEL_H + 8;
const ROW_H: i32 = 28;
const PROMPT_ROWS: usize = 10;
const INPUT_H: i32 = 44;
const PANEL_MAX_WINDOWS: usize = 6;
const PANEL_GAP: i32 = 4;
const PANEL_WINDOW_MIN: i32 = 80;
const PANEL_WINDOW_MAX: i32 = 150;
const PANEL_MORE_WIDTH: i32 = 42;

/// The keys the desk itself handles: what the Keys page of the settings shows.
pub const KEYS: &[(&str, &str)] = &[
    ("Æ", "Open the prompt"),
    ("Tab / Shift + Tab", "Next / previous prompt result"),
    ("Æ + arrow", "Go to the next window on that side"),
    ("Æ + Shift + arrow", "Move the window to that side"),
    ("Æ + Space", "See the whole desk, and back"),
    ("Æ + Enter", "Fill the view, or the old size"),
    ("Æ + Tab", "Go to the window used before"),
    ("Æ + Home", "Go to the middle of the desk"),
    ("Æ + Q, Alt + F4", "Dismiss the prompt or close the window"),
    ("Æ + L", "Lock the screen"),
    ("Wheel on the desk", "Zoom (with Æ: anywhere)"),
    ("Drag the desk", "Look around (middle button: anywhere)"),
    ("Double click on the desk", "Open something at that place"),
];

/// What the session reports for the corner block.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ShellStatus {
    pub clock: String,
}

/// One line of the prompt. `id` belongs to the session.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Entry {
    pub id: u32,
    pub label: String,
    pub hint: String,
    pub icon: Icon,
}

/// What the desk reports to the session.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ShellAction {
    /// The prompt was opened or its text changed: call [`Desktop::set_entries`].
    Query,
    /// The entry with this id was chosen.
    Open(u32),
    /// The clock was clicked.
    Clock,
    /// `Æ` + a key the desk does not use (lower case).
    Key(char),
    /// A password was entered at the gate: [`Desktop::gate_answer`] has it.
    Login,
    /// The button with this number was chosen at the gate.
    Button(usize),
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Direction {
    Left,
    Right,
    Up,
    Down,
}

impl Direction {
    fn of(k: Key) -> Option<Direction> {
        match k {
            Key::Left => Some(Direction::Left),
            Key::Right => Some(Direction::Right),
            Key::Up => Some(Direction::Up),
            Key::Down => Some(Direction::Down),
            _ => None,
        }
    }

    fn words(self) -> &'static str {
        match self {
            Direction::Left => "to the left of",
            Direction::Right => "to the right of",
            Direction::Up => "above",
            Direction::Down => "below",
        }
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Cell {
    Open,
    Window(WinId),
    MoreWindows,
    Place,
    Scale,
    Clock,
}

#[derive(Clone, Copy, Debug)]
enum Grab {
    /// Window `id` follows the pointer; `wx, wy` is the pointer's offset in it on the desk. It
    /// starts to move once the pointer has left (px, py); without that it was a click.
    Move { id: WinId, wx: f32, wy: f32, px: i32, py: i32, moving: bool },
    Resize { id: WinId, edges: u8, start: Rect, px: i32, py: i32 },
    Pan { button: MouseButton, px: i32, py: i32, cx: f32, cy: f32 },
}

impl Grab {
    fn button(self) -> MouseButton {
        match self {
            Self::Move { .. } | Self::Resize { .. } => MouseButton::Left,
            Self::Pan { button, .. } => button,
        }
    }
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
    /// Place on the desk.
    pub rect: Rect,
    pub min: (i32, i32),
    pub surface: SharedSurface,
    /// Place and size before it filled the view.
    pub saved: Option<Rect>,
    pub focused: bool,
    pub cursor: CursorShape,
    pub resizable: bool,
    pub parent: Option<WinId>,
}

struct Prompt {
    /// A question with fixed answers instead of the text line.
    question: Option<String>,
    text: String,
    entries: Vec<Entry>,
    sel: usize,
    top: usize,
    /// Desk point where the next window goes; None = beside the active window.
    at: Option<Point>,
    side: Direction,
}

/// The form that stands before the desk: login and lock. While it is open nothing else is drawn
/// and no window gets input.
struct Gate {
    title: String,
    users: Vec<String>,
    user: usize,
    secret: String,
    note: String,
    buttons: Vec<String>,
    /// 0 = the password, n = button n - 1.
    focus: usize,
}

impl Gate {
    /// First user on the screen.
    fn top(&self) -> usize { self.user.saturating_sub(PROMPT_ROWS - 1) }
}

const GATE_W: i32 = 420;

#[derive(Clone, Debug, PartialEq)]
struct Marker {
    id: WinId,
    rect: Rect,
    dir: Direction,
    icon: Icon,
    title: String,
    compact: bool,
}

#[derive(Clone, Copy, Debug)]
enum Place {
    Side(Direction),
    At(Point),
}

pub struct Desktop {
    pub width: i32,
    pub height: i32,
    pub back: Surface,
    pub windows: Vec<WmWindow>,
    /// Order of use, last = most recent. Dialogs come after their parents.
    pub order: Vec<WinId>,
    pub cursor: Point,
    pub cursor_shape: CursorShape,
    pub show_cursor: bool,
    pub mods: Modifiers,
    pub status: ShellStatus,
    pub actions: Vec<ShellAction>,

    grab: Option<Grab>,
    capture: Option<(WinId, MouseButton)>,
    hover_win: Option<WinId>,
    damage: Damage,

    // Camera: the desk point in the middle of the screen, and desk units per pixel (1 / zoom).
    // Both are animated with the same factor, so a zoom keeps the point under the pointer.
    cx: f32,
    cy: f32,
    inv: f32,
    to_cx: f32,
    to_cy: f32,
    to_inv: f32,
    last_tick: u64,

    prompt: Option<Prompt>,
    dismissed_close_key: Option<Key>,
    gate: Option<Gate>,
    next_place: Option<Place>,
    held_dir: Option<Direction>,
    aet_down: bool,
    aet_combo: bool,
    /// Windows in order of use while `Æ + Tab` is repeated, and the current one.
    cycle: Option<(Vec<WinId>, usize)>,
    last_click: Option<(Point, u64)>,

    markers: Vec<Marker>,
    cells: Vec<(Cell, Rect, String)>,
    cell_hint: Option<(Rect, String)>,
    hover_marker: Option<WinId>,
    hover_cell: Option<Cell>,
    notice: Option<(String, u64)>,

    style: Style,
    backdrop: Option<Backdrop>,
    /// The backdrop must be computed (at the start, for a new style or screen size).
    backdrop_old: bool,
}

impl Desktop {
    pub fn new(width: i32, height: i32) -> Desktop {
        let mut d = Desktop {
            width, height, back: Surface::new(width, height), windows: Vec::new(), order: Vec::new(),
            cursor: Point::new(width / 2, height / 2), cursor_shape: CursorShape::Arrow, show_cursor: true,
            mods: Modifiers::NONE, status: ShellStatus::default(), actions: Vec::new(),
            grab: None, capture: None, hover_win: None, damage: Damage::new(),
            cx: 0.0, cy: 0.0, inv: 1.0, to_cx: 0.0, to_cy: 0.0, to_inv: 1.0, last_tick: 0,
            prompt: None, dismissed_close_key: None, gate: None, next_place: None, held_dir: None, aet_down: false, aet_combo: false, cycle: None, last_click: None,
            markers: Vec::new(), cells: Vec::new(), cell_hint: None, hover_marker: None, hover_cell: None, notice: None,
            style: style::DEFAULT, backdrop: None, backdrop_old: true,
        };
        d.damage.max_rects = 32;
        d.invalidate_all();
        d
    }

    pub fn screen(&self) -> Rect { Rect::from_size(self.width, self.height) }
    pub fn invalidate_all(&mut self) { self.damage.add(self.screen()); }

    /// Change the background and the corner block. The colours of windows come with the theme.
    pub fn set_style(&mut self, s: Style) {
        self.backdrop_old |= (s.background, s.accent, s.night) != (self.style.background, self.style.accent, self.style.night);
        self.style = s;
        self.invalidate_all();
    }

    /// Largest size a new window gets: the view less the margins for the markers.
    pub fn view_size(&self) -> (i32, i32) { (self.width - 2 * MARGIN_X, self.height - 2 * MARGIN_Y) }

    /// Size of a window that fills the view: the whole screen above the row of the bottom bar.
    pub fn fill_size(&self) -> (i32, i32) { (self.width, self.height - FILL_BAR) }

    /// The whole desk is shown: windows are picked and moved, not used.
    pub fn overview(&self) -> bool { self.to_inv > 1.01 }

    fn moving(&self) -> bool { self.cx != self.to_cx || self.cy != self.to_cy || self.inv != self.to_inv }

    // ─── Geometry ──────────────────────────────────────────────────────────────────────────

    fn idx(&self, id: WinId) -> Option<usize> { self.windows.iter().position(|w| w.id == id) }
    pub fn window(&self, id: WinId) -> Option<&WmWindow> { self.windows.iter().find(|w| w.id == id) }
    pub fn focused(&self) -> Option<WinId> { self.windows.iter().find(|w| w.focused).map(|w| w.id) }

    /// The window that has a place on the desk: the window itself, or the parent of a dialog.
    fn owner(&self, id: WinId) -> WinId {
        let mut id = id;
        for _ in 0..8 {
            match self.window(id).and_then(|w| w.parent).filter(|p| self.window(*p).is_some()) { Some(p) => id = p, None => break }
        }
        id
    }

    /// Windows with a place of their own, in order of use.
    fn placed(&self) -> impl DoubleEndedIterator<Item = &WmWindow> {
        self.order.iter().filter_map(|&id| self.window(id)).filter(|w| self.owner(w.id) == w.id)
    }

    fn sx(&self, x: i32) -> i32 {
        if self.inv == 1.0 { x - math::round(self.cx) + self.width / 2 } else { math::round((x as f32 - self.cx) / self.inv) + self.width / 2 }
    }
    fn sy(&self, y: i32) -> i32 {
        if self.inv == 1.0 { y - math::round(self.cy) + self.height / 2 } else { math::round((y as f32 - self.cy) / self.inv) + self.height / 2 }
    }

    /// Desk rectangle to screen rectangle.
    fn to_screen(&self, r: Rect) -> Rect {
        if self.inv == 1.0 { return Rect::new(self.sx(r.x), self.sy(r.y), r.w, r.h); }
        Rect::from_ltrb(self.sx(r.x), self.sy(r.y), self.sx(r.right()), self.sy(r.bottom()))
    }

    pub fn window_screen_rect(&self, w: &WmWindow) -> Rect { self.to_screen(w.rect) }

    /// Screen point to desk point.
    fn to_desk(&self, x: i32, y: i32) -> (f32, f32) {
        (self.cx + (x - self.width / 2) as f32 * self.inv, self.cy + (y - self.height / 2) as f32 * self.inv)
    }

    /// Screen area a window can paint to (its frame and label in the overview included).
    fn extent(r: Rect) -> Rect { Rect::new(r.x - 4, r.y - LABEL_H - 6, r.w.max(220) + 8, r.h + LABEL_H + 12) }

    fn damage_win(&mut self, id: WinId) {
        if let Some(w) = self.window(id) {
            let r = Self::extent(self.to_screen(w.rect));
            self.damage.add(r);
        }
    }

    // ─── Camera ────────────────────────────────────────────────────────────────────────────

    /// Advance the camera. `now` in milliseconds.
    pub fn tick(&mut self, now: u64) {
        let dt = now.saturating_sub(self.last_tick).min(50) as f32;
        self.last_tick = now;
        if self.moving() {
            let k = 1.0 - libm::expf(-dt / 65.0);
            self.cx += (self.to_cx - self.cx) * k;
            self.cy += (self.to_cy - self.cy) * k;
            self.inv += (self.to_inv - self.inv) * k;
            let near = |a: f32, b: f32, e: f32| (a - b).abs() < e;
            if near(self.cx, self.to_cx, 0.6) && near(self.cy, self.to_cy, 0.6) && near(self.inv, self.to_inv, 0.003) {
                self.cx = self.to_cx;
                self.cy = self.to_cy;
                self.inv = self.to_inv;
            }
            self.invalidate_all();
        }
        if matches!(self.notice, Some((_, until)) if now >= until) {
            self.notice = None;
            self.invalidate_all();
        }
    }

    /// Finish a camera flight at once (screenshots).
    pub fn jump(&mut self) {
        self.cx = self.to_cx;
        self.cy = self.to_cy;
        self.inv = self.to_inv;
        self.invalidate_all();
    }

    fn fly(&mut self, x: f32, y: f32, inv: f32) {
        self.to_cx = x;
        self.to_cy = y;
        self.to_inv = inv;
    }

    /// Show a window at scale 1. One larger than the view is shown from its top left corner.
    pub fn go_to(&mut self, id: WinId) {
        let Some(w) = self.window(self.owner(id)) else { return };
        let r = w.rect;
        if w.saved.is_some() {
            // A filled window starts at the top left corner of the screen.
            self.fly((r.x + self.width / 2) as f32, (r.y + self.height / 2) as f32, 1.0);
            return;
        }
        let (vw, vh) = self.view_size();
        let x = if r.w <= vw { r.x + r.w / 2 } else { r.x - MARGIN_X + self.width / 2 };
        let y = if r.h <= vh { r.y + r.h / 2 } else { r.y - MARGIN_Y + self.height / 2 };
        self.fly(x as f32, y as f32, 1.0);
    }

    /// The middle of all windows and the scale at which every one is visible.
    fn whole_desk(&self) -> (f32, f32, f32) {
        let mut b: Option<Rect> = None;
        for w in self.placed() { b = Some(b.map_or(w.rect, |b| b.union(&w.rect))); }
        let Some(b) = b else { return (0.0, 0.0, 2.0) };
        let (vw, vh) = (self.width - 120, self.height - 160);
        let inv = (b.w as f32 / vw.max(1) as f32).max(b.h as f32 / vh.max(1) as f32).clamp(1.4, 12.0);
        (b.x as f32 + b.w as f32 / 2.0, b.y as f32 + b.h as f32 / 2.0, inv)
    }

    pub fn toggle_overview(&mut self) {
        if self.overview() {
            match self.focused() {
                Some(f) => self.go_to(f),
                None => self.fly(self.to_cx, self.to_cy, 1.0),
            }
        } else {
            let (x, y, inv) = self.whole_desk();
            self.fly(x, y, inv);
        }
    }

    /// Zoom so that the desk point under (px, py) stays there.
    fn zoom_at(&mut self, px: i32, py: i32, factor: f32) {
        let (wx, wy) = self.to_desk(px, py);
        let max = (self.whole_desk().2 * 1.5).min(12.0);
        let mut inv = (self.to_inv * factor).clamp(1.0, max);
        if inv < 1.06 { inv = 1.0; }
        let (ox, oy) = ((px - self.width / 2) as f32, (py - self.height / 2) as f32);
        self.fly(wx - ox * inv, wy - oy * inv, inv);
    }

    // ─── Places ────────────────────────────────────────────────────────────────────────────

    fn free(&self, r: &Rect, except: WinId) -> bool {
        !self.placed().any(|w| w.id != except && w.rect.outset(GAP / 2).intersects(r))
    }

    /// The free place for `r` that is nearest to where it is.
    fn nearest_free(&self, r: Rect, except: WinId) -> Rect {
        if self.free(&r, except) { return r; }
        let mut xs = alloc::vec![r.x];
        let mut ys = alloc::vec![r.y];
        for o in self.placed().filter(|w| w.id != except).map(|w| w.rect) {
            xs.extend([o.right() + GAP, o.x - GAP - r.w]);
            ys.extend([o.bottom() + GAP, o.y - GAP - r.h]);
        }
        let mut best = r;
        let mut best_d = i64::MAX;
        for &x in &xs {
            for &y in &ys {
                let (dx, dy) = ((x - r.x) as i64, (y - r.y) as i64);
                let d = dx * dx + dy * dy;
                let c = Rect::new(x, y, r.w, r.h);
                if d < best_d && self.free(&c, except) { best = c; best_d = d; }
            }
        }
        best
    }

    /// Place for a `w` x `h` window beside `a` on side `dir`, past everything in the way.
    fn beside(&self, a: Rect, w: i32, h: i32, dir: Direction, except: WinId) -> Rect {
        let next_to = |o: Rect, r: Rect| match dir {
            Direction::Right => Rect::new(o.right() + GAP, r.y, w, h),
            Direction::Left => Rect::new(o.x - GAP - w, r.y, w, h),
            Direction::Down => Rect::new(r.x, o.bottom() + GAP, w, h),
            Direction::Up => Rect::new(r.x, o.y - GAP - h, w, h),
        };
        let mut r = next_to(a, Rect::new(a.x, a.y, w, h));
        for _ in 0..self.windows.len() + 1 {
            let hit = self.placed().filter(|o| o.id != except).map(|o| o.rect).find(|o| o.outset(GAP / 2).intersects(&r));
            match hit { Some(o) => r = next_to(o, r), None => break }
        }
        r
    }

    /// The nearest window on side `dir` of desk rectangle `from`.
    fn neighbour(&self, from: Rect, except: WinId, dir: Direction) -> Option<WinId> {
        let c = from.center();
        self.placed()
            .filter(|w| w.id != except)
            .filter_map(|w| {
                let o = w.rect.center();
                let (dx, dy) = ((o.x - c.x) as i64, (o.y - c.y) as i64);
                let (along, across) = match dir {
                    Direction::Left => (-dx, dy),
                    Direction::Right => (dx, dy),
                    Direction::Up => (-dy, dx),
                    Direction::Down => (dy, dx),
                };
                if along <= 0 { None } else { Some((along * along + 3 * across * across, w.id)) }
            })
            .min()
            .map(|(_, id)| id)
    }

    /// Focus the nearest window in a direction; at scale 1 the camera follows.
    pub fn navigate(&mut self, dir: Direction, bus: &mut Bus) {
        let Some(cur) = self.focused().or_else(|| self.order.last().copied()).map(|id| self.owner(id)) else { return };
        let Some(r) = self.window(cur).map(|w| w.rect) else { return };
        if let Some(id) = self.neighbour(r, cur, dir) {
            self.activate(id, bus);
            if !self.overview() { self.go_to(id); }
        } else if !self.overview() {
            self.go_to(cur);
        }
    }

    /// Move a window, with the dialogs that lie on it.
    fn set_place(&mut self, id: WinId, to: Rect) {
        let Some(i) = self.idx(id) else { return };
        let (dx, dy) = (to.x - self.windows[i].rect.x, to.y - self.windows[i].rect.y);
        let with: Vec<WinId> = self.windows.iter().map(|w| w.id).filter(|&w| w == id || self.owner(w) == id).collect();
        for w in with {
            self.damage_win(w);
            if let Some(j) = self.idx(w) { self.windows[j].rect = self.windows[j].rect.offset(dx, dy); }
            self.damage_win(w);
        }
        self.windows[i].rect = to;
        self.damage_win(id);
    }

    /// An intentional move translates the pending restore position as well.
    /// Reflow and fill use `set_place` directly: rearranging windows to fit
    /// the display must not move the original restore position.
    fn move_window(&mut self, id: WinId, to: Rect) {
        let Some(i) = self.idx(id) else { return };
        let w = &mut self.windows[i];
        if let Some(saved) = w.saved.as_mut() {
            *saved = saved.offset(to.x - w.rect.x, to.y - w.rect.y);
        }
        self.set_place(id, to);
    }

    fn move_focused(&mut self, dir: Direction) {
        let Some(id) = self.focused().map(|f| self.owner(f)) else { return };
        let Some(r) = self.window(id).map(|w| w.rect) else { return };
        let to = match self.neighbour(r, id, dir).and_then(|n| self.window(n)).map(|n| n.rect) {
            Some(n) => self.beside(n, r.w, r.h, dir, id),
            None => match dir {
                Direction::Left => r.offset(-5 * CELL, 0),
                Direction::Right => r.offset(5 * CELL, 0),
                Direction::Up => r.offset(0, -5 * CELL),
                Direction::Down => r.offset(0, 5 * CELL),
            },
        };
        self.move_window(id, self.nearest_free(to, id));
        if !self.overview() { self.go_to(id); }
    }

    fn configure(&mut self, id: WinId, r: Rect, bus: &mut Bus) {
        self.set_place(id, r);
        bus.to_client.push_back(ToClient::Configure { id, w: r.w, h: r.h });
    }

    /// Give a window the size of the view, or its old size back.
    pub fn toggle_fill(&mut self, id: WinId, bus: &mut Bus) {
        let (vw, vh) = self.fill_size();
        let Some(i) = self.idx(id).filter(|&i| self.windows[i].resizable) else { return };
        let w = &mut self.windows[i];
        let to = match w.saved.take() {
            Some(s) => s,
            None => {
                w.saved = Some(w.rect);
                let c = w.rect.center();
                let (nw, nh) = (vw.max(w.min.0), vh.max(w.min.1));
                Rect::new(c.x - nw / 2, c.y - nh / 2, nw, nh)
            }
        };
        let to = self.nearest_free(to, id);
        self.configure(id, to, bus);
        self.go_to(id);
    }

    /// Change the screen size.
    pub fn resize_screen(&mut self, w: i32, h: i32, bus: &mut Bus) {
        // A camera following the focused filled window is attached to its
        // top-left corner, not its center. Keep that alignment on reflow;
        // don't pull back a camera the user has panned or zoomed away.
        let follow = self.focused().map(|id| self.owner(id)).filter(|&id| {
            self.window(id).is_some_and(|win| win.saved.is_some()
                && self.to_inv == 1.0
                && self.to_cx == (win.rect.x + self.width / 2) as f32
                && self.to_cy == (win.rect.y + self.height / 2) as f32)
        });
        self.width = w;
        self.height = h;
        self.back = Surface::new(w, h);
        self.backdrop_old = true;
        let (vw, vh) = self.fill_size();
        let filled: Vec<_> = self.windows.iter().filter(|w| w.saved.is_some())
            .map(|w| (w.id, w.rect, w.min)).collect();
        for (id, old, (mw, mh)) in filled {
            let size = (vw.max(mw), vh.max(mh));
            if size != (old.w, old.h) {
                let r = self.nearest_free(Rect::new(old.x, old.y, size.0, size.1), id);
                self.configure(id, r, bus);
            }
        }
        if let Some(id) = follow { self.go_to(id); }
        self.cursor = Point::new(self.cursor.x.min(w - 1), self.cursor.y.min(h - 1));
        self.invalidate_all();
    }

    // ─── Focus ─────────────────────────────────────────────────────────────────────────────

    /// Focus a window. If a dialog lies on it, the dialog gets the focus.
    pub fn activate(&mut self, id: WinId, bus: &mut Bus) {
        let mut id = id;
        for _ in 0..8 {
            match self.windows.iter().rev().find(|w| w.parent == Some(id)) { Some(c) => id = c.id, None => break }
        }
        if self.idx(id).is_none() { return; }
        // Explicit activation ends a switcher session. The switcher itself
        // stores its snapshot again after calling activate.
        self.cycle = None;
        let owner = self.owner(id);
        self.order.retain(|&o| o != id && o != owner);
        self.order.push(owner);
        if owner != id { self.order.push(id); }
        let mut focus_changed = false;
        for i in 0..self.windows.len() {
            let f = self.windows[i].id == id;
            if self.windows[i].focused != f {
                self.windows[i].focused = f;
                focus_changed = true;
                let w = self.windows[i].id;
                bus.to_client.push_back(ToClient::Focus { id: w, focused: f });
                self.damage_win(w);
            }
        }
        if focus_changed {
            for (cell, rect, _) in &self.cells {
                if matches!(cell, Cell::Window(_)) { self.damage.add(*rect); }
            }
        }
    }

    /// `Æ + Tab`: go through the windows in order of last use.
    fn cycle(&mut self, back: bool, bus: &mut Bus) {
        let (list, cur) = match self.cycle.take() {
            Some(c) => c,
            None => (self.placed().rev().map(|w| w.id).collect(), 0),
        };
        if list.is_empty() { return; }
        let n = list.len();
        let next = if back { (cur + n - 1) % n } else { (cur + 1) % n };
        // The windows passed on the way do not count as used.
        self.order.sort_by_key(|id| core::cmp::Reverse(list.iter().position(|l| l == id).unwrap_or(0)));
        self.activate(list[next], bus);
        if !self.overview() { self.go_to(list[next]); }
        self.cycle = Some((list, next));
    }

    // ─── Prompt ────────────────────────────────────────────────────────────────────────────

    pub fn prompt_open(&self) -> bool { self.prompt.is_some() }
    pub fn prompt_text(&self) -> &str { self.prompt.as_ref().map_or("", |p| p.text.as_str()) }

    /// Open the prompt. `at`: the desk point where the next window goes.
    pub fn open_prompt(&mut self, at: Option<Point>) {
        self.prompt = Some(Prompt { question: None, text: String::new(), entries: Vec::new(), sel: 0, top: 0, at, side: Direction::Right });
        self.actions.push(ShellAction::Query);
        self.hover_marker = None;
        self.hover_cell = None;
        self.invalidate_all();
    }

    /// Ask a question; the answer comes as [`ShellAction::Open`]. Esc leaves it unanswered.
    pub fn ask(&mut self, question: &str, answers: Vec<Entry>) {
        self.prompt = Some(Prompt { question: Some(question.into()), text: String::new(), entries: answers, sel: 0, top: 0, at: None, side: Direction::Right });
        self.invalidate_all();
    }

    /// Nothing will be opened for the last choice: drop the place meant for it.
    pub fn drop_place(&mut self) { self.next_place = None; }

    pub fn close_prompt(&mut self) {
        if self.prompt.take().is_some() { self.invalidate_all(); }
    }

    // ─── Gate ──────────────────────────────────────────────────────────────────────────────

    /// Close the desk behind a form that asks for the password of one of `users`.
    pub fn open_gate(&mut self, title: &str, users: Vec<String>, buttons: &[&str], bus: &mut Bus) {
        self.close_prompt();
        self.dismissed_close_key = None;
        if let Some(id) = self.hover_win.take() { bus.to_client.push_back(ToClient::Input { id, ev: Event::PointerLeave }); }
        (self.grab, self.capture, self.cycle, self.hover_marker, self.hover_cell) = (None, None, None, None, None);
        (self.held_dir, self.aet_down) = (None, false);
        self.gate = Some(Gate {
            title: title.into(), users, user: 0, secret: String::new(), note: String::new(),
            buttons: buttons.iter().map(|b| String::from(*b)).collect(), focus: 0,
        });
        self.set_cursor_shape(CursorShape::Arrow);
        self.invalidate_all();
    }

    pub fn close_gate(&mut self) {
        if self.gate.take().is_some() { self.invalidate_all(); }
    }

    pub fn gate_open(&self) -> bool { self.gate.is_some() }

    /// User and password; the password is forgotten here.
    pub fn gate_answer(&mut self) -> (String, String) {
        let r = self.gate_rect();
        self.damage.add(r);
        self.gate.as_mut().map_or((String::new(), String::new()), |g| {
            (g.users.get(g.user).cloned().unwrap_or_default(), core::mem::take(&mut g.secret))
        })
    }

    /// A line below the password, e.g. why it was refused.
    pub fn gate_note(&mut self, note: &str) {
        let r = self.gate_rect();
        if let Some(g) = &mut self.gate { g.note = note.into(); }
        self.damage.add(r);
    }

    fn gate_rect(&self) -> Rect {
        let n = self.gate.as_ref().map_or(0, |g| g.users.len().min(PROMPT_ROWS)) as i32;
        let (w, h) = (GATE_W.min(self.width - 40), 2 * INPUT_H + (n + 2) * ROW_H + 14);
        Rect::new((self.width - w) / 2, ((self.height - h) / 2).max(8), w, h)
    }

    /// Rows of the users, the password line, and the buttons.
    fn gate_parts(&self) -> (Rect, Rect, Vec<Rect>) {
        let r = self.gate_rect();
        let n = self.gate.as_ref().map_or(0, |g| g.users.len().min(PROMPT_ROWS)) as i32;
        let users = Rect::new(r.x, r.y + INPUT_H + 4, r.w, n * ROW_H);
        let line = Rect::new(r.x, users.bottom(), r.w, INPUT_H);
        let count = self.gate.as_ref().map_or(0, |g| g.buttons.len()) as i32;
        let w = r.w / count.max(1);
        let y = r.bottom() - ROW_H - 4;
        (users, line, (0..count).map(|i| Rect::new(r.x + i * w, y, w, ROW_H + 4)).collect())
    }

    fn gate_event(&mut self, ev: &Event) {
        let r = self.gate_rect();
        let (users, line, buttons) = self.gate_parts();
        let at = self.cursor;
        let over = buttons.iter().position(|b| b.contains(at.x, at.y));
        let Some(g) = &mut self.gate else { return };
        let n = g.users.len();
        match *ev {
            Event::KeyDown { key, mods, text } if !mods.meta => match key {
                Key::Enter if g.focus > 0 => self.actions.push(ShellAction::Button(g.focus - 1)),
                Key::Enter => self.actions.push(ShellAction::Login),
                Key::Escape => { g.secret.clear(); g.note.clear(); g.focus = 0; }
                Key::Tab => {
                    let all = g.buttons.len() + 1;
                    g.focus = (g.focus + if mods.shift { all - 1 } else { 1 }) % all;
                }
                Key::Up | Key::Down if n > 1 => {
                    g.user = (g.user + if key == Key::Up { n - 1 } else { 1 }) % n;
                    g.secret.clear();
                    g.note.clear();
                }
                Key::Backspace => { g.secret.pop(); }
                Key::Char('u') if mods.ctrl => g.secret.clear(),
                _ => if let Some(c) = text.filter(|c| !c.is_control() && g.secret.len() < 128) {
                    g.secret.push(c);
                    g.note.clear();
                    g.focus = 0;
                },
            },
            Event::PointerDown { button: MouseButton::Left, .. } => {
                if users.contains(at.x, at.y) {
                    g.user = (g.top() + ((at.y - users.y) / ROW_H) as usize).min(n.saturating_sub(1));
                    g.secret.clear();
                    g.note.clear();
                    g.focus = 0;
                } else if line.contains(at.x, at.y) {
                    g.focus = 0;
                } else if let Some(i) = over {
                    g.focus = i + 1;
                    self.actions.push(ShellAction::Button(i));
                }
            }
            Event::PointerMove { .. } => {
                let hand = over.is_some() || users.contains(at.x, at.y);
                return self.set_cursor_shape(if hand { CursorShape::Hand } else { CursorShape::Arrow });
            }
            _ => return,
        }
        self.damage.add(r);
    }

    fn paint_gate(&self, c: &mut Canvas, text: &mut TextEngine, theme: &Theme, g: &Gate) {
        let col = &theme.color;
        let r = self.gate_rect();
        let (users, line, buttons) = self.gate_parts();
        c.fill_rect(r, col.bg1);
        c.stroke_rect(r, 1, col.text);
        let x = r.x + 16;

        let st = theme.text.title;
        let lh = text.metrics(st.font, st.size).height;
        text.draw(c, x, r.y + (INPUT_H - lh) / 2, st.font, st.size, col.text, &g.title);
        c.hline(r.x + 1, r.right() - 1, r.y + INPUT_H - 1, col.hairline_strong);

        let st = theme.text.body;
        let lh = text.metrics(st.font, st.size).height;
        for (n, u) in g.users.iter().enumerate().skip(g.top()).take(PROMPT_ROWS) {
            let row = Rect::new(r.x + 1, users.y + (n - g.top()) as i32 * ROW_H, r.w - 2, ROW_H);
            let sel = n == g.user;
            if sel { c.fill_rect(row, col.mark); }
            text.draw_ellipsis(c, x, row.y + (ROW_H - lh) / 2, r.w - 32, st.font, st.size, if sel { col.mark_ink } else { col.text }, u);
        }

        let y = line.y + (INPUT_H - lh) / 2;
        let end = if g.secret.is_empty() {
            text.draw(c, x + 6, y, st.font, st.size, col.text_disabled, "Password");
            x
        } else {
            // Not how long it is once the line is full.
            let dots: String = g.secret.chars().take(40).map(|_| '•').collect();
            text.draw(c, x, y, st.font, st.size, col.text, &dots);
            x + text.measure(st.font, st.size, &dots)
        };
        if g.focus == 0 { c.fill_rect(Rect::new(end + 1, y, 2, lh), col.text); }
        c.hline(x, r.right() - 16, line.bottom() - 8, col.hairline_strong);

        let sm = theme.text.small;
        text.draw_ellipsis(c, x, line.bottom(), r.w - 32, sm.font, sm.size, col.text_secondary, &g.note);

        if let Some(b) = buttons.first() { c.hline(r.x + 1, r.right() - 1, b.y - 1, col.hairline); }
        for (i, b) in buttons.iter().enumerate() {
            let sel = g.focus == i + 1;
            if sel { c.fill_rect(b.inset(2), col.mark); }
            let w = text.measure(st.font, st.size, &g.buttons[i]);
            text.draw(c, b.x + (b.w - w) / 2, b.y + (b.h - lh) / 2, st.font, st.size, if sel { col.mark_ink } else { col.text }, &g.buttons[i]);
        }
    }

    /// The entries for the current text, best first.
    pub fn set_entries(&mut self, entries: Vec<Entry>) {
        let r = self.prompt_rect();
        if let Some(p) = &mut self.prompt {
            p.sel = 0;
            p.top = 0;
            p.entries = entries;
            self.damage.add(r);
        }
    }

    /// Largest area the prompt can take (its height follows the number of entries).
    fn prompt_rect(&self) -> Rect {
        let w = 560.min(self.width - 40);
        let h = INPUT_H + PROMPT_ROWS as i32 * ROW_H + 8 + 30;
        Rect::new((self.width - w) / 2, (self.height / 6).min((self.height - h).max(0) / 2).max(8), w, h)
    }

    fn prompt_rows(&self) -> Rect {
        let r = self.prompt_rect();
        let n = self.prompt.as_ref().map_or(0, |p| p.entries.len().min(PROMPT_ROWS)) as i32;
        Rect::new(r.x, r.y + INPUT_H + 4, r.w, n * ROW_H)
    }

    /// The part of `prompt_rect` in use now.
    fn prompt_box(&self) -> Rect {
        let mut r = self.prompt_rect();
        let footer = if self.prompt.as_ref().is_some_and(|p| p.question.is_some()) { 5 } else { 34 };
        r.h = self.prompt_rows().bottom() + footer - r.y;
        r
    }

    fn prompt_choose(&mut self, i: usize) {
        let Some(p) = &self.prompt else { return };
        let Some(e) = p.entries.get(i) else { return };
        self.next_place = Some(match p.at { Some(a) => Place::At(a), None => Place::Side(p.side) });
        self.actions.push(ShellAction::Open(e.id));
        self.close_prompt();
    }

    fn prompt_key(&mut self, key: Key, mods: Modifiers, text: Option<char>) {
        let r = self.prompt_rect();
        let Some(p) = &mut self.prompt else { return };
        let n = p.entries.len();
        let mut changed = false;
        match key {
            Key::Escape => return self.close_prompt(),
            Key::Enter => { let i = p.sel; return self.prompt_choose(i); }
            Key::Left => { p.at = None; p.side = Direction::Left; }
            Key::Right => { p.at = None; p.side = Direction::Right; }
            Key::Up if mods.shift => { p.at = None; p.side = Direction::Up; }
            Key::Down if mods.shift => { p.at = None; p.side = Direction::Down; }
            Key::Up | Key::Tab if n > 0 && (key == Key::Up || mods.shift) => {
                p.sel = if p.sel == 0 { n - 1 } else { p.sel - 1 };
            }
            Key::Down | Key::Tab if n > 0 => p.sel = (p.sel + 1) % n,
            _ if p.question.is_some() => {}
            Key::Backspace => changed = p.text.pop().is_some(),
            Key::Char('u') if mods.ctrl => { changed = !p.text.is_empty(); p.text.clear(); }
            _ => if let Some(c) = text.filter(|c| !c.is_control()) { p.text.push(c); changed = true; },
        }
        if p.sel < p.top { p.top = p.sel; }
        if p.sel >= p.top + PROMPT_ROWS { p.top = p.sel + 1 - PROMPT_ROWS; }
        if changed { self.actions.push(ShellAction::Query); }
        self.damage.add(r);
    }

    /// Where the next window goes, in words.
    fn prompt_place(&self, p: &Prompt) -> String {
        let name = self.placed().next_back().map(|w| short_title(&w.title));
        match (p.at, name) {
            (Some(_), _) => "Opens at the place you clicked.".into(),
            (None, Some(n)) => format!("Opens {} {}. Other side: Left, Right, Shift+Up, Shift+Down.", p.side.words(), n),
            (None, None) => "Opens in the middle of the desk.".into(),
        }
    }

    /// A line of text at the top of the screen for some seconds.
    pub fn say(&mut self, msg: &str) {
        self.notice = Some((msg.into(), self.last_tick + 5000));
        self.invalidate_all();
    }

    pub fn set_status(&mut self, s: ShellStatus) { self.status = s; }

    // ─── Input ─────────────────────────────────────────────────────────────────────────────

    fn edges_at(&self, i: usize, x: i32, y: i32) -> u8 {
        let w = &self.windows[i];
        if !w.resizable || self.overview() { return 0; }
        let r = self.to_screen(w.rect);
        if !r.outset(RESIZE_OUT).contains(x, y) || r.inset(RESIZE_IN).contains(x, y) { return 0; }
        const CORNER: i32 = 14;
        let (on_l, on_r) = (x < r.x + RESIZE_IN, x >= r.right() - RESIZE_IN);
        let (on_t, on_b) = (y < r.y + RESIZE_IN, y >= r.bottom() - RESIZE_IN);
        let mut e = 0;
        if on_l || ((on_t || on_b) && x < r.x + CORNER) { e |= E_L; }
        if on_r || ((on_t || on_b) && x >= r.right() - CORNER) { e |= E_R; }
        if on_t || ((on_l || on_r) && y < r.y + CORNER) { e |= E_T; }
        if on_b || ((on_l || on_r) && y >= r.bottom() - CORNER) { e |= E_B; }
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

    fn window_at(&self, x: i32, y: i32) -> Option<usize> {
        let border = if self.overview() { 0 } else { RESIZE_OUT };
        self.order.iter().rev().filter_map(|&id| self.idx(id)).find(|&i| {
            let w = &self.windows[i];
            self.to_screen(w.rect).outset(if w.resizable { border } else { 0 }).contains(x, y)
        })
    }

    fn marker_at(&self, x: i32, y: i32) -> Option<WinId> { self.markers.iter().find(|m| m.rect.contains(x, y)).map(|m| m.id) }
    fn cell_at(&self, x: i32, y: i32) -> Option<Cell> { self.cells.iter().find(|c| c.1.contains(x, y)).map(|c| c.0) }

    fn set_cursor_shape(&mut self, s: CursorShape) {
        if s != self.cursor_shape {
            self.damage.add(cursor::bounds(self.cursor_shape, self.cursor.x, self.cursor.y));
            self.cursor_shape = s;
            self.damage.add(cursor::bounds(s, self.cursor.x, self.cursor.y));
        }
    }

    fn send(&mut self, i: usize, ev: Event, bus: &mut Bus) {
        let w = &self.windows[i];
        let r = self.to_screen(w.rect);
        bus.to_client.push_back(ToClient::Input { id: w.id, ev: ev.translated(-r.x, -r.y) });
    }

    /// Feed a device event (screen coordinates).
    pub fn handle(&mut self, ev: &Event, bus: &mut Bus, _text: &mut TextEngine, _theme: &Theme) {
        if let Some((x, y)) = ev.pos() {
            let p = Point::new(x.clamp(0, self.width - 1), y.clamp(0, self.height - 1));
            if p != self.cursor {
                self.damage.add(cursor::bounds(self.cursor_shape, self.cursor.x, self.cursor.y));
                self.cursor = p;
                self.damage.add(cursor::bounds(self.cursor_shape, p.x, p.y));
            }
        }
        if self.gate.is_some() {
            if let Event::KeyDown { mods, .. } | Event::KeyUp { mods, .. } = *ev { self.mods = mods; }
            return self.gate_event(ev);
        }
        match *ev {
            Event::KeyDown { key, mods, text } => { self.mods = mods; self.key_down(key, mods, text, bus); }
            Event::KeyUp { key, mods } => { self.mods = mods; self.key_up(key, mods, bus); }
            Event::PointerMove { .. } => self.pointer_move(bus),
            Event::PointerDown { button, .. } => self.pointer_down(button, bus),
            Event::PointerUp { button, .. } => self.pointer_up(button, bus),
            Event::Wheel { dy, .. } => self.wheel(dy, bus),
            _ => {}
        }
    }

    fn key_down(&mut self, key: Key, mods: Modifiers, text: Option<char>, bus: &mut Bus) {
        if let Some(d) = Direction::of(key) { self.held_dir = Some(d); }
        if key == Key::Meta {
            if !self.aet_down { self.aet_down = true; self.aet_combo = false; }
            return;
        }
        if self.aet_down { self.aet_combo = true; }

        if key == Key::F(4) && mods.alt { return self.close_front(key, bus); }
        if key == Key::Tab && (mods.alt || mods.meta) {
            self.close_prompt();
            return self.cycle(mods.shift, bus);
        }
        if mods.meta {
            if let Some(d) = Direction::of(key) {
                self.close_prompt();
                return if mods.shift { self.move_focused(d) } else { self.navigate(d, bus) };
            }
            match key {
                Key::Char(' ') => { self.close_prompt(); self.toggle_overview(); }
                Key::Enter => if let Some(f) = self.focused() { let f = self.owner(f); self.toggle_fill(f, bus); },
                Key::Home => self.fly(0.0, 0.0, 1.0),
                Key::Char('q') | Key::Char('Q') => self.close_front(Key::Char('q'), bus),
                Key::Char(c) => { self.close_prompt(); self.actions.push(ShellAction::Key(c.to_ascii_lowercase())); }
                _ => {}
            }
            return;
        }
        if self.prompt.is_some() { return self.prompt_key(key, mods, text); }
        if self.overview() {
            match key {
                Key::Enter | Key::Escape => self.toggle_overview(),
                _ => if let Some(d) = Direction::of(key) { self.navigate(d, bus); },
            }
            return;
        }
        self.key_to_window(Event::KeyDown { key, mods, text }, bus);
    }

    fn key_up(&mut self, key: Key, mods: Modifiers, bus: &mut Bus) {
        let close_key = if key == Key::Char('Q') { Key::Char('q') } else { key };
        if self.dismissed_close_key == Some(close_key) {
            self.dismissed_close_key = None;
            return;
        }
        if Direction::of(key).is_some() && Direction::of(key) == self.held_dir { self.held_dir = None; }
        if matches!(key, Key::Meta | Key::Alt) && !mods.meta && !mods.alt { self.cycle = None; }
        if key == Key::Meta {
            // The input reports the aggregate modifier state after release.
            // Releasing one side is not the end of a two-key hold.
            if mods.meta { return; }
            let tap = self.aet_down && !self.aet_combo;
            self.aet_down = false;
            if tap {
                if self.prompt.is_some() { self.close_prompt(); } else { self.open_prompt(None); }
            }
            return;
        }
        if self.prompt.is_none() { self.key_to_window(Event::KeyUp { key, mods }, bus); }
    }

    fn key_to_window(&mut self, ev: Event, bus: &mut Bus) {
        if let Some(id) = self.focused() { bus.to_client.push_back(ToClient::Input { id, ev }); }
    }

    fn close_front(&mut self, key: Key, bus: &mut Bus) {
        if self.dismissed_close_key == Some(key) { return; }
        if self.prompt_open() {
            self.close_prompt();
            // Repeat events from this press must not close the window behind it.
            self.dismissed_close_key = Some(key);
        } else if let Some(id) = self.focused() {
            bus.to_client.push_back(ToClient::CloseRequested { id });
        }
    }

    fn pointer_move(&mut self, bus: &mut Bus) {
        let (px, py) = (self.cursor.x, self.cursor.y);
        if let Some(g) = self.grab { return self.drag(g, px, py, bus); }
        if let Some((id, _)) = self.capture {
            if let Some(i) = self.idx(id) { self.send(i, Event::PointerMove { x: px, y: py }, bus); }
            return;
        }
        // The prompt lies above everything.
        if self.prompt.is_some() {
            let (rows, r) = (self.prompt_rows(), self.prompt_rect());
            if let Some(p) = self.prompt.as_mut().filter(|_| rows.contains(px, py)) {
                let i = p.top + ((py - rows.y) / ROW_H) as usize;
                if i != p.sel && i < p.entries.len() { p.sel = i; self.damage.add(r); }
            }
            return self.set_cursor_shape(CursorShape::Arrow);
        }
        let marker = self.marker_at(px, py);
        let cell = if marker.is_some() { None } else { self.cell_at(px, py) };
        if cell != self.hover_cell || marker != self.hover_marker {
            self.hover_cell = cell;
            self.hover_marker = marker;
            self.invalidate_all();
        }
        let over = if marker.is_some() || cell.is_some() { None } else { self.window_at(px, py) };
        let over_id = if self.overview() { None } else { over.map(|i| self.windows[i].id) };
        if over_id != self.hover_win {
            if let Some(id) = self.hover_win { bus.to_client.push_back(ToClient::Input { id, ev: Event::PointerLeave }); }
            self.hover_win = over_id;
        }
        let shape = match over {
            _ if marker.is_some() || cell.is_some() => CursorShape::Hand,
            Some(_) if self.overview() => CursorShape::Hand,
            Some(i) => match self.edges_at(i, px, py) {
                0 => {
                    self.send(i, Event::PointerMove { x: px, y: py }, bus);
                    self.windows[i].cursor
                }
                e => Self::edge_cursor(e),
            },
            None => CursorShape::Arrow,
        };
        self.set_cursor_shape(shape);
    }

    fn pointer_down(&mut self, button: MouseButton, bus: &mut Bus) {
        let (px, py) = (self.cursor.x, self.cursor.y);
        // Keep a single pointer gesture until its initiating button comes
        // up. A second button must not redirect or prematurely end it.
        if self.grab.is_some() || self.capture.is_some() { return; }
        if self.aet_down { self.aet_combo = true; }
        if self.prompt.is_some() {
            let rows = self.prompt_rows();
            if rows.contains(px, py) {
                let i = self.prompt.as_ref().map_or(0, |p| p.top) + ((py - rows.y) / ROW_H) as usize;
                self.prompt_choose(i);
            } else if !self.prompt_box().contains(px, py) {
                self.close_prompt();
            }
            return;
        }
        let pan = Grab::Pan { button, px, py, cx: self.cx, cy: self.cy };
        if button == MouseButton::Middle {
            self.grab = Some(pan);
            return self.set_cursor_shape(CursorShape::Move);
        }
        if button == MouseButton::Left {
            if let Some(id) = self.marker_at(px, py) {
                self.activate(id, bus);
                return self.go_to(id);
            }
            if let Some(c) = self.cell_at(px, py) {
                return match c {
                    Cell::Open => self.open_prompt(None),
                    Cell::Window(id) => {
                        self.activate(id, bus);
                        self.go_to(id);
                    }
                    Cell::MoreWindows => if !self.overview() { self.toggle_overview(); },
                    Cell::Scale => self.toggle_overview(),
                    Cell::Clock => self.actions.push(ShellAction::Clock),
                    Cell::Place => match self.focused() {
                        Some(f) => self.go_to(f),
                        None => self.fly(0.0, 0.0, 1.0),
                    },
                };
            }
        }
        match self.window_at(px, py) {
            Some(i) => {
                let id = self.windows[i].id;
                if !self.windows[i].focused { self.activate(id, bus); }
                // A dialog on the window took the focus: the window itself gets no input.
                if self.focused() != Some(id) && !self.overview() { return; }
                let edges = self.edges_at(i, px, py);
                if button == MouseButton::Left && (self.overview() || self.mods.meta) {
                    let id = self.owner(id);
                    self.start_move(id);
                } else if button == MouseButton::Left && edges != 0 {
                    self.grab = Some(Grab::Resize { id, edges, start: self.windows[i].rect, px, py });
                } else if !self.overview() {
                    self.capture = Some((id, button));
                    self.send(i, Event::PointerDown { x: px, y: py, button }, bus);
                }
            }
            None => {
                let (dx, dy) = self.to_desk(px, py);
                let at = Point::new(dx as i32, dy as i32);
                let double = matches!(self.last_click, Some((p, t))
                    if self.last_tick.saturating_sub(t) < 400 && (p.x - px).abs() < 6 && (p.y - py).abs() < 6);
                self.last_click = if double { None } else { Some((Point::new(px, py), self.last_tick)) };
                if button == MouseButton::Right || double { return self.open_prompt(Some(at)); }
                self.grab = Some(pan);
                self.set_cursor_shape(CursorShape::Move);
            }
        }
    }

    fn start_move(&mut self, id: WinId) {
        let (px, py) = (self.cursor.x, self.cursor.y);
        let (x, y) = self.to_desk(px, py);
        if let Some(r) = self.window(id).map(|w| w.rect) {
            self.grab = Some(Grab::Move { id, wx: x - r.x as f32, wy: y - r.y as f32, px, py, moving: false });
            self.capture = None;
        }
    }

    fn pointer_up(&mut self, button: MouseButton, bus: &mut Bus) {
        let (px, py) = (self.cursor.x, self.cursor.y);
        if self.grab.is_some_and(|g| g.button() != button)
            || self.capture.is_some_and(|(_, pressed)| pressed != button) { return; }
        match self.grab.take() {
            Some(Grab::Pan { px: x0, py: y0, .. }) => {
                self.set_cursor_shape(CursorShape::Arrow);
                // The middle button moves the desk; without a movement it is a click in the window.
                if button != MouseButton::Middle || self.overview() || (px - x0).abs() > 3 || (py - y0).abs() > 3 { return; }
                if let Some(i) = self.window_at(px, py) {
                    self.send(i, Event::PointerDown { x: px, y: py, button }, bus);
                    self.send(i, Event::PointerUp { x: px, y: py, button }, bus);
                }
            }
            Some(Grab::Move { id, moving: true, .. }) => if let Some(r) = self.window(id).map(|w| w.rect) {
                let snap = |v: i32| (v + CELL / 4).div_euclid(CELL / 2) * (CELL / 2);
                let to = self.nearest_free(Rect::new(snap(r.x), snap(r.y), r.w, r.h), id);
                self.move_window(id, to);
            },
            Some(Grab::Move { id, .. }) => if self.overview() { self.go_to(id) },
            Some(Grab::Resize { id, .. }) => if let Some(r) = self.window(id).map(|w| w.rect) {
                let to = self.nearest_free(r, id);
                self.set_place(id, to);
            },
            None => if let Some(i) = self.capture.take().and_then(|(id, _)| self.idx(id)) {
                self.send(i, Event::PointerUp { x: px, y: py, button }, bus);
            },
        }
    }

    fn wheel(&mut self, dy: i32, bus: &mut Bus) {
        let (px, py) = (self.cursor.x, self.cursor.y);
        if self.prompt.is_some() {
            let r = self.prompt_rect();
            if let Some(p) = &mut self.prompt {
                let max = p.entries.len().saturating_sub(PROMPT_ROWS);
                p.top = if dy > 0 { p.top.saturating_sub(3) } else { (p.top + 3).min(max) };
                p.sel = p.sel.clamp(p.top, p.top + PROMPT_ROWS - 1).min(p.entries.len().saturating_sub(1));
                self.damage.add(r);
            }
            return;
        }
        match self.window_at(px, py).filter(|_| !self.mods.meta && !self.overview()) {
            Some(i) => self.send(i, Event::Wheel { x: px, y: py, dy }, bus),
            None => {
                if self.aet_down { self.aet_combo = true; }
                self.zoom_at(px, py, if dy > 0 { 1.0 / 1.25 } else { 1.25 });
            }
        }
    }

    fn drag(&mut self, g: Grab, px: i32, py: i32, bus: &mut Bus) {
        match g {
            Grab::Pan { px: x0, py: y0, cx, cy, .. } => {
                self.cx = cx - (px - x0) as f32 * self.inv;
                self.cy = cy - (py - y0) as f32 * self.inv;
                // A flight in progress ends here: the desk is in the user's hand now.
                self.to_cx = self.cx;
                self.to_cy = self.cy;
                self.to_inv = if self.overview() { self.inv } else { 1.0 };
                self.invalidate_all();
            }
            Grab::Move { id, wx, wy, px: x0, py: y0, moving } => {
                if !moving && (px - x0).abs() < 5 && (py - y0).abs() < 5 { return; }
                if !moving { self.grab = Some(Grab::Move { id, wx, wy, px: x0, py: y0, moving: true }); }
                let (x, y) = self.to_desk(px, py);
                if let Some(r) = self.window(id).map(|w| w.rect) {
                    self.move_window(id, Rect::new(math::round(x - wx), math::round(y - wy), r.w, r.h));
                }
            }
            Grab::Resize { id, edges, start, px: x0, py: y0 } => {
                let Some(i) = self.idx(id) else { return };
                let (mw, mh) = self.windows[i].min;
                let (dx, dy) = (px - x0, py - y0);
                let (mut l, mut t, mut r, mut b) = (start.x, start.y, start.right(), start.bottom());
                if edges & E_L != 0 { l = (l + dx).min(r - mw); }
                if edges & E_R != 0 { r = (r + dx).max(l + mw); }
                if edges & E_T != 0 { t = (t + dy).min(b - mh); }
                if edges & E_B != 0 { b = (b + dy).max(t + mh); }
                let to = Rect::from_ltrb(l, t, r, b);
                if to != self.windows[i].rect {
                    self.windows[i].saved = None;
                    self.configure(id, to, bus);
                }
            }
        }
    }

    // ─── Client requests ───────────────────────────────────────────────────────────────────

    /// Apply client requests.
    pub fn apply(&mut self, bus: &mut Bus, _theme: &Theme) {
        while let Some(m) = bus.to_server.pop_front() {
            match m {
                ToServer::Create { id, title, icon, size, min, resizable, parent, surface } => {
                    let (vw, vh) = self.view_size();
                    let (w, h) = (size.0.min(vw).max(min.0), size.1.min(vh).max(min.1));
                    let parent = parent.filter(|p| self.window(*p).is_some());
                    let rect = self.place_new(w, h, parent);
                    self.windows.push(WmWindow {
                        id, title, icon, rect, min, surface, saved: None, focused: false,
                        cursor: CursorShape::Arrow, resizable, parent,
                    });
                    self.order.push(id);
                    if (w, h) != size { bus.to_client.push_back(ToClient::Configure { id, w, h }); }
                    self.activate(id, bus);
                    self.invalidate_all();
                    if parent.is_none() || !self.view_shows(rect) { self.go_to(id); }
                }
                ToServer::SetTitle { id, title } => if let Some(i) = self.idx(id) {
                    self.windows[i].title = title;
                    if self.overview() { self.damage_win(id); }
                },
                ToServer::Damage { id, rects } => if let Some(w) = self.window(id) {
                    let sr = self.to_screen(w.rect);
                    if self.inv == 1.0 {
                        for r in rects { self.damage.add(r.offset(sr.x, sr.y).intersect(&sr)); }
                    } else {
                        self.damage.add(sr);
                    }
                },
                ToServer::BeginMove { id } => if self.capture == Some((id, MouseButton::Left)) {
                    let id = self.owner(id);
                    self.start_move(id);
                },
                ToServer::ToggleFill { id } => self.toggle_fill(id, bus),
                ToServer::SetCursor { id, shape } => if let Some(i) = self.idx(id) {
                    self.windows[i].cursor = shape;
                    if self.hover_win == Some(id) && self.grab.is_none() { self.set_cursor_shape(shape); }
                },
                ToServer::Destroy { id } => self.destroy(id, bus),
                ToServer::Activate { id } => {
                    self.activate(id, bus);
                    self.go_to(id);
                }
            }
        }
    }

    fn view_shows(&self, r: Rect) -> bool { !self.overview() && self.screen().contains_rect(&self.to_screen(r)) }

    fn place_new(&mut self, w: i32, h: i32, parent: Option<WinId>) -> Rect {
        if let Some(p) = parent.and_then(|p| self.window(p)) {
            let c = p.rect.center();
            return Rect::new(c.x - w / 2, (c.y - h / 2).max(p.rect.y + 28), w, h);
        }
        match self.next_place.take().unwrap_or(Place::Side(self.held_dir.unwrap_or(Direction::Right))) {
            Place::At(p) => self.nearest_free(Rect::new(p.x - w / 2, p.y - 14, w, h), 0),
            Place::Side(dir) => match self.placed().next_back().map(|a| a.rect) {
                Some(a) => self.beside(a, w, h, dir, 0),
                None => Rect::new(-w / 2, -h / 2, w, h),
            },
        }
    }

    fn destroy(&mut self, id: WinId, bus: &mut Bus) {
        let Some(i) = self.idx(id) else { return };
        let gone = self.windows.remove(i);
        self.cycle = None;
        self.order.retain(|&o| o != id);
        if self.capture.is_some_and(|(captured, _)| captured == id) { self.capture = None; }
        if self.hover_win == Some(id) { self.hover_win = None; }
        if matches!(self.grab, Some(Grab::Move { id: g, .. } | Grab::Resize { id: g, .. }) if g == id) { self.grab = None; }
        if gone.focused {
            // A dialog gives the focus back to its window; a window to the one used before it,
            // and the camera follows, so the view is never left on an empty place.
            match gone.parent.filter(|p| self.window(*p).is_some()) {
                Some(p) => self.activate(p, bus),
                None => if let Some(n) = self.order.last().copied() {
                    self.activate(n, bus);
                    if !self.overview() && gone.parent.is_none() { self.go_to(n); }
                },
            }
        }
        self.invalidate_all();
    }

    // ─── Painting ──────────────────────────────────────────────────────────────────────────

    /// Labels on the screen edge for the windows that are out of view.
    fn layout_markers(&self, text: &mut TextEngine, theme: &Theme) -> Vec<Marker> {
        if self.overview() || self.inv > 1.2 { return Vec::new(); }
        let st = theme.text.body;
        let scr = self.screen();
        let (hw, hh) = (self.width / 2, self.height / 2);
        let open = self.cells.iter().find(|c| c.0 == Cell::Open).map_or(0, |c| c.1.right());
        let block_x = self.cells.iter().filter(|c| matches!(c.0, Cell::Clock | Cell::Place | Cell::Scale))
            .map(|c| c.1.x).min().unwrap_or(self.width);
        let panel_has_windows = self.cells.iter().any(|c| matches!(c.0, Cell::Window(_) | Cell::MoreWindows));
        let in_view: Vec<Rect> = self.placed().map(|w| self.to_screen(w.rect)).filter(|r| r.intersects(&scr)).collect();
        let mut out: Vec<Marker> = Vec::new();
        for w in self.placed() {
            let r = self.to_screen(w.rect);
            // A part large enough to see and to click needs no label.
            let part = r.intersect(&scr);
            if part.w >= 64 && part.h >= 48 { continue; }
            let c = r.center();
            let (dx, dy) = (c.x - hw, c.y - hh);
            let title = short_title(&w.title);
            let lw = text.measure(st.font, st.size, &title).min(160) + 34;
            let sideways = dx.abs() as i64 * self.height as i64 >= dy.abs() as i64 * self.width as i64;
            let (dir, mut rect) = if sideways {
                let y = hh as i64 + dy as i64 * hw as i64 / dx.abs().max(1) as i64;
                let y = (y as i32 - LABEL_H / 2).clamp(MARGIN_Y, (self.height - MARGIN_Y - LABEL_H).max(MARGIN_Y));
                let dir = if dx < 0 { Direction::Left } else { Direction::Right };
                (dir, Rect::new(if dx < 0 { 5 } else { self.width - 5 - lw }, y, lw, LABEL_H))
            } else {
                let x = hw as i64 + dx as i64 * hh as i64 / dy.abs().max(1) as i64;
                let (lo, hi) = if dy < 0 { (MARGIN_X, self.width - MARGIN_X) } else { (open + 10, block_x - 10) };
                let x = (x as i32 - lw / 2).clamp(lo, (hi - lw).max(lo));
                let dir = if dy < 0 { Direction::Up } else { Direction::Down };
                let below_y = self.height - 4 - LABEL_H - if panel_has_windows { LABEL_H + PANEL_GAP } else { 0 };
                (dir, Rect::new(x, if dy < 0 { 4 } else { below_y }, lw, LABEL_H))
            };
            // Over a window the label shrinks to its icon until the pointer is on it.
            let compact = sideways && self.hover_marker != Some(w.id) && in_view.iter().any(|v| v.intersects(&rect));
            if compact {
                rect = Rect::new(if dx < 0 { 5 } else { self.width - 5 - LABEL_H }, rect.y, LABEL_H, LABEL_H);
            }
            out.push(Marker { id: w.id, rect, dir, icon: w.icon, title, compact });
        }
        // Two labels on one side never cover each other.
        let sideways = |d: Direction| matches!(d, Direction::Left | Direction::Right);
        out.sort_by_key(|m| (m.dir as u8, if sideways(m.dir) { m.rect.y } else { m.rect.x }, m.id));
        for i in 1..out.len() {
            if out[i].dir != out[i - 1].dir { continue; }
            let prev = out[i - 1].rect;
            let dir = out[i].dir;
            let r = &mut out[i].rect;
            if sideways(dir) { r.y = r.y.max(prev.bottom() + 4) } else { r.x = r.x.max(prev.right() + 4) }
        }
        out
    }

    /// Open and running windows on the left; position, scale and clock on the right.
    fn layout_cells(&self, text: &mut TextEngine) -> Vec<(Cell, Rect, String)> {
        let y = self.height - 4 - LABEL_H;
        let mut width = |s: &str| text.measure(MONO, 12, s) + 20;
        let grid = |v: f32| math::round(v / CELL as f32);
        let mut out = alloc::vec![(Cell::Open, Rect::new(5, y, width("Open") + 20, LABEL_H), String::from("Open"))];
        let texts = [
            (Cell::Clock, self.status.clock.clone()),
            (Cell::Scale, if self.style.place { format!("{:>3}%", math::round(100.0 / self.inv)) } else { String::new() }),
            (Cell::Place, if self.style.place { format!("x{:<4} y{:<4}", grid(self.cx), grid(self.cy)) } else { String::new() }),
        ];
        let mut x = self.width - 5;
        for (c, s) in texts {
            if s.is_empty() { continue; }
            let w = width(&s);
            x -= w;
            out.push((c, Rect::new(x, y, w, LABEL_H), s));
        }
        let start = out[0].1.right() + PANEL_GAP;
        let room = x - PANEL_GAP - start;
        // Use creation order, not MRU order: clicking a window should not move its button.
        // A dialog is reached through its owner and never gets a separate button.
        let owners = || self.windows.iter().filter(|w| w.parent.is_none());
        let total = owners().count();
        let mut count = total.min(PANEL_MAX_WINDOWS);
        while count > 0 {
            let extra = if count < total { PANEL_GAP + PANEL_MORE_WIDTH } else { 0 };
            if count as i32 * (PANEL_WINDOW_MIN + PANEL_GAP) - PANEL_GAP + extra <= room { break; }
            count -= 1;
        }
        let mut at = start;
        if count > 0 {
            let extra = if count < total { PANEL_GAP + PANEL_MORE_WIDTH } else { 0 };
            let w = ((room - extra + PANEL_GAP) / count as i32 - PANEL_GAP).min(PANEL_WINDOW_MAX);
            for win in owners().take(count) {
                out.push((Cell::Window(win.id), Rect::new(at, y, w, LABEL_H), win.title.clone()));
                at += w + PANEL_GAP;
            }
        }
        if count < total && at + PANEL_MORE_WIDTH <= start + room {
            out.push((Cell::MoreWindows, Rect::new(at, y, PANEL_MORE_WIDTH, LABEL_H), format!("+{}", total - count)));
        }
        out
    }

    fn layout_cell_hint(&self, text: &mut TextEngine, theme: &Theme) -> Option<(Rect, &str)> {
        let (cell, r, title) = self.cells.iter().find(|c| Some(c.0) == self.hover_cell)?;
        let hint = match cell {
            Cell::Open => "Open a program or a file",
            Cell::Window(_) => title,
            Cell::MoreWindows => "See all windows",
            Cell::Place if self.focused().is_some() => "Go to the active window",
            Cell::Place => "Go to the middle of the desk",
            Cell::Scale if self.overview() => "Back to the active window",
            Cell::Scale => "See the whole desk",
            Cell::Clock => "Time settings",
        };
        let st = theme.text.small;
        let w = (text.measure(st.font, st.size, hint) + 16).min((self.width - 10).max(16));
        let x = (r.x + (r.w - w) / 2).clamp(5, (self.width - 5 - w).max(5));
        Some((Rect::new(x, r.y - 26, w, 22), hint))
    }

    /// Composite every damaged area. Returns the changed screen rectangles.
    pub fn render(&mut self, text: &mut TextEngine, theme: &Theme) -> Vec<Rect> {
        if self.backdrop_old {
            self.backdrop_old = false;
            self.backdrop = Backdrop::new(self.style.background, self.width, self.height, &ACCENTS[self.style.accent].colors(self.style.night));
        }
        let mut cells = self.layout_cells(text);
        if self.gate.is_some() { cells.retain(|c| c.0 == Cell::Clock); }
        if cells != self.cells {
            for c in self.cells.iter().chain(cells.iter()) { self.damage.add(c.1); }
            self.cells = cells;
        }
        // A keyboard-driven title change updates the task cell, not the
        // hint above it. Erase the previous hint as well as painting the new one.
        let hint = self.layout_cell_hint(text, theme);
        if hint != self.cell_hint.as_ref().map(|(r, title)| (*r, title.as_str())) {
            let hint = hint.map(|(r, title)| (r, String::from(title)));
            for (r, _) in self.cell_hint.iter().chain(hint.iter()) { self.damage.add(*r); }
            self.cell_hint = hint;
        }
        let markers = if self.gate.is_some() { Vec::new() } else { self.layout_markers(text, theme) };
        if markers != self.markers {
            for m in self.markers.iter().chain(markers.iter()) { self.damage.add(m.rect); }
            self.markers = markers;
        }
        self.damage.clip(self.screen());
        let rects = self.damage.take();
        for r in &rects { self.compose(*r, text, theme); }
        rects
    }

    fn compose(&mut self, r: Rect, text: &mut TextEngine, theme: &Theme) {
        let mut back = core::mem::replace(&mut self.back, Surface::new(0, 0));
        {
            if let Some(b) = &self.backdrop { b.paint(&mut back, r, self.cx, self.cy); }
            let mut c = Canvas::new(back.view_mut());
            c.set_clip(r);
            if self.backdrop.is_none() { c.clear_rect(r, theme.color.mat.premul()); }
            if self.style.background == Background::Grid { self.paint_grid(&mut c, r, text, theme); }
            let open = self.gate.is_none();
            if open && self.windows.is_empty() && self.prompt.is_none() { self.paint_empty(&mut c, text, theme); }
            for &id in self.order.iter().filter(|_| open) {
                let Some(w) = self.window(id) else { continue };
                let sr = self.to_screen(w.rect);
                if Self::extent(sr).intersects(&r) { self.paint_window(&mut c, text, theme, w, sr); }
            }
            for m in &self.markers {
                if m.rect.intersects(&r) { self.paint_marker(&mut c, text, theme, m); }
            }
            self.paint_cells(&mut c, text, theme);
            if let Some((msg, _)) = self.notice.as_ref().filter(|_| open) {
                let st = theme.text.body;
                let w = text.measure(st.font, st.size, msg) + 28;
                let b = Rect::new((self.width - w) / 2, MARGIN_Y + 4, w, 30);
                c.fill_rect(b, theme.color.mark);
                let lh = text.metrics(st.font, st.size).height;
                text.draw(&mut c, b.x + 14, b.y + (b.h - lh) / 2, st.font, st.size, theme.color.mark_ink, msg);
            }
            if let Some(p) = &self.prompt {
                if self.prompt_rect().intersects(&r) { self.paint_prompt(&mut c, text, theme, p); }
            }
            if let Some(g) = &self.gate {
                if self.gate_rect().intersects(&r) { self.paint_gate(&mut c, text, theme, g); }
            }
            if self.show_cursor { cursor::draw(&mut c, self.cursor_shape, self.cursor.x, self.cursor.y); }
        }
        self.back = back;
    }

    fn paint_empty(&self, c: &mut Canvas, text: &mut TextEngine, theme: &Theme) {
        let (col, st) = (&theme.color, theme.text.body);
        let s = "Press Æ (the Windows key) or double-click anywhere to open something.";
        let (w, lh) = (text.measure(st.font, st.size, s), text.metrics(st.font, st.size).height);
        let b = Rect::new((self.width - w) / 2 - 16, (self.height - 36) / 2, w + 32, 36);
        c.fill_rect(b, col.bg1);
        text.draw(c, b.x + 16, b.y + (b.h - lh) / 2, st.font, st.size, col.text, s);
    }

    fn paint_grid(&self, c: &mut Canvas, r: Rect, text: &mut TextEngine, theme: &Theme) {
        let col = &theme.color;
        // Further out only every fifth, then every twenty-fifth line is drawn.
        let mut step = 1;
        while ((CELL * step) as f32) / self.inv < 9.0 { step *= STRONG; }
        let (x0, y0) = self.to_desk(r.x - 1, r.y - 1);
        let (x1, y1) = self.to_desk(r.right() + 1, r.bottom() + 1);
        let range = |a: f32, b: f32| {
            let s = step * CELL;
            ((a as i32 - 1).div_euclid(s)..=(b as i32).div_euclid(s) + 1).map(move |k| k * step)
        };
        for strong in [false, true] {
            let ink = if strong { col.mat_line_strong } else { col.mat_line };
            for k in range(x0, x1).filter(|k| (k % (step * STRONG) == 0) == strong) { c.vline(self.sx(k * CELL), r.y, r.bottom(), ink); }
            for k in range(y0, y1).filter(|k| (k % (step * STRONG) == 0) == strong) { c.hline(r.x, r.right(), self.sy(k * CELL), ink); }
        }
        // Grid numbers along the top and the left edge.
        let ink = col.mat.mix(col.mat_ink, 150);
        if r.y < 16 {
            let (a, b) = (self.to_desk(r.x - 40, 0).0, self.to_desk(r.right(), 0).0);
            for k in range(a, b).filter(|k| k % (step * STRONG) == 0) {
                text.draw_mono(c, self.sx(k * CELL) + 4, 2, MONO, 10, ink, &format!("{}", k));
            }
        }
        if r.x < 40 {
            let (a, b) = (self.to_desk(0, r.y - 16).1, self.to_desk(0, r.bottom()).1);
            for k in range(a, b).filter(|k| k % (step * STRONG) == 0) {
                let y = self.sy(k * CELL) + 2;
                if y > 14 { text.draw_mono(c, 4, y, MONO, 10, ink, &format!("{}", k)); }
            }
        }
        // The middle of the desk.
        let (ox, oy) = (self.sx(0), self.sy(0));
        c.fill_rect(Rect::new(ox - 8, oy, 17, 1), col.mat_ink);
        c.fill_rect(Rect::new(ox, oy - 8, 1, 17), col.mat_ink);
    }

    fn paint_window(&self, c: &mut Canvas, text: &mut TextEngine, theme: &Theme, w: &WmWindow, sr: Rect) {
        let col = &theme.color;
        let s = w.surface.borrow();
        let v = s.view();
        if self.inv == 1.0 {
            c.blit_opaque(&v, Rect::new(0, 0, sr.w.min(v.width), sr.h.min(v.height)), sr.x, sr.y);
            return;
        }
        // While the camera moves the cheap filter is enough.
        let filter = if self.moving() { Filter::Nearest } else { Filter::Average };
        c.blit_scaled(&v, Rect::from_size(v.width, v.height), sr, filter);
        if !self.overview() || self.owner(w.id) != w.id { return; }
        let active = self.focused().map(|f| self.owner(f)) == Some(w.id);
        if active { c.stroke_rect(sr.outset(3), 3, col.mark); }
        let st = theme.text.body_strong;
        let title = short_title(&w.title);
        let lw = text.measure(st.font, st.size, &title).min(200);
        // Over the window's own title, which is too small to read here.
        let tag = Rect::new(sr.x, sr.y, (lw + 16).min(sr.w), LABEL_H);
        c.fill_rect(tag, if active { col.mark } else { col.bg1 });
        let lh = text.metrics(st.font, st.size).height;
        let ink = if active { col.mark_ink } else { col.text };
        text.draw_ellipsis(c, tag.x + 8, tag.y + (tag.h - lh) / 2, lw + 1, st.font, st.size, ink, &title);
    }

    fn paint_marker(&self, c: &mut Canvas, text: &mut TextEngine, theme: &Theme, m: &Marker) {
        let col = &theme.color;
        let r = m.rect;
        c.fill_rect(r, col.mark);
        if m.compact {
            icons::draw(c, m.icon, Rect::new(r.x + 4, r.y + 4, 16, 16), col.mark_ink);
            return;
        }
        // Arrow on the side where the window lies.
        let left = m.dir == Direction::Left;
        let (ax, ay) = (if left { r.x + 13 } else { r.right() - 13 } as f32, r.y as f32 + r.h as f32 / 2.0);
        let (dx, dy) = match m.dir {
            Direction::Left => (-1.0, 0.0),
            Direction::Right => (1.0, 0.0),
            Direction::Up => (0.0, -1.0),
            Direction::Down => (0.0, 1.0),
        };
        let tip = (ax + dx * 5.0, ay + dy * 5.0);
        c.line(ax - dx * 5.0, ay - dy * 5.0, tip.0, tip.1, 1.6, col.mark_ink);
        c.line(tip.0 - dx * 4.0 - dy * 4.0, tip.1 - dy * 4.0 - dx * 4.0, tip.0, tip.1, 1.6, col.mark_ink);
        c.line(tip.0 - dx * 4.0 + dy * 4.0, tip.1 - dy * 4.0 + dx * 4.0, tip.0, tip.1, 1.6, col.mark_ink);
        let st = theme.text.body;
        let lh = text.metrics(st.font, st.size).height;
        let x = if left { r.x + 25 } else { r.x + 9 };
        text.draw_ellipsis(c, x, r.y + (r.h - lh) / 2, r.w - 33, st.font, st.size, col.mark_ink, &m.title);
    }

    fn paint_cells(&self, c: &mut Canvas, text: &mut TextEngine, theme: &Theme) {
        let col = &theme.color;
        let lh = text.metrics(MONO, 12).height;
        let active = self.focused().map(|id| self.owner(id));
        for (cell, r, s) in &self.cells {
            let hover = self.hover_cell == Some(*cell);
            if let Cell::Window(id) = *cell {
                let selected = active == Some(id);
                let bg = if selected { col.mark } else if hover { col.control_hover } else { col.bg1 };
                c.fill_rect(*r, bg);
                let st = theme.text.small;
                let h = text.metrics(st.font, st.size).height;
                text.draw_ellipsis(c, r.x + 8, r.y + (r.h - h) / 2, r.w - 16, st.font, st.size,
                    if selected { col.mark_ink } else { col.text }, s);
                continue;
            }
            c.fill_rect(*r, if hover { col.control_hover } else { col.bg1 });
            // A line between neighbours.
            if r.right() < self.width - 5 && *cell != Cell::Open { c.vline(r.right() - 1, r.y + 5, r.bottom() - 5, col.hairline_strong); }
            let mut x = r.x + 10;
            if *cell == Cell::Open {
                icons::draw(c, Icon::Aet, Rect::new(x - 1, r.y + 5, 14, 14), col.text);
                x += 20;
            }
            text.draw_mono(c, x, r.y + (r.h - lh) / 2, MONO, 12, col.text, s);
        }
        if let Some((b, hint)) = &self.cell_hint {
            let st = theme.text.small;
            c.fill_rect(*b, col.text);
            let lh = text.metrics(st.font, st.size).height;
            text.draw_ellipsis(c, b.x + 8, b.y + (b.h - lh) / 2, b.w - 16, st.font, st.size, col.bg1, hint);
        }
    }

    fn paint_prompt(&self, c: &mut Canvas, text: &mut TextEngine, theme: &Theme, p: &Prompt) {
        let col = &theme.color;
        let rows = self.prompt_rows();
        let r = self.prompt_box();
        c.fill_rect(r, col.bg1);
        c.stroke_rect(r, 1, col.text);

        let st = theme.text.title;
        let lh = text.metrics(st.font, st.size).height;
        let ty = r.y + (INPUT_H - lh) / 2;
        let x = r.x + 16;
        let room = r.w - 32;
        // Keep the end of a long text in sight.
        let tw = text.measure(st.font, st.size, &p.text);
        let saved = c.save();
        c.clip_to(Rect::new(x, r.y, room + 2, INPUT_H));
        let tx = x - (tw - room).max(0);
        if let Some(q) = &p.question {
            text.draw(c, x, ty, st.font, st.size, col.text, q);
        } else {
            if p.text.is_empty() {
                text.draw(c, x + 6, ty, st.font, st.size, col.text_disabled, "Program, setting, /file or command");
            }
            text.draw(c, tx, ty, st.font, st.size, col.text, &p.text);
            c.fill_rect(Rect::new(tx + tw + 1, ty, 2, lh), col.text);
        }
        c.restore(saved);
        c.hline(r.x + 1, r.right() - 1, r.y + INPUT_H - 1, col.hairline_strong);

        let st = theme.text.body;
        let lh = text.metrics(st.font, st.size).height;
        for (n, e) in p.entries.iter().enumerate().skip(p.top).take(PROMPT_ROWS) {
            let row = Rect::new(r.x + 1, rows.y + (n - p.top) as i32 * ROW_H, r.w - 2, ROW_H);
            let sel = n == p.sel;
            if sel { c.fill_rect(row, col.mark); }
            let (ink, sub) = if sel { (col.mark_ink, col.mark_ink) } else { (col.text, col.text_secondary) };
            icons::draw(c, e.icon, Rect::new(row.x + 15, row.y + 6, 16, 16), sub);
            let y = row.y + (ROW_H - lh) / 2;
            let hw = text.measure(st.font, st.size, &e.hint).min(row.w / 2);
            text.draw_ellipsis(c, row.x + 42, y, row.w - 42 - 30 - hw, st.font, st.size, ink, &e.label);
            text.draw_ellipsis(c, row.right() - 15 - hw, y, hw + 1, st.font, st.size, sub, &e.hint);
        }
        // Position in a list longer than the prompt.
        if p.entries.len() > PROMPT_ROWS {
            let h = rows.h * PROMPT_ROWS as i32 / p.entries.len() as i32;
            let y = rows.y + (rows.h - h) * p.top as i32 / (p.entries.len() - PROMPT_ROWS) as i32;
            c.fill_rect(Rect::new(r.right() - 5, y, 3, h), col.hairline_strong);
        }
        if p.question.is_some() { return; }
        let st = theme.text.small;
        c.hline(r.x + 1, r.right() - 1, rows.bottom() + 5, col.hairline);
        text.draw_ellipsis(c, x, rows.bottom() + 13, room, st.font, st.size, col.text_secondary, &self.prompt_place(p));
    }
}

/// The part of a window title that names the document or the program.
fn short_title(t: &str) -> String { String::from(t.split(" — ").next().unwrap_or(t).trim_start_matches("• ")) }

#[cfg(test)]
mod tests {
    use super::*;
    use crate::proto::{alloc_id, new_surface};
    use crate::theme::DAY;

    struct Rig { d: Desktop, bus: Bus, text: TextEngine }

    impl Rig {
        fn new() -> Rig { Rig { d: Desktop::new(1280, 800), bus: Bus::new(), text: crate::fonts::default_text_engine() } }
        fn open(&mut self, w: i32, h: i32, parent: Option<WinId>) -> WinId {
            let id = alloc_id();
            self.bus.to_server.push_back(ToServer::Create {
                id, title: format!("w{id}"), icon: Icon::File, size: (w, h), min: (100, 100), resizable: parent.is_none(), parent,
                surface: new_surface(w, h),
            });
            self.d.apply(&mut self.bus, &DAY);
            self.settle();
            id
        }
        fn settle(&mut self) {
            self.d.jump();
            self.d.render(&mut self.text, &DAY);
        }
        fn key(&mut self, key: Key, mods: Modifiers) {
            let text = if let Key::Char(c) = key { Some(c) } else { None };
            for ev in [Event::KeyDown { key, mods, text }, Event::KeyUp { key, mods }] {
                self.d.handle(&ev, &mut self.bus, &mut self.text, &DAY);
            }
        }
        fn release(&mut self, key: Key, mods: Modifiers) {
            self.d.handle(&Event::KeyUp { key, mods }, &mut self.bus, &mut self.text, &DAY);
        }
        fn click(&mut self, p: Point) {
            for ev in [Event::PointerMove { x: p.x, y: p.y }, Event::PointerDown { x: p.x, y: p.y, button: MouseButton::Left },
                       Event::PointerUp { x: p.x, y: p.y, button: MouseButton::Left }] {
                self.d.handle(&ev, &mut self.bus, &mut self.text, &DAY);
            }
        }
        fn click_cell(&mut self, c: Cell) {
            self.settle();
            let p = self.d.cells.iter().find(|x| x.0 == c).unwrap().1.center();
            self.click(p);
        }
        fn no_overlap(&self) {
            let v: Vec<&WmWindow> = self.d.placed().collect();
            for (i, a) in v.iter().enumerate() {
                for b in &v[i + 1..] { assert!(!a.rect.intersects(&b.rect), "{:?} {:?}", a.rect, b.rect); }
            }
        }
    }

    fn entry(id: u32) -> Entry { Entry { id, label: format!("e{id}"), hint: String::new(), icon: Icon::File } }

    #[test]
    fn prompt_reports_the_id_that_is_shown() {
        // Every row, by key and by mouse: what is on the screen is what opens.
        for n in 0..8usize {
            let mut t = Rig::new();
            t.key(Key::Meta, Modifiers::NONE);
            t.d.set_entries((100..108).map(entry).collect());
            t.d.actions.clear();
            for _ in 0..n { t.key(Key::Down, Modifiers::NONE); }
            t.key(Key::Enter, Modifiers::NONE);
            assert_eq!(t.d.actions, [ShellAction::Open(100 + n as u32)]);

            t.d.open_prompt(None);
            t.d.set_entries((100..108).map(entry).collect());
            t.d.actions.clear();
            let rows = t.d.prompt_rows();
            t.click(Point::new(rows.x + 50, rows.y + n as i32 * ROW_H + 5));
            assert_eq!(t.d.actions, [ShellAction::Open(100 + n as u32)]);
            assert!(!t.d.prompt_open());
        }
    }

    #[test]
    fn prompt_reverse_tab_scrolls_back_and_opens_the_previous_entry() {
        let mut t = Rig::new();
        let shift = Modifiers { shift: true, ..Modifiers::NONE };
        let count = PROMPT_ROWS + 2;
        t.key(Key::Meta, Modifiers::NONE);
        t.d.set_entries((0..count).map(|i| entry(100 + i as u32)).collect());
        t.d.actions.clear();

        t.key(Key::Tab, shift);
        let p = t.d.prompt.as_ref().unwrap();
        assert_eq!((p.sel, p.top), (count - 1, count - PROMPT_ROWS));
        t.key(Key::Tab, Modifiers::NONE);
        let p = t.d.prompt.as_ref().unwrap();
        assert_eq!((p.sel, p.top), (0, 0));

        t.key(Key::Down, Modifiers::NONE);
        t.key(Key::Tab, shift);
        t.key(Key::Enter, Modifiers::NONE);
        assert_eq!(t.d.actions, [ShellAction::Open(100)]);
    }

    #[test]
    fn close_shortcut_dismisses_the_prompt_before_closing_a_window() {
        let alt = Modifiers { alt: true, ..Modifiers::NONE };
        for (key, mods) in [(Key::F(4), alt), (Key::Char('q'), Modifiers::AET)] {
            let mut t = Rig::new();
            let earlier = t.open(660, 440, None);
            let active = t.open(660, 440, None);
            t.key(Key::Meta, Modifiers::NONE);
            assert!(t.d.prompt_open());
            t.bus.to_client.clear();
            t.d.actions.clear();

            let down = Event::KeyDown { key, mods, text: None };
            t.d.handle(&down, &mut t.bus, &mut t.text, &DAY);
            t.d.handle(&down, &mut t.bus, &mut t.text, &DAY);
            assert!(!t.d.prompt_open());
            assert_eq!(t.d.focused(), Some(active));
            assert_eq!(t.d.placed().count(), 2);
            assert!(!t.bus.to_client.iter().any(|m| matches!(m, ToClient::CloseRequested { .. })));
            assert!(t.d.actions.is_empty());

            let release = if key == Key::Char('q') { Key::Char('Q') } else { key };
            t.release(release, mods);
            t.bus.to_client.clear();
            t.key(key, mods);
            let requested: Vec<_> = t.bus.to_client.iter().filter_map(|m| match m {
                ToClient::CloseRequested { id } => Some(*id),
                _ => None,
            }).collect();
            assert_eq!(requested, [active]);
            t.bus.to_server.push_back(ToServer::Destroy { id: active });
            t.d.apply(&mut t.bus, &DAY);
            assert_eq!(t.d.focused(), Some(earlier));
            assert_eq!(t.d.placed().count(), 1);
        }
    }

    #[test]
    fn cells_do_what_their_hint_says() {
        let mut t = Rig::new();
        t.d.set_status(ShellStatus { clock: "12:00".into() });
        let w = t.open(600, 400, None);
        t.click_cell(Cell::Clock);
        assert_eq!(t.d.actions, [ShellAction::Clock]);
        t.click_cell(Cell::Scale);
        assert!(t.d.overview());
        t.click_cell(Cell::Place);
        t.settle();
        assert!(!t.d.overview());
        assert!(t.d.view_shows(t.d.window(w).unwrap().rect));
        t.click_cell(Cell::Open);
        assert!(t.d.prompt_open());
    }

    #[test]
    fn panel_activates_real_windows_and_does_not_reorder_when_focused() {
        let mut t = Rig::new();
        let a = t.open(600, 400, None);
        let b = t.open(600, 400, None);
        let windows = |d: &Desktop| d.cells.iter().filter_map(|x| {
            if let Cell::Window(id) = x.0 { Some((id, x.1)) } else { None }
        }).collect::<Vec<_>>();
        let positions = windows(&t.d);
        assert_eq!(positions.iter().map(|x| x.0).collect::<Vec<_>>(), [a, b]);
        let (ar, br) = (positions[0].1, positions[1].1);
        assert_eq!(t.d.back.pixel(br.x + 3, br.y + 3), DAY.color.mark.premul());
        t.d.activate(a, &mut t.bus);
        t.d.render(&mut t.text, &DAY); // No camera jump to invalidate the whole screen.
        assert_eq!(t.d.back.pixel(ar.x + 3, ar.y + 3), DAY.color.mark.premul());
        assert_eq!(t.d.back.pixel(br.x + 3, br.y + 3), DAY.color.bg1.premul());
        t.click_cell(Cell::Window(a));
        t.settle();
        assert_eq!(t.d.focused(), Some(a));
        assert!(t.d.view_shows(t.d.window(a).unwrap().rect));
        assert_eq!(windows(&t.d), positions);
        t.d.destroy(a, &mut t.bus);
        t.settle();
        assert_eq!(windows(&t.d).iter().map(|x| x.0).collect::<Vec<_>>(), [b]);
    }

    #[test]
    fn panel_uses_owner_button_and_focuses_its_dialog() {
        let mut t = Rig::new();
        let owner = t.open(600, 400, None);
        let dialog = t.open(250, 140, Some(owner));
        t.open(600, 400, None);
        assert!(!t.d.cells.iter().any(|x| x.0 == Cell::Window(dialog)));
        t.click_cell(Cell::Window(owner));
        t.settle();
        assert_eq!(t.d.focused(), Some(dialog));
        let button = t.d.cells.iter().find(|x| x.0 == Cell::Window(owner)).unwrap().1;
        assert_eq!(t.d.back.pixel(button.x + 3, button.y + 3), DAY.color.mark.premul());
    }

    #[test]
    fn hovered_task_title_repaints_when_keyboard_navigation_shortens_it() {
        let mut t = Rig::new();
        let id = t.open(660, 440, None);
        let old = "Files — a much longer directory name";
        t.bus.to_server.push_back(ToServer::SetTitle { id, title: old.into() });
        t.d.apply(&mut t.bus, &DAY);
        t.d.render(&mut t.text, &DAY);
        let r = t.d.cells.iter().find(|c| c.0 == Cell::Window(id)).unwrap().1;
        let st = DAY.text.small;
        let width = t.text.measure(st.font, st.size, old) + 16;
        let tip_left = (r.x + (r.w - width) / 2).max(5);
        let edge = (tip_left + width - 2, r.y - 24);
        let background = t.d.back.pixel(edge.0, edge.1);
        assert_ne!(background, DAY.color.text.premul());

        let Point { x, y } = r.center();
        t.d.handle(&Event::PointerMove { x, y }, &mut t.bus, &mut t.text, &DAY);
        t.d.render(&mut t.text, &DAY);
        assert_eq!(t.d.back.pixel(edge.0, edge.1), DAY.color.text.premul());

        // Files updates its title after keyboard navigation. There is no
        // pointer move to accidentally invalidate the old, wider hint.
        t.bus.to_server.push_back(ToServer::SetTitle { id, title: "Files — /".into() });
        t.d.apply(&mut t.bus, &DAY);
        t.d.render(&mut t.text, &DAY);
        assert_eq!(t.d.back.pixel(edge.0, edge.1), background);
        assert_eq!(t.d.back.pixel(x, edge.1), DAY.color.text.premul());
    }

    #[test]
    fn panel_overflow_opens_overview_without_overlapping_status_cells() {
        let mut t = Rig::new();
        t.d.set_status(ShellStatus { clock: "12:00".into() });
        for _ in 0..9 { t.open(300, 240, None); }
        t.d.resize_screen(560, 400, &mut t.bus);
        t.settle();
        let visible = t.d.cells.iter().filter(|x| matches!(x.0, Cell::Window(_))).count();
        let more = t.d.cells.iter().find(|x| x.0 == Cell::MoreWindows).unwrap();
        assert_eq!(more.2, format!("+{}", 9 - visible));
        for (i, a) in t.d.cells.iter().enumerate() {
            for b in &t.d.cells[i + 1..] { assert!(!a.1.intersects(&b.1)); }
        }
        for m in &t.d.markers {
            assert!(!t.d.cells.iter().any(|x| matches!(x.0, Cell::Window(_) | Cell::MoreWindows) && x.1.intersects(&m.rect)));
        }
        t.click_cell(Cell::MoreWindows);
        assert!(t.d.overview());
    }

    #[test]
    fn windows_never_overlap() {
        let mut t = Rig::new();
        let mut ids = Vec::new();
        for (w, h) in [(700, 500), (300, 300), (900, 600), (500, 400), (640, 480)] {
            t.d.next_place = Some(Place::At(Point::new(10, 10)));
            ids.push(t.open(w, h, None));
            t.no_overlap();
        }
        for _ in 0..2 {
            for &id in &ids {
                t.d.toggle_fill(id, &mut t.bus);
                t.no_overlap();
            }
            for d in [Direction::Left, Direction::Up, Direction::Right, Direction::Down] {
                t.d.move_focused(d);
                t.no_overlap();
            }
        }
    }

    #[test]
    fn a_filled_window_covers_the_screen() {
        let mut t = Rig::new();
        let w = t.open(600, 400, None);
        t.d.toggle_fill(w, &mut t.bus);
        t.settle();
        let r = t.d.window(w).unwrap().rect;
        assert_eq!((r.w, r.h), (t.d.width, t.d.height - FILL_BAR));
        assert!(t.d.view_shows(r));
        t.d.toggle_fill(w, &mut t.bus);
        let r = t.d.window(w).unwrap().rect;
        assert_eq!((r.w, r.h), (600, 400));
    }

    #[test]
    fn right_button_chord_does_not_cancel_left_window_move() {
        let mut t = Rig::new();
        let w = t.open(600, 400, None);
        let r = t.d.window(w).unwrap().rect;
        let p = t.d.window_screen_rect(t.d.window(w).unwrap()).center();
        t.d.handle(&Event::KeyDown { key: Key::Meta, mods: Modifiers::AET, text: None }, &mut t.bus, &mut t.text, &DAY);
        for ev in [
            Event::PointerDown { x: p.x, y: p.y, button: MouseButton::Left },
            Event::PointerMove { x: p.x + 30, y: p.y },
            Event::PointerDown { x: p.x + 30, y: p.y, button: MouseButton::Right },
            Event::PointerUp { x: p.x + 30, y: p.y, button: MouseButton::Right },
            Event::PointerMove { x: p.x + 100, y: p.y },
            Event::PointerUp { x: p.x + 100, y: p.y, button: MouseButton::Left },
        ] {
            t.d.handle(&ev, &mut t.bus, &mut t.text, &DAY);
        }
        assert_eq!(t.d.window(w).unwrap().rect.x, r.x + 100);
        assert!(t.d.grab.is_none());
        assert!(!t.bus.to_client.iter().any(|e| matches!(e, ToClient::Input {
            ev: Event::PointerDown { .. } | Event::PointerUp { .. }, ..
        })));
    }

    #[test]
    fn captured_client_gets_matching_release_after_middle_button_chord() {
        let mut t = Rig::new();
        let w = t.open(600, 400, None);
        let p = t.d.window_screen_rect(t.d.window(w).unwrap()).center();
        t.bus.to_client.clear();
        for ev in [
            Event::PointerDown { x: p.x, y: p.y, button: MouseButton::Left },
            Event::PointerDown { x: p.x, y: p.y, button: MouseButton::Middle },
            Event::PointerUp { x: p.x, y: p.y, button: MouseButton::Middle },
            Event::PointerMove { x: 10, y: 10 },
            Event::PointerUp { x: 10, y: 10, button: MouseButton::Left },
        ] {
            t.d.handle(&ev, &mut t.bus, &mut t.text, &DAY);
        }
        let buttons: Vec<_> = t.bus.to_client.iter().filter_map(|e| match e {
            ToClient::Input { id, ev: Event::PointerDown { button, .. } } => Some((*id, *button, true)),
            ToClient::Input { id, ev: Event::PointerUp { button, .. } } => Some((*id, *button, false)),
            _ => None,
        }).collect();
        assert_eq!(buttons, [(w, MouseButton::Left, true), (w, MouseButton::Left, false)]);
        assert!(t.d.capture.is_none());
    }

    #[test]
    fn focused_fill_tracks_display_size_and_preserves_client_minimum_and_restore() {
        let mut t = Rig::new();
        let w = t.open(600, 400, None);
        let original = t.d.window(w).unwrap().rect;
        let i = t.d.idx(w).unwrap();
        t.d.windows[i].min = (540, 380);
        t.key(Key::Enter, Modifiers::AET);
        t.settle();
        for (size, want) in [((900, 600), (900, 600 - FILL_BAR)), ((420, 300), (540, 380)), ((1280, 800), (1280, 800 - FILL_BAR))] {
            t.bus.to_client.clear();
            t.d.resize_screen(size.0, size.1, &mut t.bus);
            assert!(t.bus.to_client.iter().any(|e| matches!(e, ToClient::Configure { id, w: cw, h: ch } if *id == w && (*cw, *ch) == want)));
            t.settle();
            let win = t.d.window(w).unwrap();
            let r = t.d.window_screen_rect(win);
            assert_eq!(r, Rect::new(0, 0, want.0, want.1));
            assert_eq!(win.saved, Some(original));
        }
        t.key(Key::Enter, Modifiers::AET);
        assert_eq!(t.d.window(w).unwrap().rect, original);
    }

    #[test]
    fn display_reflow_does_not_steal_a_panned_camera() {
        let mut t = Rig::new();
        let w = t.open(600, 400, None);
        t.d.toggle_fill(w, &mut t.bus);
        t.settle();
        let (x, y) = (t.d.to_cx + 80.0, t.d.to_cy - 55.0);
        t.d.fly(x, y, 1.0);
        t.settle();
        t.d.resize_screen(1024, 750, &mut t.bus);
        assert_eq!((t.d.to_cx, t.d.to_cy, t.d.to_inv), (x, y, 1.0));
    }

    #[test]
    fn a_filled_window_restores_at_the_place_where_it_was_moved() {
        let mut t = Rig::new();
        let w = t.open(600, 400, None);
        let original = t.d.window(w).unwrap().rect;
        t.key(Key::Enter, Modifiers::AET);
        t.settle();
        let before = t.d.window(w).unwrap().rect;
        t.key(Key::Right, Modifiers { shift: true, ..Modifiers::AET });
        t.settle();
        let moved = t.d.window(w).unwrap().rect;
        assert_ne!(before, moved);
        let shift = |from: Rect, to: Rect, saved: Rect| saved.offset(to.x - from.x, to.y - from.y);
        assert_eq!(t.d.window(w).unwrap().saved, Some(shift(before, moved, original)));
        // Æ+drag, including grid snap on release, must move the same restore
        // point. Use the actual pointer event path, not a direct state edit.
        t.d.handle(&Event::KeyDown { key: Key::Meta, mods: Modifiers::AET, text: None }, &mut t.bus, &mut t.text, &DAY);
        for ev in [Event::PointerDown { x: 200, y: 120, button: MouseButton::Left },
                   Event::PointerMove { x: 261, y: 161 },
                   Event::PointerUp { x: 261, y: 161, button: MouseButton::Left }] {
            t.d.handle(&ev, &mut t.bus, &mut t.text, &DAY);
        }
        t.release(Key::Meta, Modifiers::NONE);
        let dragged = t.d.window(w).unwrap().rect;
        assert_ne!(moved, dragged);
        let saved = shift(before, dragged, original);
        assert_eq!(t.d.window(w).unwrap().saved, Some(saved));
        t.key(Key::Enter, Modifiers::AET);
        assert_eq!(t.d.window(w).unwrap().rect, saved);
        assert!(!t.d.prompt_open());
    }

    #[test]
    fn opposite_modifier_release_keeps_prompt_and_switcher_held() {
        let mut t = Rig::new();
        let a = t.open(700, 500, None);
        let b = t.open(700, 500, None);
        let c = t.open(700, 500, None);
        for _ in 0..2 {
            t.d.handle(&Event::KeyDown { key: Key::Meta, mods: Modifiers::AET, text: None }, &mut t.bus, &mut t.text, &DAY);
        }
        t.release(Key::Meta, Modifiers::AET);
        assert!(!t.d.prompt_open());
        t.release(Key::Meta, Modifiers::NONE);
        assert!(t.d.prompt_open());
        t.d.close_prompt();
        let alt = Modifiers { alt: true, ..Modifiers::NONE };
        assert_eq!(t.d.focused(), Some(c));
        t.key(Key::Tab, alt);
        assert_eq!(t.d.focused(), Some(b));
        t.release(Key::Alt, alt);
        t.key(Key::Tab, alt);
        assert_eq!(t.d.focused(), Some(a));
        t.release(Key::Alt, Modifiers::NONE);
        assert!(t.d.cycle.is_none());
    }

    #[test]
    fn marker_leads_to_its_window() {
        let mut t = Rig::new();
        let a = t.open(1100, 500, None);
        let b = t.open(1100, 500, None);
        assert_eq!(t.d.markers.len(), 1);
        let m = t.d.markers[0].clone();
        assert_eq!((m.id, m.dir), (a, Direction::Left));
        t.click(m.rect.center());
        assert_eq!(t.d.focused(), Some(a));
        t.settle();
        assert_eq!((t.d.markers[0].id, t.d.markers[0].dir), (b, Direction::Right));
        assert!(t.d.view_shows(t.d.window(a).unwrap().rect));
    }

    #[test]
    fn dialog_lies_on_its_window_and_returns_the_focus() {
        let mut t = Rig::new();
        let a = t.open(700, 500, None);
        let dlg = t.open(400, 190, Some(a));
        assert!(t.d.window(a).unwrap().rect.intersects(&t.d.window(dlg).unwrap().rect));
        t.d.activate(a, &mut t.bus);
        assert_eq!(t.d.focused(), Some(dlg));
        t.d.destroy(dlg, &mut t.bus);
        assert_eq!(t.d.focused(), Some(a));
    }

    #[test]
    fn nothing_passes_the_gate() {
        let mut t = Rig::new();
        let w = t.open(700, 500, None);
        t.d.activate(w, &mut t.bus);
        t.bus.to_client.clear();
        t.d.open_gate("Log in", ["anna", "boris"].map(String::from).into(), &["Console", "Power off"], &mut t.bus);
        t.bus.to_client.clear();
        t.settle();

        // Keys of the desk and clicks on the window do nothing behind it.
        for k in [Key::Char('q'), Key::Char(' '), Key::Char('t'), Key::Tab, Key::Meta] { t.key(k, Modifiers::AET); }
        t.key(Key::F(4), Modifiers { alt: true, ..Modifiers::NONE });
        t.click(Point::new(300, 200));
        assert!(t.bus.to_client.is_empty() && t.d.actions.is_empty() && t.d.prompt.is_none() && t.d.gate_open());

        t.key(Key::Down, Modifiers::NONE);
        for c in "pw x".chars() { t.key(Key::Char(c), Modifiers::NONE); }
        t.key(Key::Backspace, Modifiers::NONE);
        t.key(Key::Enter, Modifiers::NONE);
        assert_eq!(core::mem::take(&mut t.d.actions), [ShellAction::Login]);
        assert_eq!(t.d.gate_answer(), ("boris".into(), "pw ".into()));
        assert_eq!(t.d.gate_answer().1, "");

        let (users, _, buttons) = t.d.gate_parts();
        t.click(Point::new(users.x + 30, users.y + 5));
        assert_eq!(t.d.gate_answer().0, "anna");
        t.click(buttons[1].center());
        t.key(Key::Enter, Modifiers::NONE);
        assert_eq!(core::mem::take(&mut t.d.actions), [ShellAction::Button(1), ShellAction::Button(1)]);

        t.d.close_gate();
        t.key(Key::Char('a'), Modifiers::NONE);
        assert!(!t.bus.to_client.is_empty());
    }

    #[test]
    fn keys_walk_the_desk() {
        let aet = Modifiers::AET;
        let mut t = Rig::new();
        let a = t.open(700, 500, None);
        let b = t.open(700, 500, None);
        t.key(Key::Left, aet);
        assert_eq!(t.d.focused(), Some(a));
        t.key(Key::Right, aet);
        assert_eq!(t.d.focused(), Some(b));
        t.key(Key::Tab, aet);
        assert_eq!(t.d.focused(), Some(a));
        t.key(Key::Char(' '), aet);
        t.settle();
        let scr = t.d.screen();
        assert!(t.d.windows.iter().all(|w| scr.contains_rect(&t.d.window_screen_rect(w))));
        t.key(Key::Right, Modifiers::NONE);
        t.key(Key::Enter, Modifiers::NONE);
        assert!(!t.d.overview());
        assert_eq!(t.d.focused(), Some(b));
        t.d.actions.clear();
        t.key(Key::Char('T'), aet);
        assert_eq!(t.d.actions, [ShellAction::Key('t')]);
    }

    #[test]
    fn zoom_keeps_the_point_under_the_pointer() {
        let mut t = Rig::new();
        t.open(700, 500, None);
        t.open(700, 500, None);
        let before = t.d.to_desk(200, 650);
        t.d.zoom_at(200, 650, 1.25);
        for i in 1..6 {
            t.d.tick(i * 16);
            let p = t.d.to_desk(200, 650);
            assert!((p.0 - before.0).abs() < 1.0 && (p.1 - before.1).abs() < 1.0, "{before:?} {p:?}");
        }
    }
}
